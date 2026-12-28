"""Unit test cho `agent.net_sync.benchmark_m4` (M1: cùng mốc đo WSS và Heartbeat)."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from agent.net_sync.benchmark_m4 import (
    PolicyBenchmarkError,
    _AsyncBenchmarkWssServer,
    _measure_heartbeat_policy_latency,
    _measure_ws_command_latency,
    format_markdown_report,
    main as benchmark_main,
    run_benchmark,
)
from agent.net_sync.mock_server_stub import MockSyncServer
from agent.net_sync.sync_client import SyncClient, SyncNetworkError
from agent.shared.contracts import PolicyPayload
from websockets.exceptions import ConnectionClosedError
from websockets.frames import Close


class TestBenchmarkM4(unittest.TestCase):
    """Kiểm chứng phép đo M4 cùng biên đầu-cuối, xử lý lỗi và báo cáo JSON/Markdown."""

    def test_01_controlled_apply_delay_included_in_both_ws_and_heartbeat(self) -> None:
        """Độ trễ có kiểm soát 40ms ở bước áp dụng phải phản ánh vào cả WSS và Heartbeat."""
        delay_sec = 0.04

        def _slow_apply(_pol: PolicyPayload) -> None:
            time.sleep(delay_sec)

        report = run_benchmark(
            samples=3,
            offline_mock=True,
            apply_policy_hook=_slow_apply,
            policy_sample_timeout_sec=5.0,
        )
        self.assertEqual(report.mode, "offline_mock")
        self.assertEqual(report.samples, 3)
        self.assertEqual(report.policy_ws_urgent.samples, 3)
        self.assertEqual(report.policy_heartbeat_poll.samples, 3)
        self.assertGreaterEqual(report.policy_ws_urgent.min_ms, 35.0)
        self.assertGreaterEqual(report.policy_heartbeat_poll.min_ms, 35.0)
        self.assertFalse(report.heartbeat_includes_schedule_wait)
        self.assertEqual(
            report.policy_measurement_boundary,
            "server_publish_to_agent_applied_and_stored",
        )

    def test_02_apply_failure_raises_policy_benchmark_error(self) -> None:
        """Khi callback áp dụng ném lỗi, cả hai đường phải báo `PolicyBenchmarkError` rõ mẫu/phiên bản."""

        def _failing_apply(_pol: PolicyPayload) -> None:
            raise RuntimeError("apply boom")

        with self.assertRaises(PolicyBenchmarkError) as ws_ctx:
            _measure_ws_command_latency(
                samples=2,
                apply_policy_hook=_failing_apply,
                sample_timeout_sec=2.0,
            )
        self.assertEqual(ws_ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ws_ctx.exception.sample_index, 0)
        self.assertEqual(ws_ctx.exception.expected_version, 2)

        with self.assertRaises(PolicyBenchmarkError) as hb_ctx:
            _measure_heartbeat_policy_latency(
                samples=2,
                apply_policy_hook=_failing_apply,
                sample_timeout_sec=2.0,
            )
        self.assertEqual(hb_ctx.exception.method, "heartbeat_immediate_poll")
        self.assertEqual(hb_ctx.exception.sample_index, 0)
        self.assertEqual(hb_ctx.exception.expected_version, 2)

    def test_03_ws_fetch_failure_after_command_delivery_raises_error(self) -> None:
        """Nhận lệnh `sync_policy_now` thành công nhưng tải policy lỗi phải fail mẫu đo."""
        orig_fetch = SyncClient.fetch_and_apply_policy
        calls = 0

        def _fail_after_baseline(self: SyncClient, **kwargs):  # type: ignore[no-untyped-def]
            nonlocal calls
            calls += 1
            if calls == 1:
                return orig_fetch(self, **kwargs)
            raise SyncNetworkError("simulated fetch failure")

        with patch.object(SyncClient, "fetch_and_apply_policy", _fail_after_baseline):
            with self.assertRaises(PolicyBenchmarkError) as ctx:
                _measure_ws_command_latency(samples=2, sample_timeout_sec=2.0)

        self.assertEqual(ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ctx.exception.sample_index, 0)
        self.assertEqual(ctx.exception.expected_version, 2)

    def test_04_markdown_and_json_preserve_fields_and_include_heartbeat_caveat(self) -> None:
        """JSON giữ đủ trường cũ + metadata mới; Markdown nêu rõ chưa tính chờ chu kỳ 60 giây."""
        with tempfile.TemporaryDirectory(prefix="ogk_m4_cli_") as tmp_name:
            out_json = Path(tmp_name) / "m4.json"
            exit_code = benchmark_main(
                ["--offline-mock", "--samples", "3", "--output-json", str(out_json)]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue(out_json.exists())
            data = json.loads(out_json.read_text(encoding="utf-8"))

            for required_key in (
                "mode",
                "samples",
                "measured_at_utc",
                "dns_direct_upstream",
                "dns_proxy_cache_miss",
                "dns_proxy_cache_hit",
                "dns_proxy_blocked",
                "policy_ws_urgent",
                "policy_heartbeat_poll",
                "resources_idle",
                "resources_after_burst",
                "policy_measurement_boundary",
                "heartbeat_poll_mode",
                "heartbeat_includes_schedule_wait",
                "heartbeat_caveat",
            ):
                self.assertIn(required_key, data)
            self.assertFalse(data["heartbeat_includes_schedule_wait"])

        report = run_benchmark(samples=2, offline_mock=True)
        md = format_markdown_report(report)
        self.assertIn("server_publish_to_agent_applied_and_stored", md)
        self.assertIn("60 giây", md)
        self.assertIn("chưa tính chờ 60s", md)
        self.assertIn("policy_ws_urgent", json.dumps(asdict(report)))

    def test_05_r3_timeout_250ms_rejects_450ms_hook_on_both_ws_and_heartbeat(self) -> None:
        """R3: Timeout 250ms với hook chờ 450ms phải báo timeout trên cả WSS và Heartbeat."""

        def _slow_450ms(_pol: PolicyPayload) -> None:
            time.sleep(0.45)

        with self.assertRaises(PolicyBenchmarkError) as ws_ctx:
            _measure_ws_command_latency(
                samples=1,
                apply_policy_hook=_slow_450ms,
                sample_timeout_sec=0.25,
            )
        self.assertEqual(ws_ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ws_ctx.exception.sample_index, 0)
        self.assertEqual(ws_ctx.exception.expected_version, 2)
        self.assertIn("thời hạn", ws_ctx.exception.detail.lower())

        with self.assertRaises(PolicyBenchmarkError) as hb_ctx:
            _measure_heartbeat_policy_latency(
                samples=1,
                apply_policy_hook=_slow_450ms,
                sample_timeout_sec=0.25,
            )
        self.assertEqual(hb_ctx.exception.method, "heartbeat_immediate_poll")
        self.assertEqual(hb_ctx.exception.sample_index, 0)
        self.assertEqual(hb_ctx.exception.expected_version, 2)
        # LocalStore đã lưu v=2 nhưng tổng thời gian vượt 250ms nên vẫn phải bị từ chối.
        self.assertEqual(hb_ctx.exception.actual_version, 2)
        self.assertIn("thời hạn", hb_ctx.exception.detail.lower())

    def test_06_r3_cumulative_steps_exceeding_deadline_fail_deterministically(self) -> None:
        """R3: Mỗi bước riêng lẻ dưới hạn nhưng tổng vượt hạn phải bị từ chối ở cả hai đường."""
        # Dùng đồng hồ giả lập đơn điệu để kiểm tra sát ngưỡng không chập chờn.
        fake_now = [100.0]

        def _fake_clock() -> float:
            return fake_now[0]

        orig_fetch = SyncClient.fetch_and_apply_policy
        fetch_calls = [0]

        def _slow_step_fetch(self: SyncClient, **kwargs):  # type: ignore[no-untyped-def]
            fetch_calls[0] += 1
            if fetch_calls[0] > 1:
                # Bước fetch tốn 160ms (< 250ms)
                fake_now[0] += 0.16
            return orig_fetch(self, **kwargs)

        def _slow_step_hook(_pol: PolicyPayload) -> None:
            # Bước apply tốn 140ms (< 250ms), tổng 300ms > 250ms
            fake_now[0] += 0.14

        with patch.object(SyncClient, "fetch_and_apply_policy", _slow_step_fetch):
            with self.assertRaises(PolicyBenchmarkError) as ws_ctx:
                _measure_ws_command_latency(
                    samples=1,
                    apply_policy_hook=_slow_step_hook,
                    sample_timeout_sec=0.25,
                    _clock=_fake_clock,
                )
        self.assertEqual(ws_ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ws_ctx.exception.sample_index, 0)
        self.assertEqual(ws_ctx.exception.expected_version, 2)
        self.assertEqual(ws_ctx.exception.actual_version, 2)
        self.assertIn("vượt thời hạn", ws_ctx.exception.detail.lower())

        fake_now[0] = 200.0
        fetch_calls[0] = 0
        with patch.object(SyncClient, "fetch_and_apply_policy", _slow_step_fetch):
            with self.assertRaises(PolicyBenchmarkError) as hb_ctx:
                _measure_heartbeat_policy_latency(
                    samples=1,
                    apply_policy_hook=_slow_step_hook,
                    sample_timeout_sec=0.25,
                    _clock=_fake_clock,
                )
        self.assertEqual(hb_ctx.exception.method, "heartbeat_immediate_poll")
        self.assertEqual(hb_ctx.exception.sample_index, 0)
        self.assertEqual(hb_ctx.exception.expected_version, 2)
        self.assertEqual(hb_ctx.exception.actual_version, 2)
        self.assertIn("vượt thời hạn", hb_ctx.exception.detail.lower())

    def test_07_f2_ws_send_uses_remaining_budget_not_fixed_5s(self) -> None:
        """F2: Với ngân sách 250ms đã tiêu 180ms trước khi chờ gửi, timeout truyền cho future <= ~70ms."""
        fake_now = [500.0]

        def _clock() -> float:
            return fake_now[0]

        observed_timeouts: list[float | None] = []

        class _RecordingFuture:
            def __init__(self) -> None:
                self.cancelled = False

            def result(self, timeout: float | None = None) -> None:
                observed_timeouts.append(timeout)

            def cancel(self) -> bool:
                self.cancelled = True
                return True

        class _DummyWs:
            async def send(self, _payload: str) -> None:
                return None

        srv = _AsyncBenchmarkWssServer.__new__(_AsyncBenchmarkWssServer)
        srv._loop = object()  # type: ignore[assignment]
        srv._active_ws = _DummyWs()  # type: ignore[assignment]

        def _fake_rcts(coro: object, _loop: object) -> _RecordingFuture:
            # Đóng coroutine để không sinh RuntimeWarning chưa await.
            close_fn = getattr(coro, "close", None)
            if callable(close_fn):
                close_fn()
            return _RecordingFuture()

        deadline = fake_now[0] + 0.25
        # Tiêu tốn 180ms trước khi gọi bước gửi.
        fake_now[0] += 0.18
        with patch("agent.net_sync.benchmark_m4.asyncio.run_coroutine_threadsafe", side_effect=_fake_rcts):
            srv.send_sync_policy_command("f2-budget", 0, deadline=deadline, clock=_clock)

        self.assertEqual(len(observed_timeouts), 1)
        timeout_arg = observed_timeouts[0]
        self.assertIsNotNone(timeout_arg)
        assert timeout_arg is not None
        self.assertGreater(timeout_arg, 0.0)
        self.assertLessEqual(timeout_arg, 0.071)

    def test_08_f2_expired_before_send_does_not_dispatch_command(self) -> None:
        """F2: Khi đã hết hạn trước bước gửi, không gọi `send_sync_policy_command`."""
        fake_now = [100.0]

        def _clock() -> float:
            return fake_now[0]

        orig_set_policy = MockSyncServer.set_policy
        set_calls = [0]

        def _slow_publish(self_srv: MockSyncServer, payload: PolicyPayload):  # type: ignore[no-untyped-def]
            set_calls[0] += 1
            if set_calls[0] > 1:
                # Tiêu tốn vượt 250ms ngay trong bước công bố policy.
                fake_now[0] += 0.30
            return orig_set_policy(self_srv, payload)

        with (
            patch.object(MockSyncServer, "set_policy", _slow_publish),
            patch.object(_AsyncBenchmarkWssServer, "send_sync_policy_command") as mock_send,
        ):
            with self.assertRaises(PolicyBenchmarkError) as ctx:
                _measure_ws_command_latency(
                    samples=1,
                    sample_timeout_sec=0.25,
                    _clock=_clock,
                )

        mock_send.assert_not_called()
        self.assertEqual(ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ctx.exception.sample_index, 0)
        self.assertEqual(ctx.exception.expected_version, 2)
        self.assertIn("trước khi gửi", ctx.exception.detail.lower())

    def test_09_f2_hanging_send_future_is_cancelled_and_wrapped_as_policy_benchmark_error(self) -> None:
        """F2: Future treo ở bước gửi phải được gọi `cancel()` và bọc thành `PolicyBenchmarkError` giữ nguyên nguyên nhân."""
        cancelled_flags: list[bool] = []
        observed_timeouts: list[float | None] = []
        root_exc = TimeoutError("simulated hanging ws.send")

        class _HangingFuture:
            def result(self, timeout: float | None = None) -> None:
                observed_timeouts.append(timeout)
                raise root_exc

            def cancel(self) -> bool:
                cancelled_flags.append(True)
                return True

        def _fake_rcts(coro: object, _loop: object) -> _HangingFuture:
            close_fn = getattr(coro, "close", None)
            if callable(close_fn):
                close_fn()
            return _HangingFuture()

        with patch("agent.net_sync.benchmark_m4.asyncio.run_coroutine_threadsafe", side_effect=_fake_rcts):
            with self.assertRaises(PolicyBenchmarkError) as ctx:
                _measure_ws_command_latency(samples=1, sample_timeout_sec=0.25)

        self.assertTrue(cancelled_flags, "Future treo phải được yêu cầu hủy qua cancel().")
        self.assertEqual(len(observed_timeouts), 1)
        assert observed_timeouts[0] is not None
        self.assertLessEqual(observed_timeouts[0], 0.25)
        self.assertEqual(ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ctx.exception.sample_index, 0)
        self.assertEqual(ctx.exception.expected_version, 2)
        self.assertEqual(ctx.exception.actual_version, 1)
        self.assertIn("quá thời hạn", ctx.exception.detail.lower())
        self.assertIn("gửi lệnh wss", ctx.exception.detail.lower())
        self.assertIs(ctx.exception.__cause__, root_exc)

    def test_10_f2_connection_closed_during_send_distinguished_from_timeout(self) -> None:
        """F2: Kết nối WSS đóng lúc gửi phải báo lỗi kết nối riêng biệt với quá hạn."""
        close_exc = ConnectionClosedError(
            rcvd=Close(1012, "service restart"),
            sent=None,
        )
        with patch.object(_AsyncBenchmarkWssServer, "send_sync_policy_command", side_effect=close_exc):
            with self.assertRaises(PolicyBenchmarkError) as ctx:
                _measure_ws_command_latency(samples=1, sample_timeout_sec=0.5)

        self.assertEqual(ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ctx.exception.sample_index, 0)
        self.assertEqual(ctx.exception.expected_version, 2)
        self.assertEqual(ctx.exception.actual_version, 1)
        self.assertIn("mất kết nối wss", ctx.exception.detail.lower())
        self.assertNotIn("quá thời hạn", ctx.exception.detail.lower())
        self.assertIs(ctx.exception.__cause__, close_exc)

    def test_11_f2_late_signal_after_timeout_does_not_corrupt_cleanup_or_next_benchmark(self) -> None:
        """F2: Tín hiệu hoàn tất muộn sau timeout không chạm store đã đóng và benchmark kế tiếp vẫn sạch."""
        late_finished = [False]

        def _late_hook(_pol: PolicyPayload) -> None:
            time.sleep(0.35)
            late_finished[0] = True

        with self.assertRaises(PolicyBenchmarkError) as ctx:
            _measure_ws_command_latency(
                samples=1,
                apply_policy_hook=_late_hook,
                sample_timeout_sec=0.15,
            )
        self.assertEqual(ctx.exception.method, "ws_sync_policy_now")
        self.assertEqual(ctx.exception.sample_index, 0)
        self.assertTrue(late_finished[0])

        # Chạy một benchmark hoàn toàn mới ngay sau lần timeout để kiểm tra cách ly và cleanup.
        stats = _measure_ws_command_latency(samples=2, sample_timeout_sec=5.0)
        self.assertEqual(stats.samples, 2)
        self.assertGreater(stats.min_ms, 0.0)


if __name__ == "__main__":
    unittest.main()
