"""Script đo lường hiệu năng M4 (độ trễ DNS, áp dụng policy WSS vs Heartbeat, CPU và RAM)."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import statistics
import sys
import tempfile
import threading
import time
from typing import Any

from dnslib import A, DNSRecord, QTYPE, RR
import httpx
from websockets.asyncio.server import ServerConnection as AsyncServerConnection, serve as async_ws_serve
from websockets.exceptions import ConnectionClosed

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.dns_proxy import DnsProxy, query_dns
from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
from agent.net_sync.mock_server_stub import (
    MockSyncServer,
    build_signed_mock_policy,
    generate_self_signed_cert,
)
from agent.net_sync.sync_client import PinnedHTTPTransport, SyncClient, SyncClientConfig
from agent.net_sync.ws_listener import WsListener, WsListenerConfig
from agent.shared.contracts import PolicyPayload

DEFAULT_POLICY_MEASUREMENT_BOUNDARY = "server_publish_to_agent_applied_and_stored"
DEFAULT_HEARTBEAT_POLL_MODE = "immediate_poll_without_60s_interval"
DEFAULT_HEARTBEAT_CAVEAT = (
    "Chế độ poll tức thời ngay sau khi server công bố policy mới; "
    "chưa bao gồm thời gian chờ chu kỳ 60 giây và không dùng để kết luận "
    "đáp ứng thời gian đồng bộ thực tế dưới 60 giây."
)


class PolicyBenchmarkError(RuntimeError):
    """Ngoại lệ khi một mẫu đo áp dụng chính sách timeout, sai phiên bản hoặc lỗi thực thi.

    Attributes:
        method: Tên đường đo (`"ws_sync_policy_now"` hoặc `"heartbeat_immediate_poll"`).
        sample_index: Chỉ số mẫu đo bắt đầu từ `0`.
        expected_version: Phiên bản `policy_version` mong đợi cho mẫu lỗi.
        actual_version: Phiên bản `policy_version` thực tế đang lưu trong `LocalStore` nếu có.
        detail: Mô tả chi tiết nguyên nhân lỗi.
    """

    def __init__(
        self,
        *,
        method: str,
        sample_index: int,
        expected_version: int,
        actual_version: int | None,
        detail: str,
    ) -> None:
        self.method = method
        self.sample_index = sample_index
        self.expected_version = expected_version
        self.actual_version = actual_version
        self.detail = detail
        super().__init__(
            f"Lỗi đo M4 [method={method}, sample={sample_index}, "
            f"expected_version={expected_version}, actual_version={actual_version}]: {detail}"
        )


@dataclass(frozen=True)
class LatencyStats:
    """Thống kê độ trễ tính bằng mili giây cho một chuỗi mẫu đo."""

    samples: int
    min_ms: float
    mean_ms: float
    p50_ms: float
    p95_ms: float
    max_ms: float


@dataclass(frozen=True)
class ResourceSnapshot:
    """Ảnh chụp sử dụng bộ nhớ RSS (MB) và thời gian CPU tích lũy (ms)."""

    rss_mb: float
    cpu_time_ms: float


@dataclass(frozen=True)
class BenchmarkReport:
    """Báo cáo tổng hợp kết quả đo hiệu năng M4."""

    mode: str
    samples: int
    measured_at_utc: str
    dns_direct_upstream: LatencyStats
    dns_proxy_cache_miss: LatencyStats
    dns_proxy_cache_hit: LatencyStats
    dns_proxy_blocked: LatencyStats
    policy_ws_urgent: LatencyStats
    policy_heartbeat_poll: LatencyStats
    resources_idle: ResourceSnapshot
    resources_after_burst: ResourceSnapshot
    policy_measurement_boundary: str = DEFAULT_POLICY_MEASUREMENT_BOUNDARY
    heartbeat_poll_mode: str = DEFAULT_HEARTBEAT_POLL_MODE
    heartbeat_includes_schedule_wait: bool = False
    heartbeat_caveat: str = DEFAULT_HEARTBEAT_CAVEAT


def _utc_now_iso() -> str:
    """Trả về chuỗi thời điểm hiện tại theo chuẩn ISO-8601 UTC."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _find_free_udp_port() -> int:
    """Tìm cổng UDP trống trên loopback `127.0.0.1`."""
    with closing(socket.socket(socket.AF_INET, socket.SOCK_DGRAM)) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _percentile(sorted_values: list[float], pct: float) -> float:
    """Tính phân vị tuyến tính (`pct` trong khoảng 0..100) trên danh sách đã sắp xếp."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    rank = (pct / 100.0) * (len(sorted_values) - 1)
    low = int(rank)
    high = min(low + 1, len(sorted_values) - 1)
    frac = rank - low
    return sorted_values[low] + (sorted_values[high] - sorted_values[low]) * frac


def compute_latency_stats(values_ms: list[float]) -> LatencyStats:
    """Tính các chỉ số thống kê `min`, `mean`, `p50`, `p95`, `max` cho mảng độ trễ.

    Args:
        values_ms: Danh sách các mẫu độ trễ tính bằng mili giây.

    Returns:
        Thực thể `LatencyStats` đã làm tròn 3 chữ số thập phân.

    Raises:
        ValueError: Nếu `values_ms` rỗng.
    """
    if not values_ms:
        raise ValueError("Danh sách mẫu đo độ trễ không được rỗng.")
    ordered = sorted(values_ms)
    return LatencyStats(
        samples=len(ordered),
        min_ms=round(ordered[0], 3),
        mean_ms=round(statistics.fmean(ordered), 3),
        p50_ms=round(_percentile(ordered, 50.0), 3),
        p95_ms=round(_percentile(ordered, 95.0), 3),
        max_ms=round(ordered[-1], 3),
    )


def _get_process_rss_mb() -> float:
    """Lấy dung lượng RSS hiện tại của tiến trình theo MB (không bắt buộc cài `psutil`)."""
    try:
        import psutil  # type: ignore[import-not-found]

        return round(psutil.Process(os.getpid()).memory_info().rss / (1024.0 * 1024.0), 3)
    except ImportError:
        pass

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class _ProcessMemoryCounters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        handle = kernel32.GetCurrentProcess()
        if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
            return round(counters.WorkingSetSize / (1024.0 * 1024.0), 3)
    else:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF)
        divisor = (1024.0 * 1024.0) if sys.platform == "darwin" else 1024.0
        return round(usage.ru_maxrss / divisor, 3)

    return 0.0


def _capture_resources() -> ResourceSnapshot:
    """Chụp mức sử dụng bộ nhớ RSS và thời gian CPU hiện tại của tiến trình."""
    return ResourceSnapshot(
        rss_mb=_get_process_rss_mb(),
        cpu_time_ms=round(time.process_time() * 1000.0, 3),
    )


class _StubUpstreamDnsServer:
    """Máy chủ DNS UDP giả lập cục bộ phục vụ đo kiểm ngoại tuyến ổn định."""

    def __init__(self) -> None:
        self.port = _find_free_udp_port()
        self._server = socketserver.ThreadingUDPServer(("127.0.0.1", self.port), _StubDnsHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="ogk-m4-stub-dns",
            daemon=True,
        )

    def start(self) -> None:
        """Khởi động máy chủ DNS giả lập."""
        self._thread.start()

    def stop(self) -> None:
        """Dừng và giải phóng socket của máy chủ DNS giả lập."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)

    def __enter__(self) -> _StubUpstreamDnsServer:
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()


class _StubDnsHandler(socketserver.BaseRequestHandler):
    """Handler DNS giả lập trả bản ghi `A 93.184.216.34` với TTL 60 giây."""

    def handle(self) -> None:
        data, sock = self.request
        try:
            query = DNSRecord.parse(data)
        except Exception:
            return
        reply = query.reply()
        reply.header.ra = 1
        if query.q.qtype == QTYPE.A:
            reply.add_answer(RR(query.q.qname, QTYPE.A, ttl=60, rdata=A("93.184.216.34")))
        sock.sendto(reply.pack(), self.client_address)


def _measure_dns_latency(
    domain: str,
    *,
    host: str,
    port: int,
    timeout: float = 2.0,
) -> float:
    """Đo thời gian một truy vấn DNS UDP theo mili giây."""
    t0 = time.perf_counter()
    query_dns(domain, host=host, port=port, timeout=timeout)
    return (time.perf_counter() - t0) * 1000.0


class _AsyncBenchmarkWssServer:
    """Máy chủ WSS `asyncio` cục bộ dùng cho phép đo độ trễ áp dụng policy qua WSS."""

    def __init__(self, cert_path: Path, key_path: Path, valid_token: str) -> None:
        self._cert_path = cert_path
        self._key_path = key_path
        self._valid_token = valid_token
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._active_ws: AsyncServerConnection | None = None
        self._ready = threading.Event()
        self._connected = threading.Event()
        self._start_error: BaseException | None = None
        self.port = 0
        self._thread = threading.Thread(target=self._run, name="ogk-m4-wss", daemon=True)

    def start(self) -> None:
        """Khởi động máy chủ WSS trên luồng `asyncio` riêng."""
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise RuntimeError("Không thể khởi động máy chủ WSS đo kiểm M4.")
        if self._start_error is not None:
            raise RuntimeError(f"Máy chủ WSS đo kiểm M4 lỗi khởi động: {self._start_error}") from self._start_error

    def wait_connected(self, timeout: float = 5.0) -> bool:
        """Chờ thiết bị xác thực và mở phiên WebSocket."""
        return self._connected.wait(timeout=timeout)

    def send_sync_policy_command(
        self,
        cmd_id: str,
        sample_index: int,
        *,
        deadline: float | None = None,
        clock: Callable[[], float] = time.perf_counter,
        timeout_sec: float | None = None,
    ) -> None:
        """Gửi lệnh `sync_policy_now` tới phiên WebSocket đang hoạt động trong ngân sách thời hạn.

        Args:
            cmd_id: Định danh lệnh khẩn duy nhất cho mẫu đo.
            sample_index: Chỉ số mẫu đo hiện tại.
            deadline: Mốc hạn chót tuyệt đối theo đồng hồ `clock` (ưu tiên nếu được truyền).
            clock: Hàm đồng hồ monotonic dùng chung với mẫu đo (mặc định `time.perf_counter`).
            timeout_sec: Thời gian chờ tương đối nếu không truyền `deadline`.

        Raises:
            TimeoutError: Nếu đã hết thời hạn trước khi gửi hoặc hết hạn trong lúc chờ gửi.
            ConnectionError: Nếu không có kết nối WSS nào đang mở.
            ConnectionClosed: Nếu kết nối WSS đóng trong lúc gửi.
        """
        if deadline is not None:
            effective_deadline = deadline
        elif timeout_sec is not None:
            effective_deadline = clock() + timeout_sec
        else:
            effective_deadline = clock() + 5.0

        remaining_before = effective_deadline - clock()
        if remaining_before <= 0:
            raise TimeoutError(
                "Đã hết thời hạn mẫu trước khi tạo tác vụ gửi lệnh sync_policy_now qua WSS."
            )

        loop = self._loop
        ws = self._active_ws
        if loop is None or ws is None:
            raise ConnectionError("Không có kết nối WSS nào đang mở để gửi sync_policy_now.")

        payload = json.dumps(
            {
                "type": "command",
                "cmd_id": cmd_id,
                "cmd_type": "sync_policy_now",
                "params": {"sample": sample_index},
                "issued_by": "m4-benchmark",
                "issued_at_iso": _utc_now_iso(),
            }
        )
        fut = asyncio.run_coroutine_threadsafe(ws.send(payload), loop)
        wait_timeout = effective_deadline - clock()
        if wait_timeout <= 0:
            fut.cancel()
            raise TimeoutError(
                "Đã hết thời hạn mẫu trước khi chờ hoàn tất gửi lệnh sync_policy_now qua WSS."
            )
        try:
            fut.result(timeout=wait_timeout)
        except TimeoutError:
            fut.cancel()
            raise
        except BaseException:
            fut.cancel()
            raise

    def stop(self) -> None:
        """Dừng máy chủ WSS và đợi luồng nền thoát sạch."""
        loop = self._loop
        stop_event = self._stop_event
        if loop is not None and stop_event is not None:
            try:
                loop.call_soon_threadsafe(stop_event.set)
            except RuntimeError:
                pass
        self._thread.join(timeout=3.0)

    def __enter__(self) -> _AsyncBenchmarkWssServer:
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def _run(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        stop_event = asyncio.Event()
        self._stop_event = stop_event
        try:
            loop.run_until_complete(self._serve(stop_event))
        except BaseException as exc:
            self._start_error = exc
            self._ready.set()
        finally:
            try:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
            finally:
                asyncio.set_event_loop(None)
                loop.close()

    async def _serve(self, stop_event: asyncio.Event) -> None:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(certfile=str(self._cert_path), keyfile=str(self._key_path))

        async def _handler(ws: AsyncServerConnection) -> None:
            auth_header = ws.request.headers.get("Authorization", "") if ws.request is not None else ""
            if auth_header != f"Bearer {self._valid_token}":
                await ws.close(code=4401, reason="Unauthorized")
                return
            self._active_ws = ws
            self._connected.set()
            try:
                async for raw_msg in ws:
                    if not isinstance(raw_msg, str):
                        continue
                    data = json.loads(raw_msg)
                    if data.get("type") == "ping":
                        await ws.send(json.dumps({"type": "pong", "server_utc_iso": _utc_now_iso()}))
            except ConnectionClosed:
                return
            finally:
                if self._active_ws is ws:
                    self._active_ws = None

        async with async_ws_serve(_handler, "127.0.0.1", 0, ssl=ssl_ctx, close_timeout=1.0) as server:
            self.port = int(server.sockets[0].getsockname()[1])
            self._ready.set()
            await stop_event.wait()


def _stored_policy_version(store: LocalStore) -> int | None:
    """Trả về `policy_version` hiện lưu trong `LocalStore`, hoặc `None` nếu chưa có."""
    info = store.get_policy_info()
    return info.policy_version if info is not None else None


def _validate_sample_timeout(sample_timeout_sec: float) -> None:
    """Kiểm tra `sample_timeout_sec` hợp lệ (`> 0`)."""
    if (
        isinstance(sample_timeout_sec, bool)
        or not isinstance(sample_timeout_sec, (int, float))
        or sample_timeout_sec <= 0
    ):
        raise ValueError("sample_timeout_sec phải > 0.")


def _measure_ws_command_latency(
    samples: int,
    *,
    apply_policy_hook: Callable[[PolicyPayload], None] | None = None,
    sample_timeout_sec: float = 5.0,
    _clock: Callable[[], float] = time.perf_counter,
) -> LatencyStats:
    """Đo độ trễ áp dụng policy qua WSS từ lúc server công bố đến khi đã lưu và áp dụng.

    Cả đường WSS và Heartbeat đều dùng `MockSyncServer`, `SyncClient` thật, `LocalStore` tạm,
    cùng một đồng hồ monotonic (`_clock`) và một hạn chót duy nhất cho toàn bộ từng mẫu đo
    (công bố, gửi lệnh, tải policy, lưu `LocalStore`, chạy callback và xác minh phiên bản).

    Args:
        samples: Số mẫu đo hợp lệ cần thu thập (`>= 1`).
        apply_policy_hook: Callback mô phỏng hoặc đo bước áp dụng policy vào Proxy (tùy chọn).
        sample_timeout_sec: Thời gian chờ tối đa mỗi mẫu đo tính bằng giây.
        _clock: Hàm đồng hồ monotonic dùng để tính thời hạn và độ trễ (mặc định `time.perf_counter`).

    Returns:
        `LatencyStats` tính trên đúng `samples` mẫu thành công.

    Raises:
        ValueError: Nếu `sample_timeout_sec <= 0`.
        PolicyBenchmarkError: Nếu bất kỳ mẫu nào vượt hạn chót, sai phiên bản hoặc áp dụng lỗi.
    """
    _validate_sample_timeout(sample_timeout_sec)
    hmac_secret = "m4-benchmark-ws-hmac-secret"
    with tempfile.TemporaryDirectory(prefix="ogk_m4_ws_") as tmp_name:
        tmp_dir = Path(tmp_name)
        cert_mat = generate_self_signed_cert(tmp_dir / "certs")
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=cert_mat) as mock_srv:
            store = LocalStore(
                tmp_dir / "agent.sqlite3",
                protector=AesGcmSecretProtector(os.urandom(32)),
                dev_mode=True,
            )
            state_lock = threading.Lock()
            sample_state: dict[str, Any] = {
                "closed": False,
                "sample_id": None,
                "expected_version": None,
                "done_evt": None,
                "applied_at": None,
                "apply_error": None,
            }
            try:
                def _on_policy(pol: PolicyPayload) -> None:
                    with state_lock:
                        if sample_state["closed"]:
                            return
                        active_sample_id = sample_state["sample_id"]
                        expected_ver = sample_state["expected_version"]
                        done_evt: threading.Event | None = sample_state["done_evt"]
                    if expected_ver is None or pol.policy_version != expected_ver:
                        # Bỏ qua tín hiệu của mẫu cũ hoặc bước nạp nền v=1.
                        return
                    try:
                        if apply_policy_hook is not None:
                            apply_policy_hook(pol)
                    except Exception as exc:
                        with state_lock:
                            if (
                                not sample_state["closed"]
                                and sample_state["sample_id"] == active_sample_id
                                and sample_state["done_evt"] is done_evt
                            ):
                                sample_state["apply_error"] = exc
                                if done_evt is not None:
                                    done_evt.set()
                        raise
                    with state_lock:
                        if (
                            sample_state["closed"]
                            or sample_state["sample_id"] != active_sample_id
                            or sample_state["done_evt"] is not done_evt
                        ):
                            return
                    stored_ver = _stored_policy_version(store)
                    if stored_ver != expected_ver:
                        err = RuntimeError(
                            f"LocalStore lưu sai phiên bản: mong đợi {expected_ver}, thực tế {stored_ver}."
                        )
                        with state_lock:
                            if (
                                not sample_state["closed"]
                                and sample_state["sample_id"] == active_sample_id
                                and sample_state["done_evt"] is done_evt
                            ):
                                sample_state["apply_error"] = err
                                if done_evt is not None:
                                    done_evt.set()
                        raise err
                    finished_at = _clock()
                    with state_lock:
                        if (
                            not sample_state["closed"]
                            and sample_state["sample_id"] == active_sample_id
                            and sample_state["done_evt"] is done_evt
                        ):
                            sample_state["applied_at"] = finished_at
                            if done_evt is not None:
                                done_evt.set()

                cfg = SyncClientConfig(
                    base_url=mock_srv.base_url,
                    pinned_cert_sha256=(cert_mat.sha256_hex,),
                    hmac_secret=hmac_secret,
                    ca_cert_path=cert_mat.cert_path,
                    verify_ca=True,
                    timeout_sec=max(5.0, sample_timeout_sec),
                )
                transport = PinnedHTTPTransport(
                    cfg.pinned_cert_sha256,
                    ca_cert_path=cfg.ca_cert_path,
                    verify_ca=cfg.verify_ca,
                )
                with httpx.Client(
                    base_url=cfg.base_url,
                    transport=transport,
                    timeout=5.0,
                    trust_env=False,
                ) as http_client:
                    with SyncClient(
                        cfg,
                        store,
                        on_policy_updated=_on_policy,
                        http_client=http_client,
                    ) as sync_client:
                        enroll_code = mock_srv.issue_enroll_code("child-m4-ws")
                        creds = sync_client.enroll(enroll_code, raw_fingerprint="hw-m4-ws-bench").credentials
                        base_payload = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                        base_payload.policy_version = 1
                        base_payload.policy_id = "pol-m4-ws-1"
                        mock_srv.set_policy(base_payload)
                        sync_client.fetch_and_apply_policy()

                        with _AsyncBenchmarkWssServer(
                            cert_mat.cert_path,
                            cert_mat.key_path,
                            creds.access_token,
                        ) as wss:
                            ws_config = WsListenerConfig(
                                base_url=f"wss://127.0.0.1:{wss.port}",
                                pinned_cert_sha256=(cert_mat.sha256_hex,),
                                ca_cert_path=cert_mat.cert_path,
                                verify_ca=True,
                                recv_timeout_sec=0.05,
                                ping_interval_sec=30.0,
                            )
                            with WsListener(ws_config, store, sync_client=sync_client) as listener:
                                listener.start()
                                if not wss.wait_connected(timeout=5.0) or not listener.wait_connected(timeout=5.0):
                                    raise RuntimeError("Không thể kết nối và xác minh phiên WSS đo kiểm M4.")

                                latencies: list[float] = []
                                try:
                                    for idx in range(samples):
                                        expected_version = idx + 2
                                        cmd_id = f"m4-ws-{idx}"
                                        next_payload = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                                        next_payload.policy_version = expected_version
                                        next_payload.policy_id = f"pol-m4-ws-{expected_version}"

                                        done_evt = threading.Event()
                                        with state_lock:
                                            sample_state["sample_id"] = idx
                                            sample_state["expected_version"] = expected_version
                                            sample_state["done_evt"] = done_evt
                                            sample_state["applied_at"] = None
                                            sample_state["apply_error"] = None

                                        try:
                                            t0 = _clock()
                                            deadline = t0 + sample_timeout_sec
                                            mock_srv.set_policy(next_payload)
                                            remaining_before_send = deadline - _clock()
                                            if remaining_before_send <= 0:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=_stored_policy_version(store),
                                                    detail=f"Vượt thời hạn {sample_timeout_sec * 1000.0:.1f}ms trước khi gửi lệnh WSS.",
                                                )
                                            http_client.timeout = httpx.Timeout(max(0.001, remaining_before_send))
                                            try:
                                                wss.send_sync_policy_command(
                                                    cmd_id,
                                                    idx,
                                                    deadline=deadline,
                                                    clock=_clock,
                                                )
                                            except TimeoutError as exc:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=_stored_policy_version(store),
                                                    detail=(
                                                        f"Quá thời hạn {sample_timeout_sec * 1000.0:.1f}ms "
                                                        f"tại bước gửi lệnh WSS: {exc}"
                                                    ),
                                                ) from exc
                                            except (ConnectionClosed, ConnectionError, OSError) as exc:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=_stored_policy_version(store),
                                                    detail=(
                                                        f"Mất kết nối WSS tại bước gửi lệnh: "
                                                        f"{type(exc).__name__}: {exc}"
                                                    ),
                                                ) from exc
                                            except RuntimeError as exc:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=_stored_policy_version(store),
                                                    detail=(
                                                        f"Lỗi gửi lệnh WSS: {type(exc).__name__}: {exc}"
                                                    ),
                                                ) from exc

                                            while not done_evt.is_set():
                                                cmd_err = listener.get_command_error(cmd_id)
                                                if cmd_err is not None:
                                                    raise PolicyBenchmarkError(
                                                        method="ws_sync_policy_now",
                                                        sample_index=idx,
                                                        expected_version=expected_version,
                                                        actual_version=_stored_policy_version(store),
                                                        detail=cmd_err,
                                                    )
                                                remaining = deadline - _clock()
                                                if remaining <= 0:
                                                    raise PolicyBenchmarkError(
                                                        method="ws_sync_policy_now",
                                                        sample_index=idx,
                                                        expected_version=expected_version,
                                                        actual_version=_stored_policy_version(store),
                                                        detail=(
                                                            f"Quá thời hạn {sample_timeout_sec * 1000.0:.1f}ms "
                                                            f"áp dụng policy."
                                                        ),
                                                    )
                                                done_evt.wait(timeout=min(0.02, remaining))

                                            with state_lock:
                                                apply_error: Exception | None = sample_state["apply_error"]
                                                applied_at: float | None = sample_state["applied_at"]
                                            if apply_error is not None:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=_stored_policy_version(store),
                                                    detail=f"Áp dụng policy thất bại: {type(apply_error).__name__}: {apply_error}",
                                                )
                                            actual_ver = _stored_policy_version(store)
                                            completed_at = _clock()
                                            if actual_ver != expected_version or applied_at is None:
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=actual_ver,
                                                    detail="LocalStore không chứa đúng phiên bản mong đợi sau khi áp dụng.",
                                                )
                                            if applied_at > deadline or completed_at > deadline:
                                                elapsed_ms = (max(applied_at, completed_at) - t0) * 1000.0
                                                raise PolicyBenchmarkError(
                                                    method="ws_sync_policy_now",
                                                    sample_index=idx,
                                                    expected_version=expected_version,
                                                    actual_version=actual_ver,
                                                    detail=(
                                                        f"Vượt thời hạn {sample_timeout_sec * 1000.0:.1f}ms "
                                                        f"(hoàn tất sau {elapsed_ms:.1f}ms)."
                                                    ),
                                                )
                                            latencies.append((applied_at - t0) * 1000.0)
                                        finally:
                                            with state_lock:
                                                sample_state["sample_id"] = None
                                                sample_state["expected_version"] = None
                                                sample_state["done_evt"] = None
                                finally:
                                    with state_lock:
                                        sample_state["closed"] = True
            finally:
                with state_lock:
                    sample_state["closed"] = True
                store.close()
    return compute_latency_stats(latencies)


def _measure_heartbeat_policy_latency(
    samples: int,
    *,
    apply_policy_hook: Callable[[PolicyPayload], None] | None = None,
    sample_timeout_sec: float = 5.0,
    _clock: Callable[[], float] = time.perf_counter,
) -> LatencyStats:
    """Đo độ trễ áp dụng policy qua poll `POST /commands/heartbeat` tức thời.

    Lưu ý: phép đo kích hoạt `send_heartbeat()` ngay sau khi server công bố phiên bản mới,
    chưa bao gồm thời gian chờ chu kỳ 60 giây. Cả đường WSS và Heartbeat dùng chung một
    đồng hồ monotonic (`_clock`) và một hạn chót duy nhất cho toàn bộ từng mẫu đo.

    Args:
        samples: Số mẫu đo hợp lệ cần thu thập (`>= 1`).
        apply_policy_hook: Callback mô phỏng hoặc đo bước áp dụng policy vào Proxy (tùy chọn).
        sample_timeout_sec: Thời hạn tối đa cho toàn bộ từng mẫu đo tính bằng giây.
        _clock: Hàm đồng hồ monotonic dùng để tính thời hạn và độ trễ (mặc định `time.perf_counter`).

    Returns:
        `LatencyStats` tính trên đúng `samples` mẫu thành công.

    Raises:
        ValueError: Nếu `sample_timeout_sec <= 0`.
        PolicyBenchmarkError: Nếu bất kỳ mẫu nào vượt hạn chót, sai phiên bản hoặc áp dụng lỗi.
    """
    _validate_sample_timeout(sample_timeout_sec)
    hmac_secret = "m4-benchmark-hmac-secret"
    with tempfile.TemporaryDirectory(prefix="ogk_m4_hb_") as tmp_name:
        tmp_dir = Path(tmp_name)
        cert_mat = generate_self_signed_cert(tmp_dir / "certs")
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=cert_mat) as mock_srv:
            store = LocalStore(
                tmp_dir / "agent.sqlite3",
                protector=AesGcmSecretProtector(os.urandom(32)),
                dev_mode=True,
            )
            try:
                sample_state: dict[str, Any] = {
                    "sample_id": None,
                    "expected_version": None,
                    "applied_at": None,
                }

                def _on_policy(pol: PolicyPayload) -> None:
                    expected_ver = sample_state["expected_version"]
                    if expected_ver is None or pol.policy_version != expected_ver:
                        return
                    if apply_policy_hook is not None:
                        apply_policy_hook(pol)
                    stored_ver = _stored_policy_version(store)
                    if stored_ver != expected_ver:
                        raise RuntimeError(
                            f"LocalStore lưu sai phiên bản: mong đợi {expected_ver}, thực tế {stored_ver}."
                        )
                    sample_state["applied_at"] = _clock()

                cfg = SyncClientConfig(
                    base_url=mock_srv.base_url,
                    pinned_cert_sha256=(cert_mat.sha256_hex,),
                    hmac_secret=hmac_secret,
                    ca_cert_path=cert_mat.cert_path,
                    verify_ca=True,
                    timeout_sec=max(5.0, sample_timeout_sec),
                )
                transport = PinnedHTTPTransport(
                    cfg.pinned_cert_sha256,
                    ca_cert_path=cfg.ca_cert_path,
                    verify_ca=cfg.verify_ca,
                )
                with httpx.Client(
                    base_url=cfg.base_url,
                    transport=transport,
                    timeout=5.0,
                    trust_env=False,
                ) as http_client:
                    with SyncClient(
                        cfg,
                        store,
                        on_policy_updated=_on_policy,
                        http_client=http_client,
                    ) as sync_client:
                        enroll_code = mock_srv.issue_enroll_code("child-m4-hb")
                        sync_client.enroll(enroll_code, raw_fingerprint="hw-m4-hb-bench")
                        base_payload = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                        base_payload.policy_version = 1
                        base_payload.policy_id = "pol-m4-hb-1"
                        mock_srv.set_policy(base_payload)
                        sync_client.fetch_and_apply_policy()

                        latencies: list[float] = []
                        for idx in range(samples):
                            expected_version = idx + 2
                            next_payload = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                            next_payload.policy_version = expected_version
                            next_payload.policy_id = f"pol-m4-hb-{expected_version}"

                            sample_state["sample_id"] = idx
                            sample_state["expected_version"] = expected_version
                            sample_state["applied_at"] = None

                            try:
                                t0 = _clock()
                                deadline = t0 + sample_timeout_sec
                                mock_srv.set_policy(next_payload)
                                remaining_before_hb = deadline - _clock()
                                if remaining_before_hb <= 0:
                                    raise PolicyBenchmarkError(
                                        method="heartbeat_immediate_poll",
                                        sample_index=idx,
                                        expected_version=expected_version,
                                        actual_version=_stored_policy_version(store),
                                        detail=f"Vượt thời hạn {sample_timeout_sec * 1000.0:.1f}ms trước khi gửi heartbeat.",
                                    )
                                http_client.timeout = httpx.Timeout(max(0.001, remaining_before_hb))
                                try:
                                    hb = sync_client.send_heartbeat()
                                except Exception as exc:
                                    raise PolicyBenchmarkError(
                                        method="heartbeat_immediate_poll",
                                        sample_index=idx,
                                        expected_version=expected_version,
                                        actual_version=_stored_policy_version(store),
                                        detail=f"Heartbeat thất bại: {type(exc).__name__}: {exc}",
                                    ) from exc

                                applied_at: float | None = sample_state["applied_at"]
                                actual_ver = _stored_policy_version(store)
                                completed_at = _clock()
                                if not hb.policy_updated or actual_ver != expected_version or applied_at is None:
                                    raise PolicyBenchmarkError(
                                        method="heartbeat_immediate_poll",
                                        sample_index=idx,
                                        expected_version=expected_version,
                                        actual_version=actual_ver,
                                        detail=(
                                            f"policy_updated={hb.policy_updated}, "
                                            f"applied_callback_seen={applied_at is not None}."
                                        ),
                                    )
                                if applied_at > deadline or completed_at > deadline:
                                    elapsed_ms = (max(applied_at, completed_at) - t0) * 1000.0
                                    raise PolicyBenchmarkError(
                                        method="heartbeat_immediate_poll",
                                        sample_index=idx,
                                        expected_version=expected_version,
                                        actual_version=actual_ver,
                                        detail=(
                                            f"Vượt thời hạn {sample_timeout_sec * 1000.0:.1f}ms "
                                            f"(hoàn tất sau {elapsed_ms:.1f}ms)."
                                        ),
                                    )
                                latencies.append((applied_at - t0) * 1000.0)
                            finally:
                                sample_state["sample_id"] = None
                                sample_state["expected_version"] = None
            finally:
                store.close()
    return compute_latency_stats(latencies)


def run_benchmark(
    *,
    samples: int = 50,
    offline_mock: bool = True,
    upstream_host: str = "1.1.1.1",
    upstream_port: int = 53,
    apply_policy_hook: Callable[[PolicyPayload], None] | None = None,
    policy_sample_timeout_sec: float = 5.0,
) -> BenchmarkReport:
    """Chạy trọn bộ phép đo hiệu năng M4 cho phần mạng DNS và đồng bộ TV1.

    Args:
        samples: Số lượng mẫu đo cho mỗi phép đo (mặc định `50`, yêu cầu M4 là `>= 30`).
        offline_mock: Nếu `True`, dùng DNS UDP giả lập cục bộ để đo không cần Internet.
        upstream_host: Địa chỉ upstream DNS khi chạy chế độ live (`offline_mock=False`).
        upstream_port: Cổng upstream DNS khi chạy chế độ live.
        apply_policy_hook: Callback tùy chọn mô phỏng bước áp dụng chính sách cho cả WSS và Heartbeat.
        policy_sample_timeout_sec: Thời gian chờ tối đa mỗi mẫu đo áp dụng chính sách.

    Returns:
        Thực thể `BenchmarkReport` chứa đầy đủ chỉ số thống kê, mốc đo và tài nguyên.

    Raises:
        ValueError: Nếu `samples < 1` hoặc `policy_sample_timeout_sec <= 0`.
        PolicyBenchmarkError: Nếu phép đo WSS hoặc Heartbeat thất bại ở bất kỳ mẫu nào.
    """
    if isinstance(samples, bool) or not isinstance(samples, int) or samples < 1:
        raise ValueError("samples phải là số nguyên >= 1.")
    if (
        isinstance(policy_sample_timeout_sec, bool)
        or not isinstance(policy_sample_timeout_sec, (int, float))
        or policy_sample_timeout_sec <= 0
    ):
        raise ValueError("policy_sample_timeout_sec phải > 0.")

    stub_dns: _StubUpstreamDnsServer | None = None
    if offline_mock:
        stub_dns = _StubUpstreamDnsServer()
        stub_dns.start()
        target_upstream = ("127.0.0.1", stub_dns.port)
        mode = "offline_mock"
    else:
        target_upstream = (upstream_host, upstream_port)
        mode = "live_upstream"

    try:
        direct_ms = [
            _measure_dns_latency(
                f"direct-{idx}.m4.example",
                host=target_upstream[0],
                port=target_upstream[1],
            )
            for idx in range(samples)
        ]

        policy = load_default_policy_6_11()
        proxy = DnsProxy(
            policy=policy,
            host="127.0.0.1",
            port=0,
            upstream=target_upstream,
        )
        proxy.start()
        proxy_port = proxy.address[1]
        try:
            resources_idle = _capture_resources()

            miss_ms = [
                _measure_dns_latency(
                    f"miss-{idx}.m4.example",
                    host="127.0.0.1",
                    port=proxy_port,
                )
                for idx in range(samples)
            ]

            # Làm ấm bộ nhớ đệm trước khi đo cache hit
            query_dns("cachehit.m4.example", host="127.0.0.1", port=proxy_port, timeout=2.0)
            hit_ms = [
                _measure_dns_latency(
                    "cachehit.m4.example",
                    host="127.0.0.1",
                    port=proxy_port,
                )
                for _ in range(samples)
            ]

            blocked_ms = [
                _measure_dns_latency(
                    "blocked-sim-01.example",
                    host="127.0.0.1",
                    port=proxy_port,
                )
                for _ in range(samples)
            ]

            resources_after_burst = _capture_resources()
        finally:
            proxy.stop()

        ws_stats = _measure_ws_command_latency(
            samples,
            apply_policy_hook=apply_policy_hook,
            sample_timeout_sec=float(policy_sample_timeout_sec),
        )
        heartbeat_stats = _measure_heartbeat_policy_latency(
            samples,
            apply_policy_hook=apply_policy_hook,
            sample_timeout_sec=float(policy_sample_timeout_sec),
        )
    finally:
        if stub_dns is not None:
            stub_dns.stop()

    return BenchmarkReport(
        mode=mode,
        samples=samples,
        measured_at_utc=_utc_now_iso(),
        dns_direct_upstream=compute_latency_stats(direct_ms),
        dns_proxy_cache_miss=compute_latency_stats(miss_ms),
        dns_proxy_cache_hit=compute_latency_stats(hit_ms),
        dns_proxy_blocked=compute_latency_stats(blocked_ms),
        policy_ws_urgent=ws_stats,
        policy_heartbeat_poll=heartbeat_stats,
        resources_idle=resources_idle,
        resources_after_burst=resources_after_burst,
    )


def format_markdown_report(report: BenchmarkReport) -> str:
    """Định dạng `BenchmarkReport` thành bảng Markdown dễ dán vào báo cáo M4.

    Args:
        report: Kết quả đo hiệu năng từ `run_benchmark()`.

    Returns:
        Chuỗi Markdown gồm bảng độ trễ, ghi chú mốc đo/giới hạn Heartbeat và tài nguyên tiến trình.
    """
    rows = [
        ("DNS trực tiếp (không Agent)", report.dns_direct_upstream),
        ("DNS Proxy (cache miss)", report.dns_proxy_cache_miss),
        ("DNS Proxy (cache hit)", report.dns_proxy_cache_hit),
        ("DNS Proxy (chặn NXDOMAIN)", report.dns_proxy_blocked),
        ("Áp dụng policy qua WSS (sync_policy_now -> lưu + áp dụng)", report.policy_ws_urgent),
        ("Áp dụng policy qua Heartbeat (poll tức thời, chưa tính chờ 60s)", report.policy_heartbeat_poll),
    ]
    lines = [
        f"# Kết quả đo hiệu năng M4 (`mode={report.mode}`, `N={report.samples}`)",
        "",
        f"Thời điểm đo (UTC): `{report.measured_at_utc}`",
        f"Mốc đo áp dụng policy (WSS & Heartbeat): `{report.policy_measurement_boundary}`",
        f"Chế độ Heartbeat: `{report.heartbeat_poll_mode}` (`includes_schedule_wait={report.heartbeat_includes_schedule_wait}`)",
        "",
        f"> Lưu ý: {report.heartbeat_caveat}",
        "",
        "| Phép đo | N | Min (ms) | Mean (ms) | p50 (ms) | p95 (ms) | Max (ms) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for label, stats in rows:
        lines.append(
            f"| {label} | {stats.samples} | {stats.min_ms:.3f} | {stats.mean_ms:.3f} "
            f"| {stats.p50_ms:.3f} | {stats.p95_ms:.3f} | {stats.max_ms:.3f} |"
        )
    lines.extend(
        [
            "",
            "| Trạng thái tiến trình | RSS (MB) | CPU tích lũy (ms) |",
            "|---|---:|---:|",
            f"| Rảnh (sau khởi động Proxy) | {report.resources_idle.rss_mb:.3f} | {report.resources_idle.cpu_time_ms:.3f} |",
            f"| Sau chuỗi truy vấn DNS | {report.resources_after_burst.rss_mb:.3f} | {report.resources_after_burst.cpu_time_ms:.3f} |",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """Điểm vào dòng lệnh cho script đo hiệu năng M4."""
    parser = argparse.ArgumentParser(description="Đo hiệu năng M4 cho DNS Proxy, WSS và Heartbeat.")
    parser.add_argument("--samples", type=int, default=50, help="Số lượng mẫu mỗi phép đo (mặc định 50).")
    parser.add_argument(
        "--offline-mock",
        action="store_true",
        help="Dùng upstream DNS UDP giả lập cục bộ để chạy không cần Internet.",
    )
    parser.add_argument("--upstream-host", default="1.1.1.1", help="IP upstream DNS khi chạy live.")
    parser.add_argument("--upstream-port", type=int, default=53, help="Cổng upstream DNS khi chạy live.")
    parser.add_argument("--output-json", default=None, help="Đường dẫn tệp JSON xuất kết quả chi tiết.")
    args = parser.parse_args(argv)

    report = run_benchmark(
        samples=args.samples,
        offline_mock=args.offline_mock,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
    )
    print(format_markdown_report(report))

    if args.output_json:
        output_path = Path(args.output_json)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps(asdict(report), indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nĐã lưu báo cáo JSON tại: {output_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
