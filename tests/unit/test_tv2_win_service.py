"""
Bộ Unit Test cho Bước 3 của TV2:
- `agent/os_tray/acl_and_recovery.py`: sinh lệnh `icacls` cho `ProgramData\\OGK` & `ipc.token`,
  cấu hình SCM Recovery 5s (`sc.exe failure`), đăng ký tự chạy Tray UI, bảo vệ `OGK_DEV_MODE=1`,
  và gỡ cài đặt hợp pháp có xác thực mật khẩu phụ huynh (F4).
- `agent/os_tray/win_service.py`: `OgkAgentOrchestrator` tích hợp thực tế với `LocalStore` +
  `DnsProxy` của TV1, nạp nóng chính sách đồng thời cả 3 thành phần, và Watchdog chống
  Stalkerware bắt buộc (F5 & NT1 — cả chế độ tạm dừng và chế độ tự dừng nghiêm ngặt).

Chạy bằng: `python -W error::ResourceWarning -m unittest discover -s tests/unit -v`
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from agent.net_sync.dns_proxy import query_dns
from agent.os_tray.acl_and_recovery import (
    SERVICE_NAME,
    apply_ipc_token_acl,
    apply_programdata_acl,
    build_ipc_token_acl_command,
    build_programdata_acl_commands,
    build_scm_recovery_commands,
    build_tray_autostart_command,
    configure_scm_recovery,
    execute_legitimate_uninstall,
)
from agent.os_tray.ipc_bridge import IpcBridgeClient
from agent.os_tray.time_enforcer import ActivitySnapshot, EnforcementPhase
from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload


class _FakeClock:
    def __init__(self, start_mono: float = 100.0) -> None:
        self._mono = start_mono
        self._utc = datetime(2026, 11, 30, 3, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        return self._mono

    def wall_utc(self) -> datetime:
        return self._utc

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._utc += timedelta(seconds=seconds)


class _FakeProbe:
    def __init__(self, locked: bool = False, idle_sec: float = 0.0) -> None:
        self.locked = locked
        self.idle_sec = idle_sec

    def sample(self) -> ActivitySnapshot:
        return ActivitySnapshot(session_locked=self.locked, idle_seconds=self.idle_sec, session_id=1)


class _EmptyProcessBackend:
    def list_processes(self) -> list:
        return []

    def terminate_pid(self, pid: int, timeout_sec: float = 0.5) -> bool:
        return True


def _load_mock_policy() -> PolicyPayload:
    mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def _dev_config(tmp_dir: Path) -> AgentConfig:
    return AgentConfig(
        dev_mode=True,
        dns_bind_host="127.0.0.1",
        dns_bind_port=0,
        upstream_dns="1.1.1.1",
        ipc_host="127.0.0.1",
        ipc_port=0,
        data_dir=tmp_dir,
        server_base_url="https://127.0.0.1:8443",
        offline_expiry_days=7,
    )


class TestTv2AclAndRecovery(unittest.TestCase):
    def test_01_hardening_command_builders_and_dev_mode_safety(self) -> None:
        data_dir = Path(r"C:\ProgramData\OGK")
        acl_cmds = build_programdata_acl_commands(data_dir)
        self.assertIn("SYSTEM:(OI)(CI)F", acl_cmds[0])
        self.assertIn("Administrators:(OI)(CI)F", acl_cmds[0])
        self.assertIn("/inheritance:r", acl_cmds[0])

        tok_cmd = build_ipc_token_acl_command(data_dir / "ipc.token")
        self.assertIn("Users:R", tok_cmd)

        scm_cmds = build_scm_recovery_commands(SERVICE_NAME)
        self.assertEqual(scm_cmds[0][:3], ["sc.exe", "failure", SERVICE_NAME])
        self.assertIn("restart/5000/restart/5000/restart/10000", scm_cmds[0])
        self.assertEqual(scm_cmds[1], ["sc.exe", "failureflag", SERVICE_NAME, "1"])

        task_cmd = build_tray_autostart_command(Path(r"C:\OGK\.venv\Scripts\pythonw.exe"), Path(r"C:\OGK"))
        self.assertIn("ONLOGON", task_cmd)
        self.assertIn("LIMITED", task_cmd)

        # Ở chế độ OGK_DEV_MODE=1: tuyệt đối không thực thi lệnh làm thay đổi máy dev
        rep_acl = apply_programdata_acl(data_dir, dev_mode=True)
        rep_tok = apply_ipc_token_acl(data_dir / "ipc.token", dev_mode=True)
        rep_scm = configure_scm_recovery(dev_mode=True)
        self.assertTrue(rep_acl.dry_run and not rep_acl.executed and rep_acl.success)
        self.assertTrue(rep_tok.dry_run and not rep_tok.executed and rep_tok.success)
        self.assertTrue(rep_scm.dry_run and not rep_scm.executed and rep_scm.success)

    def test_02_legitimate_uninstall_requires_parent_password(self) -> None:
        ran_cmds: list[list[str]] = []

        def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            ran_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="OK", stderr="")

        def verifier(pwd: str) -> tuple[bool, str]:
            return (pwd == "DongHanhCungCon#2026", "OK" if pwd == "DongHanhCungCon#2026" else "Sai mật khẩu")

        # Sai mật khẩu -> từ chối, không chạy bất kỳ lệnh hệ thống nào
        bad = execute_legitimate_uninstall(
            parent_password="wrong",
            verifier=verifier,
            dev_mode=False,
            runner=fake_runner,
        )
        self.assertFalse(bad.success)
        self.assertEqual(ran_cmds, [])

        # Đúng mật khẩu -> chạy đúng chuỗi stop + remove + xóa tác vụ Tray UI
        good = execute_legitimate_uninstall(
            parent_password="DongHanhCungCon#2026",
            verifier=verifier,
            dev_mode=False,
            runner=fake_runner,
        )
        self.assertTrue(good.success)
        self.assertEqual(len(ran_cmds), 3)
        self.assertEqual(ran_cmds[0][:2], ["sc.exe", "stop"])


class TestTv2OrchestratorAndWatchdog(unittest.TestCase):
    def test_family_dns_requires_visible_tray_and_stops_on_icon_failure(self):
        from unittest.mock import patch, Mock
        from agent.os_tray.family_dns import FamilyDns

        with tempfile.TemporaryDirectory() as tmp:
            orch = OgkAgentOrchestrator(
                config=_dev_config(Path(tmp)), policy=_load_mock_policy(),
                ipc_port=0, dns_port=0, enable_dns=True, tray_startup_grace_sec=0,
                strict_stop_on_missing_tray=False, process_backend=_EmptyProcessBackend(),
            )
            proxy = orch.dns_proxy
            family = FamilyDns(proxy, orch._policy)
            orch.dns_proxy = family
            helper = Mock()
            helper.poll.return_value = None
            helper.wait.return_value = 0
            helper.stdin.closed = False
            with patch.object(family, "start"), patch("agent.os_tray.family_dns.query_dns") as query, \
                    patch("agent.os_tray.family_dns.subprocess.Popen", return_value=helper), \
                    patch("agent.os_tray.family_dns.powershell"), \
                    patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), orch:
                query.return_value.header.rcode = 0
                try:
                    orch.step_once()
                    family.reconcile(True)
                    self.assertFalse(family.bound)
                    with IpcBridgeClient(base_url=orch.ipc.base_url, token=orch.ipc.token) as client:
                        client.send_tray_heartbeat(tray_visible=True, pid=9999)
                        orch.step_once()
                        family.reconcile(True)
                        self.assertTrue(family.bound)
                        client.send_tray_heartbeat(tray_visible=False, pid=9999)
                        family.reconcile(True)
                        self.assertFalse(family.bound)
                        self.assertTrue(orch.wait_until_stopped(timeout=1))
                finally:
                    family.release()

    def test_03_anti_stealth_watchdog_pauses_and_resumes_on_tray_heartbeat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            clock = _FakeClock(start_mono=100.0)
            probe = _FakeProbe(locked=False, idle_sec=0.0)

            with OgkAgentOrchestrator(
                config=cfg,
                policy=_load_mock_policy(),
                device_id="dev-wd-01",
                ipc_port=0,
                clock=clock,
                activity_probe=probe,
                process_backend=_EmptyProcessBackend(),
                tray_startup_grace_sec=10.0,
                tray_heartbeat_timeout_sec=30.0,
                strict_stop_on_missing_tray=False,
            ) as orch:
                # Trong 10s gia hạn khởi động: chưa tạm dừng cưỡng chế
                clock.advance(5.0)
                wd1 = orch.step_once()
                self.assertFalse(wd1.enforcer_paused_by_watchdog)

                # Quá 10s gia hạn mà vẫn KHÔNG có biểu tượng Tray UI -> Watchdog F5 tạm dừng cưỡng chế!
                clock.advance(10.0)
                wd2 = orch.step_once()
                self.assertTrue(wd2.enforcer_paused_by_watchdog)
                self.assertTrue(orch.anti_stealth_triggered)
                self.assertEqual(orch.time_enforcer.get_status().phase, EnforcementPhase.PAUSED_ANTI_STEALTH.value)

                # Khi Tray UI mở lên và gửi heartbeat tray_visible=True -> tự động phục hồi hoạt động
                with IpcBridgeClient(base_url=orch.ipc.base_url, token=orch.ipc.token) as client:
                    client.send_tray_heartbeat(tray_visible=True, pid=9999)
                clock.advance(1.0)
                wd3 = orch.step_once()
                self.assertTrue(wd3.tray_healthy)
                self.assertFalse(wd3.enforcer_paused_by_watchdog)
                self.assertEqual(orch.time_enforcer.get_status().phase, EnforcementPhase.ACTIVE.value)

    def test_04_strict_anti_stealth_mode_stops_service_when_tray_unavailable(self) -> None:
        # F5 nghiêm ngặt: "Nếu không thể hiển thị biểu tượng, agent phải tự dừng"
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            clock = _FakeClock(start_mono=100.0)
            probe = _FakeProbe(locked=False)

            with OgkAgentOrchestrator(
                config=cfg,
                policy=_load_mock_policy(),
                device_id="dev-wd-strict",
                ipc_port=0,
                clock=clock,
                activity_probe=probe,
                process_backend=_EmptyProcessBackend(),
                tray_startup_grace_sec=5.0,
                strict_stop_on_missing_tray=True,
            ) as orch:
                clock.advance(6.0)
                wd = orch.step_once()
                self.assertTrue(wd.stop_requested)
                self.assertTrue(orch.wait_until_stopped(timeout=0.1))

    def test_05_orchestrator_plugins_tv1_dns_proxy_and_hot_reloads_policy(self) -> None:
        # Tích hợp thật TV2 Orchestrator + TV1 DnsProxy + TV1 LocalStore + TV2 IPC Bridge!
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            pol = _load_mock_policy()
            # Dùng tên miền RFC 2606 an toàn có hậu tố .org hợp lệ với publicsuffix2(strict=True) của TV1
            pol.domain_rules.append({
                "domain": "example.org",
                "category": "inappropriate",
                "allowed": False,
                "reason": "Trang thử nghiệm an toàn bị chặn theo chính sách gia đình.",
                "set_by": "Mẹ Lan",
            })

            with OgkAgentOrchestrator(
                config=cfg,
                policy=pol,
                device_id="dev-dns-plug",
                enable_dns=True,
                dns_port=0,
                ipc_port=0,
                process_backend=_EmptyProcessBackend(),
            ) as orch:
                assert orch.dns_proxy is not None
                dns_host, dns_port = orch.dns_proxy.address

                # Gửi truy vấn DNS thật cho tên miền bị chặn (TV1 DnsProxy trả NXDOMAIN = 3)
                reply = query_dns("sub.example.org", dns_host, dns_port, tcp=False, timeout=2.0)
                self.assertEqual(reply.header.rcode, 3)

                # Chờ ngắn cho luồng notification bất đồng bộ của DnsProxy đẩy sang IPC & LocalStore
                deadline = time.monotonic() + 2.0
                notices = []
                with IpcBridgeClient(base_url=orch.ipc.base_url, token=orch.ipc.token) as client:
                    while time.monotonic() < deadline:
                        notices = client.get_notices(after_seq=0)["notices"]
                        if notices and orch.store.count_events(status="pending") >= 1:
                            break
                        time.sleep(0.05)

                self.assertTrue(any(n["kind"] == "blocked_domain" and n["subject"] == "example.org" for n in notices))
                self.assertGreaterEqual(orch.store.count_events(status="pending"), 1)

                # Nạp nóng chính sách mới v2 (quota 45 phút) -> cập nhật đồng thời cả TimeEnforcer & DnsProxy
                pol_v2 = _load_mock_policy()
                pol_v2.policy_version = 2
                pol_v2.weekday_quota_min = 45
                orch.handle_policy_update(pol_v2)
                self.assertEqual(orch.time_enforcer.get_status().policy_version, 2)

    def test_06_shared_service_factory_reports_offline_reasons_and_resolves_service_config(self) -> None:
        import os
        from unittest.mock import patch

        from agent.net_sync.mock_server_stub import generate_self_signed_cert
        from agent.os_tray.win_service import (
            OgkWindowsService,
            _HAS_PYWIN32,
            build_live_orchestrator_from_env,
            resolve_tls_pin_and_cert,
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir(parents=True, exist_ok=True)

            # 1) Thiếu HMAC secret và mã ghim TLS -> ghi rõ chế độ ngoại tuyến và tên biến còn thiếu
            env_missing = {
                "OGK_DEV_MODE": "0",
                "PROGRAMDATA": str(root / "progdata"),
                "OGK_SERVER_BASE_URL": "https://127.0.0.1:8443",
                "OGK_POLICY_HMAC_SECRET": "",
                "OGK_PINNED_CERT_SHA256": "",
                "OGK_CA_CERT_PATH": "",
                "OGK_TLS_CERT_PATH": "",
            }
            with patch.dict(os.environ, env_missing, clear=False):
                orch, sync_client = build_live_orchestrator_from_env(
                    enable_dns=False,
                    project_root=root,
                    service_mode=True,
                    ipc_port=0,
                    process_backend=_EmptyProcessBackend(),
                )
                try:
                    self.assertIsNone(sync_client)
                    self.assertIsNone(orch.sync_client)
                    self.assertIsNone(orch._live_bridge)
                    self.assertEqual(orch.sync_mode, "offline")
                    self.assertIn("OGK_POLICY_HMAC_SECRET", orch.sync_status_reason)
                    self.assertIn("OGK_PINNED_CERT_SHA256", orch.sync_status_reason)
                    # service_mode=True + OGK_DEV_MODE=0 giữ nguyên F5 nghiêm ngặt
                    self.assertTrue(orch._strict_stop_on_missing_tray)
                finally:
                    orch.stop()

            # 2) Đủ cấu hình (dùng đường dẫn tương đối + OGK_CA_CERT_PATH như dưới LocalSystem có CWD khác repo)
            # nhưng chưa ghép đôi -> ghi rõ trạng thái chưa ghép đôi và chạy ngoại tuyến an toàn
            cert_dir = root / "server" / ".certs"
            cert = generate_self_signed_cert(cert_dir)
            env_unenrolled = {
                "OGK_DEV_MODE": "1",
                "OGK_DATA_DIR": str(data_dir),
                "OGK_SERVER_BASE_URL": "https://127.0.0.1:8443",
                "OGK_POLICY_HMAC_SECRET": "unit-test-hmac-secret",
                "OGK_PINNED_CERT_SHA256": cert.sha256_hex,
                "OGK_CA_CERT_PATH": "server/.certs/server.crt",
                "OGK_TLS_CERT_PATH": "",
            }
            with patch.dict(os.environ, env_unenrolled, clear=False):
                cfg_check = _dev_config(data_dir)
                pins, resolved_cert = resolve_tls_pin_and_cert(cfg_check, project_root=root)
                self.assertEqual(pins, (cert.sha256_hex,))
                self.assertEqual(resolved_cert, cert.cert_path.resolve())

                orch, sync_client = build_live_orchestrator_from_env(
                    enable_dns=False,
                    project_root=root,
                    service_mode=True,
                    ipc_port=0,
                    process_backend=_EmptyProcessBackend(),
                )
                try:
                    self.assertIsNone(sync_client)
                    self.assertEqual(orch.sync_mode, "offline")
                    self.assertIn("chưa ghép đôi", orch.sync_status_reason.lower())
                    self.assertFalse(orch._strict_stop_on_missing_tray)
                finally:
                    orch.stop()

            # 3) Đường chạy OgkWindowsService.SvcDoRun() dùng chung build_live_orchestrator_from_env(enable_dns=True, service_mode=True)
            if _HAS_PYWIN32:
                class _FakeSyncClient:
                    def __init__(self) -> None:
                        self.closed = False

                    def close(self) -> None:
                        self.closed = True

                class _FakeOrch:
                    def __init__(self) -> None:
                        self.sync_mode = "online"
                        self.sync_status_reason = "mock online"
                        self._device_id = "dev-svc-01"
                        self._strict_stop_on_missing_tray = True
                        self.started = False
                        self.stopped = False

                    def start(self, *, run_background_loop: bool = True) -> None:
                        self.started = True

                    def wait_until_stopped(self, timeout: float | None = None) -> bool:
                        return True

                    def stop(self) -> None:
                        self.stopped = True

                fake_orch = _FakeOrch()
                fake_sync = _FakeSyncClient()
                captured_kwargs: dict[str, object] = {}

                def _fake_builder(**kwargs: object) -> tuple[object, object]:
                    captured_kwargs.update(kwargs)
                    return fake_orch, fake_sync

                svc = object.__new__(OgkWindowsService)
                svc._svc_name_ = SERVICE_NAME
                svc._stop_handle = object()
                svc._orchestrator = None

                with (
                    patch("agent.os_tray.win_service.servicemanager.LogMsg"),
                    patch("agent.os_tray.win_service.servicemanager.LogInfoMsg"),
                    patch("agent.os_tray.win_service.win32event.WaitForSingleObject", return_value=258),
                    patch("agent.os_tray.win_service.build_live_orchestrator_from_env", side_effect=_fake_builder),
                ):
                    svc.SvcDoRun()

                self.assertEqual(captured_kwargs, {"enable_dns": True, "service_mode": True})
                self.assertTrue(fake_orch.started)
                self.assertTrue(fake_orch.stopped)
                self.assertTrue(fake_sync.closed)


if __name__ == "__main__":
    unittest.main()
