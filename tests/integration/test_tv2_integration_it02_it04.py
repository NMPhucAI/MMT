"""
Kịch bản Kiểm thử Tích hợp Đầu–Cuối do TV2 đồng chủ trì (khớp `tests/integration/README_INTEGRATION.md`):
- IT-02: Lệnh khẩn từ Server (`lock_now`, `add_time_15m`, `unlock`, `wipe_child_data`) qua kênh
  đồng bộ TLS thật (TV1 `SyncClient` + `MockSyncServer` TLS 1.2+ ghim chứng chỉ) tới
  `OgkAgentOrchestrator` (TV2) có độ trễ < 5 giây.
- IT-04: Trẻ bấm "Xin thêm giờ" và "Em nghĩ trang này bị chặn nhầm" từ `TrayUiController` (NT3) →
  qua `IpcBridgeServer` (`X-OGK-Local-Token`) → ghi `EventRecord` vào `LocalStore` (TV1) →
  Phụ huynh duyệt & phản hồi → Tray UI nhận thông báo phản hồi và cộng giờ ngay trong < 5 giây.

Chạy bằng:
    python -W error::ResourceWarning -m unittest discover -s tests/integration -v
"""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import time
import unittest

from agent.net_sync.local_store import LocalStore
from agent.net_sync.mock_server_stub import MockSyncServer, generate_self_signed_cert
from agent.net_sync.sync_client import SyncClient, SyncClientConfig
from agent.os_tray.ipc_bridge import IpcBridgeClient
from agent.os_tray.time_enforcer import EnforcementPhase
from agent.os_tray.tray_app import TrayUiController
from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload, UrgentCommandType


class _EmptyProcessBackend:
    def list_processes(self) -> list:
        return []

    def terminate_pid(self, pid: int, timeout_sec: float = 0.5) -> bool:
        return True


def _load_mock_policy() -> PolicyPayload:
    mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def _dev_config(tmp_dir: Path, server_url: str = "https://127.0.0.1:8443") -> AgentConfig:
    return AgentConfig(
        dev_mode=True,
        dns_bind_host="127.0.0.1",
        dns_bind_port=0,
        upstream_dns="1.1.1.1",
        ipc_host="127.0.0.1",
        ipc_port=0,
        data_dir=tmp_dir,
        server_base_url=server_url,
        offline_expiry_days=7,
    )


class TestTv2IntegrationIt02It04(unittest.TestCase):
    def test_IT02_urgent_commands_from_tls_server_execute_under_5_seconds(self) -> None:
        """IT-02: Lệnh khẩn lock_now -> add_time_15m -> unlock -> wipe_child_data thực thi < 5 giây."""
        hmac_secret = "integration-it02-hmac-secret"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cert = generate_self_signed_cert(tmp_path)

            pol_v1 = _load_mock_policy()
            pol_v1.policy_version = 1
            pol_v1.weekday_quota_min = 90

            with MockSyncServer(hmac_secret=hmac_secret, cert_material=cert) as mock_srv:
                mock_srv.set_policy(pol_v1)
                enroll_code = mock_srv.issue_enroll_code(child_id=pol_v1.child_id, code="IT021234")

                cfg = _dev_config(tmp_path, server_url=mock_srv.base_url)
                with LocalStore(db_path=tmp_path / "ogk_agent.sqlite3", dev_mode=True) as store:
                    sync_cfg = SyncClientConfig(
                        base_url=mock_srv.base_url,
                        pinned_cert_sha256=(mock_srv.cert_sha256,),
                        hmac_secret=hmac_secret,
                        ca_cert_path=mock_srv.cert_path,
                        verify_ca=True,
                        heartbeat_interval_sec=60.0,
                    )
                    with SyncClient(sync_cfg, store) as sync_client:
                        enrolled = sync_client.enroll(
                            enroll_code,
                            raw_fingerprint="vm-win-it02-fp",
                            hostname="WIN11-IT02",
                        )
                        device_id = enrolled.credentials.device_id
                        sync_client.fetch_and_apply_policy()

                        with OgkAgentOrchestrator(
                            config=cfg,
                            policy=pol_v1,
                            device_id=device_id,
                            local_store=store,
                            sync_client=sync_client,
                            ipc_port=0,
                            process_backend=_EmptyProcessBackend(),
                        ) as orch:
                            # 1) Phụ huynh bấm "Khóa ngay" -> đo độ trễ tổng đến lúc TV2 cập nhật trạng thái khóa
                            mock_srv.queue_command(
                                device_id,
                                UrgentCommandType.LOCK_NOW.value,
                                issued_by="Bố Minh",
                            )
                            t0 = time.perf_counter()
                            cycle1 = sync_client.sync_once(
                                used_sec_today=orch.time_enforcer.used_seconds_today_int()
                            )
                            latency_lock_sec = time.perf_counter() - t0

                            self.assertIsNone(cycle1.error)
                            self.assertLess(latency_lock_sec, 5.0)
                            self.assertEqual(
                                orch.time_enforcer.get_status().phase,
                                EnforcementPhase.LOCKED_REMOTE.value,
                            )

                            # 2) Phụ huynh bấm "+15 phút" và "Mở khóa"
                            mock_srv.queue_command(
                                device_id,
                                UrgentCommandType.ADD_TIME_15M.value,
                                params={"minutes": 15},
                                issued_by="Mẹ Lan",
                            )
                            mock_srv.queue_command(
                                device_id,
                                UrgentCommandType.UNLOCK.value,
                                issued_by="Mẹ Lan",
                            )
                            t1 = time.perf_counter()
                            cycle2 = sync_client.sync_once(
                                used_sec_today=orch.time_enforcer.used_seconds_today_int()
                            )
                            latency_unlock_sec = time.perf_counter() - t1

                            self.assertIsNone(cycle2.error)
                            self.assertLess(latency_unlock_sec, 5.0)
                            st = orch.time_enforcer.get_status()
                            self.assertEqual(st.phase, EnforcementPhase.ACTIVE.value)
                            # Kiểm tra +15 phút (900s) đã cộng vào hạn mức ngày (90p ngày thường / 120p cuối tuần)
                            self.assertGreaterEqual(st.remaining_seconds, 90 * 60 + 900)

                            # 3) Phụ huynh bấm "Xóa toàn bộ dữ liệu của con tôi" (F3 & IT-05 trên TV2)
                            mock_srv.queue_command(
                                device_id,
                                UrgentCommandType.WIPE_CHILD_DATA.value,
                                params={"child_id": pol_v1.child_id},
                                issued_by="Mẹ Lan",
                            )
                            cycle3 = sync_client.sync_once(used_sec_today=0)
                            self.assertIsNone(cycle3.error)
                            self.assertEqual(store.count_events(child_id=pol_v1.child_id), 0)
                            self.assertEqual(orch.time_enforcer.used_seconds_today_int(), 0)

    def test_IT04_child_request_and_parent_approval_roundtrip(self) -> None:
        """IT-04: Trẻ xin thêm giờ & báo chặn nhầm qua Tray UI -> IPC -> Service -> Phụ huynh duyệt -> Trẻ nhận phản hồi."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _dev_config(tmp_path)
            pol = _load_mock_policy()
            pol.weekday_quota_min = 60

            with OgkAgentOrchestrator(
                config=cfg,
                policy=pol,
                device_id="dev-it04",
                ipc_port=0,
                process_backend=_EmptyProcessBackend(),
            ) as orch:
                with IpcBridgeClient(base_url=orch.ipc.base_url, token=orch.ipc.token) as client:
                    tray = TrayUiController(client, pid=4040)
                    self.assertTrue(tray.send_heartbeat(tray_visible=True))

                    # Bước 1: Trẻ bấm "Xin thêm giờ" 15 phút và "Em nghĩ trang này bị chặn nhầm"
                    t0 = time.perf_counter()
                    req_time = tray.submit_extra_time(
                        minutes=15,
                        reason_code="finish_homework",
                        note="Con đang làm nốt bài tập Tin học",
                    )
                    req_appeal = tray.submit_appeal(
                        target_type="domain",
                        subject="https://olm.example.edu.vn/toan-lop-4?bai=3",
                        reason_code="school_reference",
                    )
                    self.assertEqual(req_appeal["subject"], "olm.example.edu.vn")
                    self.assertEqual(orch.store.count_events(status="pending"), 2)

                    # Bước 2: Phụ huynh duyệt yêu cầu trên Dashboard -> đẩy lệnh `request_response` xuống Agent
                    rem_before = tray.poll_updates().status["remaining_seconds"]
                    orch.handle_urgent_command(
                        {
                            "cmd_type": "request_response",
                            "issued_by": "Mẹ Lan",
                            "params": {
                                "request_id": req_time["request_id"],
                                "status": "approved",
                                "note": "Mẹ đồng ý thêm 15 phút cho con làm xong bài nhé!",
                                "granted_minutes": 15,
                            },
                        }
                    )

                    # Bước 3: Tray UI nhận thông báo phản hồi & thời gian cộng thêm < 5 giây
                    snap = tray.poll_updates()
                    elapsed_sec = time.perf_counter() - t0
                    self.assertLess(elapsed_sec, 5.0)
                    self.assertEqual(snap.status["remaining_seconds"], rem_before + 900)
                    kinds = [n["kind"] for n in snap.new_notices]
                    self.assertIn("parent_reply", kinds)
                    self.assertIn("parent_override", kinds)

                    # Bước 4: Màn hình minh bạch NT5 hiển thị trạng thái đã duyệt của yêu cầu
                    trans = tray.fetch_transparency()
                    matched_req = next(
                        r for r in trans["child_requests"] if r["request_id"] == req_time["request_id"]
                    )
                    self.assertEqual(matched_req["status"], "approved")

    def test_live_three_member_https_wss_roundtrip(self) -> None:
        """Tích hợp thật 3 nhánh (TV3 HTTPS/WSS Server + TV1 SyncClient + TV2 Orchestrator/Tray UI)."""
        import os
        import secrets
        import socket
        import ssl
        import threading

        import httpx
        import uvicorn

        from agent.net_sync.local_store import LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig
        from agent.os_tray.win_service import LiveServerBridge
        from server.app import create_app
        from server.config import ServerSettings
        from server.tls_cert import generate_server_tls_cert

        with tempfile.TemporaryDirectory(prefix="ogk_full_e2e_") as tmp:
            tmp_path = Path(tmp)
            cert_info = generate_server_tls_cert(tmp_path / "certs")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            base_url = f"https://127.0.0.1:{port}"
            hmac_secret = secrets.token_urlsafe(32)
            settings = ServerSettings(
                dev_mode=True,
                host="127.0.0.1",
                port=port,
                db_url=f"sqlite:///{(tmp_path / 'srv.db').as_posix()}",
                policy_hmac_secret=hmac_secret,
                aes_gcm_key=os.urandom(32),
                jwt_secret=secrets.token_urlsafe(32),
                tls_cert_path=cert_info.cert_path,
                tls_key_path=cert_info.key_path,
                cookie_secure=True,
            )
            app = create_app(settings)
            uv_cfg = uvicorn.Config(
                app=app,
                host="127.0.0.1",
                port=port,
                ssl_certfile=str(cert_info.cert_path),
                ssl_keyfile=str(cert_info.key_path),
                ssl_version=ssl.PROTOCOL_TLS_SERVER,
                log_level="warning",
            )
            server = uvicorn.Server(uv_cfg)
            srv_thread = threading.Thread(target=server.run, name="ogk-e2e-srv", daemon=True)
            srv_thread.start()

            ssl_ctx = ssl.create_default_context(cafile=str(cert_info.cert_path))
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                deadline = time.monotonic() + 10.0
                while not server.started and time.monotonic() < deadline:
                    time.sleep(0.05)

                with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent:
                    # 1) Phụ huynh đăng ký, đăng nhập, tạo hồ sơ trẻ & mã ghép đôi 8 ký tự trên TV3
                    parent_pwd = "DongHanhCungCon#2026"
                    r_reg = parent.post(
                        "/auth/register",
                        json={"email": "lan.e2e@ogk.local", "display_name": "Mẹ Lan", "password": parent_pwd},
                    )
                    self.assertEqual(r_reg.status_code, 201)
                    r_login = parent.post(
                        "/auth/login",
                        json={"email": "lan.e2e@ogk.local", "password": parent_pwd},
                    )
                    self.assertEqual(r_login.status_code, 200)
                    csrf = r_login.json()["csrf_token"]
                    hdrs = {"X-CSRF-Token": csrf}

                    r_child = parent.post(
                        "/children",
                        headers=hdrs,
                        json={"display_name": "Bé Bình", "age_group": "6-11"},
                    )
                    self.assertEqual(r_child.status_code, 201)
                    child_id = r_child.json()["id"]

                    r_code = parent.post(
                        "/enroll/codes",
                        headers=hdrs,
                        json={"child_id": child_id, "parent_consent_confirmed": True},
                    )
                    self.assertEqual(r_code.status_code, 200)
                    enroll_code = r_code.json()["enroll_code"]

                    # 2) TV1 LocalStore + SyncClient ghép đôi với TV3 và nối TV2 Orchestrator + LiveServerBridge
                    cfg = _dev_config(tmp_path / "agent_data")
                    with LocalStore(db_path=cfg.data_dir / "ogk_agent.sqlite3", dev_mode=True) as store:
                        sync_cfg = SyncClientConfig(
                            base_url=base_url,
                            pinned_cert_sha256=(cert_info.sha256_der_hex,),
                            hmac_secret=hmac_secret,
                            ca_cert_path=cert_info.cert_path,
                            verify_ca=True,
                            heartbeat_interval_sec=2.0,
                        )
                        with SyncClient(store=store, config=sync_cfg) as sync_client:
                            enroll_res = sync_client.enroll(
                                enroll_code,
                                "e2e-win11-fp-001",
                                hostname="BINH-WIN11-E2E",
                            )
                            pol_res = sync_client.fetch_and_apply_policy()

                            bridge = LiveServerBridge(
                                base_url=base_url,
                                pinned_cert_sha256=(cert_info.sha256_der_hex,),
                                store=store,
                                sync_client=sync_client,
                                ca_cert_path=cert_info.cert_path,
                                verify_ca=True,
                                feedback_poll_interval_sec=1.0,
                            )
                            with OgkAgentOrchestrator(
                                config=cfg,
                                policy=pol_res.policy,
                                device_id=enroll_res.credentials.device_id,
                                local_store=store,
                                sync_client=sync_client,
                                live_bridge=bridge,
                                ipc_port=0,
                                process_backend=_EmptyProcessBackend(),
                            ) as orch:
                                # Chờ WebSocket kết nối thành công -> Dashboard TV3 báo online=True
                                ws_deadline = time.monotonic() + 5.0
                                while not bridge.ws_connected and time.monotonic() < ws_deadline:
                                    time.sleep(0.05)
                                self.assertTrue(bridge.ws_connected)
                                devs = parent.get(f"/devices?child_id={child_id}").json()
                                self.assertTrue(any(d["id"] == enroll_res.credentials.device_id and d["online"] for d in devs))

                                with IpcBridgeClient(base_url=orch.ipc.base_url, token=orch.ipc.token) as ipc_client:
                                    tray = TrayUiController(ipc_client, pid=5050)
                                    self.assertTrue(tray.send_heartbeat(tray_visible=True))

                                    # 3) Trẻ bấm "Xin thêm giờ" kèm lời nhắn trên Tray UI -> chuyển tiếp thẳng lên Server TV3
                                    req = tray.submit_extra_time(
                                        minutes=15,
                                        reason_code="finish_homework",
                                        note="Con đang làm nốt bài Toán",
                                    )
                                    fb_list = parent.get(f"/children/{child_id}/feedback").json()
                                    matched_fb = next(
                                        (f for f in fb_list if f["request_id"] == req["request_id"] and f["status"] == "pending"),
                                        None,
                                    )
                                    self.assertIsNotNone(matched_fb)
                                    assert matched_fb is not None
                                    self.assertIn("Con đang làm nốt bài Toán", matched_fb["reason_code"])
                                    self.assertLessEqual(len(matched_fb["reason_code"]), 64)

                                    # 4) Phụ huynh bấm Duyệt trên TV3 -> WSS đẩy +15p xuống Tray UI < 3 giây
                                    rem_before = tray.poll_updates().status["remaining_seconds"]
                                    r_res = parent.post(
                                        f"/feedback/{req['request_id']}/resolve",
                                        headers=hdrs,
                                        json={"decision": "approved", "parent_response_note": "Mẹ duyệt thêm 15 phút nhé!"},
                                    )
                                    self.assertEqual(r_res.status_code, 200)

                                    wait_until = time.monotonic() + 4.0
                                    got_reply = False
                                    got_extra = False
                                    while time.monotonic() < wait_until and not (got_reply and got_extra):
                                        snap = tray.poll_updates()
                                        if snap.status.get("remaining_seconds", 0) >= rem_before + 900:
                                            got_extra = True
                                        if any(n["kind"] == "parent_reply" for n in snap.new_notices):
                                            got_reply = True
                                        time.sleep(0.1)
                                    self.assertTrue(got_extra, "Tray UI phải nhận +15 phút thời gian thực qua WSS")
                                    self.assertTrue(got_reply, "Tray UI phải nhận phản hồi duyệt từ phụ huynh")

                                    # 5) Xác thực mật khẩu gỡ cài đặt F4 nối thật với TV3 Argon2id
                                    ok_bad, _ = tray.submit_uninstall(parent_password="sai_mat_khau")
                                    self.assertFalse(ok_bad)
                                    ok_good, _ = tray.submit_uninstall(parent_password=parent_pwd, reason="Kiểm thử E2E")
                                    self.assertTrue(ok_good)
            finally:
                server.should_exit = True
                srv_thread.join(timeout=5.0)

    def test_heartbeat_single_policy_fetch_and_apply_across_tv1_tv2_tv3(self) -> None:
        """Tái hiện lỗi 2: 1 PUT chính sách + 1 Heartbeat (tắt WSS) chỉ tải và áp dụng đúng 1 lần trên TV1+TV2+TV3."""
        import os
        import secrets
        import socket
        import ssl
        import threading
        from unittest.mock import patch

        import httpx
        import uvicorn

        from server.app import create_app
        from server.config import ServerSettings
        from server.tls_cert import generate_server_tls_cert

        with tempfile.TemporaryDirectory(prefix="ogk_hb_dedup_") as tmp:
            tmp_path = Path(tmp)
            cert_info = generate_server_tls_cert(tmp_path / "certs")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            base_url = f"https://127.0.0.1:{port}"
            hmac_secret = secrets.token_urlsafe(32)
            settings = ServerSettings(
                dev_mode=True,
                host="127.0.0.1",
                port=port,
                db_url=f"sqlite:///{(tmp_path / 'srv.db').as_posix()}",
                policy_hmac_secret=hmac_secret,
                aes_gcm_key=os.urandom(32),
                jwt_secret=secrets.token_urlsafe(32),
                tls_cert_path=cert_info.cert_path,
                tls_key_path=cert_info.key_path,
                cookie_secure=True,
            )
            app = create_app(settings)
            uv_cfg = uvicorn.Config(
                app=app,
                host="127.0.0.1",
                port=port,
                ssl_certfile=str(cert_info.cert_path),
                ssl_keyfile=str(cert_info.key_path),
                ssl_version=ssl.PROTOCOL_TLS_SERVER,
                log_level="warning",
            )
            server = uvicorn.Server(uv_cfg)
            srv_thread = threading.Thread(target=server.run, name="ogk-hb-dedup-srv", daemon=True)
            srv_thread.start()

            ssl_ctx = ssl.create_default_context(cafile=str(cert_info.cert_path))
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                deadline = time.monotonic() + 10.0
                while not server.started and time.monotonic() < deadline:
                    time.sleep(0.05)

                with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent:
                    parent_pwd = "DongHanhCungCon#2026"
                    self.assertEqual(
                        parent.post(
                            "/auth/register",
                            json={"email": "hb.dedup@ogk.local", "display_name": "Bố Minh", "password": parent_pwd},
                        ).status_code,
                        201,
                    )
                    r_login = parent.post(
                        "/auth/login",
                        json={"email": "hb.dedup@ogk.local", "password": parent_pwd},
                    )
                    self.assertEqual(r_login.status_code, 200)
                    hdrs = {"X-CSRF-Token": r_login.json()["csrf_token"]}

                    r_child = parent.post(
                        "/children",
                        headers=hdrs,
                        json={"display_name": "Bé Bình", "age_group": "6-11"},
                    )
                    self.assertEqual(r_child.status_code, 201)
                    child_id = r_child.json()["id"]

                    r_code = parent.post(
                        "/enroll/codes",
                        headers=hdrs,
                        json={"child_id": child_id, "parent_consent_confirmed": True},
                    )
                    self.assertEqual(r_code.status_code, 200)
                    enroll_code = r_code.json()["enroll_code"]

                    cfg = _dev_config(tmp_path / "agent_data", server_url=base_url)
                    with LocalStore(db_path=cfg.data_dir / "ogk_agent.sqlite3", dev_mode=True) as store:
                        sync_cfg = SyncClientConfig(
                            base_url=base_url,
                            pinned_cert_sha256=(cert_info.sha256_der_hex,),
                            hmac_secret=hmac_secret,
                            ca_cert_path=cert_info.cert_path,
                            verify_ca=True,
                            heartbeat_interval_sec=60.0,
                        )
                        with SyncClient(store=store, config=sync_cfg) as sync_client:
                            enroll_res = sync_client.enroll(
                                enroll_code,
                                "hb-dedup-win11-fp",
                                hostname="WIN11-HB-DEDUP",
                            )
                            pol_v1 = sync_client.fetch_and_apply_policy().policy

                            with OgkAgentOrchestrator(
                                config=cfg,
                                policy=pol_v1,
                                device_id=enroll_res.credentials.device_id,
                                local_store=store,
                                sync_client=sync_client,
                                live_bridge=None,  # Tắt WSS để kiểm chứng thuần luồng Heartbeat
                                enable_dns=True,
                                dns_port=0,
                                ipc_port=0,
                                process_backend=_EmptyProcessBackend(),
                            ) as orch:
                                assert orch.dns_proxy is not None
                                # Dừng luồng nền heartbeat để chủ động gọi đúng 1 nhịp send_heartbeat() không bị race
                                sync_client.stop()

                                fetch_calls = 0
                                te_versions: list[int] = []
                                app_versions: list[int] = []
                                dns_versions: list[int] = []

                                orig_fetch = sync_client.fetch_and_apply_policy
                                orig_te_upd = orch.time_enforcer.update_policy
                                orig_app_upd = orch.app_controller.update_policy
                                orig_dns_upd = orch.dns_proxy.update_policy

                                def _wrapped_fetch(*args: object, **kwargs: object) -> object:
                                    nonlocal fetch_calls
                                    fetch_calls += 1
                                    return orig_fetch(*args, **kwargs)  # type: ignore[arg-type]

                                def _wrapped_te(p: PolicyPayload) -> None:
                                    te_versions.append(p.policy_version)
                                    orig_te_upd(p)

                                def _wrapped_app(p: PolicyPayload) -> None:
                                    app_versions.append(p.policy_version)
                                    orig_app_upd(p)

                                def _wrapped_dns(p: PolicyPayload) -> None:
                                    dns_versions.append(p.policy_version)
                                    orig_dns_upd(p)

                                sync_client.fetch_and_apply_policy = _wrapped_fetch  # type: ignore[method-assign]
                                orch.time_enforcer.update_policy = _wrapped_te  # type: ignore[method-assign]
                                orch.app_controller.update_policy = _wrapped_app  # type: ignore[method-assign]
                                orch.dns_proxy.update_policy = _wrapped_dns  # type: ignore[method-assign]

                                # 1) Phụ huynh lưu chính sách mới (117 phút) -> TV3 tăng v2 + xếp lệnh sync_policy_now
                                pol_payload = parent.get(f"/children/{child_id}/policy").json()["payload"]
                                base_put = {
                                    "offline_expiry_days": pol_payload["offline_expiry_days"],
                                    "offline_mode": pol_payload["offline_mode"],
                                    "weekday_quota_min": 117,
                                    "weekend_quota_min": pol_payload["weekend_quota_min"],
                                    "category_budgets_min": pol_payload["category_budgets_min"],
                                    "weekly_schedule_7x48": pol_payload["weekly_schedule_7x48"],
                                    "enforce_safesearch": pol_payload["enforce_safesearch"],
                                    "block_doh_endpoints": pol_payload["block_doh_endpoints"],
                                    "blocked_categories": pol_payload["blocked_categories"],
                                    "domain_rules": pol_payload["domain_rules"],
                                    "app_rules": pol_payload["app_rules"],
                                }
                                r_put = parent.put(
                                    f"/children/{child_id}/policy",
                                    headers=hdrs,
                                    json=base_put,
                                )
                                self.assertEqual(r_put.status_code, 200)

                                with patch.object(
                                    orch.time_enforcer,
                                    "sync_server_time",
                                    wraps=orch.time_enforcer.sync_server_time,
                                ) as clock_sync:
                                    hb = sync_client.send_heartbeat(used_sec_today=0)
                                    clock_sync.assert_called_once_with(hb.server_utc_iso)
                                    clock_sync.reset_mock()
                                    unchanged = sync_client.send_heartbeat(used_sec_today=0)
                                    self.assertFalse(unchanged.policy_updated)
                                    clock_sync.assert_called_once_with(unchanged.server_utc_iso)
                                self.assertTrue(hb.policy_updated)
                                self.assertEqual(fetch_calls, 1)
                                self.assertEqual(te_versions, [2])
                                self.assertEqual(app_versions, [2])
                                self.assertEqual(dns_versions, [2])
                                cached = store.load_policy(hmac_secret)
                                self.assertIsNotNone(cached)
                                assert cached is not None
                                self.assertEqual(cached.payload.policy_version, 2)
                                self.assertEqual(cached.payload.weekday_quota_min, 117)

                                # 2) Lệnh sync_policy_now độc lập qua WSS (handle_urgent_command trực tiếp) vẫn tải & áp dụng 1 lần
                                orch.handle_urgent_command(
                                    {"cmd_type": UrgentCommandType.SYNC_POLICY_NOW.value}
                                )
                                self.assertEqual(fetch_calls, 2)
                                self.assertEqual(te_versions, [2, 2])
                                self.assertEqual(app_versions, [2, 2])
                                self.assertEqual(dns_versions, [2, 2])

                                # 3) Thay đổi chính sách tiếp lên v3 -> Heartbeat kế tiếp tải đúng 1 lần nữa
                                r_put_v3 = parent.put(
                                    f"/children/{child_id}/policy",
                                    headers=hdrs,
                                    json={**base_put, "weekday_quota_min": 105},
                                )
                                self.assertEqual(r_put_v3.status_code, 200)
                                hb_v3 = sync_client.send_heartbeat(used_sec_today=0)
                                self.assertTrue(hb_v3.policy_updated)
                                self.assertEqual(fetch_calls, 3)
                                self.assertEqual(te_versions, [2, 2, 3])
                                self.assertEqual(app_versions, [2, 2, 3])
                                self.assertEqual(dns_versions, [2, 2, 3])
            finally:
                server.should_exit = True
                srv_thread.join(timeout=5.0)

    def test_service_factory_live_sync_wss_heartbeat_and_restart(self) -> None:
        """Kiểm chứng lỗi 1: build_live_orchestrator_from_env(service_mode=True) tự khởi tạo SyncClient+WSS+DNS và đồng bộ sau khởi động lại."""
        import os
        import secrets
        import socket
        import ssl
        import threading
        from unittest.mock import patch

        import httpx
        import uvicorn

        from agent.net_sync.dns_proxy import query_dns
        from agent.os_tray.win_service import build_live_orchestrator_from_env
        from server.app import create_app
        from server.config import ServerSettings
        from server.tls_cert import generate_server_tls_cert

        with tempfile.TemporaryDirectory(prefix="ogk_svc_e2e_") as tmp:
            tmp_path = Path(tmp)
            cert_info = generate_server_tls_cert(tmp_path / "certs")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                port = int(s.getsockname()[1])

            base_url = f"https://127.0.0.1:{port}"
            hmac_secret = secrets.token_urlsafe(32)
            settings = ServerSettings(
                dev_mode=True,
                host="127.0.0.1",
                port=port,
                db_url=f"sqlite:///{(tmp_path / 'srv.db').as_posix()}",
                policy_hmac_secret=hmac_secret,
                aes_gcm_key=os.urandom(32),
                jwt_secret=secrets.token_urlsafe(32),
                tls_cert_path=cert_info.cert_path,
                tls_key_path=cert_info.key_path,
                cookie_secure=True,
            )
            app = create_app(settings)
            uv_cfg = uvicorn.Config(
                app=app,
                host="127.0.0.1",
                port=port,
                ssl_certfile=str(cert_info.cert_path),
                ssl_keyfile=str(cert_info.key_path),
                ssl_version=ssl.PROTOCOL_TLS_SERVER,
                log_level="warning",
            )
            server = uvicorn.Server(uv_cfg)
            srv_thread = threading.Thread(target=server.run, name="ogk-svc-e2e-srv", daemon=True)
            srv_thread.start()

            ssl_ctx = ssl.create_default_context(cafile=str(cert_info.cert_path))
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                deadline = time.monotonic() + 10.0
                while not server.started and time.monotonic() < deadline:
                    time.sleep(0.05)

                with httpx.Client(base_url=base_url, verify=ssl_ctx, trust_env=False, timeout=5.0) as parent:
                    parent_pwd = "DongHanhCungCon#2026"
                    self.assertEqual(
                        parent.post(
                            "/auth/register",
                            json={"email": "svc.e2e@ogk.local", "display_name": "Mẹ Lan", "password": parent_pwd},
                        ).status_code,
                        201,
                    )
                    r_login = parent.post(
                        "/auth/login",
                        json={"email": "svc.e2e@ogk.local", "password": parent_pwd},
                    )
                    self.assertEqual(r_login.status_code, 200)
                    hdrs = {"X-CSRF-Token": r_login.json()["csrf_token"]}

                    child_id = parent.post(
                        "/children",
                        headers=hdrs,
                        json={"display_name": "Bé Bình", "age_group": "6-11"},
                    ).json()["id"]
                    enroll_code = parent.post(
                        "/enroll/codes",
                        headers=hdrs,
                        json={"child_id": child_id, "parent_consent_confirmed": True},
                    ).json()["enroll_code"]

                    agent_data = tmp_path / "svc_data"
                    svc_env = {
                        "OGK_DEV_MODE": "1",
                        "OGK_DATA_DIR": str(agent_data),
                        "OGK_SERVER_BASE_URL": base_url,
                        "OGK_POLICY_HMAC_SECRET": hmac_secret,
                        "OGK_PINNED_CERT_SHA256": cert_info.sha256_der_hex,
                        "OGK_CA_CERT_PATH": str(cert_info.cert_path),
                        "OGK_TLS_CERT_PATH": "",
                        "OGK_HEARTBEAT_INTERVAL_SEC": "1.0",
                    }

                    with patch.dict(os.environ, svc_env, clear=False):
                        # 1) Ghép đôi lần đầu qua hàm dựng chung (giống bước cài đặt trên VM)
                        orch0, sync0 = build_live_orchestrator_from_env(
                            enable_dns=False,
                            enroll_code=enroll_code,
                            project_root=tmp_path,
                            ipc_port=0,
                            process_backend=_EmptyProcessBackend(),
                        )
                        try:
                            self.assertEqual(orch0.sync_mode, "online")
                            dev_id = orch0._device_id
                        finally:
                            orch0.stop()
                            if sync0 is not None:
                                sync0.close()

                        # 2) Khởi động bằng đường service_mode=True (không truyền sẵn sync_client/live_bridge)
                        orch1, sync1 = build_live_orchestrator_from_env(
                            enable_dns=True,
                            project_root=tmp_path,
                            service_mode=True,
                            strict_stop_on_missing_tray=False,
                            ipc_port=0,
                            dns_port=0,
                            heartbeat_interval_sec=1.0,
                            feedback_poll_interval_sec=1.0,
                            process_backend=_EmptyProcessBackend(),
                        )
                        try:
                            self.assertEqual(orch1.sync_mode, "online")
                            self.assertIsNotNone(orch1.sync_client)
                            self.assertIsNotNone(orch1._live_bridge)
                            self.assertIsNotNone(orch1.dns_proxy)
                            orch1.start(run_background_loop=False)

                            # Chờ WSS kết nối
                            ws_end = time.monotonic() + 5.0
                            while orch1._live_bridge and not orch1._live_bridge.ws_connected and time.monotonic() < ws_end:
                                time.sleep(0.05)
                            self.assertTrue(orch1._live_bridge is not None and orch1._live_bridge.ws_connected)

                            # Lưu thay đổi từ Dashboard -> kiểm tra SQLite, DNS Proxy và TimeEnforcer đều cập nhật lên v2
                            cur_pol = parent.get(f"/children/{child_id}/policy").json()["payload"]
                            new_rules = list(cur_pol["domain_rules"]) + [
                                {
                                    "domain": "blocked-svc-test.org",
                                    "category": "inappropriate",
                                    "allowed": False,
                                    "reason": "Kiểm thử dịch vụ Windows",
                                    "set_by": "Mẹ Lan",
                                }
                            ]
                            base_svc_put = {
                                "offline_expiry_days": cur_pol["offline_expiry_days"],
                                "offline_mode": cur_pol["offline_mode"],
                                "weekday_quota_min": 88,
                                "weekend_quota_min": cur_pol["weekend_quota_min"],
                                "category_budgets_min": cur_pol["category_budgets_min"],
                                "weekly_schedule_7x48": cur_pol["weekly_schedule_7x48"],
                                "enforce_safesearch": cur_pol["enforce_safesearch"],
                                "block_doh_endpoints": cur_pol["block_doh_endpoints"],
                                "blocked_categories": cur_pol["blocked_categories"],
                                "domain_rules": new_rules,
                                "app_rules": cur_pol["app_rules"],
                            }
                            self.assertEqual(
                                parent.put(
                                    f"/children/{child_id}/policy",
                                    headers=hdrs,
                                    json=base_svc_put,
                                ).status_code,
                                200,
                            )

                            sync_end = time.monotonic() + 5.0
                            while time.monotonic() < sync_end:
                                if orch1.time_enforcer.get_status().policy_version >= 2:
                                    break
                                time.sleep(0.05)

                            self.assertEqual(orch1.time_enforcer.get_status().policy_version, 2)
                            cached_v2 = orch1.store.load_policy(hmac_secret)
                            self.assertIsNotNone(cached_v2)
                            assert cached_v2 is not None
                            self.assertEqual(cached_v2.payload.policy_version, 2)
                            self.assertEqual(cached_v2.payload.weekday_quota_min, 88)
                            assert orch1.dns_proxy is not None
                            dns_host, dns_port = orch1.dns_proxy.address
                            dns_reply = query_dns("blocked-svc-test.org", dns_host, dns_port, tcp=False, timeout=2.0)
                            self.assertEqual(dns_reply.header.rcode, 3)

                            # Lệnh khẩn +15 phút qua WSS
                            rem_before = orch1.time_enforcer.get_status().remaining_seconds
                            r_cmd = parent.post(
                                "/commands/urgent",
                                headers=hdrs,
                                json={
                                    "child_id": child_id,
                                    "device_id": dev_id,
                                    "cmd_type": UrgentCommandType.ADD_TIME_15M.value,
                                    "params": {"minutes": 15},
                                },
                            )
                            self.assertIn(r_cmd.status_code, (200, 201))
                            cmd_end = time.monotonic() + 5.0
                            while time.monotonic() < cmd_end:
                                if orch1.time_enforcer.get_status().remaining_seconds >= rem_before + 900:
                                    break
                                time.sleep(0.05)
                            self.assertGreaterEqual(
                                orch1.time_enforcer.get_status().remaining_seconds,
                                rem_before + 900,
                            )

                            # Ngắt WSS để kiểm chứng Heartbeat dự phòng đồng bộ chính sách v3
                            assert orch1._live_bridge is not None
                            orch1._live_bridge.stop()
                            self.assertFalse(orch1._live_bridge.ws_connected)

                            self.assertEqual(
                                parent.put(
                                    f"/children/{child_id}/policy",
                                    headers=hdrs,
                                    json={**base_svc_put, "weekday_quota_min": 77},
                                ).status_code,
                                200,
                            )
                            hb_end = time.monotonic() + 5.0
                            while time.monotonic() < hb_end:
                                if orch1.time_enforcer.get_status().policy_version >= 3:
                                    break
                                time.sleep(0.05)
                            self.assertEqual(orch1.time_enforcer.get_status().policy_version, 3)
                        finally:
                            orch1.stop()
                            if sync1 is not None:
                                sync1.close()

                        # 3) Khởi động lại service trên cùng thư mục dữ liệu -> tiếp tục đồng bộ chính sách mới v4
                        self.assertEqual(
                            parent.put(
                                f"/children/{child_id}/policy",
                                headers=hdrs,
                                json={**base_svc_put, "weekday_quota_min": 66},
                            ).status_code,
                            200,
                        )
                        orch2, sync2 = build_live_orchestrator_from_env(
                            enable_dns=True,
                            project_root=tmp_path,
                            service_mode=True,
                            strict_stop_on_missing_tray=False,
                            ipc_port=0,
                            dns_port=0,
                            heartbeat_interval_sec=1.0,
                            process_backend=_EmptyProcessBackend(),
                        )
                        try:
                            self.assertEqual(orch2.sync_mode, "online")
                            self.assertEqual(orch2.time_enforcer.get_status().policy_version, 4)
                            cached_v4 = orch2.store.load_policy(hmac_secret)
                            self.assertIsNotNone(cached_v4)
                            assert cached_v4 is not None
                            self.assertEqual(cached_v4.payload.weekday_quota_min, 66)
                        finally:
                            orch2.stop()
                            if sync2 is not None:
                                sync2.close()
            finally:
                server.should_exit = True
                srv_thread.join(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
