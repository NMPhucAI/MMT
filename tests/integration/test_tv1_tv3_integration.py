"""Kiểm thử tích hợp đầu–cuối (IT-01..IT-06) giữa OGK-Agent (TV1) và OGK-Server (TV3) qua HTTPS/WSS thật."""

from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, fields
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
import tempfile
import threading
import time
import unittest

import httpx
import uvicorn
from websockets.sync.client import connect as ws_connect

from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
from agent.net_sync.sync_client import (
    CertificatePinningError,
    PinnedHTTPTransport,
    SyncAuthError,
    SyncClient,
    SyncClientConfig,
)
from agent.net_sync.ws_listener import WsListener, WsListenerConfig
from agent.shared.contracts import EventRecord, EventType, PolicyPayload
from server.app import create_app
from server.config import ServerSettings
from server.models import Device, DeviceCommand
from server.tls_cert import GeneratedCertInfo, generate_server_tls_cert


def _find_free_port() -> int:
    """Tìm một cổng TCP trống trên loopback `127.0.0.1`."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until_server_ready(
    server: uvicorn.Server,
    base_url: str,
    cert_path: Path,
    timeout_sec: float = 10.0,
) -> None:
    """Chờ uvicorn khởi động TLS thành công và phản hồi `GET /health` HTTP 200."""
    deadline = time.monotonic() + timeout_sec
    while not server.started:
        if time.monotonic() >= deadline:
            raise RuntimeError("OGK-Server HTTPS không khởi động kịp trong thời gian chờ.")
        time.sleep(0.05)

    last_error: Exception | None = None
    ssl_ctx = ssl.create_default_context(cafile=str(cert_path))
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with httpx.Client(
        base_url=base_url,
        verify=ssl_ctx,
        trust_env=False,
        timeout=2.0,
    ) as probe:
        while time.monotonic() < deadline:
            try:
                resp = probe.get("/health")
                if resp.status_code == 200:
                    return
            except Exception as exc:  # pragma: no cover - chỉ xảy ra khi đang bind socket
                last_error = exc
            time.sleep(0.05)

    raise RuntimeError(f"Endpoint /health không sẵn sàng: {last_error!r}")


class TestTv1Tv3Integration(unittest.TestCase):
    """Bộ kiểm thử tích hợp end-to-end qua HTTPS/WSS TLS 1.2+ kèm chứng chỉ ECDSA P-256."""

    _tmp_dir: tempfile.TemporaryDirectory[str]
    _cert: GeneratedCertInfo
    _port: int
    _base_url: str
    _hmac_secret: str
    _app: object
    _server: uvicorn.Server
    _thread: threading.Thread
    _parent_client: httpx.Client
    _csrf_token: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_dir = tempfile.TemporaryDirectory(prefix="ogk_it_")
        tmp_path = Path(cls._tmp_dir.name)
        db_path = tmp_path / "integration.db"
        cls._cert = generate_server_tls_cert(tmp_path / "certs")
        cls._port = _find_free_port()
        cls._base_url = f"https://127.0.0.1:{cls._port}"
        cls._hmac_secret = secrets.token_urlsafe(32)

        settings = ServerSettings(
            dev_mode=True,
            host="127.0.0.1",
            port=cls._port,
            db_url=f"sqlite:///{db_path.as_posix()}",
            policy_hmac_secret=cls._hmac_secret,
            aes_gcm_key=os.urandom(32),
            jwt_secret=secrets.token_urlsafe(32),
            tls_cert_path=cls._cert.cert_path,
            tls_key_path=cls._cert.key_path,
            cookie_secure=True,
        )
        cls._app = create_app(settings)

        uv_config = uvicorn.Config(
            app=cls._app,
            host="127.0.0.1",
            port=cls._port,
            ssl_certfile=str(cls._cert.cert_path),
            ssl_keyfile=str(cls._cert.key_path),
            ssl_version=ssl.PROTOCOL_TLS_SERVER,
            log_level="warning",
        )
        cls._server = uvicorn.Server(uv_config)
        cls._thread = threading.Thread(
            target=cls._server.run,
            name="ogk-it-https-server",
            daemon=True,
        )
        cls._thread.start()
        _wait_until_server_ready(
            cls._server,
            cls._base_url,
            cls._cert.cert_path,
            timeout_sec=10.0,
        )

        parent_ssl_ctx = ssl.create_default_context(cafile=str(cls._cert.cert_path))
        parent_ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        cls._parent_client = httpx.Client(
            base_url=cls._base_url,
            verify=parent_ssl_ctx,
            trust_env=False,
            timeout=5.0,
        )
        reg_resp = cls._parent_client.post(
            "/auth/register",
            json={
                "email": "parent.it@ogk.local",
                "display_name": "Phụ Huynh IT",
                "password": "Integration#Password2026",
            },
        )
        if reg_resp.status_code != 201:
            raise RuntimeError(f"Đăng ký phụ huynh thất bại: {reg_resp.status_code} {reg_resp.text}")

        login_resp = cls._parent_client.post(
            "/auth/login",
            json={
                "email": "parent.it@ogk.local",
                "password": "Integration#Password2026",
            },
        )
        if login_resp.status_code != 200:
            raise RuntimeError(f"Đăng nhập phụ huynh thất bại: {login_resp.status_code} {login_resp.text}")

        set_cookie_headers = login_resp.headers.get_list("set-cookie")
        if not any(
            "ogk_session=" in header and "secure" in header.lower() and "httponly" in header.lower()
            for header in set_cookie_headers
        ):
            raise RuntimeError(f"Cookie phiên HTTPS thiếu cờ Secure/HttpOnly: {set_cookie_headers!r}")

        session_cookies = [c for c in cls._parent_client.cookies.jar if c.name == "ogk_session"]
        if not session_cookies or not session_cookies[0].secure:
            raise RuntimeError("Cookie ogk_session không mang cờ secure=True trên kết nối HTTPS.")

        cls._csrf_token = str(login_resp.json()["csrf_token"])

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "_parent_client"):
            cls._parent_client.close()
        if hasattr(cls, "_server"):
            cls._server.should_exit = True
        if hasattr(cls, "_thread"):
            cls._thread.join(timeout=10.0)
        if hasattr(cls, "_tmp_dir"):
            cls._tmp_dir.cleanup()

    def _parent_csrf_headers(self) -> dict[str, str]:
        return {"X-CSRF-Token": self._csrf_token}

    def _create_child_and_enroll_code(self, display_name: str) -> tuple[str, str]:
        """Tạo hồ sơ trẻ mới và sinh mã ghép đôi 8 ký tự có xác nhận đồng ý của phụ huynh."""
        child_resp = self._parent_client.post(
            "/children",
            json={"display_name": display_name, "age_group": "6-11"},
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(child_resp.status_code, 201, child_resp.text)
        child_id = str(child_resp.json()["id"])

        code_resp = self._parent_client.post(
            "/enroll/codes",
            json={"child_id": child_id, "parent_consent_confirmed": True},
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(code_resp.status_code, 200, code_resp.text)
        enroll_code = str(code_resp.json()["enroll_code"])
        self.assertEqual(len(enroll_code), 8)
        return child_id, enroll_code

    def _new_local_store(self) -> LocalStore:
        """Tạo `LocalStore` SQLite tạm dùng `AesGcmSecretProtector` (an toàn đa nền tảng)."""
        case_dir = tempfile.TemporaryDirectory(prefix="ogk_agent_store_")
        db_file = Path(case_dir.name) / "agent.sqlite3"
        protector = AesGcmSecretProtector(os.urandom(32))
        store = LocalStore(db_file, protector=protector, dev_mode=True)
        # addCleanup chạy theo thứ tự LIFO: đóng store trước rồi mới xóa thư mục tạm
        self.addCleanup(case_dir.cleanup)
        self.addCleanup(store.close)
        return store

    def _new_sync_client(
        self,
        store: LocalStore,
        *,
        pinned_sha256: str | None = None,
    ) -> SyncClient:
        """Tạo `SyncClient` kết nối HTTPS TLS 1.2+ kèm ghim SHA-256 tới server tích hợp."""
        pin = self._cert.sha256_der_hex if pinned_sha256 is None else pinned_sha256
        config = SyncClientConfig(
            base_url=self._base_url,
            pinned_cert_sha256=(pin,),
            hmac_secret=self._hmac_secret,
            ca_cert_path=self._cert.cert_path,
            verify_ca=True,
            timeout_sec=5.0,
        )
        client = SyncClient(config, store)
        self.addCleanup(client.close)
        return client

    def _new_device_http_client(self, access_token: str) -> httpx.Client:
        """Tạo `httpx.Client` dùng `PinnedHTTPTransport` xác thực thiết bị bằng Bearer token."""
        transport = PinnedHTTPTransport(
            (self._cert.sha256_der_hex,),
            ca_cert_path=self._cert.cert_path,
            verify_ca=True,
        )
        client = httpx.Client(
            base_url=self._base_url,
            transport=transport,
            headers={"Authorization": f"Bearer {access_token}"},
            trust_env=False,
            timeout=5.0,
        )
        self.addCleanup(client.close)
        return client

    def test_it01_enroll_hmac_policy_and_tls_pin_rejection(self) -> None:
        """IT-01: Sai pin TLS bị từ chối; đúng pin ghép đôi, lưu mã hóa và xác minh HMAC 18 trường."""
        store = self._new_local_store()
        bad_sync = self._new_sync_client(store, pinned_sha256="0" * 64)
        with self.assertRaises(CertificatePinningError):
            bad_sync.enroll("ABCD2345", raw_fingerprint="hw-bad-pin-01")

        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT01")
        sync = self._new_sync_client(store)

        enroll_result = sync.enroll(enroll_code, raw_fingerprint="hw-integration-01")
        creds = store.load_credentials()
        self.assertIsNotNone(creds)
        assert creds is not None
        self.assertEqual(creds.device_id, enroll_result.credentials.device_id)
        self.assertEqual(creds.child_id, child_id)
        self.assertEqual(creds.protection_scheme, "aes_gcm")
        self.assertTrue(creds.access_token)
        self.assertTrue(creds.refresh_token)

        # Kiểm chứng token trong tệp SQLite cục bộ không lưu bản rõ
        assert store.db_path is not None
        with closing(sqlite3.connect(str(store.db_path))) as raw_conn:
            row = raw_conn.execute(
                "SELECT access_token_enc, refresh_token_enc FROM device_credentials WHERE id = 1"
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertNotIn(creds.access_token.encode("utf-8"), bytes(row[0]))
        self.assertNotIn(creds.refresh_token.encode("utf-8"), bytes(row[1]))

        policy_result = sync.fetch_and_apply_policy()
        self.assertTrue(policy_result.updated)

        envelope = store.load_policy(self._hmac_secret)
        self.assertIsNotNone(envelope)
        assert envelope is not None
        self.assertTrue(envelope.verify(self._hmac_secret))
        self.assertEqual(len(fields(PolicyPayload)), 18)
        self.assertEqual(len(fields(envelope.payload)), 18)
        self.assertEqual(envelope.payload.child_id, child_id)
        self.assertIn("tongdai111.vn", envelope.payload.emergency_allow_domains)

    def test_it02_websocket_urgent_command_under_5s(self) -> None:
        """IT-02: Lệnh khẩn `lock_now` đẩy qua WSS thật dưới 5 giây và ack cập nhật DB server."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT02")
        sync = self._new_sync_client(store)
        creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-02").credentials

        ssl_ctx = ssl.create_default_context(cafile=str(self._cert.cert_path))
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ws_url = f"wss://127.0.0.1:{self._port}/ws/devices/{creds.device_id}"

        with ws_connect(
            ws_url,
            ssl=ssl_ctx,
            additional_headers={"Authorization": f"Bearer {creds.access_token}"},
            proxy=None,
            open_timeout=5.0,
        ) as ws:
            t0 = time.monotonic()
            urgent_resp = self._parent_client.post(
                "/commands/urgent",
                json={
                    "child_id": child_id,
                    "device_id": creds.device_id,
                    "cmd_type": "lock_now",
                    "params": {"reason": "Đến giờ nghỉ mắt"},
                },
                headers=self._parent_csrf_headers(),
            )
            self.assertEqual(urgent_resp.status_code, 200, urgent_resp.text)

            raw_message = ws.recv(timeout=5.0)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 5.0, f"Độ trễ lệnh khẩn vượt 5s: {elapsed:.3f}s")

            msg = json.loads(raw_message)
            self.assertEqual(msg["type"], "command")
            self.assertEqual(msg["cmd_type"], "lock_now")
            cmd_id = str(msg["cmd_id"])

            ws.send(json.dumps({"type": "ack", "cmd_id": cmd_id}))

            deadline = time.monotonic() + 3.0
            status_val = None
            while time.monotonic() < deadline:
                with self._app.state.session_factory() as db:
                    cmd_row = db.get(DeviceCommand, cmd_id)
                    status_val = cmd_row.status if cmd_row is not None else None
                if status_val == "acked":
                    break
                time.sleep(0.05)

            self.assertEqual(status_val, "acked")

    def test_it02b_ws_listener_pinned_urgent_commands_wipe_and_refresh(self) -> None:
        """IT-02b: `WsListener` ghim SHA-256 nhận lệnh khẩn, `parent_pause_2h`, wipe và tự xoay token `4401`."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT02b")
        sync = self._new_sync_client(store)
        initial_creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-02b").credentials
        policy_id = sync.fetch_and_apply_policy().policy.policy_id

        bad_ws_cfg = WsListenerConfig(
            base_url=self._base_url,
            pinned_cert_sha256=("0" * 64,),
            ca_cert_path=self._cert.cert_path,
            verify_ca=True,
            open_timeout_sec=3.0,
        )
        with WsListener(bad_ws_cfg, store) as bad_listener:
            with self.assertRaises(CertificatePinningError):
                bad_listener.verify_connection_once()

        received_cmds: list[dict[str, object]] = []
        policy_updates: list[PolicyPayload] = []
        cmd_lock = threading.Lock()

        def _on_cmd(cmd: dict[str, object]) -> None:
            with cmd_lock:
                received_cmds.append(cmd)

        def _on_pol(pol: PolicyPayload) -> None:
            with cmd_lock:
                policy_updates.append(pol)

        ws_cfg = WsListenerConfig(
            base_url=self._base_url,
            pinned_cert_sha256=(self._cert.sha256_der_hex,),
            ca_cert_path=self._cert.cert_path,
            verify_ca=True,
            open_timeout_sec=5.0,
            recv_timeout_sec=0.1,
            reconnect_initial_sec=0.1,
            reconnect_max_sec=0.5,
            ping_interval_sec=30.0,
        )

        # Nạp 2 sự kiện cục bộ để kiểm chứng wipe_child_data qua WSS
        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
        store.enqueue_events(
            [
                EventRecord(
                    ts=(now_utc - timedelta(minutes=idx + 1)).isoformat().replace("+00:00", "Z"),
                    device_id=initial_creds.device_id,
                    child_id=child_id,
                    type=EventType.DOMAIN_QUERY.value,
                    subject=f"it02b-{idx}.example",
                    duration_sec=30,
                    policy_id=policy_id,
                )
                for idx in range(2)
            ]
        )
        self.assertEqual(store.count_events(child_id=child_id), 2)

        with WsListener(
            ws_cfg,
            store,
            sync_client=sync,
            on_command=_on_cmd,
            on_policy_updated=_on_pol,
        ) as listener:
            listener.start()
            self.assertTrue(listener.wait_connected(timeout=5.0))

            for cmd_type in ("lock_now", "parent_pause_2h"):
                t0 = time.monotonic()
                resp = self._parent_client.post(
                    "/commands/urgent",
                    json={
                        "child_id": child_id,
                        "device_id": initial_creds.device_id,
                        "cmd_type": cmd_type,
                        "params": {"reason": f"Test {cmd_type}"},
                    },
                    headers=self._parent_csrf_headers(),
                )
                self.assertEqual(resp.status_code, 200, resp.text)
                cmd_id = str(resp.json()["dispatched"][0]["cmd_id"])

                deadline = time.monotonic() + 5.0
                status_val = None
                while time.monotonic() < deadline:
                    with self._app.state.session_factory() as db:
                        row = db.get(DeviceCommand, cmd_id)
                        status_val = row.status if row is not None else None
                    if status_val == "acked":
                        break
                    time.sleep(0.05)
                self.assertLess(time.monotonic() - t0, 5.0)
                self.assertEqual(status_val, "acked")

            wipe_resp = self._parent_client.delete(
                f"/children/{child_id}/data",
                headers=self._parent_csrf_headers(),
            )
            self.assertEqual(wipe_resp.status_code, 200, wipe_resp.text)

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                with cmd_lock:
                    wipe_seen = "wipe_child_data" in [c["cmd_type"] for c in received_cmds]
                if store.count_events(child_id=child_id) == 0 and wipe_seen:
                    break
                time.sleep(0.05)

            self.assertEqual(store.count_events(child_id=child_id), 0)
            self.assertIsNone(store.load_policy(self._hmac_secret))
            self.assertIsNotNone(store.load_credentials())
            with cmd_lock:
                self.assertIn("lock_now", [c["cmd_type"] for c in received_cmds])
                self.assertIn("parent_pause_2h", [c["cmd_type"] for c in received_cmds])
                self.assertIn("wipe_child_data", [c["cmd_type"] for c in received_cmds])
                self.assertEqual(len(policy_updates), 1)
                self.assertEqual(policy_updates[0].policy_id, "pol-default-6-11")

        # Làm hết hạn access token trên DB TV3 để kiểm chứng luồng 4401 -> refresh_tokens -> reconnect
        with self._app.state.session_factory() as db:
            dev_row = db.get(Device, initial_creds.device_id)
            self.assertIsNotNone(dev_row)
            assert dev_row is not None
            dev_row.token_expires_at = "2020-01-01T00:00:00Z"
            db.add(dev_row)
            db.commit()

        with WsListener(ws_cfg, store, sync_client=sync) as refresh_listener:
            refresh_listener.start()
            self.assertTrue(refresh_listener.wait_connected(timeout=5.0))
            pong_utc = refresh_listener.verify_connection_once()
            self.assertTrue(pong_utc.endswith("Z"))

        rotated = store.load_credentials()
        self.assertIsNotNone(rotated)
        assert rotated is not None
        self.assertNotEqual(rotated.access_token, initial_creds.access_token)

    def test_it03_offline_queue_and_idempotency_dedup(self) -> None:
        """IT-03: Gửi lô 10 sự kiện hợp lệ (không URL) 2 lần cùng `idempotency_key` chỉ lưu 10 bản ghi."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT03")
        sync = self._new_sync_client(store)
        creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-03").credentials
        policy_id = sync.fetch_and_apply_policy().policy.policy_id

        base_ts = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=20)
        events = [
            EventRecord(
                ts=(base_ts + timedelta(minutes=idx)).isoformat().replace("+00:00", "Z"),
                device_id=creds.device_id,
                child_id=child_id,
                type=EventType.DOMAIN_QUERY.value if idx % 2 == 0 else EventType.APP_STOP.value,
                subject=f"hoc-{idx}.example" if idx % 2 == 0 else f"scratch-{idx}.exe",
                duration_sec=60 * (idx + 1),
                policy_id=policy_id,
            )
            for idx in range(10)
        ]
        inserted = store.enqueue_events(events)
        self.assertEqual(inserted, 10)
        self.assertEqual(store.count_events(status="pending"), 10)

        flush_result = sync.flush_events()
        self.assertEqual(flush_result.accepted_count, 10)
        self.assertEqual(flush_result.deduplicated_count, 0)
        self.assertEqual(flush_result.acked_count, 10)
        self.assertEqual(store.count_events(status="synced"), 10)

        # Giả lập gửi lại đúng lô 10 sự kiện kèm cùng idempotency_key
        device_client = self._new_device_http_client(creds.access_token)
        replay_resp = device_client.post(
            "/events/batch",
            json={
                "batch_id": "replay-it03",
                "items": [
                    {
                        "idempotency_key": ev.compute_idempotency_key(),
                        "event": asdict(ev),
                    }
                    for ev in events
                ],
            },
        )
        self.assertEqual(replay_resp.status_code, 200, replay_resp.text)
        replay_data = replay_resp.json()
        self.assertEqual(replay_data["accepted_count"], 0)
        self.assertEqual(replay_data["deduplicated_count"], 10)
        self.assertEqual(len(replay_data["acknowledged_keys"]), 10)

        list_resp = self._parent_client.get(f"/children/{child_id}/events", params={"page_size": 50})
        self.assertEqual(list_resp.status_code, 200, list_resp.text)
        payload = list_resp.json()
        self.assertEqual(payload["total"], 10)
        self.assertEqual(len(payload["items"]), 10)
        expected_keys = {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
        for item in payload["items"]:
            self.assertEqual(set(item.keys()), expected_keys)

    def test_it04_child_feedback_and_parent_approval(self) -> None:
        """IT-04: Trẻ gửi yêu cầu NT3, phụ huynh duyệt, heartbeat trả `add_time_15m` và chính sách mới."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT04")
        sync = self._new_sync_client(store)
        creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-04").credentials
        initial_policy = sync.fetch_and_apply_policy().policy

        device_client = self._new_device_http_client(creds.access_token)
        fb_time_resp = device_client.post(
            "/feedback",
            json={
                "kind": "extra_time",
                "subject": "15",
                "reason_code": "finish_homework",
            },
        )
        self.assertEqual(fb_time_resp.status_code, 200, fb_time_resp.text)
        fb_time_id = str(fb_time_resp.json()["request_id"])

        fb_unblock_resp = device_client.post(
            "/feedback",
            json={
                "kind": "unblock_domain",
                "subject": "scratch-demo.example",
                "reason_code": "school_reference",
            },
        )
        self.assertEqual(fb_unblock_resp.status_code, 200, fb_unblock_resp.text)
        fb_unblock_id = str(fb_unblock_resp.json()["request_id"])

        resolve_time = self._parent_client.post(
            f"/feedback/{fb_time_id}/resolve",
            json={"decision": "approved", "parent_response_note": "Mẹ đồng ý thêm 15 phút học bài"},
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(resolve_time.status_code, 200, resolve_time.text)

        resolve_unblock = self._parent_client.post(
            f"/feedback/{fb_unblock_id}/resolve",
            json={"decision": "approved", "parent_response_note": "Trang học tập được mở"},
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(resolve_unblock.status_code, 200, resolve_unblock.text)

        hb = sync.send_heartbeat(used_sec_today=1200)
        pending_types = [cmd["cmd_type"] for cmd in hb.pending_commands]
        self.assertIn("add_time_15m", pending_types)
        self.assertTrue(hb.policy_updated)
        self.assertGreater(hb.latest_policy_version, initial_policy.policy_version)

        synced_envelope = store.load_policy(self._hmac_secret)
        self.assertIsNotNone(synced_envelope)
        assert synced_envelope is not None
        self.assertGreater(synced_envelope.payload.policy_version, initial_policy.policy_version)
        matching_rules = [
            rule
            for rule in synced_envelope.payload.domain_rules
            if rule.get("domain") == "scratch-demo.example"
        ]
        self.assertEqual(len(matching_rules), 1)
        self.assertIs(matching_rules[0]["allowed"], True)

    def test_it05_wipe_child_data_server_and_agent(self) -> None:
        """IT-05: `DELETE /children/{id}/data` xóa sạch Server và heartbeat tự xóa sạch `LocalStore`."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT05")
        sync = self._new_sync_client(store)
        creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-05").credentials
        policy_id = sync.fetch_and_apply_policy().policy.policy_id

        now_utc = datetime.now(timezone.utc).replace(microsecond=0)
        events = [
            EventRecord(
                ts=(now_utc - timedelta(minutes=idx + 1)).isoformat().replace("+00:00", "Z"),
                device_id=creds.device_id,
                child_id=child_id,
                type=EventType.DOMAIN_QUERY.value,
                subject=f"toan-{idx}.example",
                duration_sec=120,
                policy_id=policy_id,
            )
            for idx in range(3)
        ]
        self.assertEqual(store.enqueue_events(events), 3)
        flush_res = sync.flush_events()
        self.assertEqual(flush_res.accepted_count, 3)
        self.assertEqual(store.count_events(child_id=child_id), 3)

        before_resp = self._parent_client.get(f"/children/{child_id}/events")
        self.assertEqual(before_resp.status_code, 200, before_resp.text)
        self.assertEqual(before_resp.json()["total"], 3)

        wipe_resp = self._parent_client.delete(
            f"/children/{child_id}/data",
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(wipe_resp.status_code, 200, wipe_resp.text)
        self.assertEqual(wipe_resp.json()["events_deleted"], 3)

        after_resp = self._parent_client.get(f"/children/{child_id}/events")
        self.assertEqual(after_resp.status_code, 200, after_resp.text)
        self.assertEqual(after_resp.json()["total"], 0)

        hb = sync.send_heartbeat()
        wipe_cmds = [cmd for cmd in hb.pending_commands if cmd["cmd_type"] == "wipe_child_data"]
        self.assertEqual(len(wipe_cmds), 1)
        self.assertEqual(wipe_cmds[0]["params"].get("child_id"), child_id)
        self.assertEqual(store.count_events(), 0)
        self.assertEqual(store.count_events(child_id=child_id), 0)
        self.assertIsNone(store.load_policy(self._hmac_secret))
        self.assertIsNotNone(store.load_credentials())

    def test_it06_token_refresh_on_401_and_device_revoke(self) -> None:
        """IT-06: Tự xoay token khi 401 (`POST /auth/refresh`) và ném `SyncAuthError` sau khi thu hồi."""
        store = self._new_local_store()
        child_id, enroll_code = self._create_child_and_enroll_code("Bé IT06")
        sync = self._new_sync_client(store)
        initial_creds = sync.enroll(enroll_code, raw_fingerprint="hw-integration-06").credentials
        sync.fetch_and_apply_policy()

        # Làm hết hạn access_token trực tiếp trên DB tạm của server
        with self._app.state.session_factory() as db:
            device = db.get(Device, initial_creds.device_id)
            self.assertIsNotNone(device)
            assert device is not None
            device.token_expires_at = "2020-01-01T00:00:00Z"
            db.add(device)
            db.commit()

        refreshed_policy = sync.fetch_and_apply_policy()
        self.assertEqual(refreshed_policy.policy.child_id, child_id)

        updated_creds = store.load_credentials()
        self.assertIsNotNone(updated_creds)
        assert updated_creds is not None
        self.assertNotEqual(updated_creds.access_token, initial_creds.access_token)
        self.assertNotEqual(updated_creds.refresh_token, initial_creds.refresh_token)

        revoke_resp = self._parent_client.post(
            f"/devices/{initial_creds.device_id}/revoke",
            headers=self._parent_csrf_headers(),
        )
        self.assertEqual(revoke_resp.status_code, 200, revoke_resp.text)
        self.assertIs(revoke_resp.json()["revoked"], True)

        with self.assertRaises(SyncAuthError):
            sync.fetch_and_apply_policy()


if __name__ == "__main__":
    unittest.main()
