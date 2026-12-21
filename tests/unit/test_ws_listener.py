"""Unit và regression test cục bộ cho `agent.net_sync.ws_listener`."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
from typing import Any
import unittest

from websockets.asyncio.server import ServerConnection as AsyncServerConnection, serve as async_ws_serve
from websockets.exceptions import ConnectionClosed

from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
from agent.net_sync.mock_server_stub import (
    MockSyncServer,
    TlsCertificateMaterial,
    build_signed_mock_policy,
    generate_self_signed_cert,
)
from agent.net_sync.sync_client import (
    CertificatePinningError,
    SyncClient,
    SyncClientConfig,
    SyncNetworkError,
)
from agent.net_sync.ws_listener import WsListener, WsListenerConfig
from agent.shared.contracts import (
    EventRecord,
    EventType,
    PolicyPayload,
    SignedPolicyEnvelope,
    UrgentCommandType,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _find_closed_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class _MockWssServer:
    """Máy chủ WSS TLS 1.2+ chạy trên event loop `asyncio` đơn luồng phục vụ kiểm thử ổn định."""

    def __init__(
        self,
        cert_material: TlsCertificateMaterial,
        *,
        valid_token: str = "valid-access-token",
        http_reject_statuses: list[int | None] | None = None,
        always_http_reject: int | None = None,
        always_reject_4401: bool = False,
    ) -> None:
        self.cert_material = cert_material
        self._valid_token = valid_token
        self._http_reject_queue = list(http_reject_statuses) if http_reject_statuses else []
        self._always_http_reject = always_http_reject
        self._always_reject_4401 = always_reject_4401

        self._cond = threading.Condition()
        self.auth_headers: list[str] = []
        self.query_paths: list[str] = []
        self.acks: list[str] = []
        self.attempt_count = 0
        self.session_count = 0
        self.pong_count = 0
        self.close_count = 0
        self.events_log: list[str] = []
        self._connections: list[AsyncServerConnection] = []

        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None
        self._ready = threading.Event()
        self._start_error: BaseException | None = None
        self.port = 0
        self.base_url = ""
        self._thread = threading.Thread(target=self._run, name="mock-wss-server", daemon=True)

    def start(self) -> None:
        self._thread.start()
        if not self._ready.wait(timeout=5.0):
            raise RuntimeError("MockWssServer không thể khởi động trong 5s.")
        if self._start_error is not None:
            raise RuntimeError(f"MockWssServer lỗi khởi động: {self._start_error}") from self._start_error

    def stop(self) -> None:
        loop = self._loop
        stop_event = self._stop_event
        if loop is not None and stop_event is not None:
            try:
                loop.call_soon_threadsafe(stop_event.set)
            except RuntimeError:
                pass
        self._thread.join(timeout=3.0)

    def __enter__(self) -> _MockWssServer:
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def set_valid_token(self, token: str) -> None:
        with self._cond:
            self._valid_token = token

    def _record_event(self, label: str) -> None:
        self.events_log.append(label)
        self._cond.notify_all()

    def debug_snapshot(self) -> dict[str, Any]:
        with self._cond:
            return {
                "attempt_count": self.attempt_count,
                "session_count": self.session_count,
                "pong_count": self.pong_count,
                "close_count": self.close_count,
                "active_connections": len(self._connections),
                "acks": list(self.acks),
                "events_log": list(self.events_log),
            }

    def _wait_predicate(self, predicate: Any, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while not predicate():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._cond.wait(timeout=remaining)
            return True

    def wait_for_session(self, min_session: int = 1, timeout: float = 5.0) -> bool:
        return self._wait_predicate(lambda: self.session_count >= min_session, timeout=timeout)

    def wait_for_pongs(self, min_pongs: int = 1, timeout: float = 5.0) -> bool:
        return self._wait_predicate(lambda: self.pong_count >= min_pongs, timeout=timeout)

    def wait_for_closes(self, min_closes: int = 1, timeout: float = 5.0) -> bool:
        return self._wait_predicate(lambda: self.close_count >= min_closes, timeout=timeout)

    def wait_for_attempts(self, min_attempts: int = 1, timeout: float = 5.0) -> bool:
        return self._wait_predicate(lambda: self.attempt_count >= min_attempts, timeout=timeout)

    def wait_for_acks(self, count: int, timeout: float = 5.0) -> bool:
        return self._wait_predicate(lambda: len(self.acks) >= count, timeout=timeout)

    def force_close_active(self, *, code: int = 1012, reason: str = "Restart") -> None:
        with self._cond:
            conns = list(self._connections)
        loop = self._loop
        if loop is None:
            return

        async def _close_all() -> None:
            for conn in conns:
                try:
                    await conn.close(code=code, reason=reason)
                except (ConnectionClosed, OSError):
                    pass

        asyncio.run_coroutine_threadsafe(_close_all(), loop).result(timeout=5.0)

    def send_command(
        self,
        cmd_id: str,
        cmd_type: str,
        *,
        params: dict[str, Any] | None = None,
        issued_by: str = "Mẹ Lan",
        raw_payload: dict[str, Any] | None = None,
    ) -> None:
        with self._cond:
            conn = self._connections[-1] if self._connections else None
        loop = self._loop
        if conn is None or loop is None:
            raise RuntimeError("Không có kết nối client WSS nào đang mở.")
        message = (
            raw_payload
            if raw_payload is not None
            else {
                "type": "command",
                "cmd_id": cmd_id,
                "cmd_type": cmd_type,
                "params": params or {},
                "issued_by": issued_by,
                "issued_at_iso": _utc_now_iso(),
            }
        )
        asyncio.run_coroutine_threadsafe(conn.send(json.dumps(message)), loop).result(timeout=5.0)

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
                with self._cond:
                    self._loop = None
                    self._stop_event = None
                asyncio.set_event_loop(None)
                loop.close()

    async def _serve(self, stop_event: asyncio.Event) -> None:
        ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ssl_ctx.load_cert_chain(
            certfile=str(self.cert_material.cert_path),
            keyfile=str(self.cert_material.key_path),
        )

        async def _process_request(conn: AsyncServerConnection, request: Any) -> Any:
            auth_header = request.headers.get("Authorization", "") if request is not None else ""
            path = request.path if request is not None else ""
            with self._cond:
                self.attempt_count += 1
                self.auth_headers.append(auth_header)
                self.query_paths.append(path)
                reject_status: int | None = None
                if self._http_reject_queue:
                    reject_status = self._http_reject_queue.pop(0)
                elif self._always_http_reject is not None:
                    reject_status = self._always_http_reject
                if reject_status is not None:
                    self._record_event(f"http_reject:{reject_status}")
                else:
                    self._record_event("attempt")
            if reject_status is not None:
                return conn.respond(reject_status, f"Rejected HTTP {reject_status}\n")
            return None

        async def _handler(conn: AsyncServerConnection) -> None:
            req = conn.request
            auth_header = req.headers.get("Authorization", "") if req is not None else ""
            with self._cond:
                expected_header = f"Bearer {self._valid_token}"
                force_reject = self._always_reject_4401

            if force_reject or auth_header != expected_header:
                with self._cond:
                    self._record_event("ws_reject:4401")
                await conn.close(code=4401, reason="Unauthorized")
                with self._cond:
                    self.close_count += 1
                    self._record_event("close")
                return

            with self._cond:
                self._connections.append(conn)
                self.session_count += 1
                self._record_event(f"session_open:{self.session_count}")
            try:
                async for raw_msg in conn:
                    if not isinstance(raw_msg, str):
                        continue
                    data = json.loads(raw_msg)
                    msg_type = data.get("type")
                    if msg_type == "ping":
                        await conn.send(json.dumps({"type": "pong", "server_utc_iso": _utc_now_iso()}))
                        with self._cond:
                            self.pong_count += 1
                            self._record_event(f"pong:{self.pong_count}")
                    elif msg_type == "ack":
                        cmd_id = str(data.get("cmd_id", ""))
                        with self._cond:
                            self.acks.append(cmd_id)
                            self._record_event(f"ack:{cmd_id}")
            except ConnectionClosed:
                pass
            finally:
                with self._cond:
                    if conn in self._connections:
                        self._connections.remove(conn)
                    self.close_count += 1
                    self._record_event("close")

        async with async_ws_serve(
            _handler,
            "127.0.0.1",
            0,
            ssl=ssl_ctx,
            process_request=_process_request,
            close_timeout=1.0,
        ) as server:
            self.port = int(server.sockets[0].getsockname()[1])
            self.base_url = f"wss://127.0.0.1:{self.port}"
            self._ready.set()
            await stop_event.wait()


def _wait_listener_stopped(listener: WsListener, timeout: float = 5.0) -> tuple[bool, float]:
    t0 = time.monotonic()
    deadline = t0 + timeout
    while listener.get_state().running and time.monotonic() < deadline:
        time.sleep(0.01)
    return (not listener.get_state().running), (time.monotonic() - t0)


def _wait_command_error(listener: WsListener, cmd_id: str, timeout: float = 5.0) -> str | None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        err = listener.get_command_error(cmd_id)
        if err is not None:
            return err
        time.sleep(0.01)
    return None


class TestWsListener(unittest.TestCase):
    """Kiểm thử cấu hình, TLS pinning, H1 ACK, H2 refresh, T1 reconnect/revoke."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="ogk_ws_")
        self.tmp_path = Path(self._tmp_dir.name)
        self.cert = generate_self_signed_cert(self.tmp_path / "certs")
        self.store = LocalStore(
            self.tmp_path / "agent.sqlite3",
            protector=AesGcmSecretProtector(os.urandom(32)),
            dev_mode=True,
        )
        self.store.save_credentials(
            device_id="dev-ws-01",
            child_id="child-ws-01",
            device_fingerprint_hash="a" * 64,
            hostname="ogk-ws-pc",
            access_token="valid-access-token",
            refresh_token="valid-refresh-token",
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp_dir.cleanup()

    def _ws_cfg(self, base_url: str, **overrides: Any) -> WsListenerConfig:
        params: dict[str, Any] = {
            "base_url": base_url,
            "pinned_cert_sha256": (self.cert.sha256_hex,),
            "ca_cert_path": self.cert.cert_path,
            "verify_ca": True,
            "recv_timeout_sec": 0.05,
            "reconnect_initial_sec": 0.05,
            "reconnect_max_sec": 0.2,
            "ping_interval_sec": 30.0,
        }
        params.update(overrides)
        return WsListenerConfig(**params)

    def test_01_config_validation_from_sync_config_and_env(self) -> None:
        """Kiểm tra chuẩn hóa `https://` -> `wss://`, từ chối plaintext và nạp từ env."""
        sync_cfg = SyncClientConfig(
            base_url="https://127.0.0.1:8443/",
            pinned_cert_sha256=(self.cert.sha256_hex,),
            hmac_secret="test-secret",
            ca_cert_path=self.cert.cert_path,
        )
        ws_cfg = WsListenerConfig.from_sync_config(sync_cfg, ping_interval_sec=12.0)
        self.assertEqual(ws_cfg.base_url, "wss://127.0.0.1:8443")
        self.assertEqual(ws_cfg.ping_interval_sec, 12.0)
        self.assertEqual(ws_cfg.pinned_cert_sha256, (self.cert.sha256_hex,))

        for bad_url in ("http://127.0.0.1:8443", "ws://127.0.0.1:8443", "wss://"):
            with self.assertRaises(ValueError):
                WsListenerConfig(base_url=bad_url, pinned_cert_sha256=(self.cert.sha256_hex,))

        with self.assertRaises(ValueError):
            WsListenerConfig(
                base_url="wss://127.0.0.1:8443",
                pinned_cert_sha256=(self.cert.sha256_hex,),
                ws_path_template="/ws/missing-placeholder",
            )

        prev = {
            k: os.environ.get(k)
            for k in (
                "OGK_SERVER_BASE_URL",
                "OGK_PINNED_CERT_SHA256",
                "OGK_VERIFY_CA",
                "OGK_WS_PING_INTERVAL_SEC",
            )
        }
        try:
            os.environ["OGK_SERVER_BASE_URL"] = "https://127.0.0.1:9443"
            os.environ["OGK_PINNED_CERT_SHA256"] = self.cert.sha256_hex
            os.environ["OGK_VERIFY_CA"] = "false"
            os.environ["OGK_WS_PING_INTERVAL_SEC"] = "15"
            env_cfg = WsListenerConfig.from_env()
            self.assertEqual(env_cfg.base_url, "wss://127.0.0.1:9443")
            self.assertFalse(env_cfg.verify_ca)
            self.assertEqual(env_cfg.ping_interval_sec, 15.0)
        finally:
            for key, val in prev.items():
                if val is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = val

    def test_02_tls_pinning_rejects_wrong_pin_and_accepts_rotated_pin(self) -> None:
        """Sai pin bị chặn trước HTTP Upgrade (0 header gửi đi); pin xoay vòng hợp lệ."""
        with _MockWssServer(self.cert) as server:
            bad_cfg = self._ws_cfg(
                server.base_url,
                pinned_cert_sha256=("0" * 64,),
                open_timeout_sec=3.0,
            )
            with WsListener(bad_cfg, self.store) as bad_listener:
                with self.assertRaises(CertificatePinningError):
                    bad_listener.verify_connection_once()
            self.assertEqual(server.auth_headers, [])

            rotated_cfg = self._ws_cfg(
                server.base_url,
                pinned_cert_sha256=("f" * 64, self.cert.sha256_hex),
                open_timeout_sec=3.0,
            )
            with WsListener(rotated_cfg, self.store) as good_listener:
                pong_utc = good_listener.verify_connection_once()
                self.assertTrue(pong_utc.endswith("Z"))
                self.assertEqual(self.store.get_sync_state("last_ws_pong_utc"), pong_utc)

            self.assertEqual(server.auth_headers, ["Bearer valid-access-token"])
            self.assertEqual(server.query_paths, ["/ws/devices/dev-ws-01"])

    def test_03_all_urgent_commands_dedup_ack_and_wipe_child_data(self) -> None:
        """Nhận đủ 6 loại lệnh khẩn, khử trùng `cmd_id`, gửi `ack` và thực thi `wipe_child_data`."""
        hmac_secret = "ws-test-hmac"
        raw_env = build_signed_mock_policy(hmac_secret)
        payload = PolicyPayload(**raw_env["payload"])
        payload.child_id = "child-ws-01"
        signed_env = SignedPolicyEnvelope.sign(payload, hmac_secret)
        self.store.save_policy(signed_env, hmac_secret)
        self.store.enqueue_event(
            EventRecord(
                ts=_utc_now_iso(),
                device_id="dev-ws-01",
                child_id="child-ws-01",
                type=EventType.DOMAIN_QUERY.value,
                subject="wikipedia.org",
                duration_sec=10,
                policy_id=signed_env.payload.policy_id,
            )
        )
        self.assertEqual(self.store.count_events(child_id="child-ws-01"), 1)

        received_cmds: list[dict[str, Any]] = []
        policy_updates: list[PolicyPayload] = []
        cmd_lock = threading.Lock()

        def _on_cmd(cmd: dict[str, Any]) -> None:
            with cmd_lock:
                received_cmds.append(cmd)

        def _on_policy(pol: PolicyPayload) -> None:
            with cmd_lock:
                policy_updates.append(pol)

        with _MockWssServer(self.cert) as server:
            with WsListener(
                self._ws_cfg(server.base_url),
                self.store,
                on_command=_on_cmd,
                on_policy_updated=_on_policy,
            ) as listener:
                listener.start()
                self.assertTrue(server.wait_for_session(1, timeout=5.0), server.debug_snapshot())
                self.assertTrue(server.wait_for_pongs(1, timeout=5.0), server.debug_snapshot())
                self.assertTrue(listener.wait_connected(timeout=5.0))

                cmd_types = [
                    UrgentCommandType.LOCK_NOW.value,
                    UrgentCommandType.UNLOCK.value,
                    UrgentCommandType.ADD_TIME_15M.value,
                    UrgentCommandType.PARENT_PAUSE_2H.value,
                    UrgentCommandType.SYNC_POLICY_NOW.value,
                    UrgentCommandType.WIPE_CHILD_DATA.value,
                ]
                for idx, cmd_type in enumerate(cmd_types):
                    params = {"child_id": "child-ws-01"} if cmd_type == "wipe_child_data" else {"seq": idx}
                    server.send_command(f"cmd-{idx}", cmd_type, params=params)

                # Gửi trùng cmd-0 để xác minh khử trùng nhưng vẫn trả ack
                server.send_command("cmd-0", UrgentCommandType.LOCK_NOW.value)

                self.assertTrue(server.wait_for_acks(7, timeout=5.0), server.debug_snapshot())

                with cmd_lock:
                    self.assertEqual([c["cmd_type"] for c in received_cmds], cmd_types)
                    self.assertEqual(len(policy_updates), 1)
                    self.assertEqual(policy_updates[0].policy_id, "pol-default-6-11")

                self.assertEqual(self.store.count_events(child_id="child-ws-01"), 0)
                self.assertIsNone(self.store.load_policy(hmac_secret))
                self.assertIsNotNone(self.store.load_credentials())
                self.assertEqual(listener.get_state().commands_received, 6)

    def test_04a_4401_refresh_success_and_new_episode_recovery(self) -> None:
        """T1/H2: Xoay token thành công khi `4401`, và được phép refresh lại ở đợt hết hạn mới."""
        hmac_secret = "ws-refresh-hmac"
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
            enroll_code = mock_http.issue_enroll_code("child-ws-refresh")
            sync_cfg = SyncClientConfig(
                base_url=mock_http.base_url,
                pinned_cert_sha256=(self.cert.sha256_hex,),
                hmac_secret=hmac_secret,
                ca_cert_path=self.cert.cert_path,
                verify_ca=True,
                timeout_sec=5.0,
            )
            with SyncClient(sync_cfg, self.store) as sync_client:
                sync_client.enroll(enroll_code, raw_fingerprint="hw-ws-refresh")
                with _MockWssServer(self.cert, valid_token="expired-token-1") as wss:
                    original_refresh = sync_client.refresh_tokens
                    refresh_calls = 0

                    def _refresh_wrapper() -> Any:
                        nonlocal refresh_calls
                        refresh_calls += 1
                        new_creds = original_refresh()
                        wss.set_valid_token(new_creds.access_token)
                        return new_creds

                    sync_client.refresh_tokens = _refresh_wrapper  # type: ignore[method-assign]
                    received: list[dict[str, Any]] = []

                    with WsListener(
                        self._ws_cfg(wss.base_url),
                        self.store,
                        sync_client=sync_client,
                        on_command=received.append,
                    ) as listener:
                        listener.start()
                        self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_pongs(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))
                        self.assertEqual(refresh_calls, 1)

                        wss.send_command("cmd-ep1", UrgentCommandType.LOCK_NOW.value)
                        self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())

                        # Sau một phiên hợp lệ, đợt hết hạn mới phải được phép refresh lần 2.
                        wss.set_valid_token("expired-token-2")
                        wss.force_close_active(code=4401, reason="Token expired")
                        self.assertTrue(wss.wait_for_closes(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_session(2, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_pongs(2, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))
                        self.assertEqual(refresh_calls, 2)

                        wss.send_command("cmd-ep2", UrgentCommandType.UNLOCK.value)
                        self.assertTrue(wss.wait_for_acks(2, timeout=5.0), wss.debug_snapshot())
                        self.assertEqual([c["cmd_id"] for c in received], ["cmd-ep1", "cmd-ep2"])

    def test_04b_reconnect_after_1012_drop_without_refresh(self) -> None:
        """T1/H2: Ngắt kết nối thường (1012) tự reconnect theo sự kiện phiên và không gọi refresh."""
        hmac_secret = "ws-drop-hmac"
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
            enroll_code = mock_http.issue_enroll_code("child-ws-drop")
            sync_cfg = SyncClientConfig(
                base_url=mock_http.base_url,
                pinned_cert_sha256=(self.cert.sha256_hex,),
                hmac_secret=hmac_secret,
                ca_cert_path=self.cert.cert_path,
                verify_ca=True,
                timeout_sec=5.0,
            )
            with SyncClient(sync_cfg, self.store) as sync_client:
                creds = sync_client.enroll(enroll_code, raw_fingerprint="hw-ws-drop").credentials
                refresh_calls = 0

                def _fail_if_refresh() -> Any:
                    nonlocal refresh_calls
                    refresh_calls += 1
                    raise AssertionError("Ngắt 1012 không được phép tự gọi refresh_tokens().")

                sync_client.refresh_tokens = _fail_if_refresh  # type: ignore[method-assign]
                received: list[dict[str, Any]] = []

                with _MockWssServer(self.cert, valid_token=creds.access_token) as wss:
                    with WsListener(
                        self._ws_cfg(wss.base_url),
                        self.store,
                        sync_client=sync_client,
                        on_command=received.append,
                    ) as listener:
                        listener.start()
                        self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_pongs(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))

                        wss.force_close_active(code=1012, reason="Server restart")
                        self.assertTrue(wss.wait_for_closes(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_session(2, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(wss.wait_for_pongs(2, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))

                        wss.send_command("cmd-after-drop", UrgentCommandType.LOCK_NOW.value)
                        self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                        self.assertEqual([c["cmd_id"] for c in received], ["cmd-after-drop"])
                        self.assertEqual(refresh_calls, 0)
                        self.assertGreaterEqual(listener.get_state().reconnect_attempts, 1)

    def test_04c_revoked_device_stops_with_auth_revoked(self) -> None:
        """T1/H2: Khi thiết bị đã bị thu hồi, listener dừng sạch với `auth_revoked` sau 1 refresh."""
        hmac_secret = "ws-revoke-hmac"
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
            enroll_code = mock_http.issue_enroll_code("child-ws-revoke")
            sync_cfg = SyncClientConfig(
                base_url=mock_http.base_url,
                pinned_cert_sha256=(self.cert.sha256_hex,),
                hmac_secret=hmac_secret,
                ca_cert_path=self.cert.cert_path,
                verify_ca=True,
                timeout_sec=5.0,
            )
            with SyncClient(sync_cfg, self.store) as sync_client:
                creds = sync_client.enroll(enroll_code, raw_fingerprint="hw-ws-revoke").credentials
                mock_http.revoke_device(creds.device_id)
                original_refresh = sync_client.refresh_tokens
                refresh_calls = 0

                def _refresh_wrapper() -> Any:
                    nonlocal refresh_calls
                    refresh_calls += 1
                    return original_refresh()

                sync_client.refresh_tokens = _refresh_wrapper  # type: ignore[method-assign]

                with _MockWssServer(self.cert, valid_token="never-matching-token") as wss:
                    with WsListener(
                        self._ws_cfg(wss.base_url),
                        self.store,
                        sync_client=sync_client,
                    ) as revoked_listener:
                        revoked_listener.start()
                        stopped, elapsed = _wait_listener_stopped(revoked_listener, timeout=5.0)
                        state = revoked_listener.get_state()
                        self.assertTrue(
                            stopped,
                            f"Listener chưa dừng sau {elapsed:.2f}s: state={state}, wss={wss.debug_snapshot()}",
                        )
                        self.assertFalse(state.running)
                        self.assertFalse(state.connected)
                        self.assertEqual(state.stopped_reason, "auth_revoked")
                        self.assertEqual(refresh_calls, 1)
                        self.assertEqual(wss.attempt_count, 1)
                        bg_thread = revoked_listener._thread
                        if bg_thread is not None:
                            bg_thread.join(timeout=2.0)
                            self.assertFalse(bg_thread.is_alive())
                    self.assertIsNone(revoked_listener._thread)

    def test_05_sync_policy_now_triggers_sync_client(self) -> None:
        """Nhận `sync_policy_now` qua WSS sẽ gọi `SyncClient.fetch_and_apply_policy()`."""
        hmac_secret = "ws-sync-policy-hmac"
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
            enroll_code = mock_http.issue_enroll_code("child-ws-pol")
            sync_cfg = SyncClientConfig(
                base_url=mock_http.base_url,
                pinned_cert_sha256=(self.cert.sha256_hex,),
                hmac_secret=hmac_secret,
                ca_cert_path=self.cert.cert_path,
                verify_ca=True,
                timeout_sec=5.0,
            )
            with SyncClient(sync_cfg, self.store) as sync_client:
                creds = sync_client.enroll(enroll_code, raw_fingerprint="hw-ws-pol").credentials
                pol = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                pol.policy_version = 2
                pol.policy_id = "pol-ws-v2"
                mock_http.set_policy(pol)

                updated_policies: list[PolicyPayload] = []
                with _MockWssServer(self.cert, valid_token=creds.access_token) as wss:
                    with WsListener(
                        self._ws_cfg(wss.base_url),
                        self.store,
                        sync_client=sync_client,
                        on_policy_updated=updated_policies.append,
                    ) as listener:
                        listener.start()
                        self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))
                        wss.send_command("cmd-sync-1", UrgentCommandType.SYNC_POLICY_NOW.value)
                        self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())

                self.assertEqual(len(updated_policies), 1)
                self.assertEqual(updated_policies[0].policy_id, "pol-ws-v2")
                cached = self.store.load_policy(hmac_secret)
                self.assertIsNotNone(cached)
                assert cached is not None
                self.assertEqual(cached.payload.policy_version, 2)

    def test_07_h1_ack_only_after_execution_success_three_deliveries(self) -> None:
        """H1: Kiểm chứng chính xác 2 lần thực thi và chuỗi ACK 0 -> 1 -> 1 cho cùng ID."""
        target_calls = 0
        probe_done = threading.Event()

        def _handler(cmd: dict[str, Any]) -> None:
            nonlocal target_calls
            if cmd["cmd_id"] == "dup-3x":
                target_calls += 1
                if target_calls == 1:
                    raise RuntimeError("first attempt failed")
                return
            if cmd["cmd_id"] == "probe-ok":
                probe_done.set()

        with _MockWssServer(self.cert) as wss:
            with WsListener(
                self._ws_cfg(wss.base_url),
                self.store,
                on_command=_handler,
            ) as listener:
                listener.start()
                self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                self.assertTrue(listener.wait_connected(timeout=5.0))

                # Gửi 1: thất bại -> ghi lỗi theo cmd_id, 0 ACK cho dup-3x.
                wss.send_command("dup-3x", UrgentCommandType.LOCK_NOW.value)
                err = _wait_command_error(listener, "dup-3x", timeout=5.0)
                self.assertIsNotNone(err)
                self.assertIn("dup-3x", err or "")
                wss.send_command("probe-ok", UrgentCommandType.UNLOCK.value)
                self.assertTrue(probe_done.wait(timeout=5.0))
                self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                self.assertEqual(wss.acks.count("dup-3x"), 0)
                self.assertEqual(target_calls, 1)

                # Gửi 2: thành công -> 1 ACK cho dup-3x.
                wss.send_command("dup-3x", UrgentCommandType.LOCK_NOW.value)
                self.assertTrue(wss.wait_for_acks(2, timeout=5.0), wss.debug_snapshot())
                self.assertEqual(wss.acks.count("dup-3x"), 1)
                self.assertEqual(target_calls, 2)
                self.assertIsNone(listener.get_command_error("dup-3x"))

                # Gửi 3: trùng ID đã thành công -> thêm 1 ACK nhưng không chạy lại handler.
                wss.send_command("dup-3x", UrgentCommandType.LOCK_NOW.value)
                self.assertTrue(wss.wait_for_acks(3, timeout=5.0), wss.debug_snapshot())
                self.assertEqual(wss.acks.count("dup-3x"), 2)
                self.assertEqual(target_calls, 2)

    def test_08_h1_sync_policy_now_failures_do_not_ack(self) -> None:
        """H1: Lỗi tải policy, lỗi callback áp dụng hoặc thiếu handler đều không gửi ACK."""
        hmac_secret = "ws-h1-pol-hmac"
        with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
            enroll_code = mock_http.issue_enroll_code("child-h1-pol")
            sync_cfg = SyncClientConfig(
                base_url=mock_http.base_url,
                pinned_cert_sha256=(self.cert.sha256_hex,),
                hmac_secret=hmac_secret,
                ca_cert_path=self.cert.cert_path,
                verify_ca=True,
                timeout_sec=5.0,
            )
            with SyncClient(sync_cfg, self.store) as sync_client:
                creds = sync_client.enroll(enroll_code, raw_fingerprint="hw-h1-pol").credentials

                orig_fetch = sync_client.fetch_and_apply_policy

                def _failing_fetch() -> Any:
                    raise SyncNetworkError("server 500")

                sync_client.fetch_and_apply_policy = _failing_fetch  # type: ignore[method-assign]
                with _MockWssServer(self.cert, valid_token=creds.access_token) as wss:
                    def _policy_boom(_pol: PolicyPayload) -> None:
                        raise RuntimeError("apply policy failed")

                    with WsListener(
                        self._ws_cfg(wss.base_url),
                        self.store,
                        sync_client=sync_client,
                        on_command=lambda _c: None,
                        on_policy_updated=_policy_boom,
                    ) as listener:
                        listener.start()
                        self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                        self.assertTrue(listener.wait_connected(timeout=5.0))

                        # (a) Tải policy lỗi -> không ACK.
                        wss.send_command("sync-fail-fetch", UrgentCommandType.SYNC_POLICY_NOW.value)
                        self.assertIsNotNone(_wait_command_error(listener, "sync-fail-fetch", timeout=5.0))

                        # (b) Tải policy OK nhưng callback áp dụng bắt buộc lỗi -> không ACK.
                        sync_client.fetch_and_apply_policy = orig_fetch  # type: ignore[method-assign]
                        pol = PolicyPayload(**build_signed_mock_policy(hmac_secret)["payload"])
                        pol.policy_version = 2
                        mock_http.set_policy(pol)
                        wss.send_command("sync-fail-apply", UrgentCommandType.SYNC_POLICY_NOW.value)
                        self.assertIsNotNone(_wait_command_error(listener, "sync-fail-apply", timeout=5.0))

                        # Listener vẫn sống và xử lý lệnh hợp lệ tiếp theo.
                        wss.send_command("after-sync-fails", UrgentCommandType.LOCK_NOW.value)
                        self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                        self.assertEqual(wss.acks, ["after-sync-fails"])

        # (c) Không có SyncClient: chỉ observer hoặc thiếu handler hoặc trả False -> không ACK.
        observed: list[str] = []
        current_creds = self.store.load_credentials()
        assert current_creds is not None
        with _MockWssServer(self.cert, valid_token=current_creds.access_token) as wss:
            with WsListener(
                self._ws_cfg(wss.base_url),
                self.store,
                on_command=None,
                on_command_observed=lambda c: observed.append(c["cmd_id"]),
            ) as listener:
                listener.start()
                self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                self.assertTrue(listener.wait_connected(timeout=5.0))

                wss.send_command("sync-no-handler", UrgentCommandType.SYNC_POLICY_NOW.value)
                self.assertIsNotNone(_wait_command_error(listener, "sync-no-handler", timeout=5.0))

                listener.set_command_callback(lambda _c: False)
                wss.send_command("sync-ret-false", UrgentCommandType.SYNC_POLICY_NOW.value)
                self.assertIsNotNone(_wait_command_error(listener, "sync-ret-false", timeout=5.0))

                listener.set_command_callback(lambda _c: None)
                wss.send_command("sync-ret-none", UrgentCommandType.SYNC_POLICY_NOW.value)
                self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                self.assertEqual(wss.acks, ["sync-ret-none"])
                self.assertEqual(observed, ["sync-ret-none"])

    def test_09_h1_ack_send_failure_does_not_reexecute_cumulative_command(self) -> None:
        """H1: Nếu gửi ACK lỗi sau khi cộng giờ thành công, phát lại cùng ID không cộng thêm giờ."""
        added_minutes = 0

        def _add_time(cmd: dict[str, Any]) -> None:
            nonlocal added_minutes
            if cmd["cmd_type"] == UrgentCommandType.ADD_TIME_15M.value:
                added_minutes += 15

        with _MockWssServer(self.cert) as wss:
            with WsListener(
                self._ws_cfg(wss.base_url),
                self.store,
                on_command=_add_time,
            ) as listener:
                orig_send_ack_async = listener._send_ack_async
                failed_once = False
                ack_failed_evt = threading.Event()

                async def _flaky_send_ack(ws: Any, cmd_id: str) -> None:
                    nonlocal failed_once
                    if cmd_id == "add-once" and not failed_once:
                        failed_once = True
                        ack_failed_evt.set()
                        raise OSError("broken pipe while sending ack")
                    await orig_send_ack_async(ws, cmd_id)

                listener._send_ack_async = _flaky_send_ack  # type: ignore[method-assign]
                listener.start()
                self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                self.assertTrue(listener.wait_connected(timeout=5.0))

                wss.send_command("add-once", UrgentCommandType.ADD_TIME_15M.value)
                self.assertTrue(ack_failed_evt.wait(timeout=5.0))
                # Sau lỗi OSError khi gửi ACK, listener tự reconnect sang phiên 2.
                self.assertTrue(wss.wait_for_session(2, timeout=5.0), wss.debug_snapshot())
                self.assertTrue(wss.wait_for_pongs(2, timeout=5.0), wss.debug_snapshot())
                self.assertTrue(listener.wait_connected(timeout=5.0))
                self.assertEqual(added_minutes, 15)
                self.assertEqual(wss.acks, [])

                # Phát lại cùng cmd_id -> gửi ACK thành công nhưng KHÔNG cộng thêm 15 phút.
                wss.send_command("add-once", UrgentCommandType.ADD_TIME_15M.value)
                self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                self.assertEqual(wss.acks, ["add-once"])
                self.assertEqual(added_minutes, 15)

    def test_10_h1_invalid_observer_only_wipe_and_safe_logs(self) -> None:
        """H1: Lệnh sai, thiếu handler, observer tách biệt, wipe lỗi/thành công và log không lộ bí mật."""
        hmac_secret = "ws-wipe-hmac"
        raw_env = build_signed_mock_policy(hmac_secret)
        payload = PolicyPayload(**raw_env["payload"])
        payload.child_id = "child-ws-01"
        self.store.save_policy(SignedPolicyEnvelope.sign(payload, hmac_secret), hmac_secret)
        self.store.enqueue_event(
            EventRecord(
                ts=_utc_now_iso(),
                device_id="dev-ws-01",
                child_id="child-ws-01",
                type=EventType.DOMAIN_QUERY.value,
                subject="safe-site.example",
                duration_sec=5,
                policy_id=payload.policy_id,
            )
        )

        observed: list[str] = []
        with _MockWssServer(self.cert) as wss:
            with WsListener(
                self._ws_cfg(wss.base_url),
                self.store,
                on_command=None,
                on_command_observed=lambda c: observed.append(c["cmd_id"]),
                on_policy_updated=lambda _p: (_ for _ in ()).throw(RuntimeError("wipe policy cb fail")),
            ) as listener:
                with self.assertLogs("agent.net_sync.ws_listener", level="WARNING") as log_ctx:
                    listener.start()
                    self.assertTrue(wss.wait_for_session(1, timeout=5.0), wss.debug_snapshot())
                    self.assertTrue(listener.wait_connected(timeout=5.0))

                    # Thiếu cmd_id, sai cmd_type, loại lệnh lạ kèm dữ liệu nhạy cảm.
                    wss.send_command(
                        "",
                        "",
                        raw_payload={
                            "type": "command",
                            "cmd_type": "lock_now",
                            "secret_token": "SUPER-SECRET-TOKEN",
                        },
                    )
                    wss.send_command(
                        "bad-empty-type",
                        "",
                        raw_payload={
                            "type": "command",
                            "cmd_id": "bad-empty-type",
                            "cmd_type": "   ",
                            "secret_token": "SUPER-SECRET-TOKEN",
                        },
                    )
                    wss.send_command(
                        "bad-unknown-type",
                        "drop_database",
                        params={"secret_token": "SUPER-SECRET-TOKEN"},
                    )
                    self.assertIsNotNone(_wait_command_error(listener, "bad-unknown-type", timeout=5.0))

                    # 4 lệnh OS nhưng chỉ có observer (không có executor) -> 0 ACK.
                    for idx, ctype in enumerate(
                        (
                            UrgentCommandType.LOCK_NOW.value,
                            UrgentCommandType.UNLOCK.value,
                            UrgentCommandType.ADD_TIME_15M.value,
                            UrgentCommandType.PARENT_PAUSE_2H.value,
                        )
                    ):
                        cid = f"no-exec-{idx}"
                        wss.send_command(cid, ctype)
                        self.assertIsNotNone(_wait_command_error(listener, cid, timeout=5.0))

                    # wipe_child_data khi on_policy_updated ném lỗi -> không ACK.
                    wss.send_command(
                        "wipe-fail-cb",
                        UrgentCommandType.WIPE_CHILD_DATA.value,
                        params={"child_id": "child-ws-01"},
                    )
                    self.assertIsNotNone(_wait_command_error(listener, "wipe-fail-cb", timeout=5.0))

                    # Gắn callback hợp lệ -> wipe thành công, vẫn giữ device_credentials, trả ACK.
                    listener.set_policy_callback(lambda _p: None)
                    wss.send_command(
                        "wipe-ok",
                        UrgentCommandType.WIPE_CHILD_DATA.value,
                        params={"child_id": "child-ws-01"},
                    )
                    self.assertTrue(wss.wait_for_acks(1, timeout=5.0), wss.debug_snapshot())
                    self.assertEqual(wss.acks, ["wipe-ok"])
                    self.assertEqual(observed, ["wipe-ok"])
                    self.assertEqual(self.store.count_events(child_id="child-ws-01"), 0)
                    self.assertIsNone(self.store.load_policy(hmac_secret))
                    self.assertIsNotNone(self.store.load_credentials())

                joined_logs = "\n".join(log_ctx.output)
                self.assertNotIn("SUPER-SECRET-TOKEN", joined_logs)
                self.assertNotIn("valid-access-token", joined_logs)

    def test_11_h2_repeated_4401_and_http_401_403_stop_after_single_refresh(self) -> None:
        """H2: Bị từ chối liên tiếp (WSS 4401, HTTP 401/403, chuỗi kết hợp) chỉ refresh 1 lần."""
        hmac_secret = "ws-h2-hmac"
        cases = [
            ("always_4401", {"always_reject_4401": True}),
            ("always_http_401", {"always_http_reject": 401}),
            ("http_401_then_4401", {"http_reject_statuses": [401, None], "always_reject_4401": True}),
            ("ws_4401_then_http_403", {"http_reject_statuses": [None, 403], "always_reject_4401": True}),
        ]
        for label, srv_kwargs in cases:
            with self.subTest(case=label):
                with MockSyncServer(hmac_secret=hmac_secret, cert_material=self.cert) as mock_http:
                    enroll_code = mock_http.issue_enroll_code(f"child-{label}")
                    sync_cfg = SyncClientConfig(
                        base_url=mock_http.base_url,
                        pinned_cert_sha256=(self.cert.sha256_hex,),
                        hmac_secret=hmac_secret,
                        ca_cert_path=self.cert.cert_path,
                        verify_ca=True,
                        timeout_sec=5.0,
                    )
                    with SyncClient(sync_cfg, self.store) as sync_client:
                        sync_client.enroll(enroll_code, raw_fingerprint=f"hw-{label}")
                        orig_refresh = sync_client.refresh_tokens
                        refresh_calls = 0

                        def _wrap_refresh() -> Any:
                            nonlocal refresh_calls
                            refresh_calls += 1
                            return orig_refresh()

                        sync_client.refresh_tokens = _wrap_refresh  # type: ignore[method-assign]
                        with _MockWssServer(self.cert, **srv_kwargs) as wss:
                            with WsListener(
                                self._ws_cfg(wss.base_url),
                                self.store,
                                sync_client=sync_client,
                            ) as listener:
                                listener.start()
                                stopped, elapsed = _wait_listener_stopped(listener, timeout=5.0)
                                state = listener.get_state()
                                self.assertTrue(
                                    stopped,
                                    f"case={label} chưa dừng sau {elapsed:.2f}s: {state} {wss.debug_snapshot()}",
                                )
                                self.assertEqual(state.stopped_reason, "auth_revoked")
                                self.assertFalse(state.connected)
                                self.assertEqual(refresh_calls, 1)
                                self.assertEqual(wss.attempt_count, 2, wss.debug_snapshot())
                                bg_thread = listener._thread
                                if bg_thread is not None:
                                    bg_thread.join(timeout=2.0)
                                    self.assertFalse(bg_thread.is_alive())
                            self.assertIsNone(listener._thread)

        # Thiếu SyncClient -> giữ stopped_reason='auth_rejected' cho cả HTTP 401 và WSS 4401.
        for label, srv_kwargs in (
            ("no_client_http_401", {"always_http_reject": 401}),
            ("no_client_ws_4401", {"always_reject_4401": True}),
        ):
            with self.subTest(case=label):
                with _MockWssServer(self.cert, **srv_kwargs) as wss:
                    with WsListener(self._ws_cfg(wss.base_url), self.store, sync_client=None) as listener:
                        listener.start()
                        stopped, _ = _wait_listener_stopped(listener, timeout=5.0)
                        self.assertTrue(stopped)
                        state = listener.get_state()
                        self.assertEqual(state.stopped_reason, "auth_rejected")
                        self.assertEqual(wss.attempt_count, 1)

    def test_12_h2_transient_network_backoff_and_stop_interrupts_wait(self) -> None:
        """H2: Lỗi mạng tạm thời retry theo backoff và `stop()` ngắt chờ ngay."""
        closed_port = _find_closed_tcp_port()
        cfg = self._ws_cfg(
            f"wss://127.0.0.1:{closed_port}",
            open_timeout_sec=1.0,
            reconnect_initial_sec=5.0,
            reconnect_max_sec=10.0,
        )
        with WsListener(cfg, self.store) as listener:
            listener.start()
            deadline = time.monotonic() + 5.0
            while listener.get_state().reconnect_attempts < 1 and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertGreaterEqual(listener.get_state().reconnect_attempts, 1)
            t0 = time.monotonic()
            listener.stop(timeout=2.0)
            stop_elapsed = time.monotonic() - t0
            self.assertLess(stop_elapsed, 1.5, f"stop() không ngắt chờ backoff nhanh: {stop_elapsed:.2f}s")
            state = listener.get_state()
            self.assertFalse(state.running)
            self.assertEqual(state.stopped_reason, "stopped")


if __name__ == "__main__":
    unittest.main()
