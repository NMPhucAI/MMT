"""Dịch vụ Windows (`LocalSystem`) & Bộ điều phối tích hợp toàn diện cho OGK-Agent (TV2 + TV1).

Cung cấp hai lớp tách bạch giúp phát triển, kiểm thử tự động và triển khai máy ảo Windows sạch:
1. `OgkAgentOrchestrator`: Điều phối vòng đời chung của:
   - Nhánh TV2: `TimeEnforcer` (F1/M6), `AppController` (F2 SHA-256), `IpcBridgeServer` (`127.0.0.1:17890`).
   - Nhánh TV1 (plug-in): `LocalStore` (SQLite WAL + DPAPI), `DnsProxy` (`127.0.0.1:53/8000` gắn
     `on_decision` đẩy popup NT4 sang IPC), và `SyncClient` (HTTPS TLS pinning, Heartbeat 60s,
     nạp nóng chính sách và thực thi lệnh khẩn `UrgentCommandType`).
   - **Watchdog chống Stalkerware bắt buộc (F5 & NT1):** Giám sát nhịp tim hiển thị của `Tray UI`
     khi có phiên trẻ đang mở khóa; nếu mất biểu tượng khay hệ thống quá ngưỡng, tự động ghi log và
     tạm dừng cưỡng chế (hoặc dừng hẳn dịch vụ ở chế độ `strict_stop_on_missing_tray=True`).
2. `OgkWindowsService`: Lớp bọc chuẩn `pywin32` (`win32serviceutil.ServiceFramework`) chạy dưới
   `LocalSystem` (Session 0), hỗ trợ chạy thử chế độ console trên laptop:
       python -m agent.os_tray.win_service --console
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import socket
import ssl
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse
import uuid

import httpx

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.dns_proxy import DnsProxy
from agent.os_tray.family_dns import FamilyDns
from agent.net_sync.local_store import LocalStore, LocalStoreError, SecretProtectionError
from agent.net_sync.sync_client import (
    PinnedHTTPTransport,
    SyncClient,
    SyncClientConfig,
    parse_cert_pins,
)
from agent.os_tray.acl_and_recovery import (
    SERVICE_DISPLAY_NAME,
    SERVICE_NAME,
    apply_ipc_token_acl,
    apply_programdata_acl,
)
from agent.os_tray.app_controller import AppController, ProcessBackend
from agent.os_tray.ipc_bridge import (
    DEFAULT_TRAY_HEARTBEAT_TIMEOUT_SEC,
    IpcBridgeServer,
)
from agent.os_tray.time_enforcer import (
    ActivityProbe,
    ClockProvider,
    ScreenLocker,
    SystemClockProvider,
    TimeEnforcer,
    WindowsActivityProbe,
    WindowsScreenLocker,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import ChildFeedbackRequest, PolicyPayload, UrgentCommandType

logger = logging.getLogger(__name__)

try:
    import servicemanager  # type: ignore[import-untyped]
    import win32event  # type: ignore[import-untyped]
    import win32service  # type: ignore[import-untyped]
    import win32serviceutil  # type: ignore[import-untyped]

    _HAS_PYWIN32 = True
except ImportError:
    servicemanager = None
    win32event = None
    win32service = None
    win32serviceutil = None
    _HAS_PYWIN32 = False


@dataclass(frozen=True)
class WatchdogStatus:
    """Trạng thái hiện tại của Watchdog chống chạy ẩn (F5 & NT1)."""

    tray_healthy: bool
    enforcer_paused_by_watchdog: bool
    stop_requested: bool
    reason: str = ""


def load_dotenv_file(env_path: Path | None = None) -> Path | None:
    """Nạp tệp `.env` vào `os.environ` (không ghi đè biến đã đặt sẵn trên shell/hệ thống)."""
    target = env_path if env_path is not None else (Path(__file__).resolve().parents[2] / ".env")
    if not target.is_file():
        return None
    try:
        content = target.read_text(encoding="utf-8")
    except OSError as exc:
        logger.warning("Không đọc được tệp cấu hình %s: %s", target, exc)
        return None
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        os.environ.setdefault(key, value)
    return target


def load_service_env(*, project_root: Path | None = None) -> list[Path]:
    """Nạp biến cấu hình dịch vụ theo thứ tự ưu tiên mà không ghi đè biến môi trường hệ thống.

    Thứ tự ưu tiên (khi không truyền `project_root` riêng cho kiểm thử):
    1. Biến môi trường hệ thống (`setx ... /M`) hoặc biến shell đã đặt sẵn (cao nhất).
    2. Tệp chỉ định qua `OGK_ENV_FILE` (nếu có).
    3. `C:\\ProgramData\\OGK\\.env` khi chạy chế độ thật (`OGK_DEV_MODE=0`) dưới `LocalSystem`.
    4. Tệp `.env` ở gốc dự án.
    """
    loaded: list[Path] = []
    if project_root is not None:
        hit = load_dotenv_file(project_root / ".env")
        if hit is not None:
            loaded.append(hit)
        return loaded

    explicit_env = os.getenv("OGK_ENV_FILE", "").strip()
    if explicit_env:
        hit = load_dotenv_file(Path(explicit_env))
        if hit is not None:
            loaded.append(hit)

    if os.getenv("OGK_DEV_MODE", "1").strip() != "1":
        program_data = Path(os.getenv("PROGRAMDATA", r"C:\ProgramData"))
        hit = load_dotenv_file(program_data / "OGK" / ".env")
        if hit is not None:
            loaded.append(hit)

    hit = load_dotenv_file(Path(__file__).resolve().parents[2] / ".env")
    if hit is not None:
        loaded.append(hit)
    return loaded


def compute_cert_sha256_pin(cert_path: Path) -> str:
    """Tính mã băm SHA-256 (DER hex 64 ký tự) từ chứng chỉ PEM của OGK-Server."""
    pem_text = cert_path.read_text(encoding="utf-8")
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_text)
    return hashlib.sha256(der_bytes).hexdigest()


def _resolve_readable_file(raw_path: str, *, root: Path) -> Path | None:
    """Giải đường dẫn tuyệt đối hoặc tương đối (ưu tiên theo gốc dự án `root`) và kiểm tra quyền đọc tệp."""
    cleaned = raw_path.strip()
    if not cleaned:
        return None
    candidate = Path(cleaned)
    candidates = [candidate] if candidate.is_absolute() else [root / candidate, candidate]

    for path in candidates:
        if path.is_file():
            try:
                path.read_bytes()
            except OSError as exc:
                logger.warning("Không đủ quyền đọc chứng chỉ TLS tại %s: %s", path, exc)
                continue
            return path.resolve()
    return None


def resolve_verify_ca(cert_path: Path | None) -> bool:
    """Xác định cờ `verify_ca` từ `OGK_VERIFY_CA` (tương thích TV1) hoặc sự hiện diện của tệp CA."""
    raw_verify = os.getenv("OGK_VERIFY_CA", "").strip().lower()
    if raw_verify in {"0", "false", "no", "off"}:
        return False
    if raw_verify in {"1", "true", "yes", "on"}:
        return True
    return cert_path is not None


def resolve_tls_pin_and_cert(
    cfg: AgentConfig,
    *,
    project_root: Path | None = None,
) -> tuple[tuple[str, ...], Path | None]:
    """Đọc mã ghim SHA-256 và đường dẫn chứng chỉ TLS (hỗ trợ cả `LocalSystem` có CWD = System32).

    Thứ tự tìm chứng chỉ:
    1. `OGK_CA_CERT_PATH` (biến chuẩn của TV1 `SyncClient`/`WsListener`).
    2. `OGK_TLS_CERT_PATH` (biến của TV3 `OGK-Server`).
    3. `<cfg.data_dir>/server.crt` (ví dụ `C:\\ProgramData\\OGK\\server.crt` cho `LocalSystem`).
    4. `<project_root>/server/.certs/server.crt`.
    """
    root = project_root or Path(__file__).resolve().parents[2]
    cert_path: Path | None = None
    for candidate_raw in (
        os.getenv("OGK_CA_CERT_PATH", ""),
        os.getenv("OGK_TLS_CERT_PATH", ""),
        str(cfg.data_dir / "server.crt"),
        str(root / "server" / ".certs" / "server.crt"),
    ):
        resolved = _resolve_readable_file(candidate_raw, root=root)
        if resolved is not None:
            cert_path = resolved
            break

    raw_pins = os.getenv("OGK_PINNED_CERT_SHA256", "").strip()
    if raw_pins:
        try:
            return parse_cert_pins(raw_pins), cert_path
        except ValueError as exc:
            logger.warning("Biến OGK_PINNED_CERT_SHA256 không hợp lệ (%s).", exc)

    if cfg.dev_mode and cert_path is not None:
        return (compute_cert_sha256_pin(cert_path),), cert_path

    return (), cert_path


_REASON_LABELS_VI: dict[str, str] = {
    "finish_homework": "Làm dở bài tập",
    "school_reference": "Tra cứu học tập",
    "creative_project": "Vẽ/lập trình",
    "extra_play": "Xin chơi thêm",
    "teacher_assigned": "Thầy/Cô giao bài",
    "family_agreed": "Bố/Mẹ đồng ý",
}


def format_feedback_reason_for_server(reason_code: str, child_note: str = "", *, max_len: int = 64) -> str:
    """Định dạng lý do + lời nhắn của con thành chuỗi tiếng Việt gọn <= 64 ký tự gửi lên `reason_code` của TV3."""
    raw_code = (reason_code or "").strip() or "finish_homework"
    label = _REASON_LABELS_VI.get(raw_code, raw_code)
    clean_note = " ".join((child_note or "").strip().split())
    if not clean_note:
        return label[:max_len]

    combined = f"{label}: {clean_note}"
    if len(combined) <= max_len:
        return combined
    if max_len <= 1:
        return combined[:max_len]
    return combined[: max_len - 1].rstrip() + "…"


class LiveServerBridge:
    """Cầu nối thời gian thực (WSS + Feedback + Verify-Uninstall) giữa TV2 Orchestrator và OGK-Server (TV3).

    Tái sử dụng hoàn toàn hạ tầng `PinnedHTTPTransport` và `LocalStore` của TV1 mà không sửa tệp TV1/TV3.
    """

    def __init__(
        self,
        *,
        base_url: str,
        pinned_cert_sha256: tuple[str, ...],
        store: LocalStore,
        sync_client: SyncClient,
        ca_cert_path: Path | None = None,
        verify_ca: bool = False,
        ws_ping_interval_sec: float = 20.0,
        feedback_poll_interval_sec: float = 5.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._pinned_hashes = parse_cert_pins(pinned_cert_sha256)
        self._store = store
        self._sync_client = sync_client
        self._ca_cert_path = ca_cert_path
        self._verify_ca = verify_ca
        self._ws_ping_interval_sec = float(ws_ping_interval_sec)
        self._feedback_poll_interval_sec = float(feedback_poll_interval_sec)

        self._transport = PinnedHTTPTransport(
            self._pinned_hashes,
            ca_cert_path=ca_cert_path,
            verify_ca=verify_ca,
        )
        self._http = httpx.Client(
            base_url=self._base_url,
            transport=self._transport,
            trust_env=False,
            timeout=5.0,
        )
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ws_thread: threading.Thread | None = None
        self._fb_thread: threading.Thread | None = None
        self._orchestrator: OgkAgentOrchestrator | None = None
        self._notified_feedback_ids: set[str] = set()
        self._ws_connected = False

    @property
    def ws_connected(self) -> bool:
        return self._ws_connected

    def start(self, *, orchestrator: OgkAgentOrchestrator) -> None:
        with self._lock:
            self._orchestrator = orchestrator
            self._stop_event.clear()
            if self._ws_thread is None or not self._ws_thread.is_alive():
                self._ws_thread = threading.Thread(
                    target=self._ws_loop,
                    name="ogk-live-ws",
                    daemon=True,
                )
                self._ws_thread.start()
            if self._fb_thread is None or not self._fb_thread.is_alive():
                self._fb_thread = threading.Thread(
                    target=self._feedback_poll_loop,
                    name="ogk-live-feedback-poll",
                    daemon=True,
                )
                self._fb_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        ws_t = self._ws_thread
        fb_t = self._fb_thread
        self._ws_thread = None
        self._fb_thread = None
        if ws_t is not None and ws_t is not threading.current_thread():
            ws_t.join(timeout=3.0)
        if fb_t is not None and fb_t is not threading.current_thread():
            fb_t.join(timeout=3.0)
        self._ws_connected = False
        try:
            self._http.close()
        except Exception:
            pass

    def _authed_request(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response | None:
        creds = self._store.load_credentials()
        if creds is None:
            return None
        headers = {"Authorization": f"Bearer {creds.access_token}"}
        resp = self._http.request(method, path, json=json_body, headers=headers)
        if resp.status_code == 401:
            try:
                creds = self._sync_client.refresh_tokens()
            except Exception as exc:
                logger.warning("Không làm mới được token thiết bị khi gọi %s %s: %s", method, path, exc)
                return resp
            headers = {"Authorization": f"Bearer {creds.access_token}"}
            resp = self._http.request(method, path, json=json_body, headers=headers)
        return resp

    def submit_child_request(self, req: ChildFeedbackRequest) -> bool:
        """Đẩy yêu cầu 'Xin thêm giờ' / 'Báo chặn nhầm domain' (NT3) từ Tray UI thẳng lên `POST /feedback`."""
        if req.kind not in {"extra_time", "unblock_domain"}:
            # Server TV3 hiện nhận 'extra_time' và 'unblock_domain' qua /feedback;
            # yêu cầu unblock_app vẫn đã được ghi EventRecord unlock_request đồng bộ qua /events/batch.
            return False
        formatted_reason = format_feedback_reason_for_server(
            req.reason_code,
            req.parent_response_note,
            max_len=64,
        )
        payload = {
            "request_id": req.request_id,
            "kind": req.kind,
            "subject": req.subject,
            "reason_code": formatted_reason,
            "created_at_iso": req.created_at_iso,
        }
        try:
            resp = self._authed_request("POST", "/feedback", json_body=payload)
            if resp is not None and resp.status_code in {200, 201}:
                logger.info("Đã gửi yêu cầu NT3 (%s: %s) lên OGK-Server.", req.kind, req.subject)
                return True
            if resp is not None:
                logger.warning("POST /feedback trả HTTP %s: %s", resp.status_code, resp.text[:200])
        except Exception as exc:
            logger.warning("Chưa gửi được yêu cầu NT3 lên OGK-Server (%s); sự kiện vẫn được xếp hàng offline.", exc)
        return False

    def poll_feedback_updates(self) -> list[dict[str, Any]]:
        """Kiểm tra `GET /feedback/status` để phát ngay phản hồi duyệt/từ chối của phụ huynh lên Tray UI."""
        orch = self._orchestrator
        if orch is None:
            return []
        try:
            resp = self._authed_request("GET", "/feedback/status")
            if resp is None or resp.status_code != 200:
                return []
            items = resp.json()
            if not isinstance(items, list):
                return []
        except Exception as exc:
            logger.debug("Lỗi kiểm tra GET /feedback/status: %s", exc)
            return []

        newly_resolved: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            req_id = str(item.get("request_id", "")).strip()
            fb_status = str(item.get("status", "pending")).strip().lower()
            if not req_id or fb_status not in {"approved", "rejected"}:
                continue
            with self._lock:
                if req_id in self._notified_feedback_ids:
                    continue
                self._notified_feedback_ids.add(req_id)
            actor = str(item.get("resolved_by") or "Ba/Mẹ")
            note = str(item.get("parent_response_note") or "")
            if not note:
                note = (
                    "Ba/Mẹ đã đồng ý yêu cầu của em!"
                    if fb_status == "approved"
                    else "Ba/Mẹ chưa đồng ý yêu cầu lần này."
                )
            orch.ipc.publish_parent_reply(req_id, status=fb_status, note=note, actor=actor)
            newly_resolved.append(item)
        return newly_resolved

    def verify_uninstall(self, parent_password: str, reason: str = "") -> tuple[bool, str]:
        """Xác thực mật khẩu phụ huynh trực tiếp với `POST /devices/verify-uninstall` trên OGK-Server."""
        try:
            resp = self._authed_request(
                "POST",
                "/devices/verify-uninstall",
                json_body={"parent_password": parent_password, "reason": reason},
            )
        except Exception as exc:
            return False, f"Không kết nối được OGK-Server để xác thực gỡ cài đặt: {exc}"
        if resp is None:
            return False, "Thiết bị chưa ghép đôi với OGK-Server."
        if resp.status_code == 200:
            return True, "Đã xác thực mật khẩu phụ huynh trên OGK-Server và ghi nhật ký gỡ cài đặt."
        try:
            detail = str(resp.json().get("detail", ""))
        except Exception:
            detail = ""
        return False, detail or f"Xác thực phụ huynh thất bại (HTTP {resp.status_code})."

    def _build_ws_ssl_context(self) -> ssl.SSLContext:
        if self._ca_cert_path is not None and self._ca_cert_path.is_file():
            ctx = ssl.create_default_context(cafile=str(self._ca_cert_path))
            ctx.check_hostname = True
        elif self._verify_ca:
            ctx = ssl.create_default_context()
            ctx.check_hostname = True
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _ws_url(self, device_id: str) -> str:
        parsed = urlparse(self._base_url)
        scheme = "wss" if parsed.scheme == "https" else "ws"
        return f"{scheme}://{parsed.netloc}/ws/devices/{device_id}"

    def _verify_ws_cert_pin(self, ws: Any) -> bool:
        sock = getattr(ws, "socket", None)
        if sock is None or not hasattr(sock, "getpeercert"):
            return False
        der_cert = sock.getpeercert(binary_form=True)
        if not der_cert:
            return False
        actual = hashlib.sha256(der_cert).hexdigest()
        return any(hmac.compare_digest(actual, pin) for pin in self._pinned_hashes)

    def _ws_loop(self) -> None:
        from websockets.sync.client import connect as ws_connect

        while not self._stop_event.is_set():
            creds = self._store.load_credentials()
            if creds is None:
                self._ws_connected = False
                if self._stop_event.wait(2.0):
                    break
                continue

            ws_url = self._ws_url(creds.device_id)
            ssl_ctx = self._build_ws_ssl_context() if ws_url.startswith("wss://") else None
            try:
                with ws_connect(
                    ws_url,
                    ssl=ssl_ctx,
                    additional_headers={"Authorization": f"Bearer {creds.access_token}"},
                    open_timeout=5.0,
                    close_timeout=2.0,
                ) as ws:
                    if ssl_ctx is not None and not self._verify_ws_cert_pin(ws):
                        logger.error("WSS: Sai mã ghim SHA-256 chứng chỉ máy chủ -> ngắt kết nối ngay!")
                        ws.close()
                        if self._stop_event.wait(5.0):
                            break
                        continue

                    self._ws_connected = True
                    logger.info("WSS đã kết nối thời gian thực tới OGK-Server (%s).", ws_url)
                    last_ping = time.monotonic()

                    while not self._stop_event.is_set():
                        try:
                            raw = ws.recv(timeout=1.0)
                        except TimeoutError:
                            if (time.monotonic() - last_ping) >= self._ws_ping_interval_sec:
                                ws.send(json.dumps({"type": "ping"}))
                                last_ping = time.monotonic()
                            continue

                        if not isinstance(raw, str):
                            continue
                        try:
                            msg = json.loads(raw)
                        except ValueError:
                            continue
                        if isinstance(msg, dict) and msg.get("type") == "command":
                            orch = self._orchestrator
                            if orch is not None:
                                orch.handle_urgent_command(msg)
                            cmd_id = str(msg.get("cmd_id", "")).strip()
                            if cmd_id:
                                ws.send(json.dumps({"type": "ack", "cmd_id": cmd_id}))
                            # Kiểm tra nhanh /feedback/status để hiện lời nhắn duyệt của phụ huynh ngay
                            self.poll_feedback_updates()
            except Exception as exc:
                self._ws_connected = False
                logger.debug("WSS tạm ngắt (%s), sẽ thử nối lại...", exc)
                # Thử làm mới token nếu bị server đóng 4401 do access_token hết hạn
                if "4401" in str(exc) or "Unauthorized" in str(exc):
                    try:
                        self._sync_client.refresh_tokens()
                    except Exception:
                        pass
            finally:
                self._ws_connected = False

            if self._stop_event.wait(2.0):
                break

    def _feedback_poll_loop(self) -> None:
        while not self._stop_event.is_set():
            self.poll_feedback_updates()
            if self._stop_event.wait(self._feedback_poll_interval_sec):
                break


def load_bootstrap_policy(
    *,
    store: LocalStore | None = None,
    hmac_secret: str | None = None,
    fallback_mock_path: Path | None = None,
) -> PolicyPayload:
    """Nạp chính sách khởi động: ưu tiên cache đã ký trong `LocalStore` → `mock_policy.json` → mặc định 6–11 tuổi."""
    if store is not None and hmac_secret:
        try:
            env = store.load_policy(hmac_secret)
            if env is not None:
                return env.payload
        except Exception as exc:
            logger.warning("Không nạp được chính sách từ LocalStore (%s), chuyển sang chính sách dự phòng.", exc)

    mock_path = fallback_mock_path or (Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json")
    if mock_path.exists():
        try:
            raw = json.loads(mock_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and isinstance(raw.get("payload"), dict):
                return PolicyPayload(**raw["payload"])
        except Exception as exc:
            logger.warning("Không đọc được mock_policy.json (%s), dùng chính sách mặc định 6-11 tuổi.", exc)

    return load_default_policy_6_11()


class OgkAgentOrchestrator:
    """Bộ điều phối vòng đời hợp nhất toàn bộ phân hệ TV2 + plug-in TV1 trong một tiến trình dịch vụ."""

    def __init__(
        self,
        *,
        config: AgentConfig | None = None,
        policy: PolicyPayload | None = None,
        device_id: str = "dev-local",
        local_store: LocalStore | None = None,
        sync_client: Any | None = None,
        live_bridge: LiveServerBridge | None = None,
        on_child_request: Callable[[ChildFeedbackRequest], Any] | None = None,
        enable_dns: bool = False,
        dns_port: int | None = None,
        ipc_port: int | None = None,
        clock: ClockProvider | None = None,
        activity_probe: ActivityProbe | None = None,
        locker: ScreenLocker | None = None,
        process_backend: ProcessBackend | None = None,
        uninstall_verifier: Callable[[str], tuple[bool, str]] | None = None,
        tick_interval_sec: float = 1.0,
        tray_startup_grace_sec: float = 30.0,
        tray_heartbeat_timeout_sec: float = DEFAULT_TRAY_HEARTBEAT_TIMEOUT_SEC,
        strict_stop_on_missing_tray: bool = False,
        dry_run_app_kill: bool = False,
        sync_mode: str | None = None,
        sync_status_reason: str = "",
    ) -> None:
        """Khởi tạo bộ điều phối dịch vụ OGK-Agent.

        Args:
            config: Cấu hình `AgentConfig`; nếu `None` đọc từ `AgentConfig.from_env()`.
            policy: Chính sách khởi đầu; nếu `None` tự nạp qua `load_bootstrap_policy()`.
            device_id: Mã định danh thiết bị dùng khi phát `EventRecord`.
            local_store: Thực thể `LocalStore` của TV1 (nếu `None` sẽ tự tạo và tự đóng khi `stop()`).
            sync_client: Thực thể `SyncClient` của TV1 (tùy chọn — cắm plug-in ở Tuần 4).
            enable_dns: `True` để khởi chạy cùng `DnsProxy` của TV1 và nối `on_decision` → IPC.
            dns_port: Ghi đè cổng lắng nghe DNS (truyền `0` khi test).
            ipc_port: Ghi đè cổng lắng nghe IPC (truyền `0` khi test, mặc định `17890`).
            clock: Bộ cung cấp đồng hồ (có thể tiêm giả lập).
            activity_probe: Bộ đo nhàn rỗi và khóa màn hình.
            locker: Bộ khóa màn hình an toàn.
            process_backend: Backend quét tiến trình (có thể tiêm giả lập).
            uninstall_verifier: Hàm xác thực mật khẩu phụ huynh cho `/ipc/uninstall`.
            tick_interval_sec: Chu kỳ lặp chính tính bằng giây (mặc định `1.0`).
            tray_startup_grace_sec: Thời gian chờ Tray UI khởi động sau khi Service vừa chạy (mặc định `30s`).
            tray_heartbeat_timeout_sec: Thời gian tối đa mất nhịp tim Tray UI trước khi kích hoạt F5 Watchdog.
            strict_stop_on_missing_tray: `True` để tự dừng hẳn dịch vụ khi mất icon Tray UI (chế độ F5 nghiêm ngặt);
                `False` để tạm dừng cưỡng chế và tự phục hồi khi Tray UI xuất hiện trở lại.
            dry_run_app_kill: `True` để chỉ ghi log chặn ứng dụng mà không đóng tiến trình thật.
        """
        self._config = config or AgentConfig.from_env()
        self._device_id = device_id.strip() or "dev-local"
        self._clock: ClockProvider = clock or SystemClockProvider()
        self._use_tray_activity = not self._config.dev_mode and activity_probe is None
        self._probe: ActivityProbe = activity_probe or WindowsActivityProbe()
        self._locker: ScreenLocker = locker or WindowsScreenLocker(
            dev_mode=self._config.dev_mode,
            service_mode=not self._config.dev_mode,
        )
        self._tick_interval_sec = float(tick_interval_sec)
        self._tray_startup_grace_sec = float(tray_startup_grace_sec)
        self._tray_heartbeat_timeout_sec = float(tray_heartbeat_timeout_sec)
        self._strict_stop_on_missing_tray = bool(strict_stop_on_missing_tray)

        self._owns_store = local_store is None
        self.store: LocalStore = (
            local_store
            if local_store is not None
            else LocalStore(
                db_path=self._config.data_dir / "ogk_agent.sqlite3",
                dev_mode=self._config.dev_mode,
            )
        )

        self._policy = policy or load_bootstrap_policy(store=self.store)

        self.time_enforcer = TimeEnforcer(
            self._policy,
            device_id=self._device_id,
            config=self._config,
            clock=self._clock,
            activity_probe=self,
            locker=self._locker,
            on_event=self.store.enqueue_event,
            state_store=self.store,
        )

        self.app_controller = AppController(
            self._policy,
            device_id=self._device_id,
            backend=process_backend,
            on_event=self.store.enqueue_event,
            is_category_exhausted=self.time_enforcer.is_category_budget_exhausted,
            now_monotonic=self._clock.monotonic,
            dry_run=dry_run_app_kill,
        )

        self._live_bridge: LiveServerBridge | None = live_bridge
        effective_on_child_request = on_child_request or (
            self._live_bridge.submit_child_request if self._live_bridge is not None else None
        )
        effective_uninstall_verifier = uninstall_verifier or (
            self._live_bridge.verify_uninstall if self._live_bridge is not None else None
        )

        self.ipc = IpcBridgeServer(
            config=self._config,
            port=self._config.ipc_port if ipc_port is None else ipc_port,
            device_id=self._device_id,
            time_enforcer=self.time_enforcer,
            local_store=self.store,
            on_event=self.store.enqueue_event,
            on_child_request=effective_on_child_request,
            on_tray_unavailable=self._on_tray_reported_unavailable,
            uninstall_verifier=effective_uninstall_verifier,
            now_monotonic=self._clock.monotonic,
        )

        # Kết nối hai chiều giữa TimeEnforcer / AppController → IPC
        self.time_enforcer.set_notice_callback(self.ipc.publish_time_notice)
        self.app_controller.set_block_notice_callback(self.ipc.publish_app_block)

        # Plug-in nhánh TV1: DNS Proxy (tùy chọn bật)
        self.dns_proxy: DnsProxy | FamilyDns | None = None
        if enable_dns:
            self.dns_proxy = DnsProxy(
                self._policy,
                host=self._config.dns_bind_host,
                port=self._config.dns_bind_port if dns_port is None else dns_port,
                upstream=(self._config.upstream_dns, 53),
                on_decision=self.ipc.publish_dns_decision,
                on_event=self.store.enqueue_event,
                device_id=self._device_id,
            )

        # Plug-in nhánh TV1: SyncClient (tùy chọn gắn)
        self.sync_client: Any | None = sync_client
        if self.sync_client is not None:
            if hasattr(self.sync_client, "set_server_time_callback"):
                self.sync_client.set_server_time_callback(self._sync_time)
            if hasattr(self.sync_client, "set_policy_callback"):
                self.sync_client.set_policy_callback(self.handle_policy_update)
            if hasattr(self.sync_client, "set_command_callback"):
                self.sync_client.set_command_callback(self._handle_sync_client_command)

        self.sync_mode: str = (
            sync_mode if sync_mode is not None else ("online" if self.sync_client is not None else "offline")
        )
        self.sync_status_reason: str = sync_status_reason or (
            "Đã gắn SyncClient đồng bộ với OGK-Server."
            if self.sync_client is not None
            else "Chạy ngoại tuyến (không gắn SyncClient)."
        )

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._loop_thread: threading.Thread | None = None
        self._started = False
        self._started_mono: float = self._clock.monotonic()
        self.anti_stealth_triggered: bool = False
        self.last_watchdog_status = WatchdogStatus(
            tray_healthy=False,
            enforcer_paused_by_watchdog=False,
            stop_requested=False,
        )
        self.command_latencies_ms: list[float] = []

    def start(self, *, run_background_loop: bool = True) -> None:
        """Khởi động toàn bộ IPC, DNS Proxy (nếu bật), SyncClient (nếu gắn) và vòng lặp thực thi."""
        with self._lock:
            if self._started:
                return
            self._stop_event.clear()
            self._started_mono = self._clock.monotonic()

            if not self._config.dev_mode:
                apply_programdata_acl(self._config.data_dir, dev_mode=False)

            self.ipc.start()
            if not self._config.dev_mode:
                apply_ipc_token_acl(self.ipc.token_path, dev_mode=False)

            if self.dns_proxy is not None:
                self.dns_proxy.start()

            if self.sync_client is not None and hasattr(self.sync_client, "start"):
                self.sync_client.start(used_sec_provider=self.time_enforcer.used_seconds_today_int)

            if self._live_bridge is not None:
                self._live_bridge.start(orchestrator=self)

            self._started = True
            if run_background_loop:
                self._loop_thread = threading.Thread(
                    target=self._run_loop,
                    name="ogk-orchestrator-loop",
                    daemon=True,
                )
                self._loop_thread.start()

    def stop(self) -> None:
        """Dừng gọn toàn bộ thành phần và giải phóng sạch socket/SQLite để tránh `ResourceWarning`."""
        self._stop_event.set()
        with self._lock:
            thread = self._loop_thread
            self._loop_thread = None
            self._started = False

        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)

        try:
            self.time_enforcer.save_state()
        except Exception:
            pass

        if self._live_bridge is not None:
            try:
                self._live_bridge.stop()
            except Exception:
                pass

        if self.sync_client is not None and hasattr(self.sync_client, "stop"):
            try:
                self.sync_client.stop()
            except Exception:
                pass

        if self.dns_proxy is not None:
            try:
                self.dns_proxy.stop()
            except Exception:
                pass

        try:
            self.ipc.stop()
        except Exception:
            pass

        if self._owns_store:
            self.store.close()

    def __enter__(self) -> OgkAgentOrchestrator:
        self.start(run_background_loop=False)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # ------------------------------------------------------------------
    # Nạp nóng chính sách & Thực thi lệnh khẩn (TV1 SyncClient → TV2)
    # ------------------------------------------------------------------

    def _sync_time(self, server_utc_iso: str) -> None:
        self.time_enforcer.sync_server_time(server_utc_iso)

    def handle_policy_update(self, new_policy: PolicyPayload) -> None:
        """Nạp nóng bản chính sách mới đồng thời vào TimeEnforcer, AppController và DnsProxy."""
        with self._lock:
            self._policy = new_policy
            self.time_enforcer.update_policy(new_policy)
            self.app_controller.update_policy(new_policy)
            if self.dns_proxy is not None:
                self.dns_proxy.update_policy(new_policy)

    def _handle_sync_client_command(self, command: dict[str, Any]) -> bool:
        """Callback lệnh khẩn nhận từ `SyncClient.send_heartbeat()`.

        `SyncClient` đã chịu trách nhiệm gọi `fetch_and_apply_policy()` (và kích hoạt
        `handle_policy_update()`) cho lệnh `sync_policy_now` trong cùng nhịp Heartbeat,
        nên tầng điều phối không gọi lặp lại `fetch_and_apply_policy()`.
        """
        return self.handle_urgent_command(command, policy_already_synced=True)

    def handle_urgent_command(
        self,
        command: dict[str, Any],
        *,
        policy_already_synced: bool = False,
    ) -> bool:
        """Xử lý lệnh khẩn từ WebSocket/Heartbeat (<5s) và ghi nhận độ trễ xử lý (IT-02)."""
        t0 = time.perf_counter()
        raw_type = str(command.get("cmd_type") or command.get("type") or "").strip().lower()
        handled = False

        if raw_type == "request_response":
            params = command.get("params") if isinstance(command.get("params"), dict) else command
            req_id = str(params.get("request_id", ""))
            status = str(params.get("status", "approved"))
            note = str(params.get("note", ""))
            actor = str(command.get("issued_by") or params.get("actor") or "Ba/Mẹ")
            if req_id:
                self.ipc.publish_parent_reply(req_id, status=status, note=note, actor=actor)
                if status == "approved" and int(params.get("granted_minutes", 0)) > 0:
                    self.time_enforcer.apply_urgent_command(
                        {
                            "cmd_type": UrgentCommandType.ADD_TIME_15M.value,
                            "params": {"minutes": int(params["granted_minutes"])},
                            "issued_by": actor,
                        }
                    )
                handled = True
        elif raw_type == UrgentCommandType.SYNC_POLICY_NOW.value:
            if not policy_already_synced:
                if self.sync_client is not None and hasattr(self.sync_client, "fetch_and_apply_policy"):
                    self.sync_client.fetch_and_apply_policy()
            handled = True
        else:
            handled = self.time_enforcer.apply_urgent_command(command)
            if raw_type == UrgentCommandType.WIPE_CHILD_DATA.value:
                self.store.wipe_child_data(
                    child_id=self.time_enforcer.child_id,
                    wipe_policy=False,
                    wipe_credentials=False,
                )
                handled = True

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.command_latencies_ms.append(round(elapsed_ms, 3))
        return handled

    # ------------------------------------------------------------------
    # Watchdog chống Stalkerware (F5 & NT1) & Chu kỳ thực thi
    # ------------------------------------------------------------------

    def _on_tray_reported_unavailable(self, reason: str) -> None:
        logger.warning("F5 Watchdog nhận báo lỗi trực tiếp từ Tray UI: %s", reason)
        # A failed icon is different from waiting for a child to log in.
        self._activate_anti_stealth_guard(reason, icon_failed=True)

    def _activate_anti_stealth_guard(self, reason: str, *, icon_failed: bool = False) -> WatchdogStatus:
        with self._lock:
            self.anti_stealth_triggered = True
            self.time_enforcer.set_anti_stealth_paused(True)
            self.app_controller.set_paused(True)
            family = isinstance(self.dns_proxy, FamilyDns)
            if family:
                self.dns_proxy.set_tray_visible(False)
            stop_req = self._strict_stop_on_missing_tray or (family and icon_failed)
            if stop_req:
                self._stop_event.set()
            status = WatchdogStatus(
                tray_healthy=False,
                enforcer_paused_by_watchdog=True,
                stop_requested=stop_req,
                reason=reason,
            )
            self.last_watchdog_status = status
            return status

    def sample(self):
        return self.ipc.sample() if self._use_tray_activity else self._probe.sample()

    def evaluate_anti_stealth_watchdog(self) -> WatchdogStatus:
        """Kiểm tra bắt buộc theo F5 & NT1: nếu phiên trẻ đang mở mà không có biểu tượng Tray UI thì dừng cưỡng chế."""
        now_mono = self._clock.monotonic()
        activity = self.sample()

        # Khi máy đang khóa màn hình (chưa có phiên trẻ tương tác) -> chưa kích hoạt báo lỗi mất icon
        if activity.session_locked and not self._use_tray_activity:
            return WatchdogStatus(
                tray_healthy=self.ipc.is_tray_healthy(
                    timeout_sec=self._tray_heartbeat_timeout_sec,
                    now_mono=now_mono,
                ),
                enforcer_paused_by_watchdog=False,
                stop_requested=False,
                reason="Phiên đang khóa màn hình",
            )

        healthy = self.ipc.is_tray_healthy(
            timeout_sec=self._tray_heartbeat_timeout_sec,
            now_mono=now_mono,
        )
        if healthy:
            with self._lock:
                if isinstance(self.dns_proxy, FamilyDns):
                    self.dns_proxy.set_tray_visible(True)
                self.time_enforcer.set_anti_stealth_paused(False)
                self.app_controller.set_paused(False)
                self.last_watchdog_status = WatchdogStatus(
                    tray_healthy=True,
                    enforcer_paused_by_watchdog=False,
                    stop_requested=False,
                    reason="Tray UI hiển thị bình thường",
                )
                return self.last_watchdog_status

        # Cho phép khoảng chờ khởi động ban đầu để Tray UI kịp kết nối
        if self._use_tray_activity and not self._strict_stop_on_missing_tray:
            return self._activate_anti_stealth_guard("Chờ giao diện trẻ em đăng nhập.")
        if (now_mono - self._started_mono) < self._tray_startup_grace_sec:
            return WatchdogStatus(
                tray_healthy=False,
                enforcer_paused_by_watchdog=False,
                stop_requested=False,
                reason="Đang chờ Tray UI khởi động trong thời gian gia hạn",
            )

        return self._activate_anti_stealth_guard(
            "NT1/F5 Anti-Stalkerware: Quá thời hạn không nhận được nhịp tim hiển thị từ Tray UI -> tạm dừng cưỡng chế."
        )

    def step_once(self) -> WatchdogStatus:
        """Thực thi 1 nhịp hợp nhất: cập nhật ngày ngoại tuyến → Watchdog F5 → AppController → TimeEnforcer."""
        days_off = self.store.days_offline()
        if days_off is not None:
            self.time_enforcer.set_days_offline(days_off)

        wd = self.evaluate_anti_stealth_watchdog()
        if wd.enforcer_paused_by_watchdog:
            self.time_enforcer.tick()
            return wd

        poll_res = self.app_controller.poll_once()
        active_cat = poll_res.active_categories[0] if poll_res.active_categories else None
        self.time_enforcer.tick(active_app_category=active_cat)
        return wd

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.step_once()
            except Exception:
                logger.exception("Lỗi trong nhịp thực thi của OgkAgentOrchestrator.")
            if self._stop_event.wait(self._tick_interval_sec):
                break

    def wait_until_stopped(self, timeout: float | None = None) -> bool:
        """Chờ cho tới khi dịch vụ nhận tín hiệu dừng (hoặc bị F5 strict watchdog dừng)."""
        return self._stop_event.wait(timeout=timeout)


if _HAS_PYWIN32:

    class OgkWindowsService(win32serviceutil.ServiceFramework):
        """Windows Service chạy dưới `LocalSystem` (Session 0), khôi phục tự động bằng SCM Recovery."""

        _svc_name_ = SERVICE_NAME
        family_install = False
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = (
            "OGK Child Companion Service — Quản lý thời gian, tiến trình SHA-256 và lọc DNS minh bạch (NT1-NT6)."
        )

        def __init__(self, args: Any) -> None:
            win32serviceutil.ServiceFramework.__init__(self, args)
            self._stop_handle = win32event.CreateEvent(None, 0, 0, None)
            self._orchestrator: OgkAgentOrchestrator | None = None

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self._orchestrator is not None:
                self._orchestrator.stop()
            win32event.SetEvent(self._stop_handle)

        def SvcDoRun(self) -> None:
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, "OGKAgent started transparently (NT1-NT6)."),
            )
            orch, sync_client = build_live_orchestrator_from_env(
                enable_dns=True,
                service_mode=True,
                **({"strict_stop_on_missing_tray": False} if self.family_install else {}),
            )
            if self.family_install:
                assert isinstance(orch.dns_proxy, DnsProxy)
                orch.dns_proxy = FamilyDns(orch.dns_proxy, orch._policy)
            self._orchestrator = orch
            logger.info(
                "OGKAgent Windows Service khởi động: mode=%s, device_id=%s, strict_tray=%s — %s",
                orch.sync_mode,
                orch._device_id,
                orch._strict_stop_on_missing_tray,
                orch.sync_status_reason,
            )
            try:
                servicemanager.LogInfoMsg(
                    f"OGKAgent sync_mode={orch.sync_mode} device_id={orch._device_id} "
                    f"strict_tray={orch._strict_stop_on_missing_tray}: {orch.sync_status_reason}"
                )
            except Exception:
                pass

            try:
                if win32event.WaitForSingleObject(self._stop_handle, 0) == win32event.WAIT_OBJECT_0:
                    return
                self._orchestrator.start(run_background_loop=True)
                while not self._orchestrator.wait_until_stopped(timeout=1.0):
                    rc = win32event.WaitForSingleObject(self._stop_handle, 0)
                    if rc == win32event.WAIT_OBJECT_0:
                        break
            finally:
                try:
                    self._orchestrator.stop()
                finally:
                    if sync_client is not None:
                        try:
                            sync_client.close()
                        except Exception:
                            pass


def build_live_orchestrator_from_env(
    *,
    enable_dns: bool = False,
    enroll_code: str | None = None,
    offline_only: bool = False,
    project_root: Path | None = None,
    service_mode: bool = False,
    strict_stop_on_missing_tray: bool | None = None,
    ipc_port: int | None = None,
    dns_port: int | None = None,
    heartbeat_interval_sec: float | None = None,
    feedback_poll_interval_sec: float | None = None,
    process_backend: ProcessBackend | None = None,
) -> tuple[OgkAgentOrchestrator, SyncClient | None]:
    """Dựng `OgkAgentOrchestrator` dùng chung cho cả Windows Service (`LocalSystem`) và `--console`.

    Tự nạp biến cấu hình, kiểm tra chứng chỉ/ghim TLS và dữ liệu ghép đôi trong `LocalStore`;
    ghi log rõ trạng thái trực tuyến/ngoại tuyến và lý do khi thiếu cấu hình hoặc chưa ghép đôi.
    """
    load_service_env(project_root=project_root)
    cfg = AgentConfig.from_env()
    effective_strict_tray = (
        bool(strict_stop_on_missing_tray)
        if strict_stop_on_missing_tray is not None
        else (not cfg.dev_mode if service_mode else False)
    )

    store = LocalStore(
        db_path=cfg.data_dir / "ogk_agent.sqlite3",
        dev_mode=cfg.dev_mode,
    )
    sync_client: SyncClient | None = None
    live_bridge: LiveServerBridge | None = None

    try:
        hmac_secret = os.getenv("OGK_POLICY_HMAC_SECRET", "").strip()
        pins, cert_path = resolve_tls_pin_and_cert(cfg, project_root=project_root)
        verify_ca = resolve_verify_ca(cert_path)

        raw_hb_env = os.getenv("OGK_HEARTBEAT_INTERVAL_SEC", "").strip()
        if heartbeat_interval_sec is not None:
            resolved_hb_sec = float(heartbeat_interval_sec)
        elif raw_hb_env:
            try:
                resolved_hb_sec = max(1.0, float(raw_hb_env))
            except ValueError:
                resolved_hb_sec = 5.0 if cfg.dev_mode else 60.0
        else:
            resolved_hb_sec = 5.0 if cfg.dev_mode else 60.0

        resolved_fb_sec = (
            float(feedback_poll_interval_sec)
            if feedback_poll_interval_sec is not None
            else (3.0 if cfg.dev_mode else 15.0)
        )

        sync_mode = "offline"
        sync_status_reason = ""
        creds = None
        cred_read_error: str | None = None
        try:
            creds = store.load_credentials()
        except (SecretProtectionError, LocalStoreError) as exc:
            cred_read_error = str(exc)
            logger.error(
                "Chế độ ngoại tuyến: không giải mã được thông tin ghép đôi trong %s (%s). "
                "Nếu chạy Windows Service (LocalSystem, OGK_DEV_MODE=0), hãy ghép đôi lại dưới quyền "
                "Administrator với OGK_DEV_MODE=0 để dùng DPAPI phạm vi máy (dpapi_machine).",
                store.db_path,
                exc,
            )

        if offline_only:
            sync_status_reason = "Chế độ ngoại tuyến theo cấu hình (--offline / offline_only=True)."
            logger.info("OGK-Agent: %s", sync_status_reason)
        elif not hmac_secret or not pins:
            missing: list[str] = []
            if not hmac_secret:
                missing.append("OGK_POLICY_HMAC_SECRET")
            if not pins:
                missing.append("OGK_PINNED_CERT_SHA256")
            sync_status_reason = (
                f"Chế độ ngoại tuyến: thiếu cấu hình đồng bộ bắt buộc ({', '.join(missing)}) "
                f"-> chỉ chạy bảo vệ cục bộ với chính sách cache/mặc định."
            )
            logger.warning("OGK-Agent: %s", sync_status_reason)
        elif cred_read_error is not None and not (enroll_code and enroll_code.strip()):
            sync_status_reason = (
                f"Chế độ ngoại tuyến: không giải mã được thông tin ghép đôi trong {store.db_path} "
                f"({cred_read_error})."
            )
        else:
            sync_cfg = SyncClientConfig(
                base_url=cfg.server_base_url,
                pinned_cert_sha256=pins,
                hmac_secret=hmac_secret,
                ca_cert_path=cert_path,
                verify_ca=verify_ca,
                heartbeat_interval_sec=resolved_hb_sec,
            )
            sync_client = SyncClient(store=store, config=sync_cfg)

            if enroll_code and enroll_code.strip():
                logger.info("Đang ghép đôi thiết bị với OGK-Server (%s)...", cfg.server_base_url)
                host_name = socket.gethostname()
                raw_fp = f"{host_name}-{uuid.getnode():012x}"
                res = sync_client.enroll(
                    enroll_code.strip().upper(),
                    raw_fp,
                    hostname=host_name,
                )
                creds = res.credentials
                logger.info(
                    "Ghép đôi thành công! device_id=%s, child_id=%s, dpapi=%s",
                    creds.device_id,
                    creds.child_id,
                    creds.protection_scheme,
                )
                try:
                    pol_res = sync_client.fetch_and_apply_policy()
                    logger.info("Đã tải chính sách v%s từ OGK-Server.", pol_res.policy.policy_version)
                except Exception as exc:
                    logger.warning(
                        "Chưa tải được chính sách đầu tiên (%s); sẽ tự đồng bộ ở nhịp heartbeat.",
                        exc,
                    )
            elif creds is not None:
                try:
                    pol_res = sync_client.fetch_and_apply_policy()
                    logger.info(
                        "Đã đồng bộ chính sách v%s từ OGK-Server (device_id=%s).",
                        pol_res.policy.policy_version,
                        creds.device_id,
                    )
                except Exception as exc:
                    logger.warning(
                        "Khởi động ngoại tuyến tạm thời (chưa kết nối được OGK-Server: %s) -> "
                        "dùng cache LocalStore; SyncClient và WSS vẫn chạy để tự đồng bộ lại.",
                        exc,
                    )
            else:
                sync_status_reason = (
                    f"Chế độ ngoại tuyến: thiết bị chưa ghép đôi trong {store.db_path}. "
                    f"Hãy mở Dashboard {cfg.server_base_url} tạo mã ghép đôi 8 ký tự rồi chạy "
                    f"'python -m agent.os_tray.win_service --console --enroll-code <MA_8_KY_TU>'."
                )
                logger.warning("OGK-Agent: %s", sync_status_reason)

            if creds is not None:
                live_bridge = LiveServerBridge(
                    base_url=cfg.server_base_url,
                    pinned_cert_sha256=pins,
                    store=store,
                    sync_client=sync_client,
                    ca_cert_path=cert_path,
                    verify_ca=verify_ca,
                    feedback_poll_interval_sec=resolved_fb_sec,
                )
                sync_mode = "online"
                sync_status_reason = (
                    f"Chế độ trực tuyến: SyncClient + WSS đã sẵn sàng "
                    f"(device_id={creds.device_id}, server={cfg.server_base_url}, "
                    f"protection={creds.protection_scheme}, cert={'có' if cert_path else 'pin-only'})."
                )
                logger.info("OGK-Agent: %s", sync_status_reason)
            else:
                sync_client.close()
                sync_client = None

        device_id = creds.device_id if creds is not None else "dev-local"
        policy = load_bootstrap_policy(store=store, hmac_secret=hmac_secret or None)

        orch = OgkAgentOrchestrator(
            config=cfg,
            policy=policy,
            device_id=device_id,
            local_store=store,
            sync_client=sync_client if creds is not None else None,
            live_bridge=live_bridge if creds is not None else None,
            enable_dns=enable_dns,
            dns_port=dns_port,
            ipc_port=ipc_port,
            process_backend=process_backend,
            strict_stop_on_missing_tray=effective_strict_tray,
            sync_mode=sync_mode,
            sync_status_reason=sync_status_reason,
        )
        orch._owns_store = True
        return orch, sync_client
    except Exception:
        if live_bridge is not None:
            try:
                live_bridge.stop()
            except Exception:
                pass
        if sync_client is not None:
            try:
                sync_client.close()
            except Exception:
                pass
        try:
            store.close()
        except Exception:
            pass
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description="OGK-Agent Windows Service & Console Runner")
    parser.add_argument("--console", action="store_true", help="Chạy chế độ foreground console (an toàn khi dev)")
    parser.add_argument("--with-dns", action="store_true", help="Bật kèm DNS Proxy của TV1 trong chế độ console")
    parser.add_argument("--enroll-code", type=str, default=None, help="Mã ghép đôi 8 ký tự tạo từ Dashboard Phụ huynh")
    parser.add_argument("--offline", action="store_true", help="Chạy cục bộ không nối tới OGK-Server")
    args, remaining = parser.parse_known_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    if args.console:
        orch, sync_client = build_live_orchestrator_from_env(
            enable_dns=args.with_dns,
            enroll_code=args.enroll_code,
            offline_only=args.offline,
            service_mode=False,
            strict_stop_on_missing_tray=False,
        )
        logger.info(
            "Khởi chạy OGK-Agent console (mode=%s, device_id=%s, child_id=%s, IPC=%s:%s, server=%s)...",
            orch.sync_mode,
            orch._device_id,
            orch.time_enforcer.child_id,
            orch._config.ipc_host,
            orch._config.ipc_port,
            orch._config.server_base_url,
        )
        try:
            orch.start(run_background_loop=True)
        except OSError as exc:
            orch.stop()
            if sync_client is not None:
                sync_client.close()
            raise SystemExit(
                f"Không thể mở cổng IPC {orch._config.ipc_host}:{orch._config.ipc_port} ({exc}).\n"
                "Đang có một cửa sổ win_service cũ chạy sẵn — hãy đóng nó (Ctrl+C) trước rồi chạy lại."
            )
        logger.info("IPC Token đã ghi tại: %s", orch.ipc.token_path)
        try:
            while not orch.wait_until_stopped(timeout=0.5):
                pass
        except KeyboardInterrupt:
            logger.info("Đang dừng gọn OGK-Agent...")
        finally:
            orch.stop()
            if sync_client is not None:
                try:
                    sync_client.close()
                except Exception:
                    pass
        return

    if not _HAS_PYWIN32:
        raise SystemExit("Thiếu pywin32 để đăng ký Windows Service. Hãy dùng --console hoặc cài pywin32 trên Windows.")
    sys.argv = [sys.argv[0], *remaining]
    win32serviceutil.HandleCommandLine(OgkWindowsService)


if __name__ == "__main__":
    main()
