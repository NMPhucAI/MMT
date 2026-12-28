"""Cầu nối IPC cục bộ `http://127.0.0.1:17890/ipc/*` giữa Windows Service (Session 0) và Tray UI (Session 1+).

Tuân thủ Hợp đồng Ranh giới 3 trong `docs/PHAN_CONG_VA_KE_HOACH.md` và `agent/shared/config.py`:
- Chỉ lắng nghe trên IPv4 loopback (`127.0.0.1`), tuyệt đối từ chối bind `0.0.0.0`.
- Xác thực mọi yêu cầu bằng Header `X-OGK-Local-Token` (token 256-bit sinh ngẫu nhiên mỗi phiên
  khởi động, so sánh thời gian hằng `hmac.compare_digest`, trả `401 Unauthorized` nếu thiếu/sai).
- Đóng vai trò cầu nối minh bạch hai chiều:
  * Chiều Service → Tray UI: trạng thái đồng hồ (`GET /ipc/status`), hàng đợi thông báo chặn/cảnh báo/
    nhắc nghỉ mắt 20-20-20 (`GET /ipc/notices?after_seq=N`), dữ liệu minh bạch "Hôm nay em đã dùng gì"
    + nhật ký đổi luật của phụ huynh (`GET /ipc/transparency`).
  * Chiều Tray UI → Service: nhịp tim chống ẩn F5 (`POST /ipc/tray-heartbeat`), nút "Xin thêm giờ"
    (`POST /ipc/request-unlock`), nút "Em nghĩ trang/ứng dụng này bị chặn nhầm" (`POST /ipc/report-false-positive`),
    và yêu cầu gỡ cài đặt hợp pháp có mật khẩu phụ huynh (`POST /ipc/uninstall`).
- Hỗ trợ cắm trực tiếp callback `DnsProxy(..., on_decision=ipc.publish_dns_decision)` của TV1 để
  mọi lần chặn tên miền đều bật popup giải thích lý do + người đặt luật (NT4) trên Tray UI.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
from pathlib import Path
import secrets
import socket
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse
import uuid

import httpx

from agent.os_tray.app_controller import AppBlockNotice, sanitize_process_subject
from agent.os_tray.time_enforcer import ActivitySnapshot, TimeEnforcer, TimeNotice, WindowsActivityProbe
from agent.shared.config import AgentConfig
from agent.shared.contracts import (
    ChildFeedbackRequest,
    EventRecord,
    EventType,
    PERMANENT_EMERGENCY_ALLOWLIST,
    PolicyPayload,
)

logger = logging.getLogger(__name__)

IPC_TOKEN_HEADER = "X-OGK-Local-Token"
IPC_TOKEN_FILENAME = "ipc.token"
MAX_BODY_BYTES = 64 * 1024  # Chống gửi payload quá khổ trên loopback
DEFAULT_TRAY_HEARTBEAT_TIMEOUT_SEC = 45.0

# Nội dung giải thích bằng ngôn ngữ học sinh cấp 1 (NT1, NT2, NT6)
PRIMARY_SCHOOL_PRIVACY_CARD: dict[str, Any] = {
    "title": "Ứng dụng OGK này ghi nhận gì về em?",
    "subtitle": "OGK là người bạn đồng hành cùng gia đình, không bao giờ theo dõi lén em.",
    "recorded_items": [
        "Tên ứng dụng em mở (ví dụ: phần mềm học tập, trò chơi) để tính thời gian dùng máy.",
        "Tên trang web chính em truy cập (ví dụ: wikipedia.org) để bảo vệ em khỏi trang không phù hợp.",
        "Tổng thời gian em sử dụng máy mỗi ngày để nhắc em nghỉ mắt và cân bằng học tập – vui chơi.",
    ],
    "never_recorded_items": [
        "KHÔNG đọc tin nhắn, email hay cuộc trò chuyện của em.",
        "KHÔNG đọc nội dung bài làm, tài liệu hay đường dẫn chi tiết bên trong trang web.",
        "KHÔNG ghi lại phím em gõ (mật khẩu, tin nhắn) và KHÔNG chụp ảnh màn hình của em.",
        "KHÔNG bao giờ chạy ẩn — biểu tượng OGK luôn hiện rõ trên thanh công cụ.",
    ],
    "emergency_helpline": {
        "name": "Tổng đài Quốc gia Bảo vệ Trẻ em 111",
        "phone": "111 (miễn phí, hoạt động 24/7)",
        "website": "tongdai111.vn",
        "note": "Các trang trường học, Tổng đài 111 và chức năng khẩn cấp của máy tính luôn được mở (NT6).",
        "allowlist_domains": list(PERMANENT_EMERGENCY_ALLOWLIST),
    },
}


@dataclass(frozen=True)
class AuditRecordView:
    """Bản ghi nhật ký thay đổi luật của phụ huynh hiển thị minh bạch cho trẻ (NT5)."""

    ts: str
    actor: str
    action: str
    old_value: str = ""
    new_value: str = ""


@dataclass(frozen=True)
class IpcNotice:
    """Gói thông báo thống nhất gửi từ Service/DNS Proxy sang Tray UI."""

    seq: int
    kind: str  # blocked_app | blocked_domain | quota_warning | grace_started | locked | unlocked | clock_tamper | parent_override | eye_rest_20_20_20 | parent_reply
    ts: str
    title: str
    message_vi: str
    subject: str
    reason: str
    set_by: str
    policy_id: str
    target_type: str = ""  # "app" | "domain" | ""
    can_appeal: bool = False
    grace_remaining_sec: int = 0


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_domain_or_app(target_type: str, raw_subject: str) -> str:
    cleaned = raw_subject.strip().lower()
    if target_type == "app":
        return sanitize_process_subject(cleaned)
    # Với tên miền: loại bỏ scheme, path, query để bảo đảm NT2
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split(":", 1)[0].strip(".")
    return cleaned or "unknown.example"


def read_ipc_token(token_path: Path) -> str:
    """Đọc chuỗi `X-OGK-Local-Token` từ tệp token cục bộ."""
    token = token_path.read_text(encoding="utf-8").strip()
    if not token:
        raise ValueError(f"Tệp token IPC rỗng: {token_path}")
    return token


class _IpcThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], bridge: IpcBridgeServer) -> None:
        self.bridge = bridge
        super().__init__(server_address, handler_cls)

    def server_bind(self) -> None:
        # Chống 2 tiến trình win_service chạy chồng cùng cổng 17890 trên Windows làm lệch ipc.token
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class _IpcRequestHandler(BaseHTTPRequestHandler):
    """Bộ xử lý yêu cầu HTTP loopback có xác thực `X-OGK-Local-Token`."""

    server: _IpcThreadingHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("IPC %s - " + format, self.address_string(), *args)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _check_auth(self) -> bool:
        provided = self.headers.get(IPC_TOKEN_HEADER, "")
        if not provided or not self.server.bridge.verify_token(provided):
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {"error": "unauthorized", "message_vi": "Thiếu hoặc sai mã xác thực cục bộ X-OGK-Local-Token."},
            )
            return False
        return True

    def _read_json_body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return None
        if length < 0 or length > MAX_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
            return None
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return None
        if not isinstance(parsed, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_body_must_be_object"})
            return None
        return parsed

    def do_GET(self) -> None:
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")

        if path == "/ipc/status":
            self._send_json(HTTPStatus.OK, self.server.bridge.get_status_payload())
            return

        if path == "/ipc/notices":
            qs = parse_qs(parsed.query)
            try:
                after_seq = int(qs.get("after_seq", ["0"])[0])
            except ValueError:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_after_seq"})
                return
            self._send_json(HTTPStatus.OK, self.server.bridge.get_notices_payload(after_seq=after_seq))
            return

        if path == "/ipc/transparency":
            self._send_json(HTTPStatus.OK, self.server.bridge.get_transparency_payload())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._check_auth():
            return
        body = self._read_json_body()
        if body is None:
            return
        path = urlparse(self.path).path.rstrip("/")

        if path == "/ipc/tray-heartbeat":
            tray_visible = bool(body.get("tray_visible", False))
            pid = int(body.get("pid", 0)) if isinstance(body.get("pid", 0), int) else 0
            session_id = body.get("session_id")
            result = self.server.bridge.record_tray_heartbeat(
                session_locked=body.get("session_locked", True) is not False,
                idle_seconds=body.get("idle_seconds", 0),
                tray_visible=tray_visible,
                pid=pid,
                session_id=session_id if isinstance(session_id, int) else None,
            )
            self._send_json(HTTPStatus.OK, result)
            return

        if path == "/ipc/request-unlock":
            try:
                minutes = int(body.get("minutes", 15))
            except (TypeError, ValueError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_minutes"})
                return
            if minutes < 1 or minutes > 120:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "minutes_out_of_range"})
                return
            reason_code = str(body.get("reason_code", "finish_homework")).strip() or "finish_homework"
            note = str(body.get("note", "")).strip()[:200]
            payload = self.server.bridge.submit_extra_time_request(
                minutes=minutes,
                reason_code=reason_code,
                note=note,
            )
            self._send_json(HTTPStatus.CREATED, payload)
            return

        if path == "/ipc/report-false-positive":
            target_type = str(body.get("target_type", "domain")).strip().lower()
            if target_type not in {"domain", "app"}:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_target_type"})
                return
            raw_subject = str(body.get("subject", "")).strip()
            if not raw_subject:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "subject_required"})
                return
            reason_code = str(body.get("reason_code", "school_reference")).strip() or "school_reference"
            note = str(body.get("note", "")).strip()[:200]
            payload = self.server.bridge.submit_false_positive_report(
                target_type=target_type,
                raw_subject=raw_subject,
                reason_code=reason_code,
                note=note,
            )
            self._send_json(HTTPStatus.CREATED, payload)
            return

        if path == "/ipc/uninstall":
            password = str(body.get("parent_password", ""))
            reason = str(body.get("reason", "")).strip()[:200]
            approved, payload = self.server.bridge.handle_uninstall_request(
                parent_password=password,
                reason=reason,
            )
            self._send_json(HTTPStatus.OK if approved else HTTPStatus.FORBIDDEN, payload)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})


class IpcBridgeServer:
    """Máy chủ HTTP IPC chạy trong OGK-Service (Session 0) giao tiếp an toàn với Tray UI (Session 1+)."""

    def __init__(
        self,
        *,
        host: str | None = None,
        port: int | None = None,
        config: AgentConfig | None = None,
        token: str | None = None,
        token_path: Path | None = None,
        device_id: str = "dev-local",
        time_enforcer: TimeEnforcer | None = None,
        local_store: Any | None = None,
        on_event: Callable[[EventRecord], Any] | None = None,
        on_child_request: Callable[[ChildFeedbackRequest], Any] | None = None,
        on_tray_unavailable: Callable[[str], Any] | None = None,
        uninstall_verifier: Callable[[str], tuple[bool, str]] | None = None,
        now_monotonic: Callable[[], float] | None = None,
        max_notices: int = 200,
    ) -> None:
        """Khởi tạo máy chủ IPC cục bộ trên loopback có xác thực `X-OGK-Local-Token`.

        Args:
            host: Địa chỉ IPv4 loopback để lắng nghe (mặc định `config.ipc_host` = `"127.0.0.1"`).
            port: Cổng lắng nghe (mặc định `config.ipc_port` = `17890`; truyền `0` để OS cấp cổng trống).
            config: Cấu hình `AgentConfig` dùng chung.
            token: Token xác thực tự chỉ định (mặc định tự sinh 256-bit hex ngẫu nhiên).
            token_path: Đường dẫn ghi tệp `ipc.token` để Tray UI đọc (mặc định `config.data_dir / "ipc.token"`).
            device_id: Mã thiết bị dùng tạo `EventRecord` và `ChildFeedbackRequest`.
            time_enforcer: Thực thể `TimeEnforcer` cung cấp trạng thái đồng hồ trực tiếp.
            local_store: Kho `LocalStore` của TV1 dùng tổng hợp màn hình "Hôm nay em đã dùng gì" (NT5).
            on_event: Callback nhận `EventRecord` 7 trường khi trẻ gửi yêu cầu / gỡ cài đặt.
            on_child_request: Callback đẩy `ChildFeedbackRequest` sang tầng đồng bộ Server (TV1/TV3).
            on_tray_unavailable: Callback gọi ngay khi Tray UI báo `tray_visible=False` (F5 Watchdog).
            uninstall_verifier: Hàm xác thực mật khẩu phụ huynh khi gỡ cài đặt (trả `(ok, message_vi)`).
            now_monotonic: Hàm đồng hồ đơn điệu (tiêm giả lập khi kiểm thử).
            max_notices: Số thông báo tối đa giữ trong bộ đệm vòng.

        Raises:
            ValueError: Nếu `host` không phải IPv4 loopback (`127.0.0.0/8`).
        """
        self._config = config or AgentConfig.from_env()
        resolved_host = self._config.ipc_host if host is None else host
        ip_obj = ipaddress.ip_address(resolved_host)
        if ip_obj.version != 4 or not ip_obj.is_loopback:
            raise ValueError(f"IPC chỉ được phép lắng nghe trên IPv4 loopback, từ chối: {resolved_host!r}")

        self._host = resolved_host
        self._port = self._config.ipc_port if port is None else int(port)
        self._token = token.strip() if token and token.strip() else secrets.token_hex(32)
        self._token_path = token_path or (self._config.data_dir / IPC_TOKEN_FILENAME)
        self._device_id = device_id.strip() or "dev-local"
        self._time_enforcer = time_enforcer
        self._local_store = local_store
        self._on_event = on_event
        self._on_child_request = on_child_request
        self._on_tray_unavailable = on_tray_unavailable
        self._uninstall_verifier = uninstall_verifier
        self._now_mono = now_monotonic or time.monotonic

        self._lock = threading.RLock()
        self._seq = 0
        self._notices: deque[IpcNotice] = deque(maxlen=max_notices)
        self._active_blocks: deque[dict[str, Any]] = deque(maxlen=25)
        self._audit_records: list[AuditRecordView] = []
        self._child_requests: list[ChildFeedbackRequest] = []

        self._last_tray_hb_mono: float | None = None
        self._tray_visible: bool = False
        self._tray_pid: int = 0
        self._tray_session_id: int | None = None
        self._activity = ActivitySnapshot(session_locked=True, idle_seconds=0)

        self._httpd: _IpcThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def token(self) -> str:
        """Chuỗi `X-OGK-Local-Token` của phiên hiện tại."""
        return self._token

    @property
    def token_path(self) -> Path:
        """Đường dẫn tệp chứa mã token cục bộ."""
        return self._token_path

    @property
    def address(self) -> tuple[str, int]:
        """Trả về `(host, port)` thực tế đang lắng nghe."""
        if self._httpd is None:
            raise RuntimeError("IpcBridgeServer chưa được khởi động.")
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def base_url(self) -> str:
        """URL gốc dạng `http://127.0.0.1:<port>`."""
        host, port = self.address
        return f"http://{host}:{port}"

    def verify_token(self, provided: str) -> bool:
        """Kiểm tra `X-OGK-Local-Token` bằng so sánh thời gian hằng."""
        return hmac.compare_digest(self._token, provided.strip())

    def start(self) -> tuple[str, int]:
        """Khởi chạy máy chủ HTTP IPC nền và chỉ ghi tệp `ipc.token` SAU KHI bind cổng thành công."""
        with self._lock:
            if self._httpd is not None:
                return self.address

            httpd = _IpcThreadingHTTPServer((self._host, self._port), _IpcRequestHandler, self)
            self._token_path.parent.mkdir(parents=True, exist_ok=True)
            self._token_path.write_text(self._token, encoding="utf-8")

            thread = threading.Thread(
                target=httpd.serve_forever,
                kwargs={"poll_interval": 0.1},
                name="ogk-ipc-server",
                daemon=True,
            )
            self._httpd = httpd
            self._thread = thread
            thread.start()
            return self.address

    def stop(self, *, remove_token_file: bool = True) -> None:
        """Dừng máy chủ IPC gọn gàng và đóng socket để tránh `ResourceWarning`."""
        with self._lock:
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None

        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        if remove_token_file and self._token_path.exists():
            try:
                self._token_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> IpcBridgeServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    # ------------------------------------------------------------------
    # Đẩy thông báo từ TimeEnforcer, AppController và DnsProxy (TV1)
    # ------------------------------------------------------------------

    def _append_notice(
        self,
        *,
        kind: str,
        ts: str,
        title: str,
        message_vi: str,
        subject: str,
        reason: str,
        set_by: str,
        policy_id: str,
        target_type: str = "",
        can_appeal: bool = False,
        grace_remaining_sec: int = 0,
    ) -> IpcNotice:
        with self._lock:
            self._seq += 1
            notice = IpcNotice(
                seq=self._seq,
                kind=kind,
                ts=ts,
                title=title,
                message_vi=message_vi,
                subject=subject,
                reason=reason,
                set_by=set_by,
                policy_id=policy_id,
                target_type=target_type,
                can_appeal=can_appeal,
                grace_remaining_sec=grace_remaining_sec,
            )
            self._notices.append(notice)
            if kind in {"blocked_app", "blocked_domain"}:
                self._active_blocks.append(asdict(notice))
            return notice

    def publish_app_block(self, notice: AppBlockNotice) -> IpcNotice:
        """Nhận `AppBlockNotice` từ `AppController` và đẩy vào hàng đợi popup NT4."""
        return self._append_notice(
            kind="blocked_app",
            ts=notice.ts,
            title=f"Ứng dụng '{notice.subject}' đang tạm khóa",
            message_vi=(
                f"Ứng dụng {notice.subject} đã tạm đóng.\n"
                f"Lý do: {notice.reason}\n"
                f"Người đặt luật: {notice.set_by}"
            ),
            subject=notice.subject,
            reason=notice.reason,
            set_by=notice.set_by,
            policy_id=notice.policy_id,
            target_type="app",
            can_appeal=notice.can_appeal,
        )

    def publish_time_notice(self, notice: TimeNotice) -> IpcNotice:
        """Nhận `TimeNotice` từ `TimeEnforcer` (10/5/1p, 60s ân hạn, 20-20-20, chỉnh giờ, lệnh phụ huynh)."""
        titles = {
            "quota_warning": "Nhắc thời gian sử dụng",
            "grace_started": "60 giây ân hạn lưu bài!",
            "locked": "Máy tạm khóa theo quy ước",
            "unlocked": "Máy đã được mở khóa",
            "clock_tamper": "Phát hiện thay đổi đồng hồ máy tính",
            "parent_override": "Thông báo từ Ba/Mẹ",
            "eye_rest_20_20_20": "Nghỉ mắt 20-20-20 nhé em!",
        }
        policy_id = self._time_enforcer.get_status().policy_id if self._time_enforcer else "local"
        return self._append_notice(
            kind=notice.kind,
            ts=notice.ts,
            title=titles.get(notice.kind, "Thông báo từ OGK"),
            message_vi=notice.message_vi,
            subject=notice.kind,
            reason=notice.reason,
            set_by=notice.set_by,
            policy_id=policy_id,
            target_type="",
            can_appeal=False,
            grace_remaining_sec=int(round(notice.grace_remaining_sec)),
        )

    def publish_dns_decision(self, decision: Any, policy: PolicyPayload) -> IpcNotice | None:
        """Callback tương thích trực tiếp với `DnsProxy(..., on_decision=ipc.publish_dns_decision)` của TV1.

        Chỉ phát popup giải thích khi tên miền thực sự bị chặn (`decision.action == "block"`).
        """
        action = str(getattr(decision, "action", "")).strip().lower()
        if action != "block":
            return None
        raw_domain = (
            getattr(decision, "matched_domain", None)
            or getattr(decision, "domain", None)
            or "unknown.example"
        )
        domain = _sanitize_domain_or_app("domain", str(raw_domain))
        reason = str(getattr(decision, "reason", "") or "Trang web nằm trong nhóm tạm khóa theo độ tuổi.")
        set_by = str(getattr(decision, "set_by", "") or "Chính sách gia đình")
        return self._append_notice(
            kind="blocked_domain",
            ts=_utc_now_iso(),
            title=f"Trang web '{domain}' đang tạm khóa",
            message_vi=(
                f"Trang web {domain} hiện chưa mở được.\n"
                f"Lý do: {reason}\n"
                f"Người đặt luật: {set_by}"
            ),
            subject=domain,
            reason=reason,
            set_by=set_by,
            policy_id=policy.policy_id,
            target_type="domain",
            can_appeal=True,
        )

    def publish_parent_reply(self, request_id: str, *, status: str, note: str, actor: str = "Ba/Mẹ") -> IpcNotice:
        """Cập nhật phản hồi của phụ huynh cho yêu cầu của trẻ (NT3 & IT-04) và đẩy thông báo sang Tray UI."""
        with self._lock:
            for req in self._child_requests:
                if req.request_id == request_id:
                    req.status = status
                    req.parent_response_note = note
                    break
        status_vi = "đã đồng ý" if status == "approved" else "chưa đồng ý"
        msg = f"{actor} {status_vi} yêu cầu của em." + (f" Lời nhắn: {note}" if note else "")
        policy_id = self._time_enforcer.get_status().policy_id if self._time_enforcer else "local"
        return self._append_notice(
            kind="parent_reply",
            ts=_utc_now_iso(),
            title=f"Phản hồi từ {actor}",
            message_vi=msg,
            subject=request_id,
            reason=note or status,
            set_by=actor,
            policy_id=policy_id,
        )

    def set_audit_records(self, records: list[AuditRecordView]) -> None:
        """Cập nhật danh sách nhật ký thay đổi luật của phụ huynh cho màn hình NT5."""
        with self._lock:
            self._audit_records = list(records)

    # ------------------------------------------------------------------
    # Xử lý từng Endpoint IPC & Watchdog chống ẩn (F5)
    # ------------------------------------------------------------------

    def record_tray_heartbeat(
        self,
        *,
        tray_visible: bool,
        pid: int = 0,
        session_id: int | None = None,
        session_locked: bool = True,
        idle_seconds: float = 0,
    ) -> dict[str, Any]:
        """Ghi nhận nhịp tim hiển thị của Tray UI để Watchdog F5 giám sát."""
        with self._lock:
            self._last_tray_hb_mono = self._now_mono()
            self._tray_visible = bool(tray_visible)
            self._tray_pid = pid
            self._tray_session_id = session_id
            idle = idle_seconds if isinstance(idle_seconds, (float, int)) else 0
            self._activity = ActivitySnapshot(session_locked, min(86400, max(0, idle)), session_id)

        if not tray_visible and self._on_tray_unavailable is not None:
            self._on_tray_unavailable("Tray UI báo không thể hiển thị biểu tượng khay hệ thống (NT1/F5).")

        return {
            "ok": True,
            "tray_visible": bool(tray_visible),
            "server_utc_iso": _utc_now_iso(),
        }

    def sample(self) -> ActivitySnapshot:
        """Session 0 cannot read the child's input desktop or idle time."""
        with self._lock:
            return self._activity

    def is_tray_healthy(
        self,
        *,
        timeout_sec: float = DEFAULT_TRAY_HEARTBEAT_TIMEOUT_SEC,
        now_mono: float | None = None,
    ) -> bool:
        """Kiểm tra Tray UI có đang hiển thị rõ ràng và còn gửi nhịp tim hay không (F5 Watchdog)."""
        with self._lock:
            if not self._tray_visible or self._last_tray_hb_mono is None:
                return False
            current = self._now_mono() if now_mono is None else now_mono
            return (current - self._last_tray_hb_mono) <= timeout_sec

    def get_status_payload(self) -> dict[str, Any]:
        """Tổng hợp payload cho `GET /ipc/status`."""
        with self._lock:
            base = self._time_enforcer.to_status_dict() if self._time_enforcer else {
                "phase": "active",
                "child_display_name": "Bạn nhỏ OGK",
                "policy_id": "local-demo",
                "policy_version": 1,
                "used_seconds_today": 0,
                "daily_quota_seconds": 90 * 60,
                "remaining_seconds": 90 * 60,
                "grace_remaining_seconds": 0,
                "schedule_allowed": True,
                "warning_level": "none",
                "category_used_seconds": {},
                "category_remaining_seconds": {},
                "offline_fail_safe_active": False,
                "days_offline": 0.0,
                "clock_tampered": False,
                "clock_drift_seconds": 0.0,
                "parent_pause_remaining_seconds": 0,
                "trusted_utc_iso": _utc_now_iso(),
            }
            base["tray_healthy"] = self.is_tray_healthy()
            base["active_blocks"] = list(self._active_blocks)[-5:]
            base["pending_requests_count"] = sum(1 for r in self._child_requests if r.status == "pending")
            return base

    def get_notices_payload(self, *, after_seq: int = 0) -> dict[str, Any]:
        """Trả danh sách thông báo mới hơn `after_seq` cho `GET /ipc/notices`."""
        with self._lock:
            items = [asdict(n) for n in self._notices if n.seq > after_seq]
            return {"last_seq": self._seq, "notices": items}

    def submit_extra_time_request(
        self,
        *,
        minutes: int,
        reason_code: str,
        note: str = "",
    ) -> dict[str, Any]:
        """Xử lý nút 'Xin thêm giờ' (NT3), tạo `ChildFeedbackRequest` & `EventRecord` 7 trường."""
        ts_iso = _utc_now_iso()
        child_id, policy_id = self._current_child_and_policy()
        req = ChildFeedbackRequest(
            request_id=f"req-{uuid.uuid4().hex[:10]}",
            device_id=self._device_id,
            child_id=child_id,
            kind="extra_time",
            subject=str(minutes),
            reason_code=reason_code,
            created_at_iso=ts_iso,
            status="pending",
            parent_response_note=note,
        )
        with self._lock:
            self._child_requests.append(req)

        self._emit_strict_event(
            EventRecord(
                ts=ts_iso,
                device_id=self._device_id,
                child_id=child_id,
                type=EventType.UNLOCK_REQUEST.value,
                subject=f"extra_{minutes}m",
                duration_sec=0,
                policy_id=policy_id,
            )
        )
        if self._on_child_request is not None:
            self._on_child_request(req)

        return {
            "request_id": req.request_id,
            "kind": req.kind,
            "status": req.status,
            "message_vi": f"Đã gửi lời xin thêm {minutes} phút tới Ba/Mẹ rồi nhé! Em chờ phản hồi một chút nha.",
        }

    def submit_false_positive_report(
        self,
        *,
        target_type: str,
        raw_subject: str,
        reason_code: str,
        note: str = "",
    ) -> dict[str, Any]:
        """Xử lý nút 'Em nghĩ trang/ứng dụng này bị chặn nhầm' (NT3), tuân thủ làm sạch NT2."""
        ts_iso = _utc_now_iso()
        subject = _sanitize_domain_or_app(target_type, raw_subject)
        child_id, policy_id = self._current_child_and_policy()
        kind = "unblock_domain" if target_type == "domain" else "unblock_app"
        req = ChildFeedbackRequest(
            request_id=f"req-{uuid.uuid4().hex[:10]}",
            device_id=self._device_id,
            child_id=child_id,
            kind=kind,
            subject=subject,
            reason_code=reason_code,
            created_at_iso=ts_iso,
            status="pending",
            parent_response_note=note,
        )
        with self._lock:
            self._child_requests.append(req)

        self._emit_strict_event(
            EventRecord(
                ts=ts_iso,
                device_id=self._device_id,
                child_id=child_id,
                type=EventType.UNLOCK_REQUEST.value,
                subject=subject,
                duration_sec=0,
                policy_id=policy_id,
            )
        )
        if self._on_child_request is not None:
            self._on_child_request(req)

        return {
            "request_id": req.request_id,
            "kind": req.kind,
            "subject": subject,
            "status": req.status,
            "message_vi": f"Đã gửi góp ý xem lại '{subject}' tới Ba/Mẹ. Cảm ơn em đã báo cho gia đình biết!",
        }

    def get_transparency_payload(self) -> dict[str, Any]:
        """Tổng hợp toàn bộ dữ liệu cho màn hình NT1, NT5 ('Hôm nay em đã dùng gì' + Nhật ký luật)."""
        status = self.get_status_payload()
        top_apps, top_domains, blocked_count = self._query_today_activity_from_store()
        with self._lock:
            audit_list = [asdict(a) for a in self._audit_records]
            requests_list = [asdict(r) for r in self._child_requests[-20:]]
            if blocked_count == 0 and self._active_blocks:
                blocked_count = len(self._active_blocks)

        return {
            "today_summary": {
                "child_display_name": status["child_display_name"],
                "used_seconds_today": status["used_seconds_today"],
                "daily_quota_seconds": status["daily_quota_seconds"],
                "remaining_seconds": status["remaining_seconds"],
                "top_apps": top_apps,
                "top_domains": top_domains,
                "blocked_count": blocked_count,
            },
            "recent_audit": audit_list,
            "child_requests": requests_list,
            "privacy_explainer": PRIMARY_SCHOOL_PRIVACY_CARD,
        }

    def handle_uninstall_request(self, *, parent_password: str, reason: str = "") -> tuple[bool, dict[str, Any]]:
        """Xác thực quy trình gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh (F4 — NÊN CÓ)."""
        if not parent_password or len(parent_password) < 4:
            return False, {
                "approved": False,
                "message_vi": "Vui lòng nhập mật khẩu phụ huynh để xác nhận gỡ cài đặt hợp pháp.",
            }

        if self._uninstall_verifier is None:
            return False, {
                "approved": False,
                "message_vi": "Chưa kết nối bộ xác thực mật khẩu phụ huynh từ máy chủ OGK.",
            }

        approved, msg = self._uninstall_verifier(parent_password)
        if approved:
            ts_iso = _utc_now_iso()
            child_id, policy_id = self._current_child_and_policy()
            self._emit_strict_event(
                EventRecord(
                    ts=ts_iso,
                    device_id=self._device_id,
                    child_id=child_id,
                    type=EventType.OVERRIDE_GRANTED.value,
                    subject="legitimate_uninstall",
                    duration_sec=0,
                    policy_id=policy_id,
                )
            )
            with self._lock:
                self._audit_records.insert(
                    0,
                    AuditRecordView(
                        ts=ts_iso,
                        actor="Phụ huynh",
                        action="Xác nhận gỡ cài đặt hợp pháp OGK-Agent",
                        old_value="Đang cài đặt",
                        new_value=reason or "Đã xác thực gỡ cài đặt",
                    ),
                )
        return approved, {"approved": approved, "message_vi": msg}

    # ------------------------------------------------------------------
    # Hàm trợ giúp nội bộ
    # ------------------------------------------------------------------

    def _current_child_and_policy(self) -> tuple[str, str]:
        if self._time_enforcer is not None:
            st = self._time_enforcer.get_status()
            return self._time_enforcer.child_id, st.policy_id
        return "child-local", "pol-local"

    def _emit_strict_event(self, event: EventRecord) -> None:
        event.validate_strict()
        if self._on_event is not None:
            self._on_event(event)

    @staticmethod
    def _build_sqlite_readonly_uri(db_path: Path | str) -> str:
        """Tạo URI SQLite chỉ đọc an toàn cho đường dẫn chứa `#`, dấu cách, `%` hoặc tiếng Việt."""
        return f"{Path(db_path).resolve().as_uri()}?mode=ro"

    def _query_today_activity_from_store(
        self,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
        """Đọc thống kê ngày trực tiếp từ `event_queue` trong `LocalStore` của TV1 (nếu có gắn)."""
        if self._local_store is None:
            return [], [], 0
        db_path = getattr(self._local_store, "db_path", None)
        if db_path is None or not Path(db_path).exists():
            return [], [], 0
        today_prefix = datetime.now(timezone.utc).date().isoformat()
        like_pat = f"{today_prefix}%"
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(
                self._build_sqlite_readonly_uri(db_path),
                uri=True,
                timeout=2.0,
            )
            conn.row_factory = sqlite3.Row
            app_rows = conn.execute(
                """
                SELECT subject, SUM(duration_sec) AS total_sec, COUNT(*) AS launches
                FROM event_queue
                WHERE ts LIKE ? AND type IN ('app_start', 'app_stop')
                GROUP BY subject
                ORDER BY total_sec DESC, launches DESC
                LIMIT 10
                """,
                (like_pat,),
            ).fetchall()
            domain_rows = conn.execute(
                """
                SELECT subject, COUNT(*) AS hits
                FROM event_queue
                WHERE ts LIKE ? AND type = 'domain_query'
                GROUP BY subject
                ORDER BY hits DESC
                LIMIT 10
                """,
                (like_pat,),
            ).fetchall()
            blk = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM event_queue
                WHERE ts LIKE ? AND type IN ('blocked_app', 'blocked_domain')
                """,
                (like_pat,),
            ).fetchone()
            top_apps = [
                {"subject": str(r["subject"]), "duration_sec": int(r["total_sec"] or 0), "launches": int(r["launches"])}
                for r in app_rows
            ]
            top_domains = [{"subject": str(r["subject"]), "hits": int(r["hits"])} for r in domain_rows]
            return top_apps, top_domains, int(blk["cnt"]) if blk else 0
        except sqlite3.Error:
            return [], [], 0
        finally:
            if conn is not None:
                conn.close()


class IpcBridgeClient:
    """Máy khách HTTP IPC chạy trong Tray UI (Session 1+) gửi yêu cầu tới Service qua `127.0.0.1`."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        timeout_sec: float = 3.0,
        token_path: Path | None = None,
    ) -> None:
        """Khởi tạo client IPC với Header xác thực `X-OGK-Local-Token`.

        Args:
            base_url: Địa chỉ gốc loopback của `IpcBridgeServer` (vd `"http://127.0.0.1:17890"`).
            token: Mã bí mật cục bộ đọc từ `ipc.token`.
            timeout_sec: Thời gian chờ mỗi yêu cầu cục bộ (mặc định `3.0` giây).
            token_path: Đường dẫn `ipc.token` để tự nạp lại nếu dịch vụ vừa khởi động lại.
        """
        parsed = urlparse(base_url)
        if not parsed.hostname:
            raise ValueError(f"base_url không hợp lệ: {base_url!r}")
        ip_obj = ipaddress.ip_address(parsed.hostname)
        if ip_obj.version != 4 or not ip_obj.is_loopback:
            raise ValueError("IpcBridgeClient chỉ kết nối tới địa chỉ IPv4 loopback 127.0.0.1.")

        self._token_path = token_path
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={IPC_TOKEN_HEADER: token.strip()},
            timeout=timeout_sec,
            trust_env=False,
        )

    @classmethod
    def from_config(cls, config: AgentConfig | None = None, *, token_path: Path | None = None) -> IpcBridgeClient:
        """Khởi tạo client tự động từ `AgentConfig.from_env()` và tệp `ipc.token`."""
        cfg = config or AgentConfig.from_env()
        tok_file = token_path or (cfg.data_dir / IPC_TOKEN_FILENAME)
        return cls(
            base_url=f"http://{cfg.ipc_host}:{cfg.ipc_port}",
            token=read_ipc_token(tok_file),
            token_path=tok_file,
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        resp = self._client.request(method, path, **kwargs)
        if resp.status_code == 401 and self._token_path is not None and self._token_path.is_file():
            try:
                fresh = read_ipc_token(self._token_path)
                if fresh and fresh != self._client.headers.get(IPC_TOKEN_HEADER):
                    self._client.headers[IPC_TOKEN_HEADER] = fresh
                    resp = self._client.request(method, path, **kwargs)
            except OSError:
                pass
        return resp

    def close(self) -> None:
        """Đóng kết nối HTTP nội bộ gọn gàng."""
        self._client.close()

    def __enter__(self) -> IpcBridgeClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def get_status(self) -> dict[str, Any]:
        resp = self._request("GET", "/ipc/status")
        resp.raise_for_status()
        return resp.json()

    def get_notices(self, *, after_seq: int = 0) -> dict[str, Any]:
        resp = self._request("GET", "/ipc/notices", params={"after_seq": after_seq})
        resp.raise_for_status()
        return resp.json()

    def get_transparency(self) -> dict[str, Any]:
        resp = self._request("GET", "/ipc/transparency")
        resp.raise_for_status()
        return resp.json()

    def send_tray_heartbeat(
        self,
        *,
        tray_visible: bool = True,
        pid: int = 0,
        session_id: int | None = None,
    ) -> dict[str, Any]:
        activity = WindowsActivityProbe().sample()
        resp = self._request(
            "POST",
            "/ipc/tray-heartbeat",
            json={"tray_visible": tray_visible, "pid": pid,
                  "session_id": session_id if session_id is not None else activity.session_id,
                  "session_locked": activity.session_locked, "idle_seconds": activity.idle_seconds},
        )
        resp.raise_for_status()
        return resp.json()

    def request_extra_time(self, *, minutes: int = 15, reason_code: str = "finish_homework", note: str = "") -> dict[str, Any]:
        resp = self._request(
            "POST",
            "/ipc/request-unlock",
            json={"minutes": minutes, "reason_code": reason_code, "note": note},
        )
        resp.raise_for_status()
        return resp.json()

    def report_false_positive(
        self,
        *,
        target_type: str,
        subject: str,
        reason_code: str = "school_reference",
        note: str = "",
    ) -> dict[str, Any]:
        resp = self._request(
            "POST",
            "/ipc/report-false-positive",
            json={"target_type": target_type, "subject": subject, "reason_code": reason_code, "note": note},
        )
        resp.raise_for_status()
        return resp.json()

    def request_uninstall(self, *, parent_password: str, reason: str = "") -> tuple[int, dict[str, Any]]:
        resp = self._request(
            "POST",
            "/ipc/uninstall",
            json={"parent_password": parent_password, "reason": reason},
        )
        return resp.status_code, resp.json()
