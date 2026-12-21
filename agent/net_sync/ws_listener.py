"""Kênh WebSocket TLS 1.2+ có ghim chứng chỉ SHA-256 nhận lệnh khẩn từ OGK-Server."""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import socket
import ssl
import threading
import time
from typing import Any
from urllib.parse import urlparse

from websockets.asyncio.client import (
    ClientConnection as AsyncClientConnection,
    connect as async_ws_connect,
)
from websockets.exceptions import ConnectionClosed, InvalidStatus, WebSocketException
from websockets.sync.client import connect as ws_connect

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.local_store import LocalStore, LocalStoreError
from agent.net_sync.sync_client import (
    CertificatePinningError,
    SyncAuthError,
    SyncClient,
    SyncClientConfig,
    SyncError,
    SyncNetworkError,
    SyncProtocolError,
    parse_cert_pins,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload, UrgentCommandType

logger = logging.getLogger(__name__)

_DEFAULT_MAX_SEEN_COMMANDS = 256
VALID_URGENT_COMMAND_TYPES: frozenset[str] = frozenset(item.value for item in UrgentCommandType)
_OS_EXECUTOR_COMMANDS: frozenset[str] = frozenset(
    {
        UrgentCommandType.LOCK_NOW.value,
        UrgentCommandType.UNLOCK.value,
        UrgentCommandType.ADD_TIME_15M.value,
        UrgentCommandType.PARENT_PAUSE_2H.value,
    }
)


def _utc_now_iso() -> str:
    """Trả về chuỗi thời điểm hiện tại theo chuẩn ISO-8601 UTC."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _verify_der_pin(der_cert: bytes | None, pinned_hashes: tuple[str, ...]) -> None:
    """Xác minh chứng chỉ DER khớp ít nhất một mã băm SHA-256 đã ghim.

    Args:
        der_cert: Byte chứng chỉ DER của máy chủ TLS.
        pinned_hashes: Bộ các mã băm SHA-256 hex 64 ký tự đã chuẩn hóa.

    Raises:
        CertificatePinningError: Nếu thiếu chứng chỉ hoặc không khớp mã ghim.
    """
    if not der_cert:
        raise CertificatePinningError(
            "Không nhận được chứng chỉ TLS từ máy chủ WebSocket để đối chiếu SHA-256."
        )
    actual_sha256 = hashlib.sha256(der_cert).hexdigest()
    if not any(hmac.compare_digest(actual_sha256, pin) for pin in pinned_hashes):
        raise CertificatePinningError(
            f"Server WebSocket certificate SHA-256 pin mismatch: got {actual_sha256}"
        )


def _build_raw_ssl_context(
    *,
    ca_cert_path: Path | None = None,
    verify_ca: bool = True,
) -> ssl.SSLContext:
    """Tạo `ssl.SSLContext` ép buộc TLS 1.2+ dùng chung cho cả đường async và sync.

    Args:
        ca_cert_path: Đường dẫn tệp CA PEM tùy chỉnh (tùy chọn).
        verify_ca: Xác thực chuỗi CA hệ thống khi `ca_cert_path` là `None`.

    Returns:
        Thực thể `ssl.SSLContext` đã cấu hình TLS tối thiểu 1.2.
    """
    if ca_cert_path is not None:
        ssl_context = ssl.create_default_context(cafile=str(ca_cert_path))
        ssl_context.check_hostname = True
        ssl_context.verify_mode = ssl.CERT_REQUIRED
    elif verify_ca:
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = True
        ssl_context.verify_mode = ssl.CERT_REQUIRED
    else:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    return ssl_context


def _build_pinned_ssl_context(
    pinned_cert_sha256: tuple[str, ...],
    *,
    ca_cert_path: Path | None = None,
    verify_ca: bool = True,
) -> _PinnedSSLContext:
    """Khởi tạo ngữ cảnh TLS 1.2+ bọc kiểm tra mã ghim chứng chỉ SHA-256 cho đường sync.

    Args:
        pinned_cert_sha256: Bộ mã băm SHA-256 hex 64 ký tự đã chuẩn hóa.
        ca_cert_path: Đường dẫn tệp CA PEM tùy chỉnh (tùy chọn).
        verify_ca: Xác thực chuỗi CA hệ thống khi `ca_cert_path` là `None`.

    Returns:
        Thực thể `_PinnedSSLContext` kiểm tra pin trước khi gửi HTTP Upgrade.
    """
    ssl_context = _build_raw_ssl_context(ca_cert_path=ca_cert_path, verify_ca=verify_ca)
    return _PinnedSSLContext(ssl_context, pinned_cert_sha256)


class _PinnedSSLContext:
    """Vỏ bọc `ssl.SSLContext` xác minh SHA-256 chứng chỉ ngay sau bắt tay TLS (sync)."""

    def __init__(self, inner: ssl.SSLContext, pinned_hashes: tuple[str, ...]) -> None:
        """Khởi tạo vỏ bọc TLS với danh sách mã băm chứng chỉ được phép.

        Args:
            inner: Thực thể `ssl.SSLContext` cấu hình TLS 1.2+.
            pinned_hashes: Bộ các chuỗi SHA-256 hex đã chuẩn hóa.
        """
        self._inner = inner
        self._pinned_hashes = pinned_hashes

    def wrap_socket(self, sock: socket.socket, *args: Any, **kwargs: Any) -> ssl.SSLSocket:
        """Bọc socket TCP bằng TLS và kiểm tra mã ghim trước khi trả về lớp WebSocket.

        Args:
            sock: Socket TCP đã kết nối.
            *args: Tham số vị trí chuyển tiếp tới `SSLContext.wrap_socket`.
            **kwargs: Tham số từ khóa chuyển tiếp tới `SSLContext.wrap_socket`.

        Returns:
            Socket `ssl.SSLSocket` đã vượt qua xác thực pin SHA-256.

        Raises:
            CertificatePinningError: Nếu không lấy được chứng chỉ DER hoặc SHA-256 không khớp.
        """
        tls_sock = self._inner.wrap_socket(sock, *args, **kwargs)
        try:
            der_cert = tls_sock.getpeercert(binary_form=True)
            _verify_der_pin(der_cert, self._pinned_hashes)
            return tls_sock
        except Exception:
            tls_sock.close()
            raise

    def __getattr__(self, name: str) -> Any:
        """Ủy quyền truy cập thuộc tính còn lại sang `ssl.SSLContext` bên trong."""
        return getattr(self._inner, name)


def _make_pinned_async_connection_cls(
    pinned_hashes: tuple[str, ...],
) -> type[AsyncClientConnection]:
    """Tạo lớp `ClientConnection` bất đồng bộ kiểm tra pin SHA-256 trước HTTP Upgrade.

    Args:
        pinned_hashes: Bộ mã băm SHA-256 hex 64 ký tự đã chuẩn hóa.

    Returns:
        Lớp con của `websockets.asyncio.client.ClientConnection` có ghim chứng chỉ.
    """

    class _PinnedAsyncClientConnection(AsyncClientConnection):
        """Kết nối WebSocket bất đồng bộ xác minh SHA-256 trước khi gửi header xác thực."""

        async def handshake(self, *args: Any, **kwargs: Any) -> None:
            ssl_obj = self.transport.get_extra_info("ssl_object")
            der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            _verify_der_pin(der_cert, pinned_hashes)
            await super().handshake(*args, **kwargs)

    return _PinnedAsyncClientConnection


def _callback_succeeded(result: Any) -> bool:
    """Xem callback thành công khi trả về bất kỳ giá trị nào khác `False` (kể cả `None`)."""
    return result is not False


def _close_code_of(exc: ConnectionClosed) -> int | None:
    """Lấy mã đóng WebSocket an toàn (không dùng thuộc tính `.code` đã deprecated)."""
    return exc.rcvd.code if exc.rcvd is not None else None


@dataclass(frozen=True)
class WsListenerConfig:
    """Cấu hình bất biến cho trình lắng nghe WebSocket lệnh khẩn của OGK-Agent.

    Attributes:
        base_url: Địa chỉ gốc `wss://` (chấp nhận truyền `https://` và tự chuyển sang `wss://`).
        pinned_cert_sha256: Bộ mã băm SHA-256 hex hợp lệ của chứng chỉ máy chủ.
        ca_cert_path: Đường dẫn tới tệp CA PEM tùy chỉnh (tùy chọn).
        verify_ca: Có xác thực CA hệ thống khi không truyền `ca_cert_path`.
        open_timeout_sec: Thời gian chờ bắt tay TCP/TLS/WebSocket tính bằng giây (`> 0`).
        recv_timeout_sec: Thời gian chờ mỗi lần gọi `recv()` để dừng luồng phản hồi nhanh (`> 0`).
        ping_interval_sec: Chu kỳ gửi khung JSON `{"type": "ping"}` tính bằng giây (`> 0`).
        reconnect_initial_sec: Thời gian chờ kết nối lại ban đầu tính bằng giây (`> 0`).
        reconnect_max_sec: Thời gian chờ kết nối lại tối đa tính bằng giây (`>= reconnect_initial_sec`).
        ws_path_template: Mẫu đường dẫn endpoint bắt đầu bằng `/` và chứa `{device_id}`.
    """

    base_url: str
    pinned_cert_sha256: tuple[str, ...]
    ca_cert_path: Path | None = None
    verify_ca: bool = True
    open_timeout_sec: float = 10.0
    recv_timeout_sec: float = 0.5
    ping_interval_sec: float = 20.0
    reconnect_initial_sec: float = 0.5
    reconnect_max_sec: float = 15.0
    ws_path_template: str = "/ws/devices/{device_id}"

    def __post_init__(self) -> None:
        """Chuẩn hóa và kiểm tra các ràng buộc an toàn cho cấu hình WebSocket.

        Raises:
            ValueError: Nếu URL không dùng `https://`/`wss://`, thiếu pin hoặc tham số không hợp lệ.
        """
        if not isinstance(self.base_url, str):
            raise ValueError("base_url phải là chuỗi ký tự.")
        cleaned_url = self.base_url.strip().rstrip("/")
        parsed = urlparse(cleaned_url)
        scheme = parsed.scheme.lower()
        if scheme not in {"https", "wss"} or not parsed.netloc:
            raise ValueError(
                f"base_url WebSocket bắt buộc dùng wss:// hoặc https:// và có host hợp lệ: {self.base_url!r}"
            )
        normalized_url = f"wss://{parsed.netloc}{parsed.path}".rstrip("/")
        object.__setattr__(self, "base_url", normalized_url)

        normalized_pins = parse_cert_pins(self.pinned_cert_sha256)
        object.__setattr__(self, "pinned_cert_sha256", normalized_pins)

        if self.ca_cert_path is not None and not isinstance(self.ca_cert_path, Path):
            object.__setattr__(self, "ca_cert_path", Path(self.ca_cert_path))

        if self.open_timeout_sec <= 0:
            raise ValueError("open_timeout_sec phải > 0.")
        if self.recv_timeout_sec <= 0:
            raise ValueError("recv_timeout_sec phải > 0.")
        if self.ping_interval_sec <= 0:
            raise ValueError("ping_interval_sec phải > 0.")
        if self.reconnect_initial_sec <= 0:
            raise ValueError("reconnect_initial_sec phải > 0.")
        if self.reconnect_max_sec < self.reconnect_initial_sec:
            raise ValueError("reconnect_max_sec phải >= reconnect_initial_sec.")
        if (
            not isinstance(self.ws_path_template, str)
            or not self.ws_path_template.startswith("/")
            or "{device_id}" not in self.ws_path_template
        ):
            raise ValueError("ws_path_template phải bắt đầu bằng '/' và chứa '{device_id}'.")

    @classmethod
    def from_sync_config(cls, sync_config: SyncClientConfig, **overrides: Any) -> WsListenerConfig:
        """Tạo cấu hình WebSocket kế thừa địa chỉ, pin SHA-256 và CA từ `SyncClientConfig`.

        Args:
            sync_config: Cấu hình đồng bộ HTTPS hiện hành của Agent.
            **overrides: Các trường tùy chọn muốn ghi đè (ví dụ `ping_interval_sec`).

        Returns:
            Thực thể `WsListenerConfig` đã xác thực.
        """
        params: dict[str, Any] = {
            "base_url": sync_config.base_url,
            "pinned_cert_sha256": sync_config.pinned_cert_sha256,
            "ca_cert_path": sync_config.ca_cert_path,
            "verify_ca": sync_config.verify_ca,
            "open_timeout_sec": sync_config.timeout_sec,
        }
        params.update(overrides)
        return cls(**params)

    @classmethod
    def from_env(cls) -> WsListenerConfig:
        """Nạp `WsListenerConfig` từ biến môi trường và `AgentConfig.from_env()`.

        Returns:
            Thực thể `WsListenerConfig` đã xác thực.

        Raises:
            ValueError: Nếu thiếu `OGK_PINNED_CERT_SHA256` hoặc biến môi trường sai định dạng.
        """
        base_url = AgentConfig.from_env().server_base_url
        raw_pins = os.getenv("OGK_PINNED_CERT_SHA256", "").strip()
        if not raw_pins:
            raise ValueError("Thiếu biến môi trường bắt buộc OGK_PINNED_CERT_SHA256.")

        raw_ca_path = os.getenv("OGK_CA_CERT_PATH", "").strip()
        ca_cert_path = Path(raw_ca_path) if raw_ca_path else None

        raw_verify = os.getenv("OGK_VERIFY_CA", "true").strip().lower()
        if raw_verify in {"0", "false", "no", "off"}:
            verify_ca = False
        elif raw_verify in {"1", "true", "yes", "on", ""}:
            verify_ca = True
        else:
            raise ValueError(f"Giá trị OGK_VERIFY_CA không hợp lệ: {raw_verify!r}")

        raw_ping = os.getenv("OGK_WS_PING_INTERVAL_SEC", "").strip()
        ping_interval_sec = float(raw_ping) if raw_ping else 20.0

        raw_timeout = os.getenv("OGK_SYNC_TIMEOUT_SEC", "").strip()
        open_timeout_sec = float(raw_timeout) if raw_timeout else 10.0

        return cls(
            base_url=base_url,
            pinned_cert_sha256=parse_cert_pins(raw_pins),
            ca_cert_path=ca_cert_path,
            verify_ca=verify_ca,
            open_timeout_sec=open_timeout_sec,
            ping_interval_sec=ping_interval_sec,
        )


@dataclass(frozen=True)
class WsCommandEvent:
    """Thông điệp lệnh khẩn nhận được từ kênh `WSS /ws/devices/{device_id}`.

    Attributes:
        cmd_id: Định danh duy nhất của lệnh do OGK-Server cấp.
        cmd_type: Loại lệnh (ví dụ `lock_now`, `unlock`, `add_time_15m`, `parent_pause_2h`).
        params: Từ điển tham số đi kèm lệnh.
        issued_by: Tên hoặc định danh phụ huynh phát lệnh.
        issued_at_iso: Thời điểm máy chủ tạo lệnh theo chuẩn ISO-8601 UTC.
        received_at_iso: Thời điểm Agent nhận lệnh theo chuẩn ISO-8601 UTC.
    """

    cmd_id: str
    cmd_type: str
    params: dict[str, Any]
    issued_by: str
    issued_at_iso: str
    received_at_iso: str

    def to_dict(self) -> dict[str, Any]:
        """Chuyển lệnh về dạng từ điển tương thích với callback `on_command` của `SyncClient`.

        Returns:
            Từ điển chứa đủ các trường lệnh khẩn và mốc thời gian.
        """
        return {
            "cmd_id": self.cmd_id,
            "cmd_type": self.cmd_type,
            "params": dict(self.params),
            "issued_by": self.issued_by,
            "issued_at_iso": self.issued_at_iso,
            "received_at_iso": self.received_at_iso,
        }


@dataclass(frozen=True)
class WsListenerState:
    """Ảnh chụp trạng thái hoạt động hiện tại của `WsListener`.

    Attributes:
        running: `True` khi luồng lắng nghe nền đang hoạt động.
        connected: `True` khi phiên WebSocket hiện đang kết nối và đã xác minh phiên hợp lệ.
        reconnect_attempts: Số lần thử kết nối lại do đứt mạng hoặc lỗi tạm thời.
        commands_received: Tổng số lệnh duy nhất (đã khử trùng) đã thực thi thành công.
        last_pong_utc: Mốc UTC gần nhất nhận được từ khung `pong` của máy chủ.
        last_error: Chuỗi mô tả lỗi gần nhất nếu có.
        stopped_reason: Lý do dừng luồng nền (`None`, `"stopped"`, `"auth_revoked"`, `"auth_rejected"`, `"no_credentials"`).
        last_command_error: Chuỗi mô tả lỗi thực thi lệnh khẩn gần nhất nếu có.
    """

    running: bool
    connected: bool
    reconnect_attempts: int
    commands_received: int
    last_pong_utc: str | None
    last_error: str | None
    stopped_reason: str | None
    last_command_error: str | None = None


class WsListener:
    """Trình lắng nghe lệnh khẩn qua WSS TLS 1.2+ có ghim chứng chỉ SHA-256."""

    def __init__(
        self,
        config: WsListenerConfig,
        store: LocalStore,
        *,
        sync_client: SyncClient | None = None,
        on_command: Callable[[dict[str, Any]], Any] | None = None,
        on_command_observed: Callable[[dict[str, Any]], None] | None = None,
        on_policy_updated: Callable[[PolicyPayload], Any] | None = None,
        on_state_change: Callable[[WsListenerState], None] | None = None,
        connect_fn: Callable[..., Any] | None = None,
    ) -> None:
        """Khởi tạo `WsListener` gắn với `LocalStore` và tùy chọn `SyncClient`.

        Args:
            config: Cấu hình kết nối WebSocket đã xác thực.
            store: Kho SQLite cục bộ dùng đọc token thiết bị và thực thi `wipe_child_data`.
            sync_client: Thực thể `SyncClient` dùng xoay token khi bị từ chối xác thực và kéo
                `/policy` khi nhận `sync_policy_now` (tùy chọn).
            on_command: Callback thực thi lệnh khẩn phía hệ điều hành (TV2). Trả về `False`
                hoặc ném ngoại lệ sẽ được coi là thực thi thất bại và không gửi `ack`.
            on_command_observed: Callback chỉ quan sát/ghi log sau khi lệnh đã thực thi thành
                công (tùy chọn). Không được tính là handler thực thi bắt buộc.
            on_policy_updated: Callback nạp nóng chính sách khi xử lý `wipe_child_data` hoặc
                `sync_policy_now` (tùy chọn).
            on_state_change: Callback nhận thông báo mỗi khi trạng thái kết nối thay đổi.
            connect_fn: Hàm mở kết nối WebSocket đồng bộ thay thế dùng trong kiểm thử (tùy chọn).
                Khi để `None`, listener dùng `websockets.asyncio.client.connect` trên một event
                loop đơn luồng để tránh tranh chấp `ssl.SSLSocket` trên Windows.
        """
        self._config = config
        self._store = store
        self._sync_client = sync_client
        self._on_command = on_command
        self._on_command_observed = on_command_observed
        self._on_policy_updated = on_policy_updated
        self._on_state_change = on_state_change
        self._connect_fn = connect_fn

        self._lock = threading.RLock()
        self._stop_event: threading.Event | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._async_stop_event: asyncio.Event | None = None
        self._connected_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._active_ws: Any = None
        self._closed = False

        self._running = False
        self._connected = False
        self._reconnect_attempts = 0
        self._commands_received = 0
        self._last_pong_utc: str | None = None
        self._last_error: str | None = None
        self._last_command_error: str | None = None
        self._stopped_reason: str | None = None
        self._seen_cmd_ids: OrderedDict[str, None] = OrderedDict()
        self._command_errors: OrderedDict[str, str] = OrderedDict()

    @property
    def config(self) -> WsListenerConfig:
        """Cấu hình hiện tại của `WsListener`."""
        return self._config

    @property
    def is_connected(self) -> bool:
        """Trả về `True` nếu phiên WebSocket hiện đang kết nối và đã được xác minh."""
        with self._lock:
            return self._connected

    def set_command_callback(self, callback: Callable[[dict[str, Any]], Any] | None) -> None:
        """Đăng ký hoặc thay đổi callback thực thi lệnh khẩn.

        Args:
            callback: Hàm thực thi nhận từ điển lệnh khẩn, hoặc `None` để gỡ bỏ.
        """
        with self._lock:
            self._on_command = callback

    def set_command_observer_callback(
        self,
        callback: Callable[[dict[str, Any]], None] | None,
    ) -> None:
        """Đăng ký hoặc thay đổi callback chỉ quan sát sau khi lệnh thực thi thành công.

        Args:
            callback: Hàm quan sát nhận từ điển lệnh khẩn, hoặc `None` để gỡ bỏ.
        """
        with self._lock:
            self._on_command_observed = callback

    def set_policy_callback(self, callback: Callable[[PolicyPayload], Any] | None) -> None:
        """Đăng ký hoặc thay đổi callback cập nhật chính sách cho `DnsProxy`.

        Args:
            callback: Hàm nhận `PolicyPayload`, hoặc `None` để gỡ bỏ.
        """
        with self._lock:
            self._on_policy_updated = callback

    def set_state_callback(self, callback: Callable[[WsListenerState], None] | None) -> None:
        """Đăng ký hoặc thay đổi callback theo dõi trạng thái kết nối WebSocket.

        Args:
            callback: Hàm nhận `WsListenerState`, hoặc `None` để gỡ bỏ.
        """
        with self._lock:
            self._on_state_change = callback

    def get_command_error(self, cmd_id: str) -> str | None:
        """Lấy lỗi thực thi gần nhất ghi nhận cho một `cmd_id` cụ thể nếu có.

        Args:
            cmd_id: Định danh lệnh khẩn cần tra cứu.

        Returns:
            Chuỗi lỗi đã lọc thông tin nhạy cảm, hoặc `None` nếu chưa ghi nhận lỗi.
        """
        with self._lock:
            return self._command_errors.get(cmd_id)

    def build_ws_url(self, device_id: str) -> str:
        """Dựng địa chỉ `wss://` đầy đủ cho một thiết bị.

        Args:
            device_id: Định danh thiết bị đã ghép đôi.

        Returns:
            Chuỗi URL WebSocket đầy đủ.

        Raises:
            ValueError: Nếu `device_id` rỗng.
        """
        cleaned = device_id.strip() if isinstance(device_id, str) else ""
        if not cleaned:
            raise ValueError("device_id không được rỗng.")
        path = self._config.ws_path_template.format(device_id=cleaned)
        return f"{self._config.base_url}{path}"

    def get_state(self) -> WsListenerState:
        """Lấy ảnh chụp trạng thái hoạt động hiện tại của listener.

        Returns:
            Thực thể `WsListenerState` bất biến.
        """
        with self._lock:
            return WsListenerState(
                running=self._running,
                connected=self._connected,
                reconnect_attempts=self._reconnect_attempts,
                commands_received=self._commands_received,
                last_pong_utc=self._last_pong_utc,
                last_error=self._last_error,
                stopped_reason=self._stopped_reason,
                last_command_error=self._last_command_error,
            )

    def wait_connected(self, timeout: float = 5.0) -> bool:
        """Chờ tới khi kênh WebSocket thiết lập kết nối và xác minh phiên hợp lệ.

        Args:
            timeout: Thời gian chờ tối đa tính bằng giây (`>= 0`).

        Returns:
            `True` nếu đã kết nối và xác minh trong thời gian chờ, ngược lại `False`.

        Raises:
            ValueError: Nếu `timeout < 0`.
        """
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout < 0:
            raise ValueError("timeout phải là số thực >= 0.")
        return self._connected_event.wait(timeout=float(timeout))

    def _emit_state(self) -> None:
        """Gửi bản chụp trạng thái mới nhất tới callback `on_state_change` nếu có."""
        with self._lock:
            callback = self._on_state_change
            state = self.get_state()
        if callback is not None:
            try:
                callback(state)
            except Exception:
                logger.exception("Lỗi khi gọi callback on_state_change của WsListener.")

    def _update_state(
        self,
        *,
        running: bool | None = None,
        connected: bool | None = None,
        reconnect_attempts: int | None = None,
        last_pong_utc: str | None = None,
        last_error: str | None = None,
        clear_error: bool = False,
        last_command_error: str | None = None,
        clear_command_error: bool = False,
        stopped_reason: str | None = None,
        clear_stopped_reason: bool = False,
    ) -> None:
        """Cập nhật trạng thái nội bộ an toàn đa luồng và phát sự kiện thay đổi."""
        with self._lock:
            if running is not None:
                self._running = running
            if connected is not None:
                self._connected = connected
                if connected:
                    self._connected_event.set()
                else:
                    self._connected_event.clear()
            if reconnect_attempts is not None:
                self._reconnect_attempts = reconnect_attempts
            if last_pong_utc is not None:
                self._last_pong_utc = last_pong_utc
            if clear_error:
                self._last_error = None
            elif last_error is not None:
                self._last_error = last_error
            if clear_command_error:
                self._last_command_error = None
            elif last_command_error is not None:
                self._last_command_error = last_command_error
            if clear_stopped_reason:
                self._stopped_reason = None
            elif stopped_reason is not None:
                self._stopped_reason = stopped_reason
        self._emit_state()

    def _create_ssl_context(self) -> _PinnedSSLContext:
        """Tạo ngữ cảnh TLS 1.2+ kèm ghim chứng chỉ SHA-256 cho đường kết nối sync."""
        return _build_pinned_ssl_context(
            self._config.pinned_cert_sha256,
            ca_cert_path=self._config.ca_cert_path,
            verify_ca=self._config.verify_ca,
        )

    def _open_connection_sync(self, device_id: str, access_token: str) -> Any:
        """Mở kết nối WSS qua hàm `connect_fn` đồng bộ (hoặc `websockets.sync.client`)."""
        ws_url = self.build_ws_url(device_id)
        ssl_context = self._create_ssl_context()
        connector = ws_connect if self._connect_fn is None else self._connect_fn
        return connector(
            ws_url,
            ssl=ssl_context,
            additional_headers={"Authorization": f"Bearer {access_token}"},
            proxy=None,
            open_timeout=self._config.open_timeout_sec,
            ping_interval=20.0,
            ping_timeout=20.0,
            close_timeout=2.0,
        )

    def _open_connection_async(self, device_id: str, access_token: str) -> Any:
        """Tạo context manager kết nối WSS bất đồng bộ có ghim chứng chỉ SHA-256."""
        ws_url = self.build_ws_url(device_id)
        ssl_context = _build_raw_ssl_context(
            ca_cert_path=self._config.ca_cert_path,
            verify_ca=self._config.verify_ca,
        )
        pinned_cls = _make_pinned_async_connection_cls(self._config.pinned_cert_sha256)
        return async_ws_connect(
            ws_url,
            ssl=ssl_context,
            create_connection=pinned_cls,
            additional_headers={"Authorization": f"Bearer {access_token}"},
            proxy=None,
            open_timeout=self._config.open_timeout_sec,
            ping_interval=20.0,
            ping_timeout=20.0,
            close_timeout=2.0,
        )

    async def _verify_connection_once_async(self, device_id: str, access_token: str) -> str:
        """Thực thi kiểm tra kết nối WSS một lần trên event loop bất đồng bộ."""
        async with self._open_connection_async(device_id, access_token) as ws:
            await ws.send(json.dumps({"type": "ping"}))
            deadline = time.monotonic() + self._config.open_timeout_sec
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SyncProtocolError("Quá thời gian chờ khung 'pong' từ OGK-Server.")
                try:
                    raw_msg = await asyncio.wait_for(ws.recv(), timeout=remaining)
                except TimeoutError as exc:
                    raise SyncProtocolError("Quá thời gian chờ khung 'pong' từ OGK-Server.") from exc
                if not isinstance(raw_msg, str):
                    continue
                try:
                    data = json.loads(raw_msg)
                except json.JSONDecodeError as exc:
                    raise SyncProtocolError(f"Khung JSON WebSocket không hợp lệ: {exc}") from exc
                if isinstance(data, dict) and data.get("type") == "pong":
                    server_utc = str(data.get("server_utc_iso") or _utc_now_iso())
                    self._store.set_sync_state("last_ws_pong_utc", server_utc)
                    self._update_state(last_pong_utc=server_utc, clear_error=True)
                    return server_utc

    def verify_connection_once(self) -> str:
        """Kiểm tra nhanh kết nối WSS (TLS pinning, xác thực Bearer và `ping`/`pong`).

        Returns:
            Mốc thời gian `server_utc_iso` nhận được từ khung `pong` của máy chủ.

        Raises:
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim SHA-256.
            SyncAuthError: Nếu chưa ghép đôi hoặc máy chủ từ chối token (401/403/4401).
            SyncNetworkError: Nếu gặp lỗi kết nối mạng hoặc WebSocket.
            SyncProtocolError: Nếu máy chủ không trả khung `pong` hợp lệ đúng hạn.
        """
        creds = self._store.load_credentials()
        if creds is None:
            raise SyncAuthError("Thiết bị chưa được ghép đôi với OGK-Server.")

        try:
            if self._connect_fn is None:
                return asyncio.run(
                    self._verify_connection_once_async(creds.device_id, creds.access_token)
                )
            with self._open_connection_sync(creds.device_id, creds.access_token) as ws:
                ws.send(json.dumps({"type": "ping"}))
                deadline = time.monotonic() + self._config.open_timeout_sec
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise SyncProtocolError("Quá thời gian chờ khung 'pong' từ OGK-Server.")
                    raw_msg = ws.recv(timeout=remaining)
                    if not isinstance(raw_msg, str):
                        continue
                    try:
                        data = json.loads(raw_msg)
                    except json.JSONDecodeError as exc:
                        raise SyncProtocolError(
                            f"Khung JSON WebSocket không hợp lệ: {exc}"
                        ) from exc
                    if isinstance(data, dict) and data.get("type") == "pong":
                        server_utc = str(data.get("server_utc_iso") or _utc_now_iso())
                        self._store.set_sync_state("last_ws_pong_utc", server_utc)
                        self._update_state(last_pong_utc=server_utc, clear_error=True)
                        return server_utc
        except CertificatePinningError:
            raise
        except SyncError:
            raise
        except InvalidStatus as exc:
            status_code = exc.response.status_code
            if status_code in {401, 403}:
                raise SyncAuthError(
                    f"Kết nối WebSocket bị từ chối xác thực (HTTP {status_code})."
                ) from exc
            raise SyncNetworkError(
                f"Máy chủ từ chối nâng cấp WebSocket (HTTP {status_code})."
            ) from exc
        except ConnectionClosed as exc:
            close_code = _close_code_of(exc)
            if close_code == 4401:
                raise SyncAuthError(
                    "Kết nối WebSocket bị đóng do token hết hạn hoặc bị thu hồi (4401)."
                ) from exc
            raise SyncNetworkError(f"Kết nối WebSocket bị đóng bất ngờ (code={close_code}).") from exc
        except (WebSocketException, OSError, TimeoutError) as exc:
            raise SyncNetworkError(f"Lỗi kết nối WebSocket tới OGK-Server: {exc}") from exc

    def _record_command_error(self, cmd_id: str | None, message: str) -> None:
        """Ghi nhận lỗi thực thi lệnh an toàn (không chứa token hoặc payload nhạy cảm)."""
        with self._lock:
            if cmd_id:
                self._command_errors[cmd_id] = message
                self._command_errors.move_to_end(cmd_id)
                if len(self._command_errors) > _DEFAULT_MAX_SEEN_COMMANDS:
                    self._command_errors.popitem(last=False)
        self._update_state(last_error=message, last_command_error=message)

    def _clear_command_error(self, cmd_id: str) -> None:
        """Xóa bản ghi lỗi cũ của `cmd_id` sau khi thực thi thành công."""
        with self._lock:
            self._command_errors.pop(cmd_id, None)

    def _record_seen_command(self, cmd_id: str) -> bool:
        """Ghi nhận `cmd_id` đã thực thi thành công và trả về `True` nếu đã tồn tại trước đó."""
        with self._lock:
            if cmd_id in self._seen_cmd_ids:
                self._seen_cmd_ids.move_to_end(cmd_id)
                return True
            self._seen_cmd_ids[cmd_id] = None
            if len(self._seen_cmd_ids) > _DEFAULT_MAX_SEEN_COMMANDS:
                self._seen_cmd_ids.popitem(last=False)
            self._commands_received += 1
            return False

    def _notify_observer(self, event_dict: dict[str, Any], cmd_id: str, cmd_type: str) -> None:
        """Gọi callback quan sát sau khi lệnh thực thi thành công (không làm fail lệnh)."""
        with self._lock:
            observer_cb = self._on_command_observed
        if observer_cb is None:
            return
        try:
            observer_cb(dict(event_dict))
        except Exception as exc:
            logger.error(
                "Lỗi trong callback quan sát lệnh cmd_id=%s cmd_type=%s (%s).",
                cmd_id,
                cmd_type,
                type(exc).__name__,
            )

    def _send_ack(self, ws: Any, cmd_id: str) -> None:
        """Gửi khung xác nhận `ack` về OGK-Server (đường đồng bộ)."""
        ws.send(json.dumps({"type": "ack", "cmd_id": cmd_id}))

    async def _send_ack_async(self, ws: Any, cmd_id: str) -> None:
        """Gửi khung xác nhận `ack` về OGK-Server (đường bất đồng bộ)."""
        await ws.send(json.dumps({"type": "ack", "cmd_id": cmd_id}))

    def _execute_command_message(
        self,
        payload: dict[str, Any],
        default_child_id: str,
    ) -> tuple[bool, str | None, bool]:
        """Kiểm tra, khử trùng và thực thi một khung lệnh khẩn trước khi gửi `ack`.

        Args:
            payload: Thông điệp JSON đã parse có `type == "command"`.
            default_child_id: Định danh trẻ mặc định lấy từ chứng chỉ thiết bị.

        Returns:
            Bộ ba `(valid_session_evidence, ack_cmd_id, notify_observer)` trong đó:
            - `valid_session_evidence`: `True` nếu khung lệnh hợp lệ về cấu trúc và loại lệnh.
            - `ack_cmd_id`: `cmd_id` cần gửi `ack` (chỉ khác `None` khi trùng ID đã thành công
              hoặc vừa thực thi thành công), hoặc `None` nếu lỗi / không hợp lệ.
            - `notify_observer`: `True` nếu vừa thực thi thành công mới (không phải replay trùng).
        """
        raw_cmd_id = payload.get("cmd_id")
        raw_cmd_type = payload.get("cmd_type")
        if not isinstance(raw_cmd_id, str) or not raw_cmd_id.strip():
            err_msg = "Bỏ qua thông điệp lệnh thiếu hoặc sai cmd_id."
            logger.warning("%s keys=%s", err_msg, sorted(str(k) for k in payload.keys()))
            self._record_command_error(None, err_msg)
            return False, None, False
        if not isinstance(raw_cmd_type, str) or not raw_cmd_type.strip():
            cmd_id_only = raw_cmd_id.strip()
            err_msg = f"Lệnh cmd_id={cmd_id_only} thiếu hoặc sai cmd_type."
            logger.warning("%s", err_msg)
            self._record_command_error(cmd_id_only, err_msg)
            return False, None, False

        cmd_id = raw_cmd_id.strip()
        cmd_type = raw_cmd_type.strip()
        if cmd_type not in VALID_URGENT_COMMAND_TYPES:
            err_msg = f"Loại lệnh không hợp lệ cho cmd_id={cmd_id}: {cmd_type}"
            logger.warning("%s", err_msg)
            self._record_command_error(cmd_id, err_msg)
            return False, None, False

        with self._lock:
            is_duplicate = cmd_id in self._seen_cmd_ids
            if is_duplicate:
                self._seen_cmd_ids.move_to_end(cmd_id)
        if is_duplicate:
            return True, cmd_id, False

        raw_params = payload.get("params")
        params = dict(raw_params) if isinstance(raw_params, dict) else {}
        issued_by = str(payload.get("issued_by") or "")
        issued_at_iso = str(payload.get("issued_at_iso") or "")
        event = WsCommandEvent(
            cmd_id=cmd_id,
            cmd_type=cmd_type,
            params=params,
            issued_by=issued_by,
            issued_at_iso=issued_at_iso,
            received_at_iso=_utc_now_iso(),
        )
        event_dict = event.to_dict()

        with self._lock:
            cmd_cb = self._on_command
            policy_cb = self._on_policy_updated

        try:
            if cmd_type in _OS_EXECUTOR_COMMANDS:
                if cmd_cb is None:
                    raise RuntimeError(f"Không có handler thực thi cho lệnh {cmd_type}.")
                if not _callback_succeeded(cmd_cb(event_dict)):
                    raise RuntimeError(f"Handler thực thi trả về False cho lệnh {cmd_type}.")
            elif cmd_type == UrgentCommandType.SYNC_POLICY_NOW.value:
                if self._sync_client is not None:
                    sync_res = self._sync_client.fetch_and_apply_policy()
                    if policy_cb is not None and not _callback_succeeded(policy_cb(sync_res.policy)):
                        raise RuntimeError("Callback on_policy_updated trả về False sau sync_policy_now.")
                    if cmd_cb is not None and not _callback_succeeded(cmd_cb(event_dict)):
                        raise RuntimeError("Callback on_command trả về False sau sync_policy_now.")
                else:
                    if cmd_cb is None:
                        raise RuntimeError("Không có SyncClient hoặc handler thực thi cho lệnh sync_policy_now.")
                    if not _callback_succeeded(cmd_cb(event_dict)):
                        raise RuntimeError("Handler ngoài trả về False cho lệnh sync_policy_now.")
            elif cmd_type == UrgentCommandType.WIPE_CHILD_DATA.value:
                raw_child = params.get("child_id")
                target_child_id = (
                    raw_child.strip()
                    if isinstance(raw_child, str) and raw_child.strip()
                    else default_child_id
                )
                self._store.wipe_child_data(
                    child_id=target_child_id,
                    wipe_policy=True,
                    wipe_credentials=False,
                )
                if policy_cb is not None and not _callback_succeeded(policy_cb(load_default_policy_6_11())):
                    raise RuntimeError("Callback on_policy_updated trả về False sau wipe_child_data.")
                if cmd_cb is not None and not _callback_succeeded(cmd_cb(event_dict)):
                    raise RuntimeError("Callback on_command trả về False sau wipe_child_data.")
        except Exception as exc:
            err_msg = f"Thực thi lệnh thất bại (cmd_id={cmd_id}, cmd_type={cmd_type}, error={type(exc).__name__})"
            logger.error("%s", err_msg)
            self._record_command_error(cmd_id, err_msg)
            return True, None, False

        self._clear_command_error(cmd_id)
        # Lưu ID đã hoàn tất TRƯỚC khi gửi ACK để tránh chạy lại tác vụ cộng dồn nếu mất mạng lúc gửi ACK.
        self._record_seen_command(cmd_id)
        self._notify_observer(event_dict, cmd_id, cmd_type)
        return True, cmd_id, True

    def _handle_command_message(self, ws: Any, payload: dict[str, Any], default_child_id: str) -> bool:
        """Xử lý khung lệnh khẩn đồng bộ và chỉ gửi `ack` khi lệnh đã hoàn tất thành công."""
        valid_evidence, ack_cmd_id, _ = self._execute_command_message(payload, default_child_id)
        if ack_cmd_id is not None:
            self._send_ack(ws, ack_cmd_id)
        return valid_evidence

    def _parse_incoming_json(self, raw_msg: Any) -> dict[str, Any] | None:
        """Parse thông điệp JSON dạng văn bản từ máy chủ."""
        if not isinstance(raw_msg, str):
            return None
        try:
            data = json.loads(raw_msg)
        except json.JSONDecodeError:
            logger.warning("Nhận thông điệp WebSocket không phải JSON hợp lệ.")
            return None
        if not isinstance(data, dict):
            return None
        return data

    def _handle_pong_payload(self, data: dict[str, Any]) -> bool:
        """Ghi nhận khung `pong` ứng dụng từ máy chủ làm bằng chứng phiên hợp lệ."""
        server_utc = str(data.get("server_utc_iso") or _utc_now_iso())
        try:
            self._store.set_sync_state("last_ws_pong_utc", server_utc)
        except LocalStoreError as exc:
            logger.error("Không thể lưu last_ws_pong_utc vào LocalStore (%s).", type(exc).__name__)
        self._update_state(last_pong_utc=server_utc)
        return True

    def _handle_message(self, ws: Any, raw_msg: Any, default_child_id: str) -> bool:
        """Phân loại thông điệp JSON (sync) và trả về `True` nếu là bằng chứng phiên hợp lệ."""
        data = self._parse_incoming_json(raw_msg)
        if data is None:
            return False
        msg_type = data.get("type")
        if msg_type == "pong":
            return self._handle_pong_payload(data)
        if msg_type == "command":
            return self._handle_command_message(ws, data, default_child_id)
        return False

    async def _handle_message_async(self, ws: Any, raw_msg: Any, default_child_id: str) -> bool:
        """Phân loại thông điệp JSON (async) và chạy thao tác đồng bộ trong thread pool."""
        data = self._parse_incoming_json(raw_msg)
        if data is None:
            return False
        msg_type = data.get("type")
        if msg_type == "pong":
            return await asyncio.to_thread(self._handle_pong_payload, data)
        if msg_type == "command":
            valid_evidence, ack_cmd_id, _ = await asyncio.to_thread(
                self._execute_command_message,
                data,
                default_child_id,
            )
            if ack_cmd_id is not None:
                await self._send_ack_async(ws, ack_cmd_id)
            return valid_evidence
        return False

    def _handle_auth_rejection(self, already_refreshed: bool) -> tuple[bool, bool, str | None]:
        """Xử lý mã đóng `4401` hoặc HTTP `401`/`403` bằng cách thử xoay token tối đa một lần.

        Args:
            already_refreshed: `True` nếu đợt từ chối xác thực hiện tại đã refresh thành công
                nhưng vẫn chưa có bằng chứng phiên hợp lệ từ máy chủ.

        Returns:
            Bộ ba `(should_continue, refreshed_now, stop_reason)`.
        """
        if self._sync_client is None:
            return False, False, "auth_rejected"
        if already_refreshed:
            return False, False, "auth_revoked"
        try:
            self._sync_client.refresh_tokens()
            logger.info("Đã làm mới token thiết bị thành công sau mã từ chối WebSocket.")
            return True, True, None
        except SyncAuthError as exc:
            logger.warning("Không thể làm mới token thiết bị (có thể đã bị thu hồi): %s", exc)
            return False, False, "auth_revoked"
        except (SyncError, LocalStoreError) as exc:
            logger.warning("Lỗi tạm thời khi làm mới token cho WebSocket: %s", exc)
            return True, False, None

    def _mark_session_verified(self) -> None:
        """Đánh dấu phiên WebSocket hiện tại đã được xác minh hợp lệ."""
        self._update_state(connected=True, clear_error=True)

    async def _sleep_interruptible_async(
        self,
        async_stop_event: asyncio.Event,
        delay_sec: float,
    ) -> bool:
        """Ngủ theo `delay_sec` nhưng thoát ngay nếu `async_stop_event` được bật.

        Returns:
            `True` nếu đã nhận tín hiệu dừng, ngược lại `False` khi hết thời gian chờ.
        """
        try:
            await asyncio.wait_for(async_stop_event.wait(), timeout=delay_sec)
            return True
        except TimeoutError:
            return False

    async def _run_async_loop(
        self,
        stop_event: threading.Event,
        async_stop_event: asyncio.Event,
    ) -> None:
        """Vòng lặp `asyncio` đơn luồng duy trì WSS, ping định kỳ và tự động kết nối lại."""
        backoff = self._config.reconnect_initial_sec
        refreshed_for_auth_episode = False
        stopped_reason = "stopped"

        try:
            while not stop_event.is_set() and not async_stop_event.is_set():
                creds = await asyncio.to_thread(self._store.load_credentials)
                if creds is None:
                    stopped_reason = "no_credentials"
                    self._update_state(
                        connected=False,
                        last_error="Thiết bị chưa được ghép đôi với OGK-Server.",
                    )
                    break

                session_verified = False
                stop_task = asyncio.create_task(async_stop_event.wait())
                try:
                    open_cm = self._open_connection_async(creds.device_id, creds.access_token)
                    connect_task = asyncio.create_task(open_cm.__aenter__())
                    done, _ = await asyncio.wait(
                        {connect_task, stop_task},
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if stop_task in done:
                        connect_task.cancel()
                        try:
                            ws_late = await connect_task
                        except (asyncio.CancelledError, BaseException):
                            pass
                        else:
                            await open_cm.__aexit__(None, None, None)
                        break

                    ws = connect_task.result()
                    try:
                        await ws.send(json.dumps({"type": "ping"}))
                        last_ping = time.monotonic()

                        while not stop_event.is_set() and not async_stop_event.is_set():
                            now_mono = time.monotonic()
                            if now_mono - last_ping >= self._config.ping_interval_sec:
                                await ws.send(json.dumps({"type": "ping"}))
                                last_ping = now_mono

                            recv_task = asyncio.create_task(ws.recv())
                            wait_timeout = min(
                                self._config.recv_timeout_sec,
                                max(0.01, self._config.ping_interval_sec - (time.monotonic() - last_ping)),
                            )
                            done, _ = await asyncio.wait(
                                {recv_task, stop_task},
                                timeout=wait_timeout,
                                return_when=asyncio.FIRST_COMPLETED,
                            )
                            if stop_task in done:
                                recv_task.cancel()
                                try:
                                    await recv_task
                                except (asyncio.CancelledError, ConnectionClosed, WebSocketException, OSError):
                                    pass
                                break
                            if recv_task not in done:
                                recv_task.cancel()
                                try:
                                    await recv_task
                                except (asyncio.CancelledError, ConnectionClosed, WebSocketException, OSError):
                                    pass
                                continue

                            raw_msg = recv_task.result()
                            valid_evidence = await self._handle_message_async(ws, raw_msg, creds.child_id)
                            if valid_evidence and not session_verified:
                                session_verified = True
                                refreshed_for_auth_episode = False
                                backoff = self._config.reconnect_initial_sec
                                self._mark_session_verified()
                    finally:
                        try:
                            await open_cm.__aexit__(None, None, None)
                        except (ConnectionClosed, WebSocketException, OSError) as close_exc:
                            logger.debug("Bỏ qua lỗi khi đóng socket WebSocket async: %s", close_exc)

                except InvalidStatus as exc:
                    if stop_event.is_set() or async_stop_event.is_set():
                        break
                    status_code = exc.response.status_code
                    self._update_state(
                        connected=False,
                        last_error=f"HTTP {status_code} khi nâng cấp WebSocket",
                    )
                    if status_code in {401, 403}:
                        should_continue, refreshed_now, reason = await asyncio.to_thread(
                            self._handle_auth_rejection,
                            refreshed_for_auth_episode,
                        )
                        if not should_continue:
                            stopped_reason = reason or "auth_rejected"
                            break
                        if refreshed_now:
                            refreshed_for_auth_episode = True
                            continue
                    with self._lock:
                        self._reconnect_attempts += 1
                    if await self._sleep_interruptible_async(async_stop_event, backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except ConnectionClosed as exc:
                    if stop_event.is_set() or async_stop_event.is_set():
                        break
                    close_code = _close_code_of(exc)
                    self._update_state(
                        connected=False,
                        last_error=f"WebSocket đóng (code={close_code})",
                    )
                    if close_code == 4401:
                        should_continue, refreshed_now, reason = await asyncio.to_thread(
                            self._handle_auth_rejection,
                            refreshed_for_auth_episode,
                        )
                        if not should_continue:
                            stopped_reason = reason or "auth_rejected"
                            break
                        if refreshed_now:
                            refreshed_for_auth_episode = True
                            continue
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning(
                        "Kết nối WebSocket bị ngắt (code=%s); sẽ thử lại sau %.2fs.",
                        close_code,
                        backoff,
                    )
                    if await self._sleep_interruptible_async(async_stop_event, backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except CertificatePinningError as exc:
                    if stop_event.is_set() or async_stop_event.is_set():
                        break
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning("Lỗi ghim chứng chỉ SHA-256 trên WebSocket: %s", exc)
                    self._update_state(connected=False, last_error=str(exc))
                    if await self._sleep_interruptible_async(async_stop_event, backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except (WebSocketException, OSError, TimeoutError, LocalStoreError) as exc:
                    if stop_event.is_set() or async_stop_event.is_set():
                        break
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning("Lỗi kết nối WebSocket: %s; sẽ thử lại sau %.2fs.", exc, backoff)
                    self._update_state(connected=False, last_error=str(exc))
                    if await self._sleep_interruptible_async(async_stop_event, backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                finally:
                    if not stop_task.done():
                        stop_task.cancel()
                        try:
                            await stop_task
                        except asyncio.CancelledError:
                            pass
        finally:
            self._update_state(
                running=False,
                connected=False,
                stopped_reason=stopped_reason,
            )

    def _run_async_thread(self, stop_event: threading.Event) -> None:
        """Khởi tạo và dọn sạch event loop `asyncio` riêng cho luồng nền."""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        async_stop_event = asyncio.Event()
        with self._lock:
            self._loop = loop
            self._async_stop_event = async_stop_event
            if stop_event.is_set():
                async_stop_event.set()
        try:
            loop.run_until_complete(self._run_async_loop(stop_event, async_stop_event))
        finally:
            try:
                pending = [t for t in asyncio.all_tasks(loop) if not t.done()]
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.run_until_complete(loop.shutdown_asyncgens())
                loop.run_until_complete(loop.shutdown_default_executor())
            finally:
                with self._lock:
                    if self._loop is loop:
                        self._loop = None
                        self._async_stop_event = None
                asyncio.set_event_loop(None)
                loop.close()

    def _run_sync_loop(self, stop_event: threading.Event) -> None:
        """Vòng lặp đồng bộ dành cho trường hợp kiểm thử truyền `connect_fn` tùy chỉnh."""
        backoff = self._config.reconnect_initial_sec
        refreshed_for_auth_episode = False
        stopped_reason = "stopped"

        try:
            while not stop_event.is_set():
                creds = self._store.load_credentials()
                if creds is None:
                    stopped_reason = "no_credentials"
                    self._update_state(
                        connected=False,
                        last_error="Thiết bị chưa được ghép đôi với OGK-Server.",
                    )
                    break

                ws: Any = None
                session_verified = False
                try:
                    ws = self._open_connection_sync(creds.device_id, creds.access_token)
                    with self._lock:
                        if stop_event.is_set():
                            ws.close()
                            break
                        self._active_ws = ws

                    ws.send(json.dumps({"type": "ping"}))
                    last_ping = time.monotonic()

                    while not stop_event.is_set():
                        now_mono = time.monotonic()
                        if now_mono - last_ping >= self._config.ping_interval_sec:
                            ws.send(json.dumps({"type": "ping"}))
                            last_ping = now_mono

                        try:
                            raw_msg = ws.recv(timeout=self._config.recv_timeout_sec)
                        except TimeoutError:
                            continue

                        valid_evidence = self._handle_message(ws, raw_msg, creds.child_id)
                        if valid_evidence and not session_verified:
                            session_verified = True
                            refreshed_for_auth_episode = False
                            backoff = self._config.reconnect_initial_sec
                            self._mark_session_verified()

                except InvalidStatus as exc:
                    if stop_event.is_set():
                        break
                    status_code = exc.response.status_code
                    self._update_state(
                        connected=False,
                        last_error=f"HTTP {status_code} khi nâng cấp WebSocket",
                    )
                    if status_code in {401, 403}:
                        should_continue, refreshed_now, reason = self._handle_auth_rejection(
                            refreshed_for_auth_episode
                        )
                        if not should_continue:
                            stopped_reason = reason or "auth_rejected"
                            break
                        if refreshed_now:
                            refreshed_for_auth_episode = True
                            continue
                    with self._lock:
                        self._reconnect_attempts += 1
                    if stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except ConnectionClosed as exc:
                    close_code = _close_code_of(exc)
                    if stop_event.is_set():
                        break
                    self._update_state(
                        connected=False,
                        last_error=f"WebSocket đóng (code={close_code})",
                    )
                    if close_code == 4401:
                        should_continue, refreshed_now, reason = self._handle_auth_rejection(
                            refreshed_for_auth_episode
                        )
                        if not should_continue:
                            stopped_reason = reason or "auth_rejected"
                            break
                        if refreshed_now:
                            refreshed_for_auth_episode = True
                            continue
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning(
                        "Kết nối WebSocket bị ngắt (code=%s); sẽ thử lại sau %.2fs.",
                        close_code,
                        backoff,
                    )
                    if stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except CertificatePinningError as exc:
                    if stop_event.is_set():
                        break
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning("Lỗi ghim chứng chỉ SHA-256 trên WebSocket: %s", exc)
                    self._update_state(connected=False, last_error=str(exc))
                    if stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                except (WebSocketException, OSError, TimeoutError, LocalStoreError) as exc:
                    if stop_event.is_set():
                        break
                    with self._lock:
                        self._reconnect_attempts += 1
                    logger.warning("Lỗi kết nối WebSocket: %s; sẽ thử lại sau %.2fs.", exc, backoff)
                    self._update_state(connected=False, last_error=str(exc))
                    if stop_event.wait(backoff):
                        break
                    backoff = min(backoff * 2.0, self._config.reconnect_max_sec)

                finally:
                    with self._lock:
                        if self._active_ws is ws:
                            self._active_ws = None
                    if ws is not None:
                        try:
                            ws.close()
                        except (WebSocketException, OSError) as close_exc:
                            logger.debug("Bỏ qua lỗi khi đóng socket WebSocket: %s", close_exc)
        finally:
            self._update_state(
                running=False,
                connected=False,
                stopped_reason=stopped_reason,
            )

    def start(self) -> None:
        """Khởi động luồng nền lắng nghe lệnh khẩn qua WebSocket.

        Raises:
            RuntimeError: Nếu listener đã đóng hoặc luồng nền đang chạy.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("Không thể khởi động WsListener sau khi đã đóng.")
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("WsListener đang chạy.")

            stop_event = threading.Event()
            self._stop_event = stop_event
            self._connected_event.clear()
            self._running = True
            self._connected = False
            self._stopped_reason = None

            target = self._run_async_thread if self._connect_fn is None else self._run_sync_loop
            thread = threading.Thread(
                target=target,
                args=(stop_event,),
                name="ogk-ws-listener",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Dừng luồng lắng nghe nền và đóng sạch kết nối WebSocket đang mở.

        Args:
            timeout: Thời gian chờ tối đa khi `thread.join()` tính bằng giây (`>= 0`).

        Raises:
            ValueError: Nếu `timeout < 0`.
        """
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout < 0:
            raise ValueError("timeout phải là số thực >= 0.")

        with self._lock:
            stop_event = self._stop_event
            thread = self._thread
            active_ws = self._active_ws
            loop = self._loop
            async_stop_event = self._async_stop_event
            self._stop_event = None
            self._thread = None
            self._active_ws = None

        if stop_event is not None:
            stop_event.set()
        if loop is not None and async_stop_event is not None:
            try:
                loop.call_soon_threadsafe(async_stop_event.set)
            except RuntimeError:
                pass
        if active_ws is not None:
            try:
                active_ws.close()
            except (WebSocketException, OSError) as exc:
                logger.debug("Lỗi nhỏ khi đóng socket WebSocket trong stop(): %s", exc)
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=float(timeout))

    def close(self) -> None:
        """Đóng hẳn `WsListener` và ngăn khởi động lại."""
        with self._lock:
            self._closed = True
        self.stop()

    def __enter__(self) -> WsListener:
        """Hỗ trợ context manager `with WsListener(...)`."""
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        """Đảm bảo dừng luồng và đóng socket khi rời khỏi context manager."""
        self.close()
