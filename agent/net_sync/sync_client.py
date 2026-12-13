"""Tầng truyền tải HTTPS TLS 1.2+ kèm ghim chứng chỉ SHA-256 và cấu hình đồng bộ cho OGK-Agent."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import logging
import os
from pathlib import Path
import re
import socket
import ssl
import threading
from typing import Any
from urllib.parse import urlparse

import httpcore
from httpcore._backends.base import SOCKET_OPTION, NetworkStream
from httpcore._backends.sync import SyncStream
import httpx

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.local_store import (
    CachedPolicyRecord,
    DeviceCredentials,
    LocalStore,
    PolicyIntegrityError,
    hash_device_fingerprint,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope

logger = logging.getLogger(__name__)

_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_LIMITS = httpx.Limits(
    max_connections=100,
    max_keepalive_connections=20,
    keepalive_expiry=5.0,
)


class SyncError(Exception):
    """Ngoại lệ gốc cho mọi lỗi xảy ra trong quá trình đồng bộ với OGK-Server."""


class CertificatePinningError(SyncError):
    """Lỗi khi chứng chỉ TLS máy chủ không khớp với mã băm SHA-256 đã ghim."""


class SyncAuthError(SyncError):
    """Lỗi xác thực thiết bị hoặc phiên token khi giao tiếp với OGK-Server."""


class SyncNetworkError(SyncError):
    """Lỗi kết nối mạng hoặc quá thời gian chờ khi gọi API đồng bộ."""


class SyncProtocolError(SyncError):
    """Lỗi định dạng phản hồi hoặc vi phạm giao thức đồng bộ từ máy chủ."""


def normalize_cert_pin(pin: str) -> str:
    """Chuẩn hóa một chuỗi mã băm SHA-256 của chứng chỉ TLS về dạng hex 64 ký tự thường.

    Args:
        pin: Chuỗi mã băm SHA-256 (có thể kèm tiền tố `sha256:`/`sha256/`, dấu `:` hoặc khoảng trắng).

    Returns:
        Chuỗi hex chữ thường dài đúng 64 ký tự.

    Raises:
        ValueError: Nếu `pin` không phải chuỗi hoặc không đúng định dạng SHA-256 64 ký tự hex.
    """
    if not isinstance(pin, str):
        raise ValueError("Mã ghim chứng chỉ phải là chuỗi ký tự.")

    cleaned = pin.strip()
    lowered = cleaned.lower()
    if lowered.startswith("sha256:") or lowered.startswith("sha256/"):
        cleaned = cleaned[7:]

    normalized = "".join(cleaned.replace(":", "").split()).lower()
    if not _HEX_64_RE.match(normalized):
        raise ValueError(f"Mã ghim chứng chỉ SHA-256 không hợp lệ: {pin!r}")
    return normalized


def parse_cert_pins(raw: str | Sequence[str]) -> tuple[str, ...]:
    """Phân tích và chuẩn hóa danh sách mã ghim chứng chỉ SHA-256 (hỗ trợ xoay vòng khóa).

    Args:
        raw: Chuỗi phân tách bởi dấu phẩy/chấm phẩy hoặc một dãy các chuỗi mã ghim.

    Returns:
        Bộ `tuple` các chuỗi hex SHA-256 đã chuẩn hóa, loại bỏ trùng lặp và giữ nguyên thứ tự.

    Raises:
        ValueError: Nếu đầu vào rỗng hoặc chứa bất kỳ mã ghim không hợp lệ nào.
    """
    if isinstance(raw, str):
        tokens = [part.strip() for part in re.split(r"[,;]", raw) if part.strip()]
    elif isinstance(raw, Sequence):
        tokens = list(raw)
    else:
        raise ValueError("Danh sách mã ghim chứng chỉ phải là chuỗi hoặc dãy chuỗi.")

    if not tokens:
        raise ValueError("Danh sách mã ghim chứng chỉ không được rỗng.")

    normalized_pins = [normalize_cert_pin(token) for token in tokens]
    return tuple(dict.fromkeys(normalized_pins))


class _PinnedSyncStream(SyncStream):
    """Luồng TCP/TLS đồng bộ kiểm tra ghim SHA-256 ngay khi hoàn tất bắt tay TLS."""

    def __init__(self, sock: socket.socket, pinned_hashes: tuple[str, ...]) -> None:
        """Khởi tạo luồng mạng với danh sách mã băm chứng chỉ SHA-256 được phép.

        Args:
            sock: Socket TCP đã kết nối.
            pinned_hashes: Bộ các chuỗi SHA-256 hex (64 ký tự) đã chuẩn hóa.
        """
        super().__init__(sock)
        self._pinned_hashes = pinned_hashes

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> NetworkStream:
        """Nâng cấp luồng lên TLS và đối chiếu SHA-256 chứng chỉ trước khi gửi byte HTTP.

        Args:
            ssl_context: Ngữ cảnh TLS dùng cho quá trình bắt tay.
            server_hostname: Tên máy chủ dùng cho SNI và xác thực tên miền.
            timeout: Thời gian chờ bắt tay TLS tính bằng giây.

        Returns:
            Luồng TLS đã vượt qua kiểm tra mã ghim chứng chỉ.

        Raises:
            CertificatePinningError: Nếu không đọc được chứng chỉ DER hoặc SHA-256 không khớp.
        """
        wrapped_stream = super().start_tls(
            ssl_context,
            server_hostname=server_hostname,
            timeout=timeout,
        )

        der_cert: bytes | None = None
        sock: Any = getattr(wrapped_stream, "_sock", None)
        if sock is not None and hasattr(sock, "getpeercert"):
            der_cert = sock.getpeercert(binary_form=True)
        elif hasattr(wrapped_stream, "ssl_obj"):
            der_cert = wrapped_stream.ssl_obj.getpeercert(binary_form=True)

        if not der_cert:
            wrapped_stream.close()
            raise CertificatePinningError(
                "Không nhận được chứng chỉ TLS từ máy chủ để đối chiếu SHA-256."
            )

        actual_sha256 = hashlib.sha256(der_cert).hexdigest()
        if not any(hmac.compare_digest(actual_sha256, pin) for pin in self._pinned_hashes):
            wrapped_stream.close()
            raise CertificatePinningError(
                f"Server certificate SHA-256 pin mismatch: got {actual_sha256}"
            )

        return wrapped_stream


class _PinnedSyncBackend(httpcore.SyncBackend):
    """Backend mạng đồng bộ tạo `_PinnedSyncStream` cho mọi kết nối TCP ra ngoài."""

    def __init__(self, pinned_hashes: tuple[str, ...]) -> None:
        """Khởi tạo backend mạng với danh sách mã ghim SHA-256.

        Args:
            pinned_hashes: Bộ mã băm SHA-256 hex của chứng chỉ máy chủ hợp lệ.
        """
        self._pinned_hashes = pinned_hashes

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[SOCKET_OPTION] | None = None,
    ) -> NetworkStream:
        """Mở kết nối TCP và bọc socket vào `_PinnedSyncStream` để ghim chứng chỉ khi TLS.

        Args:
            host: Địa chỉ IP hoặc tên miền đích.
            port: Cổng TCP đích.
            timeout: Thời gian chờ kết nối TCP tính bằng giây.
            local_address: Địa chỉ nguồn cục bộ (tùy chọn).
            socket_options: Các tùy chọn socket bổ sung (tùy chọn).

        Returns:
            Thực thể `_PinnedSyncStream` bọc socket vừa kết nối.
        """
        stream = super().connect_tcp(
            host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )
        sock = stream.get_extra_info("socket")
        return _PinnedSyncStream(sock, self._pinned_hashes)


class PinnedHTTPTransport(httpx.HTTPTransport):
    """HTTPTransport bắt buộc HTTPS TLS 1.2+ và kiểm tra ghim SHA-256 trước khi gửi HTTP."""

    def __init__(
        self,
        pinned_cert_sha256: Sequence[str],
        *,
        ca_cert_path: Path | None = None,
        verify_ca: bool = True,
        limits: httpx.Limits = _DEFAULT_LIMITS,
    ) -> None:
        """Khởi tạo transport HTTPS có ghim chứng chỉ SHA-256.

        Args:
            pinned_cert_sha256: Dãy hoặc chuỗi các mã băm SHA-256 chứng chỉ được tin cậy.
            ca_cert_path: Đường dẫn tới tệp CA PEM dùng xác thực chuỗi chứng chỉ (tùy chọn).
            verify_ca: Bật xác thực CA hệ thống khi `ca_cert_path` là `None`. Đặt `False` cho
                chứng chỉ tự ký chỉ xác thực bằng pin SHA-256.
            limits: Giới hạn connection pool của `httpx`.

        Raises:
            ValueError: Nếu `pinned_cert_sha256` rỗng hoặc có mã ghim không hợp lệ.
        """
        pinned_hashes = parse_cert_pins(pinned_cert_sha256)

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

        self._pinned_hashes = pinned_hashes
        self._ssl_context = ssl_context
        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=limits.max_connections,
            max_keepalive_connections=limits.max_keepalive_connections,
            keepalive_expiry=limits.keepalive_expiry,
            http1=True,
            http2=False,
            network_backend=_PinnedSyncBackend(pinned_hashes),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Chuyển tiếp yêu cầu sau khi xác nhận giao thức bắt buộc là `https`.

        Args:
            request: Yêu cầu HTTP cần gửi.

        Returns:
            Phản hồi `httpx.Response` từ máy chủ.

        Raises:
            ValueError: Nếu URL yêu cầu không sử dụng scheme `https`.
            CertificatePinningError: Nếu chứng chỉ máy chủ không khớp mã ghim SHA-256.
        """
        if request.url.scheme.lower() != "https":
            raise ValueError(
                f"PinnedHTTPTransport chỉ cho phép giao thức https, nhận được: {request.url.scheme!r}"
            )
        return super().handle_request(request)


@dataclass(frozen=True)
class SyncClientConfig:
    """Cấu hình bất biến cho máy khách đồng bộ HTTPS của OGK-Agent.

    Attributes:
        base_url: Địa chỉ gốc HTTPS của OGK-Server (không kết thúc bằng dấu `/`).
        pinned_cert_sha256: Bộ mã băm SHA-256 hex hợp lệ của chứng chỉ máy chủ.
        hmac_secret: Khóa bí mật dùng để xác minh chữ ký HMAC-SHA256 của chính sách.
        ca_cert_path: Đường dẫn tới tệp CA PEM tùy chỉnh (tùy chọn).
        verify_ca: Có xác thực chứng chỉ qua CA hay không khi không dùng `ca_cert_path`.
        timeout_sec: Thời gian chờ mỗi yêu cầu HTTP tính bằng giây (`> 0`).
        heartbeat_interval_sec: Chu kỳ gửi nhịp tim tính bằng giây (`> 0`).
        batch_size: Số lượng sự kiện tối đa mỗi lô gửi lên máy chủ (`>= 1`).
        retention_days: Số ngày lưu giữ nhật ký ngoại tuyến cục bộ (`>= 1`).
        refresh_endpoint: Đường dẫn API làm mới token (bắt đầu bằng `/`).
    """

    base_url: str
    pinned_cert_sha256: tuple[str, ...]
    hmac_secret: str
    ca_cert_path: Path | None = None
    verify_ca: bool = True
    timeout_sec: float = 10.0
    heartbeat_interval_sec: float = 60.0
    batch_size: int = 100
    retention_days: int = 90
    refresh_endpoint: str = "/auth/refresh"

    def __post_init__(self) -> None:
        """Kiểm tra tính hợp lệ và chuẩn hóa các trường cấu hình ngay khi khởi tạo.

        Raises:
            ValueError: Nếu bất kỳ trường nào vi phạm ràng buộc an toàn hoặc giá trị hợp lệ.
        """
        if not isinstance(self.base_url, str):
            raise ValueError("base_url phải là chuỗi ký tự.")
        normalized_url = self.base_url.strip().rstrip("/")
        parsed = urlparse(normalized_url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError(
                f"base_url bắt buộc dùng giao thức https:// và có tên miền hợp lệ: {self.base_url!r}"
            )
        object.__setattr__(self, "base_url", normalized_url)

        normalized_pins = parse_cert_pins(self.pinned_cert_sha256)
        object.__setattr__(self, "pinned_cert_sha256", normalized_pins)

        if not isinstance(self.hmac_secret, str) or not self.hmac_secret.strip():
            raise ValueError("hmac_secret không được rỗng.")

        if self.ca_cert_path is not None and not isinstance(self.ca_cert_path, Path):
            object.__setattr__(self, "ca_cert_path", Path(self.ca_cert_path))

        if self.timeout_sec <= 0:
            raise ValueError("timeout_sec phải > 0.")
        if self.heartbeat_interval_sec <= 0:
            raise ValueError("heartbeat_interval_sec phải > 0.")
        if self.batch_size < 1:
            raise ValueError("batch_size phải >= 1.")
        if self.retention_days < 1:
            raise ValueError("retention_days phải >= 1.")
        if not isinstance(self.refresh_endpoint, str) or not self.refresh_endpoint.startswith("/"):
            raise ValueError("refresh_endpoint phải bắt đầu bằng '/'.")

    @classmethod
    def from_env(cls) -> SyncClientConfig:
        """Nạp `SyncClientConfig` từ các biến môi trường và `AgentConfig.from_env()`.

        Returns:
            Thực thể `SyncClientConfig` đã được xác thực.

        Raises:
            ValueError: Nếu thiếu biến môi trường bắt buộc hoặc giá trị cấu hình không hợp lệ.
        """
        base_url = AgentConfig.from_env().server_base_url

        raw_pins = os.getenv("OGK_PINNED_CERT_SHA256", "").strip()
        if not raw_pins:
            raise ValueError("Thiếu biến môi trường bắt buộc OGK_PINNED_CERT_SHA256.")

        hmac_secret = os.getenv("OGK_POLICY_HMAC_SECRET", "").strip()
        if not hmac_secret:
            raise ValueError("Thiếu biến môi trường bắt buộc OGK_POLICY_HMAC_SECRET.")

        raw_ca_path = os.getenv("OGK_CA_CERT_PATH", "").strip()
        ca_cert_path = Path(raw_ca_path) if raw_ca_path else None

        raw_verify = os.getenv("OGK_VERIFY_CA", "true").strip().lower()
        if raw_verify in {"0", "false", "no", "off"}:
            verify_ca = False
        elif raw_verify in {"1", "true", "yes", "on", ""}:
            verify_ca = True
        else:
            raise ValueError(f"Giá trị OGK_VERIFY_CA không hợp lệ: {raw_verify!r}")

        raw_timeout = os.getenv("OGK_SYNC_TIMEOUT_SEC", "").strip()
        timeout_sec = float(raw_timeout) if raw_timeout else 10.0

        raw_heartbeat = os.getenv("OGK_HEARTBEAT_INTERVAL_SEC", "").strip()
        heartbeat_interval_sec = float(raw_heartbeat) if raw_heartbeat else 60.0

        return cls(
            base_url=base_url,
            pinned_cert_sha256=parse_cert_pins(raw_pins),
            hmac_secret=hmac_secret,
            ca_cert_path=ca_cert_path,
            verify_ca=verify_ca,
            timeout_sec=timeout_sec,
            heartbeat_interval_sec=heartbeat_interval_sec,
        )


@dataclass(frozen=True)
class EnrollResult:
    """Kết quả sau khi ghép đôi thiết bị thành công với OGK-Server.

    Attributes:
        credentials: Thông tin định danh và cặp token đã được mã hóa lưu vào `LocalStore`.
    """

    credentials: DeviceCredentials


@dataclass(frozen=True)
class PolicySyncResult:
    """Kết quả tải, xác minh chữ ký HMAC-SHA256 và áp dụng chính sách từ máy chủ.

    Attributes:
        policy: Nội dung `PolicyPayload` vừa xác minh thành công.
        record: Siêu dữ liệu bản ghi chính sách đã lưu trong `policy_cache`.
        updated: `True` nếu chính sách mới khác phiên bản hoặc chữ ký đang lưu trước đó.
    """

    policy: PolicyPayload
    record: CachedPolicyRecord
    updated: bool


@dataclass(frozen=True)
class StartupPolicyResult:
    """Kết quả nạp chính sách an toàn khi khởi động Agent ở chế độ ngoại tuyến hoặc trực tuyến.

    Attributes:
        policy: Chính sách được chọn để kích hoạt (từ cache hợp lệ hoặc mặc định 6-11 tuổi).
        used_fallback: `True` nếu phải dùng chính sách an toàn mặc định do cache rỗng hoặc lỗi.
        reason: Lý do chọn chính sách (`"cache_valid"`, `"cache_empty"` hoặc `"cache_integrity_error"`).
        days_offline: Số ngày đã trôi qua từ lần đồng bộ xác thực gần nhất, hoặc `None` nếu cache rỗng.
    """

    policy: PolicyPayload
    used_fallback: bool
    reason: str
    days_offline: float | None


class SyncClient:
    """Máy khách đồng bộ HTTPS TLS 1.2+ kèm ghim chứng chỉ SHA-256 cho OGK-Agent."""

    def __init__(
        self,
        config: SyncClientConfig,
        store: LocalStore,
        *,
        on_policy_updated: Callable[[PolicyPayload], None] | None = None,
        on_command: Callable[[dict[str, Any]], None] | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        """Khởi tạo máy khách đồng bộ gắn với cấu hình TLS pin và kho lưu trữ cục bộ.

        Args:
            config: Cấu hình đồng bộ bất biến `SyncClientConfig`.
            store: Kho lưu trữ SQLite cục bộ `LocalStore` để lưu token, chính sách và sự kiện.
            on_policy_updated: Hàm gọi lại khi đồng bộ được chính sách hợp lệ mới (tùy chọn).
            on_command: Hàm gọi lại khi nhận được lệnh khẩn từ máy chủ (tùy chọn).
            http_client: Thực thể `httpx.Client` truyền vào khi kiểm thử; nếu `None` sẽ tự tạo
                client dùng `PinnedHTTPTransport` và `trust_env=False`.
        """
        self._config = config
        self._store = store
        self._lock = threading.RLock()
        self._on_policy_updated = on_policy_updated
        self._on_command = on_command
        self._closed = False

        if http_client is None:
            transport = PinnedHTTPTransport(
                config.pinned_cert_sha256,
                ca_cert_path=config.ca_cert_path,
                verify_ca=config.verify_ca,
            )
            self._client = httpx.Client(
                base_url=config.base_url,
                transport=transport,
                timeout=config.timeout_sec,
                trust_env=False,
            )
            self._owns_client = True
        else:
            self._client = http_client
            self._owns_client = False

    def close(self) -> None:
        """Đóng `httpx.Client` nội bộ nếu đối tượng này được tạo bởi `SyncClient`."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._owns_client:
                self._client.close()

    def __enter__(self) -> SyncClient:
        """Mở ngữ cảnh quản lý vòng đời `SyncClient` trong khối `with`.

        Returns:
            Chính thực thể `SyncClient` hiện tại.
        """
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Giải phóng kết nối HTTP nội bộ khi thoát khỏi khối `with`.

        Args:
            exc_type: Lớp ngoại lệ nếu có lỗi xảy ra trong khối `with`.
            exc: Đối tượng ngoại lệ nếu có.
            tb: Traceback đi kèm nếu có.
        """
        self.close()

    def set_policy_callback(self, callback: Callable[[PolicyPayload], None] | None) -> None:
        """Cập nhật hàm gọi lại khi chính sách mới được tải và xác minh thành công.

        Args:
            callback: Hàm nhận `PolicyPayload` mới hoặc `None` để hủy đăng ký.
        """
        with self._lock:
            self._on_policy_updated = callback

    def set_command_callback(self, callback: Callable[[dict[str, Any]], None] | None) -> None:
        """Cập nhật hàm gọi lại khi nhận được lệnh khẩn từ máy chủ.

        Args:
            callback: Hàm nhận từ điển lệnh khẩn hoặc `None` để hủy đăng ký.
        """
        with self._lock:
            self._on_command = callback

    def resolve_startup_policy(self) -> StartupPolicyResult:
        """Nạp chính sách khi khởi động với cơ chế fail-safe khi ngoại tuyến hoặc cache hỏng.

        Returns:
            `StartupPolicyResult` chứa chính sách kích hoạt, cờ fallback, lý do và số ngày ngoại tuyến.
        """
        try:
            envelope = self._store.load_policy(self._config.hmac_secret)
        except PolicyIntegrityError as exc:
            logger.warning(
                "Chính sách trong bộ đệm cục bộ không toàn vẹn (%s); dùng chính sách an toàn mặc định 6-11.",
                exc,
            )
            return StartupPolicyResult(
                policy=load_default_policy_6_11(),
                used_fallback=True,
                reason="cache_integrity_error",
                days_offline=self._store.days_offline(),
            )

        if envelope is None:
            return StartupPolicyResult(
                policy=load_default_policy_6_11(),
                used_fallback=True,
                reason="cache_empty",
                days_offline=None,
            )

        return StartupPolicyResult(
            policy=envelope.payload,
            used_fallback=False,
            reason="cache_valid",
            days_offline=self._store.days_offline(),
        )

    def _send_http(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> httpx.Response:
        """Gửi yêu cầu HTTP qua client đã cấu hình và chuẩn hóa lỗi mạng hoặc ghim TLS.

        Args:
            method: Phương thức HTTP (`"GET"`, `"POST"`, ...).
            path: Đường dẫn tương đối trên `base_url`.
            json_body: Thân yêu cầu JSON (tùy chọn).
            headers: Các header bổ sung (tùy chọn).

        Returns:
            Đối tượng `httpx.Response` nhận được từ máy chủ.

        Raises:
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncNetworkError: Nếu xảy ra lỗi kết nối mạng hoặc quá thời gian chờ.
        """
        try:
            return self._client.request(method, path, json=json_body, headers=headers)
        except CertificatePinningError:
            raise
        except httpx.RequestError as exc:
            raise SyncNetworkError(
                f"Lỗi kết nối mạng khi gọi {method} {path}: {exc}"
            ) from exc

    @staticmethod
    def _parse_json_dict(response: httpx.Response, *, context: str) -> dict[str, Any]:
        """Giải mã thân phản hồi JSON và đảm bảo kiểu từ điển hợp lệ.

        Args:
            response: Phản hồi HTTP từ máy chủ.
            context: Mô tả ngắn về endpoint phục vụ thông báo lỗi.

        Returns:
            Từ điển JSON đã giải mã.

        Raises:
            SyncProtocolError: Nếu thân phản hồi không phải JSON hợp lệ hoặc không phải object.
        """
        try:
            data = response.json()
        except (ValueError, TypeError) as exc:
            raise SyncProtocolError(
                f"Phản hồi từ {context} không phải JSON hợp lệ."
            ) from exc
        if not isinstance(data, dict):
            raise SyncProtocolError(
                f"Phản hồi JSON từ {context} phải là đối tượng từ điển."
            )
        return data

    def enroll(
        self,
        enroll_code: str,
        raw_fingerprint: str,
        hostname: str | None = None,
    ) -> EnrollResult:
        """Ghép đôi thiết bị với OGK-Server bằng mã 8 ký tự và lưu token đã mã hóa.

        Args:
            enroll_code: Mã ghép đôi gồm đúng 8 ký tự do phụ huynh tạo.
            raw_fingerprint: Chuỗi định danh phần cứng thô (chỉ gửi mã băm SHA-256).
            hostname: Tên máy Windows; truyền `None` để lấy tự động từ `socket.gethostname()`.

        Returns:
            `EnrollResult` chứa `DeviceCredentials` vừa lưu xuống `LocalStore`.

        Raises:
            ValueError: Nếu `enroll_code` không đủ 8 ký tự, `raw_fingerprint` rỗng hoặc `hostname` rỗng.
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu mã ghép đôi không tồn tại, đã dùng hoặc hết hạn (HTTP 400/401/403/410).
            SyncNetworkError: Nếu lỗi kết nối hoặc máy chủ trả lỗi 5xx.
            SyncProtocolError: Nếu phản hồi máy chủ sai định dạng hoặc thiếu trường bắt buộc.
        """
        if not isinstance(enroll_code, str):
            raise ValueError("Mã ghép đôi phải là chuỗi ký tự.")
        cleaned_code = enroll_code.strip()
        if len(cleaned_code) != 8:
            raise ValueError("Mã ghép đôi phải gồm đúng 8 ký tự.")

        fp_hash = hash_device_fingerprint(raw_fingerprint)

        raw_hostname = socket.gethostname() if hostname is None else hostname
        if not isinstance(raw_hostname, str):
            raise ValueError("Tên máy (hostname) phải là chuỗi ký tự.")
        resolved_hostname = raw_hostname.strip()
        if not resolved_hostname:
            raise ValueError("Tên máy (hostname) không được rỗng.")

        response = self._send_http(
            "POST",
            "/enroll",
            json_body={
                "enroll_code": cleaned_code,
                "device_fingerprint": fp_hash,
                "hostname": resolved_hostname,
            },
        )

        if response.status_code in {400, 401, 403, 410}:
            raise SyncAuthError(
                f"Ghép đôi thiết bị bị từ chối với mã trạng thái HTTP {response.status_code}."
            )
        if response.status_code >= 500:
            raise SyncNetworkError(
                f"Máy chủ gặp lỗi tạm thời khi ghép đôi (HTTP {response.status_code})."
            )
        if response.status_code != 200:
            raise SyncProtocolError(
                f"Phản hồi bất thường từ /enroll: HTTP {response.status_code}."
            )

        data = self._parse_json_dict(response, context="POST /enroll")
        required_fields = ("device_id", "child_id", "access_token", "refresh_token")
        extracted: dict[str, str] = {}
        for field_name in required_fields:
            value = data.get(field_name)
            if not isinstance(value, str) or not value.strip():
                raise SyncProtocolError(
                    f"Phản hồi /enroll thiếu hoặc sai kiểu trường '{field_name}'."
                )
            extracted[field_name] = value

        token_expires_at = data.get("token_expires_at")
        if token_expires_at is not None and not isinstance(token_expires_at, str):
            raise SyncProtocolError(
                "Trường 'token_expires_at' trong phản hồi /enroll phải là chuỗi hoặc null."
            )

        try:
            saved = self._store.save_credentials(
                device_id=extracted["device_id"],
                child_id=extracted["child_id"],
                device_fingerprint_hash=fp_hash,
                hostname=resolved_hostname,
                access_token=extracted["access_token"],
                refresh_token=extracted["refresh_token"],
                token_expires_at=token_expires_at,
            )
        except ValueError as exc:
            raise SyncProtocolError(
                f"Dữ liệu chứng chỉ từ /enroll không hợp lệ: {exc}"
            ) from exc

        return EnrollResult(credentials=saved)

    def refresh_tokens(self) -> DeviceCredentials:
        """Làm mới cặp `access_token` và `refresh_token` bằng endpoint cấu hình.

        Returns:
            `DeviceCredentials` đã cập nhật token mới trong `LocalStore`.

        Raises:
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu chưa ghép đôi thiết bị hoặc token làm mới bị từ chối (HTTP 401/403).
            SyncNetworkError: Nếu lỗi kết nối hoặc máy chủ trả lỗi 5xx.
            SyncProtocolError: Nếu phản hồi máy chủ sai định dạng hoặc thiếu `access_token`.
        """
        with self._lock:
            creds = self._store.load_credentials()
            if creds is None:
                raise SyncAuthError("Chưa có chứng chỉ thiết bị để làm mới token.")

            response = self._send_http(
                "POST",
                self._config.refresh_endpoint,
                json_body={
                    "device_id": creds.device_id,
                    "refresh_token": creds.refresh_token,
                },
            )

            if response.status_code in {401, 403}:
                raise SyncAuthError(
                    f"Làm mới token thất bại với mã trạng thái HTTP {response.status_code}."
                )
            if response.status_code >= 500:
                raise SyncNetworkError(
                    f"Máy chủ gặp lỗi tạm thời khi làm mới token (HTTP {response.status_code})."
                )
            if response.status_code != 200:
                raise SyncProtocolError(
                    f"Phản hồi bất thường từ {self._config.refresh_endpoint}: HTTP {response.status_code}."
                )

            data = self._parse_json_dict(response, context=f"POST {self._config.refresh_endpoint}")
            access_token = data.get("access_token")
            if not isinstance(access_token, str) or not access_token.strip():
                raise SyncProtocolError(
                    f"Phản hồi {self._config.refresh_endpoint} thiếu 'access_token' hợp lệ."
                )

            refresh_token = data.get("refresh_token")
            if refresh_token is not None and (
                not isinstance(refresh_token, str) or not refresh_token.strip()
            ):
                raise SyncProtocolError(
                    f"Trường 'refresh_token' trong {self._config.refresh_endpoint} không hợp lệ."
                )

            token_expires_at = data.get("token_expires_at")
            if token_expires_at is not None and not isinstance(token_expires_at, str):
                raise SyncProtocolError(
                    f"Trường 'token_expires_at' trong {self._config.refresh_endpoint} phải là chuỗi hoặc null."
                )

            try:
                return self._store.update_tokens(
                    access_token=access_token,
                    refresh_token=refresh_token,
                    token_expires_at=token_expires_at,
                )
            except ValueError as exc:
                raise SyncProtocolError(
                    f"Dữ liệu token mới từ máy chủ không hợp lệ: {exc}"
                ) from exc

    def _request_authenticated(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Thực thi yêu cầu API có xác thực Bearer và tự làm mới token một lần khi gặp HTTP 401.

        Args:
            method: Phương thức HTTP (`"GET"`, `"POST"`, ...).
            path: Đường dẫn endpoint trên máy chủ.
            json_body: Dữ liệu JSON gửi kèm yêu cầu (tùy chọn).

        Returns:
            Đối tượng `httpx.Response` sau khi vượt qua kiểm tra xác thực và lỗi 5xx.

        Raises:
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu thiếu chứng chỉ, bị trả HTTP 403 hoặc vẫn 401/403 sau khi làm mới.
            SyncNetworkError: Nếu gặp lỗi kết nối mạng hoặc máy chủ trả 5xx.
        """
        creds = self._store.load_credentials()
        if creds is None:
            raise SyncAuthError("Thiết bị chưa được ghép đôi với OGK-Server.")

        response = self._send_http(
            method,
            path,
            json_body=json_body,
            headers={"Authorization": f"Bearer {creds.access_token}"},
        )

        if response.status_code == 401:
            with self._lock:
                latest = self._store.load_credentials()
                if latest is None:
                    raise SyncAuthError("Chứng chỉ thiết bị đã bị xóa trong quá trình làm mới token.")
                if latest.access_token == creds.access_token:
                    latest = self.refresh_tokens()

            response = self._send_http(
                method,
                path,
                json_body=json_body,
                headers={"Authorization": f"Bearer {latest.access_token}"},
            )
            if response.status_code in {401, 403}:
                raise SyncAuthError(
                    f"Yêu cầu {method} {path} vẫn bị từ chối sau khi làm mới token (HTTP {response.status_code})."
                )

        if response.status_code == 403:
            raise SyncAuthError(
                f"Truy cập bị từ chối tại {method} {path} (HTTP 403)."
            )
        if response.status_code >= 500:
            raise SyncNetworkError(
                f"Máy chủ gặp lỗi tạm thời tại {method} {path} (HTTP {response.status_code})."
            )

        return response

    def fetch_and_apply_policy(
        self,
        *,
        synced_at_iso: str | None = None,
        allow_downgrade: bool = False,
    ) -> PolicySyncResult:
        """Tải gói chính sách mới nhất, xác minh HMAC-SHA256, lưu cache và kích hoạt callback.

        Args:
            synced_at_iso: Mốc xác nhận đồng bộ chuẩn ISO-8601 UTC (mặc định lấy thời điểm hiện tại).
            allow_downgrade: Cho phép ghi đè phiên bản chính sách thấp hơn nếu `True` (mặc định: `False`).

        Returns:
            `PolicySyncResult` gồm chính sách, bản ghi đã lưu và cờ `updated`.

        Raises:
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu xác thực thiết bị thất bại.
            SyncNetworkError: Nếu lỗi kết nối hoặc máy chủ trả 5xx.
            SyncProtocolError: Nếu máy chủ trả mã khác 200 hoặc cấu trúc JSON chính sách không hợp lệ.
            PolicyIntegrityError: Nếu chữ ký `HMAC-SHA256` không khớp với `config.hmac_secret`.
            PolicyDowngradeError: Nếu phiên bản chính sách thấp hơn bản hiện có khi `allow_downgrade=False`.
        """
        prev_info = self._store.get_policy_info()
        response = self._request_authenticated("GET", "/policy")
        if response.status_code != 200:
            raise SyncProtocolError(
                f"Phản hồi bất thường từ GET /policy: HTTP {response.status_code}."
            )

        data = self._parse_json_dict(response, context="GET /policy")
        raw_payload = data.get("payload")
        hmac_sha256 = data.get("hmac_sha256")
        if not isinstance(raw_payload, dict) or not isinstance(hmac_sha256, str) or not hmac_sha256.strip():
            raise SyncProtocolError(
                "Phản hồi GET /policy thiếu đối tượng 'payload' hoặc chữ ký 'hmac_sha256' hợp lệ."
            )

        try:
            payload = PolicyPayload(**raw_payload)
        except (TypeError, ValueError) as exc:
            raise SyncProtocolError(
                f"Dữ liệu PolicyPayload từ GET /policy không hợp lệ: {exc}"
            ) from exc

        envelope = SignedPolicyEnvelope(payload=payload, hmac_sha256=hmac_sha256)
        record = self._store.save_policy(
            envelope,
            self._config.hmac_secret,
            synced_at_iso=synced_at_iso,
            allow_downgrade=allow_downgrade,
        )

        updated = (
            prev_info is None
            or prev_info.policy_version != record.policy_version
            or prev_info.hmac_sha256 != record.hmac_sha256
        )

        with self._lock:
            callback = self._on_policy_updated
        if callback is not None:
            callback(envelope.payload)

        return PolicySyncResult(
            policy=envelope.payload,
            record=record,
            updated=updated,
        )
