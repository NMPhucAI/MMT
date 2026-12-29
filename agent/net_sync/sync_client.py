"""Tầng truyền tải HTTPS TLS 1.2+ kèm ghim chứng chỉ SHA-256 và cấu hình đồng bộ cho OGK-Agent."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import logging
import os
from pathlib import Path
import re
import socket
import ssl
import threading
import time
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
    LocalStoreError,
    PolicyIntegrityError,
    hash_device_fingerprint,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope, UrgentCommandType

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
    policy_key: str | None = None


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


@dataclass(frozen=True)
class HeartbeatResult:
    """Kết quả một lần gửi nhịp tim 60 giây và xử lý lệnh khẩn từ OGK-Server.

    Attributes:
        latest_policy_version: Phiên bản chính sách mới nhất máy chủ báo về.
        server_utc_iso: Mốc thời gian UTC chuẩn ISO-8601 từ máy chủ.
        clock_drift_sec: Độ lệch đồng hồ cục bộ so với máy chủ tính bằng giây.
        pending_commands: Danh sách lệnh khẩn nhận được trong chu kỳ này.
        policy_updated: `True` nếu đã tải và áp dụng bản chính sách mới trong nhịp tim.
    """

    latest_policy_version: int
    server_utc_iso: str
    clock_drift_sec: float
    pending_commands: list[dict[str, Any]]
    policy_updated: bool


@dataclass(frozen=True)
class EventFlushResult:
    """Kết quả đồng bộ các lô sự kiện ngoại tuyến lên OGK-Server.

    Attributes:
        batches_sent: Số lô sự kiện đã gửi và được máy chủ xác nhận thành công.
        events_attempted: Tổng số sự kiện trong các lô đã gửi thành công.
        accepted_count: Tổng số sự kiện mới được máy chủ ghi nhận.
        deduplicated_count: Tổng số sự kiện trùng `idempotency_key` đã được khử trùng.
        acked_count: Tổng số bản ghi trong `LocalStore` đã chuyển sang trạng thái `synced`.
    """

    batches_sent: int
    events_attempted: int
    accepted_count: int
    deduplicated_count: int
    acked_count: int


@dataclass(frozen=True)
class SyncCycleResult:
    """Kết quả thực thi một chu kỳ đồng bộ đầy đủ (khôi phục, dọn hạn, nhịp tim, đẩy sự kiện).

    Attributes:
        heartbeat: Kết quả gửi nhịp tim nếu thành công, hoặc `None` nếu lỗi trước hoặc trong nhịp tim.
        events: Kết quả đẩy lô sự kiện nếu thành công, hoặc `None` nếu chưa chạy hoặc gặp lỗi.
        purged_expired: Số bản ghi sự kiện quá hạn lưu trữ đã bị xóa trong chu kỳ.
        error: Ngoại lệ có thể phục hồi (`SyncError` hoặc `LocalStoreError`) nếu chu kỳ thất bại.
    """

    heartbeat: HeartbeatResult | None
    events: EventFlushResult | None
    purged_expired: int
    error: Exception | None


def _parse_utc_iso(raw: str) -> datetime:
    """Phân tích chuỗi thời gian ISO-8601 có múi giờ về đối tượng `datetime` UTC.

    Args:
        raw: Chuỗi thời gian chuẩn ISO-8601 (chấp nhận hậu tố `Z`).

    Returns:
        Đối tượng `datetime` đã chuẩn hóa về múi giờ UTC.

    Raises:
        ValueError: Nếu chuỗi rỗng, sai định dạng hoặc thiếu thông tin múi giờ.
    """
    normalized = raw.strip()
    if not normalized:
        raise ValueError("Chuỗi thời gian không được rỗng.")
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Chuỗi thời gian thiếu thông tin múi giờ: {raw!r}")
    return parsed.astimezone(timezone.utc)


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
        self._on_server_time: Callable[[str], None] | None = None
        self._closed = False
        self._stop_event: threading.Event | None = None
        self._thread: threading.Thread | None = None
        self._recovered_in_flight = False
        self._last_purge_monotonic: float | None = None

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
        """Dừng vòng lặp đồng bộ nền và đóng `httpx.Client` nội bộ nếu do `SyncClient` tạo."""
        with self._lock:
            if self._closed:
                return
        self.stop()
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

    def set_server_time_callback(self, callback: Callable[[str], None] | None) -> None:
        """Đăng ký nơi nhận UTC sau khi xác thực phản hồi Heartbeat."""
        with self._lock:
            self._on_server_time = callback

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
        *,
        individual_policy_key: bool = False,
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
                **({"individual_policy_key": True} if individual_policy_key else {}),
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

        return EnrollResult(credentials=saved, policy_key=data.get("policy_key"))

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

    def send_heartbeat(
        self,
        *,
        used_sec_today: int = 0,
        clock_drift_sec: float | None = None,
    ) -> HeartbeatResult:
        """Gửi nhịp tim tới `POST /commands/heartbeat`, cập nhật chính sách và xử lý lệnh khẩn.

        Args:
            used_sec_today: Tổng thời gian sử dụng trong ngày tính bằng giây (`>= 0`).
            clock_drift_sec: Độ lệch đồng hồ báo cáo thủ công (giây); truyền `None` để lấy
                giá trị đo được gần nhất từ `sync_state` (mặc định `0.0`).

        Returns:
            `HeartbeatResult` chứa phiên bản chính sách mới nhất, giờ máy chủ, độ lệch đồng hồ,
            danh sách lệnh chờ và cờ cập nhật chính sách.

        Raises:
            ValueError: Nếu `used_sec_today < 0` hoặc `clock_drift_sec` không phải số hợp lệ.
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu chưa ghép đôi thiết bị hoặc xác thực token thất bại.
            SyncNetworkError: Nếu lỗi kết nối hoặc máy chủ trả lỗi 5xx.
            SyncProtocolError: Nếu máy chủ trả mã khác 200 hoặc cấu trúc JSON không hợp lệ.
            PolicyIntegrityError: Nếu chính sách tải về sai chữ ký `HMAC-SHA256`.
            PolicyDowngradeError: Nếu chính sách tải về có phiên bản thấp hơn bản đang lưu.
        """
        if isinstance(used_sec_today, bool) or not isinstance(used_sec_today, int) or used_sec_today < 0:
            raise ValueError("used_sec_today phải là số nguyên >= 0.")

        creds = self._store.load_credentials()
        if creds is None:
            raise SyncAuthError("Thiết bị chưa được ghép đôi với OGK-Server.")

        info = self._store.get_policy_info()
        policy_version = info.policy_version if info is not None else 0

        if clock_drift_sec is not None:
            if isinstance(clock_drift_sec, bool) or not isinstance(clock_drift_sec, (int, float)):
                raise ValueError("clock_drift_sec phải là số thực.")
            reported_drift = float(clock_drift_sec)
        else:
            raw_drift = self._store.get_sync_state("last_clock_drift_sec")
            if raw_drift is None:
                reported_drift = 0.0
            else:
                try:
                    reported_drift = float(raw_drift)
                except ValueError:
                    logger.warning(
                        "Giá trị last_clock_drift_sec không hợp lệ (%r); dùng 0.0.",
                        raw_drift,
                    )
                    reported_drift = 0.0

        response = self._request_authenticated(
            "POST",
            "/commands/heartbeat",
            json_body={
                "device_id": creds.device_id,
                "policy_version": policy_version,
                "used_sec_today": int(used_sec_today),
                "clock_drift_sec": float(reported_drift),
            },
        )
        if response.status_code != 200:
            raise SyncProtocolError(
                f"Phản hồi bất thường từ POST /commands/heartbeat: HTTP {response.status_code}."
            )

        data = self._parse_json_dict(response, context="POST /commands/heartbeat")
        latest_policy_version = data.get("latest_policy_version")
        if (
            not isinstance(latest_policy_version, int)
            or isinstance(latest_policy_version, bool)
            or latest_policy_version < 0
        ):
            raise SyncProtocolError(
                "Phản hồi POST /commands/heartbeat thiếu hoặc sai kiểu 'latest_policy_version'."
            )

        server_utc_iso = data.get("server_utc_iso")
        if not isinstance(server_utc_iso, str) or not server_utc_iso.strip():
            raise SyncProtocolError(
                "Phản hồi POST /commands/heartbeat thiếu hoặc sai kiểu 'server_utc_iso'."
            )
        try:
            parsed_server_utc = _parse_utc_iso(server_utc_iso)
        except ValueError as exc:
            raise SyncProtocolError(
                f"Trường 'server_utc_iso' trong POST /commands/heartbeat không hợp lệ: {exc}"
            ) from exc

        raw_commands = data.get("pending_commands")
        if not isinstance(raw_commands, list):
            raise SyncProtocolError(
                "Phản hồi POST /commands/heartbeat thiếu hoặc sai kiểu danh sách 'pending_commands'."
            )
        pending_commands: list[dict[str, Any]] = []
        for raw_cmd in raw_commands:
            if not isinstance(raw_cmd, dict):
                raise SyncProtocolError(
                    "Mỗi phần tử trong 'pending_commands' phải là đối tượng từ điển."
                )
            pending_commands.append(dict(raw_cmd))

        measured_drift = (datetime.now(timezone.utc) - parsed_server_utc).total_seconds()
        self._store.set_sync_state("last_heartbeat_utc", server_utc_iso)
        self._store.set_sync_state("last_clock_drift_sec", f"{measured_drift:.3f}")

        with self._lock:
            time_cb = self._on_server_time
        if time_cb is not None:
            try:
                time_cb(server_utc_iso)
            except Exception:
                logger.exception("Không cập nhật được giờ tin cậy từ Heartbeat.")

        fetched_policy_in_heartbeat = False
        fetched_policy_version: int | None = None
        if latest_policy_version > policy_version or policy_version == 0:
            sync_res = self.fetch_and_apply_policy(synced_at_iso=server_utc_iso)
            policy_updated = True
            fetched_policy_in_heartbeat = True
            fetched_ver = getattr(getattr(sync_res, "policy", None), "policy_version", None)
            if isinstance(fetched_ver, int) and not isinstance(fetched_ver, bool):
                fetched_policy_version = fetched_ver
        else:
            self._store.touch_policy_sync(server_utc_iso)
            policy_updated = False

        for cmd in pending_commands:
            cmd_type = cmd.get("cmd_type")
            if cmd_type == UrgentCommandType.WIPE_CHILD_DATA.value:
                params = cmd.get("params")
                raw_child_id = params.get("child_id") if isinstance(params, dict) else None
                target_child_id = (
                    raw_child_id.strip()
                    if isinstance(raw_child_id, str) and raw_child_id.strip()
                    else creds.child_id
                )
                self._store.wipe_child_data(
                    child_id=target_child_id,
                    wipe_policy=True,
                    wipe_credentials=False,
                )
                fetched_policy_in_heartbeat = False
                fetched_policy_version = None
                with self._lock:
                    policy_cb = self._on_policy_updated
                if policy_cb is not None:
                    policy_cb(load_default_policy_6_11())
            elif cmd_type == UrgentCommandType.SYNC_POLICY_NOW.value:
                params = cmd.get("params")
                raw_target_ver = params.get("policy_version") if isinstance(params, dict) else None
                target_ver = (
                    raw_target_ver
                    if isinstance(raw_target_ver, int) and not isinstance(raw_target_ver, bool)
                    else None
                )
                needs_newer_version = (
                    target_ver is not None
                    and fetched_policy_version is not None
                    and target_ver > fetched_policy_version
                )
                if not fetched_policy_in_heartbeat or needs_newer_version:
                    sync_res = self.fetch_and_apply_policy(synced_at_iso=server_utc_iso)
                    policy_updated = True
                    fetched_policy_in_heartbeat = True
                    fetched_ver = getattr(getattr(sync_res, "policy", None), "policy_version", None)
                    if isinstance(fetched_ver, int) and not isinstance(fetched_ver, bool):
                        fetched_policy_version = fetched_ver

            with self._lock:
                cmd_cb = self._on_command
            if cmd_cb is not None:
                try:
                    cmd_cb(dict(cmd))
                except Exception:
                    logger.exception(
                        "Lỗi khi thực thi callback on_command cho lệnh %r.",
                        cmd_type,
                    )

        return HeartbeatResult(
            latest_policy_version=latest_policy_version,
            server_utc_iso=server_utc_iso,
            clock_drift_sec=measured_drift,
            pending_commands=pending_commands,
            policy_updated=policy_updated,
        )

    def flush_events(
        self,
        *,
        batch_size: int | None = None,
        max_batches: int = 10,
    ) -> EventFlushResult:
        """Đẩy các lô sự kiện `pending` từ `LocalStore` lên `POST /events/batch`.

        Nếu quá trình gửi hoặc giải mã phản hồi gặp lỗi, lô đang ở trạng thái `in_flight`
        được hoàn trả về `pending` (giữ nguyên `idempotency_key`) trước khi ném lại ngoại lệ.

        Args:
            batch_size: Số sự kiện tối đa mỗi lô; mặc định lấy `config.batch_size`.
            max_batches: Số lô tối đa gửi trong một lần gọi (`>= 1`).

        Returns:
            `EventFlushResult` tổng hợp số lô và số lượng sự kiện đã xử lý.

        Raises:
            ValueError: Nếu `batch_size < 1`, `max_batches < 1` hoặc sự kiện vi phạm `validate_strict()`.
            CertificatePinningError: Nếu chứng chỉ TLS máy chủ không khớp mã ghim.
            SyncAuthError: Nếu xác thực thiết bị thất bại.
            SyncNetworkError: Nếu lỗi kết nối hoặc máy chủ trả lỗi 5xx.
            SyncProtocolError: Nếu máy chủ trả lỗi 4xx khác hoặc JSON phản hồi không hợp lệ.
        """
        resolved_batch_size = self._config.batch_size if batch_size is None else batch_size
        if (
            isinstance(resolved_batch_size, bool)
            or not isinstance(resolved_batch_size, int)
            or resolved_batch_size < 1
        ):
            raise ValueError("batch_size phải là số nguyên >= 1.")
        if isinstance(max_batches, bool) or not isinstance(max_batches, int) or max_batches < 1:
            raise ValueError("max_batches phải là số nguyên >= 1.")

        batches_sent = 0
        events_attempted = 0
        accepted_count = 0
        deduplicated_count = 0
        acked_count = 0

        for _ in range(max_batches):
            batch_id, items = self._store.claim_pending_batch(limit=resolved_batch_size)
            if not items:
                break

            try:
                payload_items: list[dict[str, Any]] = []
                for item in items:
                    item.event.validate_strict()
                    payload_items.append(
                        {
                            "idempotency_key": item.idempotency_key,
                            "event": asdict(item.event),
                        }
                    )

                response = self._request_authenticated(
                    "POST",
                    "/events/batch",
                    json_body={"batch_id": batch_id, "items": payload_items},
                )
                if response.status_code != 200:
                    raise SyncProtocolError(
                        f"Phản hồi bất thường từ POST /events/batch: HTTP {response.status_code}."
                    )

                data = self._parse_json_dict(response, context="POST /events/batch")
                raw_accepted = data.get("accepted_count")
                raw_dedup = data.get("deduplicated_count")
                if (
                    not isinstance(raw_accepted, int)
                    or isinstance(raw_accepted, bool)
                    or raw_accepted < 0
                    or not isinstance(raw_dedup, int)
                    or isinstance(raw_dedup, bool)
                    or raw_dedup < 0
                ):
                    raise SyncProtocolError(
                        "Phản hồi POST /events/batch thiếu hoặc sai kiểu 'accepted_count'/'deduplicated_count'."
                    )

                raw_ack_keys = data.get("acknowledged_keys")
                ack_keys: list[str] | None = None
                if raw_ack_keys is not None:
                    if not isinstance(raw_ack_keys, list) or not all(
                        isinstance(key, str) and key.strip() for key in raw_ack_keys
                    ):
                        raise SyncProtocolError(
                            "Trường 'acknowledged_keys' trong POST /events/batch phải là danh sách chuỗi hợp lệ."
                        )
                    ack_keys = list(raw_ack_keys)
            except Exception:
                self._store.requeue_in_flight(batch_id)
                raise

            acked = self._store.ack_batch(batch_id, acknowledged_keys=ack_keys)
            batches_sent += 1
            events_attempted += len(items)
            accepted_count += raw_accepted
            deduplicated_count += raw_dedup
            acked_count += acked

            if len(items) < resolved_batch_size:
                break

        return EventFlushResult(
            batches_sent=batches_sent,
            events_attempted=events_attempted,
            accepted_count=accepted_count,
            deduplicated_count=deduplicated_count,
            acked_count=acked_count,
        )

    def sync_once(self, *, used_sec_today: int = 0) -> SyncCycleResult:
        """Thực thi một chu kỳ đồng bộ: khôi phục `in_flight`, dọn sự kiện quá hạn, gửi nhịp tim và đẩy lô sự kiện.

        Args:
            used_sec_today: Tổng thời gian sử dụng trong ngày tính bằng giây (`>= 0`).

        Returns:
            `SyncCycleResult` chứa kết quả từng bước và ngoại lệ `error` nếu có lỗi có thể phục hồi.

        Raises:
            ValueError: Nếu `used_sec_today < 0`.
        """
        if isinstance(used_sec_today, bool) or not isinstance(used_sec_today, int) or used_sec_today < 0:
            raise ValueError("used_sec_today phải là số nguyên >= 0.")

        purged = 0
        heartbeat: HeartbeatResult | None = None
        events: EventFlushResult | None = None
        try:
            with self._lock:
                should_recover = not self._recovered_in_flight
                now_mono = time.monotonic()
                should_purge = (
                    self._last_purge_monotonic is None
                    or (now_mono - self._last_purge_monotonic) >= 86400.0
                )

            if should_recover:
                self._store.requeue_in_flight()
                with self._lock:
                    self._recovered_in_flight = True

            if should_purge:
                purged = self._store.purge_expired_events(
                    retention_days=self._config.retention_days
                )
                with self._lock:
                    self._last_purge_monotonic = time.monotonic()

            heartbeat = self.send_heartbeat(used_sec_today=used_sec_today)
            events = self.flush_events()
            return SyncCycleResult(
                heartbeat=heartbeat,
                events=events,
                purged_expired=purged,
                error=None,
            )
        except (SyncError, LocalStoreError) as exc:
            logger.warning("Chu kỳ đồng bộ gặp lỗi có thể phục hồi: %s", exc)
            return SyncCycleResult(
                heartbeat=heartbeat,
                events=events,
                purged_expired=purged,
                error=exc,
            )

    def _run_loop(
        self,
        stop_event: threading.Event,
        used_sec_provider: Callable[[], int] | None,
    ) -> None:
        """Chạy vòng lặp đồng bộ nền định kỳ cho tới khi `stop_event` được bật.

        Args:
            stop_event: Cờ sự kiện báo hiệu dừng vòng lặp.
            used_sec_provider: Hàm cung cấp số giây đã dùng trong ngày (tùy chọn).
        """
        while not stop_event.is_set():
            used_sec = 0
            if used_sec_provider is not None:
                try:
                    used_sec = int(used_sec_provider())
                except Exception:
                    logger.exception("Lỗi khi đọc used_sec_provider trong vòng lặp đồng bộ.")
                    used_sec = 0
            try:
                self.sync_once(used_sec_today=used_sec)
            except Exception:
                logger.exception("Lỗi không mong đợi trong vòng lặp đồng bộ nền.")
            if stop_event.wait(self._config.heartbeat_interval_sec):
                break

    def start(self, *, used_sec_provider: Callable[[], int] | None = None) -> None:
        """Khởi động luồng nền đồng bộ định kỳ theo `config.heartbeat_interval_sec`.

        Args:
            used_sec_provider: Hàm trả về số giây sử dụng trong ngày mỗi chu kỳ (tùy chọn).

        Raises:
            RuntimeError: Nếu `SyncClient` đã đóng hoặc vòng lặp nền đang chạy.
        """
        with self._lock:
            if self._closed:
                raise RuntimeError("Không thể khởi động vòng lặp đồng bộ sau khi SyncClient đã đóng.")
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("Vòng lặp đồng bộ nền đang chạy.")

            stop_event = threading.Event()
            self._stop_event = stop_event
            self._recovered_in_flight = False
            self._last_purge_monotonic = None

            thread = threading.Thread(
                target=self._run_loop,
                args=(stop_event, used_sec_provider),
                name="ogk-sync-loop",
                daemon=True,
            )
            self._thread = thread
            thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Dừng luồng đồng bộ nền một cách an toàn và chờ luồng kết thúc.

        Args:
            timeout: Thời gian chờ tối đa khi gọi `thread.join()` tính bằng giây (`>= 0`).

        Raises:
            ValueError: Nếu `timeout < 0`.
        """
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout < 0:
            raise ValueError("timeout phải là số thực >= 0.")

        with self._lock:
            stop_event = self._stop_event
            thread = self._thread
            self._stop_event = None
            self._thread = None

        if stop_event is not None:
            stop_event.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=float(timeout))
