"""Tầng truyền tải HTTPS TLS 1.2+ kèm ghim chứng chỉ SHA-256 và cấu hình đồng bộ cho OGK-Agent."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import hashlib
import hmac
import os
from pathlib import Path
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import httpcore
from httpcore._backends.base import SOCKET_OPTION, NetworkStream
from httpcore._backends.sync import SyncStream
import httpx

from agent.shared.config import AgentConfig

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
