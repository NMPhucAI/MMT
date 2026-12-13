"""
Server giả lập HTTPS TLS 1.2+ tối giản (Mock Server) dành riêng cho Thành viên 1 (TV1).
Chạy độc lập để TV1 tự kiểm thử đồng bộ đầu-cuối qua loopback TLS thật:
1. Ghép đôi mã 8 ký tự (`POST /enroll`)
2. Làm mới token (`POST /auth/refresh`)
3. Nhịp tim 60s & nhận lệnh khẩn (`POST /commands/heartbeat`)
4. Tải chính sách có chữ ký HMAC-SHA256 (`GET /policy`)
5. Đồng bộ lô sự kiện ngoại tuyến có kiểm tra idempotency_key (`POST /events/batch`)
mà KHÔNG cần đợi Thành viên 3 hoàn thiện OGK-Server thật.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
from pathlib import Path
import secrets
import shutil
import ssl
import sys
import tempfile
import threading
import time
from typing import Any
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from agent.shared.contracts import EventRecord, PolicyPayload, SignedPolicyEnvelope

logger = logging.getLogger(__name__)

_DEFAULT_MOCK_POLICY_PATH = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
_EXPECTED_SOCKET_ERRORS = (
    ssl.SSLError,
    ConnectionResetError,
    ConnectionAbortedError,
    BrokenPipeError,
    TimeoutError,
    OSError,
)


@dataclass(frozen=True)
class TlsCertificateMaterial:
    """Thông tin tệp chứng chỉ TLS tự ký và mã băm SHA-256 dạng hex.

    Attributes:
        cert_path: Đường dẫn tới tệp chứng chỉ PEM (`server.crt`).
        key_path: Đường dẫn tới tệp khóa riêng PEM (`server.key`).
        sha256_hex: Chuỗi hex SHA-256 (64 ký tự) của chứng chỉ DER.
    """

    cert_path: Path
    key_path: Path
    sha256_hex: str


def _utc_now_iso() -> str:
    """Trả về mốc thời gian UTC hiện tại theo chuẩn ISO-8601 kết thúc bằng `Z`.

    Returns:
        Chuỗi thời gian UTC ISO-8601.
    """
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _load_default_mock_policy_payload() -> PolicyPayload:
    """Nạp đối tượng `PolicyPayload` mặc định từ `agent/shared/mock_policy.json`.

    Returns:
        Đối tượng `PolicyPayload` được khởi tạo từ dữ liệu mẫu.

    Raises:
        OSError: Nếu không đọc được tệp `mock_policy.json`.
        json.JSONDecodeError: Nếu nội dung JSON không hợp lệ.
        KeyError: Nếu thiếu khóa `payload`.
    """
    raw = json.loads(_DEFAULT_MOCK_POLICY_PATH.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def build_signed_mock_policy(secret: str = "dev-hmac-secret") -> dict[str, Any]:
    """Tạo gói chính sách mẫu đã ký HMAC-SHA256 từ tệp `mock_policy.json`.

    Args:
        secret: Khóa bí mật dùng để ký HMAC-SHA256 (mặc định: `"dev-hmac-secret"`).

    Returns:
        Từ điển gồm hai khóa `payload` (dữ liệu chính sách) và `hmac_sha256` (chữ ký hex).

    Raises:
        OSError: Nếu không đọc được tệp `agent/shared/mock_policy.json`.
        json.JSONDecodeError: Nếu nội dung tệp mẫu không phải JSON hợp lệ.
        KeyError: Nếu tệp mẫu thiếu khóa `payload`.
    """
    raw = json.loads(_DEFAULT_MOCK_POLICY_PATH.read_text(encoding="utf-8"))
    payload = PolicyPayload(**raw["payload"])
    envelope = SignedPolicyEnvelope.sign(payload, secret)
    return {
        "payload": raw["payload"],
        "hmac_sha256": envelope.hmac_sha256,
    }


def generate_self_signed_cert(
    output_dir: Path,
    common_name: str = "127.0.0.1",
    san_ips: tuple[str, ...] = ("127.0.0.1",),
    san_dns: tuple[str, ...] = ("localhost",),
    valid_days: int = 7,
) -> TlsCertificateMaterial:
    """Sinh cặp chứng chỉ X.509 tự ký ECDSA P-256 dùng cho kiểm thử TLS cục bộ.

    Args:
        output_dir: Thư mục đích để ghi `server.crt` và `server.key`.
        common_name: Giá trị Common Name (CN) của chủ thể chứng chỉ.
        san_ips: Danh sách địa chỉ IP đưa vào phần mở rộng SubjectAlternativeName.
        san_dns: Danh sách tên miền đưa vào phần mở rộng SubjectAlternativeName.
        valid_days: Số ngày hiệu lực của chứng chỉ (phải >= 1).

    Returns:
        Đối tượng `TlsCertificateMaterial` chứa đường dẫn tệp và mã SHA-256 DER.

    Raises:
        ValueError: Nếu `valid_days < 1` hoặc địa chỉ IP trong `san_ips` không hợp lệ.
        OSError: Nếu không thể ghi tệp chứng chỉ hoặc khóa riêng ra đĩa.
    """
    if valid_days < 1:
        raise ValueError("valid_days phải >= 1")

    output_dir.mkdir(parents=True, exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])

    san_entries: list[x509.GeneralName] = [
        x509.IPAddress(ipaddress.ip_address(ip_str)) for ip_str in san_ips
    ]
    san_entries.extend(x509.DNSName(dns_name) for dns_name in san_dns)

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=valid_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    cert = builder.sign(private_key=private_key, algorithm=hashes.SHA256())
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_path = output_dir / "server.crt"
    key_path = output_dir / "server.key"
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)

    sha256_hex = hashlib.sha256(cert_der).hexdigest()
    return TlsCertificateMaterial(cert_path=cert_path, key_path=key_path, sha256_hex=sha256_hex)


class _QuietThreadingHTTPSServer(ThreadingHTTPServer):
    """ThreadingHTTPServer tùy biến bỏ qua lỗi ngắt kết nối TLS/socket từ phía client."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
        owner: MockSyncServer,
    ) -> None:
        """Khởi tạo HTTP server đa luồng gắn với `MockSyncServer`.

        Args:
            server_address: Cặp `(host, port)` để lắng nghe.
            request_handler_class: Lớp xử lý HTTP kế thừa `BaseHTTPRequestHandler`.
            owner: Thực thể `MockSyncServer` giữ trạng thái dùng chung.
        """
        self.owner = owner
        super().__init__(server_address, request_handler_class)

    def handle_error(self, request: Any, client_address: Any) -> None:
        """Ghi nhận lỗi xử lý yêu cầu mà không làm bẩn stderr khi client ngắt kết nối TLS.

        Args:
            request: Đối tượng socket của kết nối lỗi.
            client_address: Địa chỉ `(host, port)` của client.
        """
        _, exc, _ = sys.exc_info()
        if isinstance(exc, _EXPECTED_SOCKET_ERRORS):
            logger.debug("Bỏ qua lỗi ngắt kết nối từ %s: %s", client_address, exc)
            return
        logger.exception("Lỗi không mong đợi khi xử lý kết nối từ %s", client_address)


def _make_request_handler() -> type[BaseHTTPRequestHandler]:
    """Tạo lớp `BaseHTTPRequestHandler` ủy quyền xử lý về `MockSyncServer`.

    Returns:
        Lớp handler dùng cho `_QuietThreadingHTTPSServer`.
    """

    class _MockSyncRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            """Tắt log mặc định ra stderr trong quá trình chạy unit test."""
            logger.debug(format, *args)

        def _read_json_body(self) -> dict[str, Any] | None:
            """Đọc và giải mã thân yêu cầu JSON.

            Returns:
                Từ điển JSON hoặc `None` nếu nội dung rỗng/không hợp lệ.
            """
            raw_len = self.headers.get("Content-Length", "0")
            try:
                content_len = int(raw_len)
            except ValueError:
                return None
            if content_len < 0:
                return None
            if content_len == 0:
                return {}
            raw_bytes = self.rfile.read(content_len)
            try:
                parsed = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            if not isinstance(parsed, dict):
                return None
            return parsed

        def _send_json(self, status_code: int, body: dict[str, Any]) -> None:
            """Gửi phản hồi JSON với `Content-Length` chính xác cho HTTP/1.1.

            Args:
                status_code: Mã trạng thái HTTP.
                body: Dữ liệu JSON cần trả về.
            """
            encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(encoded)
            self.close_connection = True

        def do_GET(self) -> None:
            """Xử lý các yêu cầu HTTP GET tới mock server."""
            assert isinstance(self.server, _QuietThreadingHTTPSServer)
            owner = self.server.owner
            path = urlparse(self.path).path
            status_code, payload = owner._handle_http_request(
                method="GET",
                path=path,
                headers=dict(self.headers.items()),
                body=None,
            )
            self._send_json(status_code, payload)

        def do_POST(self) -> None:
            """Xử lý các yêu cầu HTTP POST tới mock server."""
            assert isinstance(self.server, _QuietThreadingHTTPSServer)
            owner = self.server.owner
            path = urlparse(self.path).path
            body = self._read_json_body()
            status_code, payload = owner._handle_http_request(
                method="POST",
                path=path,
                headers=dict(self.headers.items()),
                body=body,
            )
            self._send_json(status_code, payload)

    return _MockSyncRequestHandler


class MockSyncServer:
    """Máy chủ HTTPS TLS 1.2+ giả lập các API đồng bộ của OGK-Server cho TV1."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        hmac_secret: str = "dev-hmac-secret",
        cert_material: TlsCertificateMaterial | None = None,
        work_dir: Path | None = None,
    ) -> None:
        """Khởi tạo cấu hình và trạng thái nội bộ cho máy chủ giả lập HTTPS.

        Args:
            host: Địa chỉ IP hoặc hostname lắng nghe (mặc định: `"127.0.0.1"`).
            port: Cổng TCP lắng nghe (`0` để hệ điều hành tự cấp cổng trống).
            hmac_secret: Khóa bí mật ký `SignedPolicyEnvelope`.
            cert_material: Vật liệu chứng chỉ TLS có sẵn (nếu `None` sẽ tự sinh).
            work_dir: Thư mục lưu chứng chỉ tự sinh nếu không truyền `cert_material`.
        """
        self._host = host
        self._port = port
        self._hmac_secret = hmac_secret
        self._lock = threading.RLock()

        self._owned_temp_dir: Path | None = None
        if cert_material is not None:
            self._cert_material = cert_material
        elif work_dir is not None:
            self._cert_material = self._generate_cert_in_dir(work_dir)
        else:
            temp_path = Path(tempfile.mkdtemp(prefix="ogk_mock_sync_"))
            self._owned_temp_dir = temp_path
            self._cert_material = self._generate_cert_in_dir(temp_path)

        self._server: _QuietThreadingHTTPSServer | None = None
        self._thread: threading.Thread | None = None
        self._bound_port: int = 0

        self._http_request_count: int = 0
        self._policy_payload: PolicyPayload = _load_default_mock_policy_payload()
        self._tamper_hmac: bool = False
        self._enroll_codes: dict[str, dict[str, Any]] = {}
        self._devices: dict[str, dict[str, Any]] = {}
        self._access_tokens: dict[str, str] = {}
        self._command_queues: dict[str, list[dict[str, Any]]] = {}
        self._stored_events: dict[str, dict[str, Any]] = {}
        self._event_failures: list[dict[str, Any]] = []

    def _generate_cert_in_dir(self, target_dir: Path) -> TlsCertificateMaterial:
        """Sinh chứng chỉ tự ký phù hợp với `self._host` vào thư mục chỉ định.

        Args:
            target_dir: Thư mục chứa tệp chứng chỉ sinh ra.

        Returns:
            Đối tượng `TlsCertificateMaterial` vừa tạo.
        """
        san_ips: tuple[str, ...] = ("127.0.0.1",)
        try:
            addr = ipaddress.ip_address(self._host)
            if not addr.is_unspecified:
                san_ips = (str(addr),)
        except ValueError:
            san_ips = ("127.0.0.1",)
        return generate_self_signed_cert(
            output_dir=target_dir,
            common_name=self._host,
            san_ips=san_ips,
            san_dns=("localhost",),
        )

    @property
    def base_url(self) -> str:
        """Trả về URL gốc HTTPS của máy chủ đang chạy.

        Returns:
            Chuỗi URL dạng `https://<host>:<port>`.

        Raises:
            RuntimeError: Nếu máy chủ chưa được khởi động bằng `start()`.
        """
        with self._lock:
            if self._server is None or self._bound_port <= 0:
                raise RuntimeError("MockSyncServer chưa được khởi động.")
            return f"https://{self._host}:{self._bound_port}"

    @property
    def cert_sha256(self) -> str:
        """Trả về mã băm SHA-256 (hex) của chứng chỉ máy chủ.

        Returns:
            Chuỗi hex SHA-256 64 ký tự.
        """
        return self._cert_material.sha256_hex

    @property
    def cert_path(self) -> Path:
        """Trả về đường dẫn tới tệp chứng chỉ PEM của máy chủ.

        Returns:
            Đường dẫn `Path` tới `server.crt`.
        """
        return self._cert_material.cert_path

    @property
    def http_request_count(self) -> int:
        """Số lượng yêu cầu HTTP đã đi tới tầng handler sau khi bắt tay TLS thành công.

        Returns:
            Số nguyên đếm yêu cầu HTTP.
        """
        with self._lock:
            return self._http_request_count

    @property
    def stored_events(self) -> dict[str, dict[str, Any]]:
        """Bản sao các sự kiện đã được máy chủ lưu trữ theo `idempotency_key`.

        Returns:
            Từ điển ánh xạ `idempotency_key` sang bản sao sự kiện 7 trường.
        """
        with self._lock:
            return {key: dict(val) for key, val in self._stored_events.items()}

    def start(self) -> None:
        """Khởi động máy chủ HTTPS TLS 1.2+ trên luồng nền."""
        with self._lock:
            if self._server is not None:
                return
            if self._owned_temp_dir is not None and not self._cert_material.cert_path.exists():
                self._cert_material = self._generate_cert_in_dir(self._owned_temp_dir)

            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_ctx.load_cert_chain(
                certfile=str(self._cert_material.cert_path),
                keyfile=str(self._cert_material.key_path),
            )

            httpd = _QuietThreadingHTTPSServer(
                (self._host, self._port),
                _make_request_handler(),
                owner=self,
            )
            httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
            self._bound_port = int(httpd.server_address[1])
            thread = threading.Thread(
                target=httpd.serve_forever,
                name="ogk-mock-sync-server",
                daemon=True,
            )
            self._server = httpd
            self._thread = thread
            thread.start()

    def stop(self) -> None:
        """Dừng máy chủ HTTPS, đóng socket lắng nghe và dọn thư mục tạm nội bộ."""
        with self._lock:
            httpd = self._server
            thread = self._thread
            temp_dir = self._owned_temp_dir
            self._server = None
            self._thread = None
            self._bound_port = 0

        if httpd is not None:
            httpd.shutdown()
            if thread is not None:
                thread.join(timeout=5.0)
            httpd.server_close()

        if temp_dir is not None and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)

    def __enter__(self) -> MockSyncServer:
        """Khởi động máy chủ khi vào khối `with`.

        Returns:
            Chính thực thể `MockSyncServer`.
        """
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Dừng máy chủ khi thoát khối `with`."""
        self.stop()

    def issue_enroll_code(
        self,
        child_id: str = "child-demo-binh",
        code: str | None = None,
        ttl_sec: int = 600,
    ) -> str:
        """Cấp mã ghép đôi 8 ký tự dùng một lần cho thiết bị mới.

        Args:
            child_id: Định danh hồ sơ trẻ gắn với mã ghép đôi.
            code: Mã 8 ký tự chỉ định sẵn (nếu `None` sẽ sinh ngẫu nhiên).
            ttl_sec: Thời gian sống của mã tính bằng giây (cho phép âm để giả lập hết hạn).

        Returns:
            Chuỗi mã ghép đôi 8 ký tự đã chuẩn hóa.

        Raises:
            ValueError: Nếu mã chỉ định không đủ hoặc vượt quá 8 ký tự sau khi cắt khoảng trắng.
        """
        if code is None:
            alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
            normalized = "".join(secrets.choice(alphabet) for _ in range(8))
        else:
            normalized = code.strip().upper()
            if len(normalized) != 8:
                raise ValueError("Mã ghép đôi phải gồm đúng 8 ký tự.")

        with self._lock:
            self._enroll_codes[normalized] = {
                "child_id": child_id,
                "expires_at": time.time() + ttl_sec,
                "used": False,
            }
        return normalized

    def set_policy(self, payload: PolicyPayload, tamper_hmac: bool = False) -> None:
        """Cập nhật chính sách hiện hành mà `GET /policy` và `heartbeat` trả về.

        Args:
            payload: Nội dung `PolicyPayload` mới.
            tamper_hmac: Nếu `True`, làm sai lệch 1 ký tự hex cuối của chữ ký HMAC.
        """
        with self._lock:
            self._policy_payload = payload
            self._tamper_hmac = tamper_hmac

    def queue_command(
        self,
        device_id: str,
        cmd_type: str,
        params: dict[str, Any] | None = None,
        issued_by: str = "Parent",
    ) -> dict[str, Any]:
        """Đưa một lệnh khẩn vào hàng chờ của thiết bị để giao qua heartbeat kế tiếp.

        Args:
            device_id: Định danh thiết bị nhận lệnh.
            cmd_type: Loại lệnh (ví dụ giá trị từ `UrgentCommandType`).
            params: Tham số kèm theo lệnh (mặc định `{}`).
            issued_by: Tên người phát lệnh phục vụ minh bạch NT4/NT5.

        Returns:
            Bản sao từ điển lệnh vừa được đưa vào hàng chờ.
        """
        command = {
            "cmd_id": f"cmd-{secrets.token_hex(6)}",
            "cmd_type": cmd_type,
            "params": dict(params) if params is not None else {},
            "issued_by": issued_by,
        }
        with self._lock:
            self._command_queues.setdefault(device_id, []).append(command)
        return dict(command)

    def expire_access_token(self, device_id: str) -> None:
        """Đánh dấu `access_token` hiện tại của thiết bị là đã hết hạn (gây HTTP 401).

        Args:
            device_id: Định danh thiết bị cần làm hết hạn access token.

        Raises:
            KeyError: Nếu `device_id` chưa từng được ghép đôi trên máy chủ.
        """
        with self._lock:
            device = self._devices.get(device_id)
            if device is None:
                raise KeyError(f"Không tìm thấy thiết bị: {device_id}")
            device["access_expired"] = True

    def revoke_device(self, device_id: str) -> None:
        """Thu hồi quyền truy cập của thiết bị (từ chối cả access token và refresh token).

        Args:
            device_id: Định danh thiết bị cần thu hồi.

        Raises:
            KeyError: Nếu `device_id` chưa từng được ghép đôi trên máy chủ.
        """
        with self._lock:
            device = self._devices.get(device_id)
            if device is None:
                raise KeyError(f"Không tìm thấy thiết bị: {device_id}")
            device["revoked"] = True

    def inject_events_failure(
        self,
        status_code: int = 500,
        store_before_fail: bool = False,
        count: int = 1,
    ) -> None:
        """Chèn lỗi giả lập cho `count` lần gọi `POST /events/batch` tiếp theo.

        Args:
            status_code: Mã lỗi HTTP sẽ trả về (mặc định `500`).
            store_before_fail: Nếu `True`, lưu các sự kiện hợp lệ vào `stored_events`
                trước khi trả mã lỗi để kiểm thử khử trùng `idempotency_key`.
            count: Số lần gọi `POST /events/batch` liên tiếp bị áp dụng lỗi này.

        Raises:
            ValueError: Nếu `count < 1`.
        """
        if count < 1:
            raise ValueError("count phải >= 1")
        with self._lock:
            self._event_failures.append(
                {
                    "status_code": status_code,
                    "store_before_fail": store_before_fail,
                    "remaining": count,
                }
            )

    def _authenticate_bearer(self, headers: dict[str, str]) -> dict[str, Any] | None:
        """Xác thực header `Authorization: Bearer <access_token>` dưới khóa đồng bộ.

        Args:
            headers: Từ điển HTTP headers của yêu cầu.

        Returns:
            Bản ghi thiết bị nếu hợp lệ và chưa hết hạn/thu hồi, ngược lại `None`.
        """
        auth_header = ""
        for key, value in headers.items():
            if key.lower() == "authorization":
                auth_header = value.strip()
                break
        if not auth_header.lower().startswith("bearer "):
            return None
        token = auth_header[7:].strip()
        if not token:
            return None

        device_id = self._access_tokens.get(token)
        if not device_id:
            return None
        device = self._devices.get(device_id)
        if device is None:
            return None
        if device["revoked"] or device["access_expired"]:
            return None
        if time.time() > float(device["token_expires_at_epoch"]):
            return None
        return device

    def _handle_http_request(
        self,
        *,
        method: str,
        path: str,
        headers: dict[str, str],
        body: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any]]:
        """Điều phối yêu cầu HTTP đã qua bắt tay TLS tới endpoint tương ứng.

        Args:
            method: Phương thức HTTP (`"GET"` hoặc `"POST"`).
            path: Đường dẫn URL (ví dụ `"/enroll"`).
            headers: Từ điển HTTP headers.
            body: Dữ liệu JSON đã giải mã cho yêu cầu POST, hoặc `None` nếu GET/lỗi JSON.

        Returns:
            Cặp `(status_code, json_body)`.
        """
        with self._lock:
            self._http_request_count += 1

            if method == "POST" and path == "/enroll":
                return self._handle_enroll(body)
            if method == "POST" and path == "/auth/refresh":
                return self._handle_refresh(body)
            if method == "POST" and path == "/commands/heartbeat":
                return self._handle_heartbeat(headers, body)
            if method == "GET" and path == "/policy":
                return self._handle_get_policy(headers)
            if method == "POST" and path == "/events/batch":
                return self._handle_events_batch(headers, body)
            return 404, {"detail": f"Endpoint không tồn tại: {method} {path}"}

    def _handle_enroll(self, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        """Xử lý `POST /enroll` kiểm tra mã 8 ký tự, hạn dùng và tính dùng một lần."""
        if body is None:
            return 400, {"detail": "Payload JSON không hợp lệ."}

        raw_code = body.get("enroll_code")
        fingerprint = body.get("device_fingerprint")
        hostname = body.get("hostname")

        if not isinstance(raw_code, str) or len(raw_code.strip()) != 8:
            return 400, {"detail": "enroll_code phải gồm đúng 8 ký tự."}
        if not isinstance(fingerprint, str) or not fingerprint.strip():
            return 400, {"detail": "Thiếu device_fingerprint hợp lệ."}
        if not isinstance(hostname, str) or not hostname.strip():
            return 400, {"detail": "Thiếu hostname hợp lệ."}

        normalized_code = raw_code.strip().upper()
        entry = self._enroll_codes.get(normalized_code)
        if entry is None:
            return 400, {"detail": "Mã ghép đôi không tồn tại."}
        if entry["used"]:
            return 400, {"detail": "Mã ghép đôi đã được sử dụng."}
        if time.time() > float(entry["expires_at"]):
            return 410, {"detail": "Mã ghép đôi đã hết hạn."}

        entry["used"] = True
        device_id = f"dev-{secrets.token_hex(8)}"
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        expires_at_dt = datetime.now(timezone.utc) + timedelta(minutes=15)
        token_expires_at = expires_at_dt.isoformat().replace("+00:00", "Z")

        self._devices[device_id] = {
            "device_id": device_id,
            "child_id": entry["child_id"],
            "device_fingerprint": fingerprint.strip(),
            "hostname": hostname.strip(),
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_expires_at": token_expires_at,
            "token_expires_at_epoch": expires_at_dt.timestamp(),
            "access_expired": False,
            "revoked": False,
        }
        self._access_tokens[access_token] = device_id

        return 200, {
            "device_id": device_id,
            "child_id": entry["child_id"],
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_expires_at": token_expires_at,
        }

    def _handle_refresh(self, body: dict[str, Any] | None) -> tuple[int, dict[str, Any]]:
        """Xử lý `POST /auth/refresh` xoay cặp access/refresh token cho thiết bị."""
        if body is None:
            return 400, {"detail": "Payload JSON không hợp lệ."}

        device_id = body.get("device_id")
        refresh_token = body.get("refresh_token")
        if not isinstance(device_id, str) or not isinstance(refresh_token, str):
            return 401, {"detail": "Thiếu device_id hoặc refresh_token."}

        device = self._devices.get(device_id)
        if device is None or device["revoked"]:
            return 401, {"detail": "Thiết bị không hợp lệ hoặc đã bị thu hồi."}
        if not hmac.compare_digest(str(device["refresh_token"]), refresh_token):
            return 401, {"detail": "refresh_token không khớp."}

        old_access = str(device["access_token"])
        self._access_tokens.pop(old_access, None)

        new_access = secrets.token_urlsafe(32)
        new_refresh = secrets.token_urlsafe(32)
        expires_at_dt = datetime.now(timezone.utc) + timedelta(minutes=15)
        token_expires_at = expires_at_dt.isoformat().replace("+00:00", "Z")

        device["access_token"] = new_access
        device["refresh_token"] = new_refresh
        device["token_expires_at"] = token_expires_at
        device["token_expires_at_epoch"] = expires_at_dt.timestamp()
        device["access_expired"] = False
        self._access_tokens[new_access] = device_id

        return 200, {
            "device_id": device_id,
            "child_id": device["child_id"],
            "access_token": new_access,
            "refresh_token": new_refresh,
            "token_expires_at": token_expires_at,
        }

    def _handle_heartbeat(
        self,
        headers: dict[str, str],
        body: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any]]:
        """Xử lý `POST /commands/heartbeat` trả phiên bản chính sách và lệnh chờ."""
        device = self._authenticate_bearer(headers)
        if device is None:
            return 401, {"detail": "Access token thiếu, hết hạn hoặc đã thu hồi."}
        if body is None:
            return 400, {"detail": "Payload JSON không hợp lệ."}

        req_device_id = body.get("device_id")
        if req_device_id is not None and req_device_id != device["device_id"]:
            return 401, {"detail": "device_id không khớp với token xác thực."}

        pending = self._command_queues.pop(str(device["device_id"]), [])
        return 200, {
            "latest_policy_version": self._policy_payload.policy_version,
            "server_utc_iso": _utc_now_iso(),
            "pending_commands": pending,
        }

    def _handle_get_policy(self, headers: dict[str, str]) -> tuple[int, dict[str, Any]]:
        """Xử lý `GET /policy` trả gói chính sách `SignedPolicyEnvelope`."""
        device = self._authenticate_bearer(headers)
        if device is None:
            return 401, {"detail": "Access token thiếu, hết hạn hoặc đã thu hồi."}

        envelope = SignedPolicyEnvelope.sign(self._policy_payload, self._hmac_secret)
        hmac_hex = envelope.hmac_sha256
        if self._tamper_hmac:
            flipped = "0" if hmac_hex[-1] != "0" else "1"
            hmac_hex = hmac_hex[:-1] + flipped

        return 200, {
            "payload": asdict(self._policy_payload),
            "hmac_sha256": hmac_hex,
        }

    def _handle_events_batch(
        self,
        headers: dict[str, str],
        body: dict[str, Any] | None,
    ) -> tuple[int, dict[str, Any]]:
        """Xử lý `POST /events/batch` kiểm tra chặt 7 trường F3 và khử trùng lô sự kiện."""
        device = self._authenticate_bearer(headers)
        if device is None:
            return 401, {"detail": "Access token thiếu, hết hạn hoặc đã thu hồi."}
        if body is None or not isinstance(body.get("items"), list):
            return 422, {"detail": "Thiếu danh sách items hợp lệ."}

        items: list[Any] = body["items"]
        validated: list[tuple[str, dict[str, Any]]] = []
        for item in items:
            if not isinstance(item, dict):
                return 422, {"detail": "Mỗi phần tử trong items phải là JSON object."}
            idem_key = item.get("idempotency_key")
            raw_event = item.get("event")
            if not isinstance(idem_key, str) or not idem_key.strip():
                return 422, {"detail": "Thiếu idempotency_key hợp lệ."}
            if not isinstance(raw_event, dict):
                return 422, {"detail": "Thiếu đối tượng event hợp lệ."}
            try:
                record = EventRecord(**raw_event)
                record.validate_strict()
            except (TypeError, ValueError) as exc:
                return 422, {"detail": f"EventRecord không hợp lệ: {exc}"}
            validated.append((idem_key, asdict(record)))

        failure_spec: dict[str, Any] | None = None
        if self._event_failures:
            failure_spec = self._event_failures[0]
            failure_spec["remaining"] -= 1
            if failure_spec["remaining"] <= 0:
                self._event_failures.pop(0)

        if failure_spec is not None and not failure_spec["store_before_fail"]:
            return int(failure_spec["status_code"]), {"detail": "Lỗi giả lập trên server."}

        accepted_count = 0
        deduplicated_count = 0
        acknowledged_keys: list[str] = []
        for idem_key, event_dict in validated:
            if idem_key in self._stored_events:
                deduplicated_count += 1
            else:
                self._stored_events[idem_key] = event_dict
                accepted_count += 1
            acknowledged_keys.append(idem_key)

        if failure_spec is not None and failure_spec["store_before_fail"]:
            return int(failure_spec["status_code"]), {"detail": "Lỗi giả lập sau khi đã lưu lô sự kiện."}

        return 200, {
            "accepted_count": accepted_count,
            "deduplicated_count": deduplicated_count,
            "acknowledged_keys": acknowledged_keys,
        }


def main(argv: list[str] | None = None) -> None:
    """Điểm vào CLI nhẹ để chạy `MockSyncServer` độc lập phục vụ kiểm thử thủ công.

    Args:
        argv: Danh sách tham số dòng lệnh (mặc định đọc từ `sys.argv`).
    """
    parser = argparse.ArgumentParser(description="Chạy máy chủ HTTPS giả lập OGK MockSyncServer.")
    parser.add_argument("--host", default="127.0.0.1", help="Địa chỉ lắng nghe (mặc định: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="Cổng HTTPS lắng nghe (mặc định: 8443)")
    parser.add_argument("--secret", default="dev-hmac-secret", help="Khóa bí mật HMAC cho chính sách")
    args = parser.parse_args(argv)

    with MockSyncServer(host=args.host, port=args.port, hmac_secret=args.secret) as server:
        demo_code = server.issue_enroll_code()
        print(f"MockSyncServer đang chạy tại: {server.base_url}")
        print(f"SHA-256 chứng chỉ TLS: {server.cert_sha256}")
        print(f"Đường dẫn chứng chỉ PEM: {server.cert_path}")
        print(f"Mã ghép đôi mẫu (600s): {demo_code}")
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            print("Đang dừng MockSyncServer...")


if __name__ == "__main__":
    main()
