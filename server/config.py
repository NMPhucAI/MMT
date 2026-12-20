from __future__ import annotations
from dataclasses import dataclass
import os
from pathlib import Path
from server.security_and_schemas import load_aes_gcm_key_from_env

def _load_dotenv_if_present(env_path: Path | None = None) -> None:
    target = (
        env_path
        if env_path is not None
        else Path(__file__).resolve().parents[1] / ".env"
    )

    if not target.is_file():
        return
    
    with open(target, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            
            if "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip()
            if not key:
                continue

            if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
                value = value[1:-1]

            os.environ.setdefault(key, value)

_DEFAULT_CATALOG_PATH = (
    Path(__file__).resolve().parents[1] / "agent" / "net_sync" / "catalog_200.json"
)


@dataclass(frozen=True)
class ServerSettings:
    dev_mode: bool
    host: str
    port: int
    db_url: str
    policy_hmac_secret: str
    aes_gcm_key: bytes
    # Dự phòng tương thích .env.example; phiên web & token thiết bị dùng opaque token băm SHA-256
    # lưu trong SQLite để thu hồi tức thời phía server (không dùng JWT stateless).
    jwt_secret: str = ""

    tls_cert_path: Path | None = None
    tls_key_path: Path | None = None
    retention_days: int = 90
    enroll_code_ttl_sec: int = 600
    device_token_ttl_min: int = 15
    session_ttl_hours: int = 12
    cookie_secure: bool = True
    catalog_json_path: Path = _DEFAULT_CATALOG_PATH

    def __post_init__(self) -> None:
        """Kiểm tra ràng buộc an toàn ngay khi khởi tạo (Fail-fast)."""
        if not (1 <= self.port <= 65535):
            raise ValueError(f"OGK_SERVER_PORT phải nằm trong 1..65535, nhận: {self.port}")
        if not self.db_url.strip():
            raise ValueError("OGK_DB_URL không được rỗng.")
        if not self.policy_hmac_secret.strip():
            raise ValueError("OGK_POLICY_HMAC_SECRET không được rỗng.")
        if not self.dev_mode:
            if len(self.policy_hmac_secret) < 32:
                raise ValueError("Chế độ PROD yêu cầu OGK_POLICY_HMAC_SECRET dài >= 32 ký tự.")
            if self.jwt_secret and len(self.jwt_secret) < 32:
                raise ValueError("Chế độ PROD yêu cầu OGK_JWT_SECRET dài >= 32 ký tự nếu có cấu hình.")
        if len(self.aes_gcm_key) not in {16, 24, 32}:
            raise ValueError("Khóa AES-GCM phải có độ dài 16, 24 hoặc 32 bytes.")
        if self.retention_days < 1:
            raise ValueError("OGK_RETENTION_DAYS phải >= 1.")
        if self.enroll_code_ttl_sec < 60:
            raise ValueError("OGK_ENROLL_CODE_TTL_SEC phải >= 60 giây.")
        if self.device_token_ttl_min < 1:
            raise ValueError("OGK_DEVICE_TOKEN_TTL_MIN phải >= 1 phút.")
        if self.session_ttl_hours < 1:
            raise ValueError("OGK_SESSION_TTL_HOURS phải >= 1 giờ.")


def load_settings(env_path: Path | None = None) -> ServerSettings:
    """Nạp cấu hình OGK-Server từ biến môi trường (và tệp `.env` nếu có)."""
    _load_dotenv_if_present(env_path)

    dev_mode = os.getenv("OGK_DEV_MODE", "1").strip() == "1"
    host = os.getenv("OGK_SERVER_HOST", "0.0.0.0").strip() or "0.0.0.0"
    port = int(os.getenv("OGK_SERVER_PORT", "8443").strip())
    db_url = os.getenv("OGK_DB_URL", "sqlite:///./ogk_server.db").strip() or "sqlite:///./ogk_server.db"

    policy_hmac_secret = os.getenv("OGK_POLICY_HMAC_SECRET", "").strip()
    if not policy_hmac_secret:
        raise RuntimeError("Thiếu biến môi trường bắt buộc OGK_POLICY_HMAC_SECRET.")

    jwt_secret = os.getenv("OGK_JWT_SECRET", "").strip()

    aes_gcm_key = load_aes_gcm_key_from_env("OGK_AES_GCM_KEY_B64")

    raw_tls_cert = os.getenv("OGK_TLS_CERT_PATH", "").strip()
    tls_cert_path = Path(raw_tls_cert) if raw_tls_cert else None

    raw_tls_key = os.getenv("OGK_TLS_KEY_PATH", "").strip()
    tls_key_path = Path(raw_tls_key) if raw_tls_key else None

    retention_days = int(os.getenv("OGK_RETENTION_DAYS", "90").strip())
    enroll_code_ttl_sec = int(os.getenv("OGK_ENROLL_CODE_TTL_SEC", "600").strip())
    device_token_ttl_min = int(os.getenv("OGK_DEVICE_TOKEN_TTL_MIN", "15").strip())
    session_ttl_hours = int(os.getenv("OGK_SESSION_TTL_HOURS", "12").strip())

    raw_cookie_secure = os.getenv("OGK_COOKIE_SECURE", "1").strip().lower()
    cookie_secure = raw_cookie_secure not in {"0", "false", "no", "off"}

    raw_catalog_path = os.getenv("OGK_CATALOG_PATH", "").strip()
    catalog_json_path = Path(raw_catalog_path) if raw_catalog_path else _DEFAULT_CATALOG_PATH

    return ServerSettings(
        dev_mode=dev_mode,
        host=host,
        port=port,
        db_url=db_url,
        policy_hmac_secret=policy_hmac_secret,
        aes_gcm_key=aes_gcm_key,
        jwt_secret=jwt_secret,
        tls_cert_path=tls_cert_path,
        tls_key_path=tls_key_path,
        retention_days=retention_days,
        enroll_code_ttl_sec=enroll_code_ttl_sec,
        device_token_ttl_min=device_token_ttl_min,
        session_ttl_hours=session_ttl_hours,
        cookie_secure=cookie_secure,
        catalog_json_path=catalog_json_path,
    )