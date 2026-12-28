"""Dịch vụ bảo mật F5, quản lý phiên, token thiết bị và dependency xác thực FastAPI."""

from __future__ import annotations

import base64
import binascii
from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import math
import os
import secrets
import threading
import time

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, Request, Response, status
import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import ChildProfile, Device, UserSession
from server.security_and_schemas import (
    check_child_ownership_anti_idor,
    validate_parent_password_strength,
)


def utc_now() -> datetime:
    """Trả về thời điểm hiện tại theo múi giờ UTC."""
    return datetime.now(timezone.utc)


def utc_now_iso() -> str:
    """Trả về chuỗi ISO-8601 UTC không chứa micro giây và kết thúc bằng `Z`."""
    return utc_now().replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_utc_iso(raw: str) -> datetime:
    """Phân tích chuỗi ISO-8601 bắt buộc có múi giờ và chuẩn hóa về UTC."""
    normalized = raw.strip()
    if not normalized:
        raise ValueError("Chuỗi thời gian không được rỗng.")
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError("Chuỗi thời gian bắt buộc phải có thông tin múi giờ (UTC).")
    return parsed.astimezone(timezone.utc)


def sha256_hex(raw: str) -> str:
    """Tính mã băm SHA-256 dạng chuỗi hex 64 ký tự thường."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def get_client_ip(request: Request) -> str:
    """Lấy địa chỉ IP của client từ đối tượng FastAPI Request."""
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class PasswordHasherService:
    """Băm và xác minh mật khẩu phụ huynh bằng Argon2id (F5)."""

    def __init__(self) -> None:
        self._hasher = PasswordHasher(
            type=Type.ID,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
        )

    def hash_password(self, password: str) -> str:
        """Kiểm tra độ mạnh tối thiểu 10 ký tự rồi băm mật khẩu bằng Argon2id."""
        validate_parent_password_strength(password)
        return self._hasher.hash(password)

    def verify_password(self, password_hash: str, password: str) -> bool:
        """Xác minh mật khẩu; trả về `False` thay vì ném lỗi khi sai hoặc hash hỏng."""
        try:
            return self._hasher.verify(password_hash, password)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False

    def needs_rehash(self, password_hash: str) -> bool:
        """Kiểm tra hash hiện tại có cần nâng cấp tham số Argon2id hay không."""
        return self._hasher.check_needs_rehash(password_hash)


class AesGcmFieldCipher:
    """Mã hóa và giải mã trường nhạy cảm (ví dụ bí mật TOTP) bằng AES-GCM."""

    def __init__(self, key: bytes, aad: bytes = b"OGK-Server-Field-AESGCM-v1") -> None:
        if len(key) not in {16, 24, 32}:
            raise ValueError("Khóa AES-GCM phải có độ dài 16, 24 hoặc 32 bytes.")
        self._aesgcm = AESGCM(key)
        self._aad = aad

    def encrypt_text(self, plaintext: str) -> str:
        """Mã hóa chuỗi UTF-8 với nonce ngẫu nhiên 12 bytes và trả về Base64."""
        nonce = os.urandom(12)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), self._aad)
        return base64.b64encode(nonce + ciphertext).decode("ascii")

    def decrypt_text(self, token_b64: str) -> str:
        """Giải mã chuỗi Base64 AES-GCM; ném `ValueError` nếu sai định dạng hoặc bị sửa."""
        try:
            raw = base64.b64decode(token_b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("Dữ liệu mã hóa Base64 không hợp lệ.") from exc

        if len(raw) < 28:
            raise ValueError("Dữ liệu mã hóa AES-GCM quá ngắn (thiếu nonce hoặc tag).")

        nonce, ciphertext = raw[:12], raw[12:]
        try:
            plaintext_bytes = self._aesgcm.decrypt(nonce, ciphertext, self._aad)
            return plaintext_bytes.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError, ValueError) as exc:
            raise ValueError("Giải mã AES-GCM thất bại hoặc dữ liệu đã bị chỉnh sửa.") from exc


class TotpManager:
    """Quản lý xác thực hai lớp TOTP (RFC 6238) cho tài khoản phụ huynh."""

    @staticmethod
    def generate_secret() -> str:
        """Sinh bí mật TOTP Base32 ngẫu nhiên."""
        return pyotp.random_base32()

    @staticmethod
    def get_provisioning_uri(secret: str, email: str, issuer: str = "OGK Companion") -> str:
        """Tạo đường dẫn `otpauth://` để thêm vào ứng dụng Authenticator."""
        return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)

    @staticmethod
    def verify_code(secret: str, code: str) -> bool:
        """Kiểm tra mã OTP 6 chữ số với độ dung sai ±1 khung thời gian 30 giây."""
        cleaned = code.strip().replace(" ", "")
        if len(cleaned) != 6 or not cleaned.isdigit():
            return False
        return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


class IpRateLimiter:
    """Bộ giới hạn tần suất yêu cầu theo cửa sổ trượt (thread-safe) dựa trên IP."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[tuple[str, str], deque[float]] = {}

    def check_and_hit(
        self,
        client_ip: str,
        bucket: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> tuple[bool, int]:
        """Ghi nhận 1 lượt truy cập; trả về `(được_phép, số_giây_chờ_nếu_bị_chặn)`."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (client_ip, bucket)

        with self._lock:
            entries = self._hits.setdefault(key, deque())
            while entries and entries[0] <= cutoff:
                entries.popleft()
            if len(entries) >= max_requests:
                retry_after = max(1, math.ceil(window_seconds - (now - entries[0])))
                return False, retry_after
            entries.append(now)
            return True, 0

    def enforce_or_429(
        self,
        request: Request,
        bucket: str,
        *,
        max_requests: int,
        window_seconds: int,
    ) -> None:
        """Chặn yêu cầu bằng HTTP 429 kèm header `Retry-After` nếu vượt ngưỡng."""
        allowed, retry_after = self.check_and_hit(
            get_client_ip(request),
            bucket,
            max_requests=max_requests,
            window_seconds=window_seconds,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Quá nhiều yêu cầu từ địa chỉ này. Vui lòng thử lại sau.",
                headers={"Retry-After": str(retry_after)},
            )


class SessionManager:
    """Quản lý phiên đăng nhập web (cookie HttpOnly + token băm SHA-256 trong DB)."""

    SESSION_COOKIE_NAME = "ogk_session"

    @staticmethod
    def create_session(
        db: Session,
        *,
        role: str,
        parent_id: str,
        child_id: str | None = None,
        ip_address: str,
        user_agent: str = "",
        ttl_hours: int = 12,
    ) -> tuple[str, UserSession]:
        """Tạo phiên mới và trả về `(raw_token, bản_ghi_session)`."""
        raw_token = secrets.token_urlsafe(32)
        now = utc_now()
        created_at = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        expires_at = (
            (now + timedelta(hours=ttl_hours))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        session = UserSession(
            id=f"ses-{secrets.token_hex(12)}",
            session_token_hash=sha256_hex(raw_token),
            role=role,
            parent_id=parent_id,
            child_id=child_id,
            csrf_token=secrets.token_urlsafe(32),
            ip_address=ip_address,
            user_agent=(user_agent or "")[:255],
            created_at=created_at,
            expires_at=expires_at,
            revoked_at=None,
        )
        db.add(session)
        db.commit()
        db.refresh(session)
        return raw_token, session

    @staticmethod
    def resolve_session(db: Session, raw_token: str | None) -> UserSession | None:
        """Tìm phiên hợp lệ theo token thô; loại bỏ phiên đã thu hồi hoặc hết hạn."""
        if not raw_token:
            return None
        token_hash = sha256_hex(raw_token)
        stmt = select(UserSession).where(
            UserSession.session_token_hash == token_hash,
            UserSession.revoked_at.is_(None),
        )
        session = db.execute(stmt).scalar_one_or_none()
        if session is None:
            return None
        if not hmac.compare_digest(session.session_token_hash, token_hash):
            return None
        if parse_utc_iso(session.expires_at) <= utc_now():
            return None
        return session

    @staticmethod
    def revoke_session(db: Session, session: UserSession) -> None:
        """Thu hồi ngay lập tức một phiên đăng nhập."""
        session.revoked_at = utc_now_iso()
        db.add(session)
        db.commit()

    @classmethod
    def set_cookie(
        cls,
        response: Response,
        raw_token: str,
        *,
        ttl_hours: int = 12,
        secure: bool = True,
    ) -> None:
        """Gắn cookie phiên HttpOnly + SameSite=Lax vào HTTP response."""
        response.set_cookie(
            key=cls.SESSION_COOKIE_NAME,
            value=raw_token,
            max_age=ttl_hours * 3600,
            httponly=True,
            secure=secure,
            samesite="lax",
            path="/",
        )

    @classmethod
    def clear_cookie(cls, response: Response, *, secure: bool = True) -> None:
        """Xóa cookie phiên khỏi trình duyệt."""
        response.delete_cookie(
            key=cls.SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            secure=secure,
            samesite="lax",
        )


class DeviceTokenManager:
    """Quản lý cặp access/refresh token và xoay vòng token cho OGK-Agent."""

    @staticmethod
    def generate_token_pair(ttl_minutes: int = 15) -> tuple[str, str, str]:
        """Sinh `(access_token, refresh_token, expires_at_iso)` mới."""
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(32)
        expires_at = (
            (utc_now() + timedelta(minutes=ttl_minutes))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        return access_token, refresh_token, expires_at

    @staticmethod
    def authenticate_bearer(db: Session, auth_header: str | None) -> Device | None:
        """Xác thực header `Authorization: Bearer <token>` của thiết bị chưa bị thu hồi."""
        if not auth_header:
            return None
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None
        raw_token = parts[1].strip()
        if not raw_token:
            return None

        token_hash = sha256_hex(raw_token)
        stmt = select(Device).where(
            Device.access_token_hash == token_hash,
            Device.revoked_at.is_(None),
        )
        device = db.execute(stmt).scalar_one_or_none()
        if device is None:
            return None
        if not hmac.compare_digest(device.access_token_hash, token_hash):
            return None
        if parse_utc_iso(device.token_expires_at) <= utc_now():
            return None
        return device

    @classmethod
    def rotate_refresh_token(
        cls,
        db: Session,
        *,
        device_id: str,
        refresh_token: str,
        ttl_minutes: int = 15,
    ) -> tuple[Device, str, str, str] | None:
        """Đối chiếu hằng thời gian và xoay vòng cả access token lẫn refresh token."""
        stmt = select(Device).where(
            Device.id == device_id,
            Device.revoked_at.is_(None),
        )
        device = db.execute(stmt).scalar_one_or_none()
        if device is None:
            return None

        provided_hash = sha256_hex(refresh_token)
        if not hmac.compare_digest(device.refresh_token_hash, provided_hash):
            return None

        new_access, new_refresh, new_expires_at = cls.generate_token_pair(
            ttl_minutes=ttl_minutes
        )
        device.access_token_hash = sha256_hex(new_access)
        device.refresh_token_hash = sha256_hex(new_refresh)
        device.token_expires_at = new_expires_at
        db.add(device)
        db.commit()
        db.refresh(device)
        return device, new_access, new_refresh, new_expires_at


def get_optional_session(
    request: Request,
    db: Session = Depends(get_db),
) -> UserSession | None:
    """Dependency trả về phiên hiện tại hoặc `None` nếu chưa đăng nhập."""
    raw_token = request.cookies.get(SessionManager.SESSION_COOKIE_NAME)
    return SessionManager.resolve_session(db, raw_token)


def get_current_session(
    request: Request,
    db: Session = Depends(get_db),
) -> UserSession:
    """Dependency bắt buộc đăng nhập; trả HTTP 401 nếu thiếu hoặc hết hạn."""
    session = get_optional_session(request, db)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Chưa đăng nhập hoặc phiên làm việc đã hết hạn.",
        )
    return session


def require_parent(
    session: UserSession = Depends(get_current_session),
) -> UserSession:
    """Dependency chỉ cho phép vai trò `parent` thực hiện thao tác."""
    if session.role != "parent":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ tài khoản phụ huynh mới có quyền thực hiện thao tác này.",
        )
    return session


async def require_csrf(
    request: Request,
    session: UserSession = Depends(get_current_session),
) -> None:
    """Dependency kiểm tra CSRF token từ header `X-CSRF-Token` hoặc form HTML."""
    provided = request.headers.get("X-CSRF-Token", "").strip()
    if not provided:
        content_type = request.headers.get("content-type", "").lower().split(";", 1)[0].strip()
        if content_type in {"application/x-www-form-urlencoded", "multipart/form-data"}:
            form = await request.form()
            raw_field = form.get("csrf_token")
            if isinstance(raw_field, str):
                provided = raw_field.strip()

    if not provided or not hmac.compare_digest(provided, session.csrf_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="CSRF token không hợp lệ hoặc bị thiếu.",
        )


def get_authenticated_device(
    request: Request,
    db: Session = Depends(get_db),
) -> Device:
    """Dependency xác thực thiết bị Agent qua Bearer token."""
    device = DeviceTokenManager.authenticate_bearer(db, request.headers.get("Authorization"))
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token thiết bị không hợp lệ hoặc đã hết hạn.",
        )
    return device


def get_authorized_child_or_403(
    db: Session,
    session: UserSession,
    child_id: str,
    *,
    allow_child_view: bool = False,
) -> ChildProfile:
    """Lọc hồ sơ trẻ ngay trong câu SQL theo vai trò để chống IDOR (F5)."""
    if session.role == "parent":
        stmt = select(ChildProfile).where(
            ChildProfile.id == child_id,
            ChildProfile.parent_id == session.parent_id,
        )
    elif session.role == "child-view" and allow_child_view:
        stmt = select(ChildProfile).where(
            ChildProfile.id == child_id,
            ChildProfile.id == session.child_id,
        )
    elif session.role == "admin":
        stmt = select(ChildProfile).where(ChildProfile.id == child_id)
    else:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập hồ sơ trẻ này.",
        )

    child = db.execute(stmt).scalar_one_or_none()
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập hồ sơ trẻ này.",
        )

    allowed = check_child_ownership_anti_idor(
        requester_role=session.role,
        requester_parent_id=session.parent_id,
        requester_child_id=session.child_id,
        target_child_parent_id=child.parent_id,
        target_child_id=child.id,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập hồ sơ trẻ này.",
        )
    return child


def device_policy_key(secret: str, device_id: str) -> str:
    """Scope policy verification to one enrolled Windows installation."""
    return hmac.digest(secret.encode(), ("ogk-device-v1:" + device_id).encode(), "sha256").hex()
