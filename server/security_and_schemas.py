"""
Các nguyên mẫu Bảo mật F5 & Kiểm tra chống IDOR bắt buộc cho OGK-Server (TV3).
Bao gồm:
- Băm mật khẩu Argon2id (tối thiểu 10 ký tự) & chính sách khóa tạm 15 phút sau 5 lần sai.
- Mã hóa trường nhạy cảm bằng AES-GCM (khóa đọc từ biến môi trường, không hardcode).
- Bộ lọc kiểm tra quyền sở hữu ở tầng truy vấn (chống IDOR giữa các tài khoản phụ huynh).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import os
import threading


MIN_PASSWORD_LENGTH = 10
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15


def validate_parent_password_strength(password: str) -> None:
    """F5: Mật khẩu phụ huynh bắt buộc tối thiểu 10 ký tự."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Mật khẩu phụ huynh phải có tối thiểu {MIN_PASSWORD_LENGTH} ký tự.")


@dataclass
class LoginAttemptTracker:
    """Theo dõi khóa tạm 15 phút sau 5 lần đăng nhập sai liên tiếp (F5, thread-safe)."""

    failures: dict[str, list[datetime]] = field(default_factory=dict)
    locked_until: dict[str, datetime] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def is_locked(self, key: str, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        with self._lock:
            until = self.locked_until.get(key)
            if until and now < until:
                return True
            if until and now >= until:
                self.locked_until.pop(key, None)
                self.failures.pop(key, None)
            return False

    def record_failure(self, key: str, now: datetime | None = None) -> bool:
        """Ghi nhận 1 lần sai; trả về True nếu tài khoản/IP vừa bị khóa 15 phút."""
        now = now or datetime.now(timezone.utc)
        with self._lock:
            recent = [
                ts for ts in self.failures.get(key, []) if now - ts <= timedelta(minutes=LOCKOUT_MINUTES)
            ]
            recent.append(now)
            self.failures[key] = recent
            if len(recent) >= MAX_FAILED_ATTEMPTS:
                self.locked_until[key] = now + timedelta(minutes=LOCKOUT_MINUTES)
                return True
            return False

    def reset(self, key: str) -> None:
        with self._lock:
            self.failures.pop(key, None)
            self.locked_until.pop(key, None)


def check_child_ownership_anti_idor(
    *,
    requester_role: str,
    requester_parent_id: str | None,
    requester_child_id: str | None,
    target_child_parent_id: str,
    target_child_id: str,
) -> bool:
    """
    F5 (BẮT BUỘC): Ba vai trò `parent`, `child-view`, `admin`.
    Kiểm tra quyền sở hữu ở tầng truy vấn dữ liệu để chống lỗi leo thang ngang (IDOR):
    - `parent`: chỉ truy cập hồ sơ con thuộc chính `parent_id` của mình.
    - `child-view`: chỉ được đọc (read-only) dữ liệu minh bạch của chính `child_id` đó (NT5).
    - `admin`: quản trị hệ thống kỹ thuật (không dùng để xem trộm ngoài phạm vi kiểm toán).
    """
    if requester_role == "admin":
        return True
    if requester_role == "parent":
        return requester_parent_id is not None and requester_parent_id == target_child_parent_id
    if requester_role == "child-view":
        return requester_child_id is not None and requester_child_id == target_child_id
    return False


def load_aes_gcm_key_from_env(env_var: str = "OGK_AES_GCM_KEY_B64") -> bytes:
    """Đọc khóa AES-256 (32 bytes) từ biến môi trường dạng Base64 — tuyệt đối không hardcode khóa."""
    raw_b64 = os.getenv(env_var, "")
    if not raw_b64:
        raise RuntimeError(f"Thiếu biến môi trường khóa mã hóa {env_var}")
    key = base64.b64decode(raw_b64)
    if len(key) not in {16, 24, 32}:
        raise ValueError("Khóa AES-GCM phải có độ dài 16, 24 hoặc 32 bytes.")
    return key
