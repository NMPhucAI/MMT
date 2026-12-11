"""Kho lưu trữ SQLite cục bộ cho OGK-Agent (Nhánh 1 - TV1).

Cung cấp lớp lưu trữ bền vững ở chế độ WAL kèm `secure_delete` cho:
- Thông tin định danh và token thiết bị được bảo vệ bằng Windows DPAPI hoặc AES-256-GCM.
- Chính sách `SignedPolicyEnvelope` đã xác minh toàn vẹn `HMAC-SHA256` và mốc đồng bộ ngoại tuyến.
- Hàng đợi sự kiện ngoại tuyến đúng 7 trường `EventRecord` có `idempotency_key` chịu lỗi gửi lại.
- Cơ chế tự động dọn sự kiện quá 90 ngày và xóa sạch dữ liệu trẻ tức thời (`wipe_child_data`).
"""

from __future__ import annotations

import base64
import ctypes
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import threading
from typing import Any, Protocol, Sequence
import uuid

from agent.shared.config import AgentConfig
from agent.shared.contracts import EventRecord, PolicyPayload, SignedPolicyEnvelope

if sys.platform == "win32":
    from ctypes import wintypes


SCHEMA_VERSION = 1
DEFAULT_DB_FILENAME = "ogk_agent.sqlite3"
DEFAULT_RETENTION_DAYS = 90
_DPAPI_ENTROPY = b"OGK-Agent-LocalStore-DPAPI-v1"
_AES_GCM_AAD = b"OGK-Agent-LocalStore-AESGCM-v1"
_AES_GCM_NONCE_LEN = 12
_AES_GCM_TAG_LEN = 16


class LocalStoreError(Exception):
    """Lỗi nền cho các thao tác trên kho lưu trữ cục bộ của OGK-Agent."""


class PolicyIntegrityError(LocalStoreError):
    """Phát sinh khi chữ ký HMAC-SHA256 hoặc cấu trúc gói chính sách không hợp lệ."""


class PolicyDowngradeError(LocalStoreError):
    """Phát sinh khi cố lưu phiên bản chính sách thấp hơn bản hợp lệ hiện có của cùng trẻ."""


class SecretProtectionError(LocalStoreError):
    """Phát sinh khi mã hóa hoặc giải mã bí mật thiết bị thất bại."""


class SecretProtector(Protocol):
    """Giao diện bảo vệ dữ liệu nhạy cảm khi lưu trữ trên đĩa."""

    @property
    def scheme(self) -> str:
        """Tên cơ chế bảo vệ được ghi vào siêu dữ liệu của bản ghi."""
        ...

    def protect(self, plaintext: bytes) -> bytes:
        """Mã hóa dữ liệu nhạy cảm trước khi lưu xuống cơ sở dữ liệu.

        Args:
            plaintext: Dữ liệu bản rõ dạng `bytes`.

        Returns:
            Dữ liệu đã mã hóa dạng `bytes`.

        Raises:
            SecretProtectionError: Nếu quá trình mã hóa thất bại.
        """
        ...

    def unprotect(self, ciphertext: bytes) -> bytes:
        """Giải mã dữ liệu nhạy cảm đã lưu trong cơ sở dữ liệu.

        Args:
            ciphertext: Dữ liệu bản mã dạng `bytes`.

        Returns:
            Dữ liệu bản rõ ban đầu dạng `bytes`.

        Raises:
            SecretProtectionError: Nếu bản mã bị hỏng, sai khóa hoặc giải mã thất bại.
        """
        ...


if sys.platform == "win32":

    class _DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    _CRYPT32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _CRYPT32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_wchar_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _CRYPT32.CryptProtectData.restype = wintypes.BOOL

    _CRYPT32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    _CRYPT32.CryptUnprotectData.restype = wintypes.BOOL

    _KERNEL32.LocalFree.argtypes = [ctypes.c_void_p]
    _KERNEL32.LocalFree.restype = ctypes.c_void_p


class DpapiSecretProtector:
    """Bộ bảo vệ bí mật dùng Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`)."""

    _CRYPTPROTECT_UI_FORBIDDEN = 0x01
    _CRYPTPROTECT_LOCAL_MACHINE = 0x04

    def __init__(self, *, local_machine: bool = False, entropy: bytes = _DPAPI_ENTROPY) -> None:
        """Khởi tạo bộ bảo vệ Windows DPAPI.

        Args:
            local_machine: `True` để dùng phạm vi máy (`CRYPTPROTECT_LOCAL_MACHINE`) cho
                Windows Service; `False` để dùng phạm vi người dùng hiện tại (mặc định: `False`).
            entropy: Chuỗi byte entropy phụ trợ ràng buộc ngữ cảnh ứng dụng.

        Raises:
            SecretProtectionError: Nếu khởi tạo trên hệ điều hành không phải Windows.
        """
        if sys.platform != "win32":
            raise SecretProtectionError("Windows DPAPI chỉ hỗ trợ trên hệ điều hành Windows.")
        self._local_machine = local_machine
        self._entropy = bytes(entropy)

    @property
    def scheme(self) -> str:
        """Tên cơ chế bảo vệ DPAPI theo phạm vi máy hoặc người dùng.

        Returns:
            `"dpapi_machine"` nếu bật `local_machine`, ngược lại `"dpapi_user"`.
        """
        return "dpapi_machine" if self._local_machine else "dpapi_user"

    @staticmethod
    def _make_blob(data: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char] | None]:
        if not data:
            return _DataBlob(0, None), None
        buf = ctypes.create_string_buffer(data, len(data))
        return _DataBlob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf

    def protect(self, plaintext: bytes) -> bytes:
        """Mã hóa dữ liệu nhạy cảm bằng Windows DPAPI.

        Args:
            plaintext: Chuỗi byte bản rõ cần bảo vệ.

        Returns:
            Chuỗi byte đã mã hóa bởi DPAPI.

        Raises:
            SecretProtectionError: Nếu lời gọi `CryptProtectData` thất bại.
        """
        in_blob, in_buf = self._make_blob(plaintext)
        ent_blob, ent_buf = self._make_blob(self._entropy)
        out_blob = _DataBlob()
        flags = self._CRYPTPROTECT_UI_FORBIDDEN | (
            self._CRYPTPROTECT_LOCAL_MACHINE if self._local_machine else 0
        )
        ok = _CRYPT32.CryptProtectData(
            ctypes.byref(in_blob),
            "OGK-Agent Secret",
            ctypes.byref(ent_blob) if ent_buf is not None else None,
            None,
            None,
            flags,
            ctypes.byref(out_blob),
        )
        _ = (in_buf, ent_buf)
        if not ok:
            err_code = ctypes.get_last_error()
            raise SecretProtectionError(f"CryptProtectData thất bại với mã lỗi Windows {err_code}.")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _KERNEL32.LocalFree(out_blob.pbData)

    def unprotect(self, ciphertext: bytes) -> bytes:
        """Giải mã dữ liệu đã bảo vệ bằng Windows DPAPI.

        Args:
            ciphertext: Chuỗi byte bản mã tạo ra bởi `protect()`.

        Returns:
            Chuỗi byte bản rõ ban đầu.

        Raises:
            SecretProtectionError: Nếu bản mã trống hoặc `CryptUnprotectData` thất bại.
        """
        if not ciphertext:
            raise SecretProtectionError("Bản mã DPAPI rỗng.")
        in_blob, in_buf = self._make_blob(ciphertext)
        ent_blob, ent_buf = self._make_blob(self._entropy)
        out_blob = _DataBlob()
        ok = _CRYPT32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob) if ent_buf is not None else None,
            None,
            None,
            self._CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        _ = (in_buf, ent_buf)
        if not ok:
            err_code = ctypes.get_last_error()
            raise SecretProtectionError(f"CryptUnprotectData thất bại với mã lỗi Windows {err_code}.")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                _KERNEL32.LocalFree(out_blob.pbData)


class AesGcmSecretProtector:
    """Bộ bảo vệ bí mật dùng mã hóa xác thực AES-GCM (nonce ngẫu nhiên 12 byte)."""

    def __init__(self, key: bytes, *, aad: bytes = _AES_GCM_AAD) -> None:
        """Khởi tạo bộ bảo vệ AES-GCM với khóa nhị phân 16, 24 hoặc 32 byte.

        Args:
            key: Khóa đối xứng AES có độ dài 16, 24 hoặc 32 byte.
            aad: Dữ liệu liên kết bổ sung dùng xác thực ngữ cảnh (không mã hóa).

        Raises:
            SecretProtectionError: Nếu thiếu thư viện `cryptography` hoặc độ dài khóa không hợp lệ.
        """
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError as exc:
            raise SecretProtectionError("Cần cài gói 'cryptography' để dùng AesGcmSecretProtector.") from exc
        if len(key) not in {16, 24, 32}:
            raise SecretProtectionError("Khóa AES-GCM phải có độ dài 16, 24 hoặc 32 byte.")
        self._aesgcm = AESGCM(key)
        self._aad = bytes(aad)

    @classmethod
    def from_env(cls, env_var: str = "OGK_AES_GCM_KEY_B64") -> "AesGcmSecretProtector":
        """Tạo bộ bảo vệ AES-GCM bằng khóa Base64 đọc từ biến môi trường.

        Args:
            env_var: Tên biến môi trường chứa khóa Base64 (mặc định: `"OGK_AES_GCM_KEY_B64"`).

        Returns:
            Thực thể `AesGcmSecretProtector` đã nạp khóa hợp lệ.

        Raises:
            SecretProtectionError: Nếu biến môi trường rỗng, sai định dạng Base64 hoặc sai độ dài khóa.
        """
        raw_b64 = os.getenv(env_var, "").strip()
        if not raw_b64:
            raise SecretProtectionError(f"Thiếu biến môi trường khóa mã hóa {env_var}.")
        try:
            key = base64.b64decode(raw_b64, validate=True)
        except ValueError as exc:
            raise SecretProtectionError(f"Biến môi trường {env_var} không phải Base64 hợp lệ.") from exc
        return cls(key)

    @property
    def scheme(self) -> str:
        """Tên cơ chế bảo vệ AES-GCM.

        Returns:
            Chuỗi `"aes_gcm"`.
        """
        return "aes_gcm"

    def protect(self, plaintext: bytes) -> bytes:
        """Mã hóa dữ liệu nhạy cảm bằng AES-GCM với nonce ngẫu nhiên 12 byte.

        Args:
            plaintext: Chuỗi byte bản rõ cần bảo vệ.

        Returns:
            Chuỗi byte ghép `nonce (12 byte) || ciphertext || tag (16 byte)`.
        """
        nonce = os.urandom(_AES_GCM_NONCE_LEN)
        return nonce + self._aesgcm.encrypt(nonce, plaintext, self._aad)

    def unprotect(self, ciphertext: bytes) -> bytes:
        """Giải mã và kiểm tra thẻ xác thực AES-GCM.

        Args:
            ciphertext: Chuỗi byte tạo bởi `protect()`.

        Returns:
            Chuỗi byte bản rõ ban đầu.

        Raises:
            SecretProtectionError: Nếu bản mã quá ngắn, bị sửa đổi hoặc sai khóa.
        """
        if len(ciphertext) < _AES_GCM_NONCE_LEN + _AES_GCM_TAG_LEN:
            raise SecretProtectionError("Bản mã AES-GCM không đủ độ dài tối thiểu.")
        nonce = ciphertext[:_AES_GCM_NONCE_LEN]
        body = ciphertext[_AES_GCM_NONCE_LEN:]
        try:
            return self._aesgcm.decrypt(nonce, body, self._aad)
        except Exception as exc:
            raise SecretProtectionError("Giải mã AES-GCM thất bại do sai khóa hoặc dữ liệu bị sửa đổi.") from exc


def default_secret_protector(*, dev_mode: bool = True) -> SecretProtector:
    """Chọn bộ bảo vệ bí mật mặc định theo hệ điều hành và chế độ chạy.

    Args:
        dev_mode: `True` cho chế độ phát triển cục bộ (`OGK_DEV_MODE=1`);
            `False` cho chế độ triển khai Windows Service (`OGK_DEV_MODE=0`).

    Returns:
        `DpapiSecretProtector` trên Windows hoặc `AesGcmSecretProtector` đọc từ biến môi trường.

    Raises:
        SecretProtectionError: Nếu không thể khởi tạo cơ chế bảo vệ hợp lệ.
    """
    if sys.platform == "win32":
        return DpapiSecretProtector(local_machine=not dev_mode)
    return AesGcmSecretProtector.from_env()


def hash_device_fingerprint(raw_fingerprint: str) -> str:
    """Băm SHA-256 dấu vân tay thiết bị để tránh lưu định danh phần cứng thô.

    Args:
        raw_fingerprint: Chuỗi định danh thiết bị thô trước khi băm.

    Returns:
        Chuỗi mã băm SHA-256 dạng thập lục phân chữ thường.

    Raises:
        ValueError: Nếu `raw_fingerprint` rỗng sau khi bỏ khoảng trắng.
    """
    cleaned = raw_fingerprint.strip()
    if not cleaned:
        raise ValueError("Device fingerprint must not be empty.")
    return hashlib.sha256(cleaned.encode("utf-8")).hexdigest()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _format_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        raise ValueError("Timestamp must include timezone information (UTC).")
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(raw: str) -> datetime:
    normalized = raw.strip()
    if not normalized:
        raise ValueError("Timestamp string must not be empty.")
    if normalized.endswith(("Z", "z")):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp must be timezone-aware ISO-8601: {raw}")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class DeviceCredentials:
    """Thông tin định danh và cặp token phiên của thiết bị sau khi ghép đôi.

    Attributes:
        device_id: Mã định danh thiết bị do OGK-Server cấp.
        child_id: Mã định danh hồ sơ trẻ đang gắn với thiết bị.
        device_fingerprint_hash: Mã băm SHA-256 dấu vân tay thiết bị.
        hostname: Tên máy Windows.
        access_token: Token truy cập ngắn hạn sau khi giải mã.
        refresh_token: Token làm mới phiên sau khi giải mã.
        token_expires_at: Mốc hết hạn của `access_token` chuẩn ISO-8601 UTC (có thể rỗng).
        enrolled_at: Thời điểm ghép đôi thiết bị chuẩn ISO-8601 UTC.
        updated_at: Thời điểm cập nhật gần nhất chuẩn ISO-8601 UTC.
        protection_scheme: Cơ chế mã hóa đang bảo vệ token trên đĩa.
    """

    device_id: str
    child_id: str
    device_fingerprint_hash: str
    hostname: str
    access_token: str
    refresh_token: str
    token_expires_at: str | None
    enrolled_at: str
    updated_at: str
    protection_scheme: str


@dataclass(frozen=True)
class CachedPolicyRecord:
    """Siêu dữ liệu của bản chính sách đang được lưu trong `policy_cache`.

    Attributes:
        policy_id: Mã định danh chính sách.
        policy_version: Số phiên bản chính sách tăng dần.
        child_id: Mã định danh hồ sơ trẻ áp dụng chính sách.
        hmac_sha256: Chữ ký toàn vẹn HMAC-SHA256 dạng hex.
        issued_at_iso: Thời điểm phát hành chính sách chuẩn ISO-8601 UTC.
        saved_at_iso: Thời điểm ghi xuống SQLite cục bộ chuẩn ISO-8601 UTC.
        last_verified_server_sync_iso: Mốc xác nhận đồng bộ máy chủ gần nhất chuẩn ISO-8601 UTC.
    """

    policy_id: str
    policy_version: int
    child_id: str
    hmac_sha256: str
    issued_at_iso: str
    saved_at_iso: str
    last_verified_server_sync_iso: str


@dataclass(frozen=True)
class QueuedEvent:
    """Một mục trong hàng đợi sự kiện ngoại tuyến kèm khóa chống trùng và trạng thái gửi.

    Attributes:
        idempotency_key: Mã băm SHA-256 cố định dùng chống trùng khi gửi lại lô sự kiện.
        event: Đối tượng `EventRecord` đúng 7 trường theo hợp đồng F3.
        status: Trạng thái hiện tại (`"pending"`, `"in_flight"` hoặc `"synced"`).
        batch_id: Mã lô hiện tại khi ở trạng thái `"in_flight"`, ngược lại `None`.
        attempt_count: Số lần sự kiện đã được lấy ra để gửi.
        created_at: Thời điểm ghi vào hàng đợi cục bộ chuẩn ISO-8601 UTC.
        synced_at: Thời điểm máy chủ xác nhận đã nhận, hoặc `None` nếu chưa đồng bộ.
    """

    idempotency_key: str
    event: EventRecord
    status: str
    batch_id: str | None
    attempt_count: int
    created_at: str
    synced_at: str | None


@dataclass(frozen=True)
class WipeSummary:
    """Thống kê số bản ghi đã xóa sau thao tác `wipe_child_data`.

    Attributes:
        events_deleted: Số dòng sự kiện đã xóa khỏi `event_queue`.
        policy_deleted: `True` nếu đã xóa bản chính sách trong `policy_cache`.
        credentials_deleted: `True` nếu đã xóa chứng chỉ trong `device_credentials`.
        vacuumed: `True` nếu đã chạy `VACUUM` và `wal_checkpoint(TRUNCATE)` trên tệp đĩa.
    """

    events_deleted: int
    policy_deleted: bool
    credentials_deleted: bool
    vacuumed: bool


class LocalStore:
    """Kho lưu trữ SQLite cục bộ an toàn đa luồng cho OGK-Agent."""

    def __init__(
        self,
        db_path: Path | str | None = None,
        *,
        protector: SecretProtector | None = None,
        dev_mode: bool | None = None,
    ) -> None:
        """Khởi tạo kết nối SQLite cục bộ và dựng lược đồ bảng cần thiết.

        Args:
            db_path: Đường dẫn tới tệp `.sqlite3` hoặc `":memory:"`; truyền `None` để lấy
                mặc định `AgentConfig.from_env().data_dir / "ogk_agent.sqlite3"`.
            protector: Bộ bảo vệ token tùy chọn; nếu `None` sẽ chọn qua `default_secret_protector()`.
            dev_mode: Ghi đè cờ chế độ phát triển khi chọn `protector` mặc định; nếu `None`
                sẽ đọc từ `AgentConfig.from_env().dev_mode`.

        Raises:
            OSError: Nếu không tạo được thư mục chứa cơ sở dữ liệu.
            sqlite3.Error: Nếu không mở hoặc khởi tạo được cơ sở dữ liệu SQLite.
            SecretProtectionError: Nếu khởi tạo `protector` mặc định thất bại.
        """
        config = AgentConfig.from_env() if (db_path is None or dev_mode is None) else None
        resolved_dev_mode = config.dev_mode if dev_mode is None and config is not None else bool(dev_mode)
        self._protector: SecretProtector = (
            protector if protector is not None else default_secret_protector(dev_mode=resolved_dev_mode)
        )

        if db_path is None:
            assert config is not None
            resolved_path: Path | str = config.data_dir / DEFAULT_DB_FILENAME
        else:
            resolved_path = db_path

        self._is_memory = str(resolved_path) == ":memory:"
        self._db_path: Path | None = None if self._is_memory else Path(resolved_path).resolve()
        if self._db_path is not None:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(
            ":memory:" if self._is_memory else str(self._db_path),
            timeout=5.0,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._initialize_database()

    @property
    def db_path(self) -> Path | None:
        """Đường dẫn tuyệt đối tới tệp SQLite trên đĩa, hoặc `None` nếu dùng `:memory:`.

        Returns:
            Đối tượng `Path` hoặc `None`.
        """
        return self._db_path

    def __enter__(self) -> "LocalStore":
        """Mở ngữ cảnh sử dụng `LocalStore` trong khối `with`.

        Returns:
            Chính thực thể `LocalStore` hiện tại.
        """
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Đóng kết nối SQLite khi thoát khối `with`.

        Args:
            exc_type: Lớp ngoại lệ nếu có lỗi xảy ra trong khối `with`.
            exc: Đối tượng ngoại lệ nếu có.
            tb: Traceback đi kèm nếu có.
        """
        self.close()

    def close(self) -> None:
        """Đóng kết nối SQLite một cách an toàn và có thể gọi lặp lại."""
        with self._lock:
            if not self._closed:
                self._conn.close()
                self._closed = True

    def _ensure_open(self) -> None:
        if self._closed:
            raise LocalStoreError("LocalStore connection is already closed.")

    def _initialize_database(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.execute("PRAGMA secure_delete = ON")
            if not self._is_memory:
                self._conn.execute("PRAGMA journal_mode = WAL")
                self._conn.execute("PRAGMA synchronous = NORMAL")

            ddl_statements = (
                """
                CREATE TABLE IF NOT EXISTS device_credentials (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    device_fingerprint_hash TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    access_token_enc BLOB NOT NULL,
                    refresh_token_enc BLOB NOT NULL,
                    protection_scheme TEXT NOT NULL,
                    token_expires_at TEXT,
                    enrolled_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS policy_cache (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    policy_id TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    child_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    hmac_sha256 TEXT NOT NULL,
                    issued_at_iso TEXT NOT NULL,
                    saved_at_iso TEXT NOT NULL,
                    last_verified_server_sync_iso TEXT NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    idempotency_key TEXT PRIMARY KEY,
                    ts TEXT NOT NULL,
                    ts_epoch REAL NOT NULL,
                    device_id TEXT NOT NULL,
                    child_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    duration_sec INTEGER NOT NULL CHECK (duration_sec >= 0),
                    policy_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'in_flight', 'synced')),
                    batch_id TEXT,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    synced_at TEXT
                )
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_event_queue_status_ts
                    ON event_queue(status, ts_epoch, ts)
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_event_queue_child_id
                    ON event_queue(child_id)
                """,
                """
                CREATE INDEX IF NOT EXISTS idx_event_queue_ts_epoch
                    ON event_queue(ts_epoch)
                """,
                """
                CREATE TABLE IF NOT EXISTS sync_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """,
            )

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for stmt in ddl_statements:
                    self._conn.execute(stmt)
                current_version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
                if current_version < SCHEMA_VERSION:
                    self._conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Nhóm phương thức quản lý chứng chỉ và token thiết bị
    # ------------------------------------------------------------------

    def save_credentials(
        self,
        *,
        device_id: str,
        child_id: str,
        device_fingerprint_hash: str,
        hostname: str,
        access_token: str,
        refresh_token: str,
        token_expires_at: str | None = None,
        enrolled_at: str | None = None,
    ) -> DeviceCredentials:
        """Lưu thông tin ghép đôi và mã hóa cặp token thiết bị vào SQLite.

        Args:
            device_id: Mã định danh thiết bị do máy chủ cấp.
            child_id: Mã định danh hồ sơ trẻ.
            device_fingerprint_hash: Mã băm SHA-256 dấu vân tay thiết bị.
            hostname: Tên máy Windows.
            access_token: Token truy cập ngắn hạn (sẽ được mã hóa trước khi lưu).
            refresh_token: Token làm mới phiên (sẽ được mã hóa trước khi lưu).
            token_expires_at: Mốc hết hạn token chuẩn ISO-8601 UTC (tùy chọn).
            enrolled_at: Thời điểm ghép đôi chuẩn ISO-8601 UTC; nếu `None` lấy thời điểm hiện tại.

        Returns:
            Đối tượng `DeviceCredentials` vừa lưu.

        Raises:
            ValueError: Nếu trường bắt buộc rỗng hoặc mốc thời gian sai định dạng ISO-8601 UTC.
            SecretProtectionError: Nếu mã hóa token thất bại.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        for field_name, val in (
            ("device_id", device_id),
            ("child_id", child_id),
            ("device_fingerprint_hash", device_fingerprint_hash),
            ("hostname", hostname),
            ("access_token", access_token),
            ("refresh_token", refresh_token),
        ):
            if not val or not val.strip():
                raise ValueError(f"Field '{field_name}' must not be empty.")

        now_iso = _format_utc(_utc_now())
        enrolled_iso = _format_utc(_parse_iso_utc(enrolled_at)) if enrolled_at is not None else now_iso
        expires_iso = (
            _format_utc(_parse_iso_utc(token_expires_at)) if token_expires_at is not None else None
        )

        access_enc = self._protector.protect(access_token.encode("utf-8"))
        refresh_enc = self._protector.protect(refresh_token.encode("utf-8"))
        scheme = self._protector.scheme

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO device_credentials (
                        id, device_id, child_id, device_fingerprint_hash, hostname,
                        access_token_enc, refresh_token_enc, protection_scheme,
                        token_expires_at, enrolled_at, updated_at
                    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        device_id = excluded.device_id,
                        child_id = excluded.child_id,
                        device_fingerprint_hash = excluded.device_fingerprint_hash,
                        hostname = excluded.hostname,
                        access_token_enc = excluded.access_token_enc,
                        refresh_token_enc = excluded.refresh_token_enc,
                        protection_scheme = excluded.protection_scheme,
                        token_expires_at = excluded.token_expires_at,
                        enrolled_at = excluded.enrolled_at,
                        updated_at = excluded.updated_at
                    """,
                    (
                        device_id.strip(),
                        child_id.strip(),
                        device_fingerprint_hash.strip(),
                        hostname.strip(),
                        sqlite3.Binary(access_enc),
                        sqlite3.Binary(refresh_enc),
                        scheme,
                        expires_iso,
                        enrolled_iso,
                        now_iso,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return DeviceCredentials(
            device_id=device_id.strip(),
            child_id=child_id.strip(),
            device_fingerprint_hash=device_fingerprint_hash.strip(),
            hostname=hostname.strip(),
            access_token=access_token,
            refresh_token=refresh_token,
            token_expires_at=expires_iso,
            enrolled_at=enrolled_iso,
            updated_at=now_iso,
            protection_scheme=scheme,
        )

    def load_credentials(self) -> DeviceCredentials | None:
        """Đọc và giải mã thông tin chứng chỉ thiết bị hiện tại.

        Returns:
            Đối tượng `DeviceCredentials` nếu thiết bị đã ghép đôi, ngược lại `None`.

        Raises:
            SecretProtectionError: Nếu cơ chế bảo vệ không khớp hoặc giải mã token thất bại.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT * FROM device_credentials WHERE id = 1").fetchone()
            if row is None:
                return None

        stored_scheme = str(row["protection_scheme"])
        if stored_scheme != self._protector.scheme:
            raise SecretProtectionError(
                f"Cơ chế bảo vệ lưu trữ ({stored_scheme}) không khớp với protector hiện tại ({self._protector.scheme})."
            )

        access_plain = self._protector.unprotect(bytes(row["access_token_enc"])).decode("utf-8")
        refresh_plain = self._protector.unprotect(bytes(row["refresh_token_enc"])).decode("utf-8")
        return DeviceCredentials(
            device_id=str(row["device_id"]),
            child_id=str(row["child_id"]),
            device_fingerprint_hash=str(row["device_fingerprint_hash"]),
            hostname=str(row["hostname"]),
            access_token=access_plain,
            refresh_token=refresh_plain,
            token_expires_at=row["token_expires_at"],
            enrolled_at=str(row["enrolled_at"]),
            updated_at=str(row["updated_at"]),
            protection_scheme=stored_scheme,
        )

    def update_tokens(
        self,
        *,
        access_token: str,
        refresh_token: str | None = None,
        token_expires_at: str | None = None,
    ) -> DeviceCredentials:
        """Cập nhật cặp token mới sau khi làm mới phiên đăng nhập thiết bị.

        Args:
            access_token: Token truy cập mới (không được rỗng).
            refresh_token: Token làm mới mới; truyền `None` để giữ nguyên token làm mới hiện tại.
            token_expires_at: Mốc hết hạn mới chuẩn ISO-8601 UTC (tùy chọn).

        Returns:
            Đối tượng `DeviceCredentials` sau khi cập nhật.

        Raises:
            ValueError: Nếu `access_token` rỗng hoặc `token_expires_at` sai định dạng.
            LocalStoreError: Nếu thiết bị chưa được ghép đôi hoặc kết nối đã đóng.
            SecretProtectionError: Nếu giải mã hoặc mã hóa token thất bại.
        """
        if not access_token or not access_token.strip():
            raise ValueError("Field 'access_token' must not be empty.")
        if refresh_token is not None and not refresh_token.strip():
            raise ValueError("Field 'refresh_token' must not be empty when provided.")

        with self._lock:
            existing = self.load_credentials()
            if existing is None:
                raise LocalStoreError("Cannot update tokens before device credentials are saved.")
            next_refresh = existing.refresh_token if refresh_token is None else refresh_token
            next_expires = (
                _format_utc(_parse_iso_utc(token_expires_at))
                if token_expires_at is not None
                else existing.token_expires_at
            )
            now_iso = _format_utc(_utc_now())
            access_enc = self._protector.protect(access_token.encode("utf-8"))
            refresh_enc = self._protector.protect(next_refresh.encode("utf-8"))
            scheme = self._protector.scheme

            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    UPDATE device_credentials
                    SET access_token_enc = ?,
                        refresh_token_enc = ?,
                        protection_scheme = ?,
                        token_expires_at = ?,
                        updated_at = ?
                    WHERE id = 1
                    """,
                    (
                        sqlite3.Binary(access_enc),
                        sqlite3.Binary(refresh_enc),
                        scheme,
                        next_expires,
                        now_iso,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return DeviceCredentials(
            device_id=existing.device_id,
            child_id=existing.child_id,
            device_fingerprint_hash=existing.device_fingerprint_hash,
            hostname=existing.hostname,
            access_token=access_token,
            refresh_token=next_refresh,
            token_expires_at=next_expires,
            enrolled_at=existing.enrolled_at,
            updated_at=now_iso,
            protection_scheme=scheme,
        )

    def clear_credentials(self) -> bool:
        """Xóa chứng chỉ và token thiết bị khỏi `device_credentials`.

        Returns:
            `True` nếu có bản ghi bị xóa, ngược lại `False`.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute("DELETE FROM device_credentials WHERE id = 1")
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    # ------------------------------------------------------------------
    # Nhóm phương thức quản lý bộ đệm chính sách ký HMAC
    # ------------------------------------------------------------------

    def save_policy(
        self,
        envelope: SignedPolicyEnvelope,
        hmac_secret: str,
        *,
        synced_at_iso: str | None = None,
        allow_downgrade: bool = False,
    ) -> CachedPolicyRecord:
        """Xác minh chữ ký HMAC-SHA256 và lưu chính sách hợp lệ vào `policy_cache`.

        Args:
            envelope: Gói chính sách kèm chữ ký `SignedPolicyEnvelope`.
            hmac_secret: Khóa bí mật dùng xác minh `HMAC-SHA256`.
            synced_at_iso: Mốc xác nhận đồng bộ máy chủ chuẩn ISO-8601 UTC; truyền `None`
                để dùng thời điểm hiện tại.
            allow_downgrade: `False` để chặn lưu bản có `policy_version` nhỏ hơn bản đang lưu
                của cùng `child_id` (mặc định: `False`).

        Returns:
            Đối tượng `CachedPolicyRecord` mô tả bản chính sách vừa lưu.

        Raises:
            ValueError: Nếu `hmac_secret` rỗng hoặc mốc thời gian sai định dạng ISO-8601 UTC.
            PolicyIntegrityError: Nếu chữ ký `HMAC-SHA256` không khớp với nội dung chính sách.
            PolicyDowngradeError: Nếu phiên bản nhỏ hơn bản hiện có của cùng trẻ khi `allow_downgrade=False`.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if not hmac_secret:
            raise ValueError("HMAC secret must not be empty.")
        if not envelope.verify(hmac_secret):
            raise PolicyIntegrityError("Chữ ký HMAC-SHA256 của chính sách không hợp lệ.")

        payload = envelope.payload
        now_iso = _format_utc(_utc_now())
        sync_iso = _format_utc(_parse_iso_utc(synced_at_iso)) if synced_at_iso is not None else now_iso
        # Kiểm tra issued_at_iso đúng định dạng để tránh lỗi khi đọc lại về sau
        _parse_iso_utc(payload.issued_at_iso)
        payload_json = payload.canonical_json()

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT policy_version, child_id FROM policy_cache WHERE id = 1"
                ).fetchone()
                if (
                    existing is not None
                    and not allow_downgrade
                    and str(existing["child_id"]) == payload.child_id
                    and payload.policy_version < int(existing["policy_version"])
                ):
                    raise PolicyDowngradeError(
                        f"Từ chối hạ phiên bản chính sách từ {existing['policy_version']} xuống {payload.policy_version}."
                    )

                self._conn.execute(
                    """
                    INSERT INTO policy_cache (
                        id, policy_id, policy_version, child_id, payload_json,
                        hmac_sha256, issued_at_iso, saved_at_iso, last_verified_server_sync_iso
                    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        policy_id = excluded.policy_id,
                        policy_version = excluded.policy_version,
                        child_id = excluded.child_id,
                        payload_json = excluded.payload_json,
                        hmac_sha256 = excluded.hmac_sha256,
                        issued_at_iso = excluded.issued_at_iso,
                        saved_at_iso = excluded.saved_at_iso,
                        last_verified_server_sync_iso = excluded.last_verified_server_sync_iso
                    """,
                    (
                        payload.policy_id,
                        int(payload.policy_version),
                        payload.child_id,
                        payload_json,
                        envelope.hmac_sha256,
                        payload.issued_at_iso,
                        now_iso,
                        sync_iso,
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return CachedPolicyRecord(
            policy_id=payload.policy_id,
            policy_version=int(payload.policy_version),
            child_id=payload.child_id,
            hmac_sha256=envelope.hmac_sha256,
            issued_at_iso=payload.issued_at_iso,
            saved_at_iso=now_iso,
            last_verified_server_sync_iso=sync_iso,
        )

    def load_policy(self, hmac_secret: str) -> SignedPolicyEnvelope | None:
        """Đọc chính sách từ `policy_cache` và xác minh lại toàn vẹn `HMAC-SHA256`.

        Args:
            hmac_secret: Khóa bí mật dùng xác minh `HMAC-SHA256`.

        Returns:
            Đối tượng `SignedPolicyEnvelope` hợp lệ, hoặc `None` nếu chưa có chính sách trong cache.

        Raises:
            ValueError: Nếu `hmac_secret` rỗng.
            PolicyIntegrityError: Nếu dữ liệu trên đĩa bị chỉnh sửa, hỏng JSON hoặc sai chữ ký HMAC.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if not hmac_secret:
            raise ValueError("HMAC secret must not be empty.")

        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT * FROM policy_cache WHERE id = 1").fetchone()
            if row is None:
                return None

        try:
            raw_payload = json.loads(str(row["payload_json"]))
            if not isinstance(raw_payload, dict):
                raise ValueError("Policy payload JSON is not an object.")
            payload = PolicyPayload(**raw_payload)
        except Exception as exc:
            raise PolicyIntegrityError("Dữ liệu JSON chính sách trong bộ đệm cục bộ bị hỏng.") from exc

        envelope = SignedPolicyEnvelope(payload=payload, hmac_sha256=str(row["hmac_sha256"]))
        if not envelope.verify(hmac_secret):
            raise PolicyIntegrityError("Phát hiện chính sách trong SQLite cục bộ sai chữ ký HMAC-SHA256.")

        if (
            payload.policy_id != str(row["policy_id"])
            or int(payload.policy_version) != int(row["policy_version"])
            or payload.child_id != str(row["child_id"])
        ):
            raise PolicyIntegrityError("Siêu dữ liệu cột của policy_cache không khớp với payload đã ký.")

        return envelope

    def get_policy_info(self) -> CachedPolicyRecord | None:
        """Đọc siêu dữ liệu của bản chính sách đang lưu mà không giải mã toàn bộ payload.

        Returns:
            Đối tượng `CachedPolicyRecord` hoặc `None` nếu chưa có chính sách.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                """
                SELECT policy_id, policy_version, child_id, hmac_sha256,
                       issued_at_iso, saved_at_iso, last_verified_server_sync_iso
                FROM policy_cache
                WHERE id = 1
                """
            ).fetchone()
            if row is None:
                return None
            return CachedPolicyRecord(
                policy_id=str(row["policy_id"]),
                policy_version=int(row["policy_version"]),
                child_id=str(row["child_id"]),
                hmac_sha256=str(row["hmac_sha256"]),
                issued_at_iso=str(row["issued_at_iso"]),
                saved_at_iso=str(row["saved_at_iso"]),
                last_verified_server_sync_iso=str(row["last_verified_server_sync_iso"]),
            )

    def touch_policy_sync(self, synced_at_iso: str | None = None) -> bool:
        """Cập nhật mốc đồng bộ máy chủ gần nhất khi heartbeat xác nhận chính sách còn mới nhất.

        Args:
            synced_at_iso: Thời điểm đồng bộ chuẩn ISO-8601 UTC; truyền `None` để lấy hiện tại.

        Returns:
            `True` nếu đã cập nhật bản ghi trong `policy_cache`, `False` nếu chưa có chính sách.

        Raises:
            ValueError: Nếu `synced_at_iso` sai định dạng ISO-8601 UTC.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        sync_iso = _format_utc(_parse_iso_utc(synced_at_iso)) if synced_at_iso is not None else _format_utc(_utc_now())
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "UPDATE policy_cache SET last_verified_server_sync_iso = ? WHERE id = 1",
                    (sync_iso,),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def days_offline(self, now: datetime | None = None) -> float | None:
        """Tính số ngày đã trôi qua kể từ lần xác nhận đồng bộ máy chủ gần nhất.

        Args:
            now: Thời điểm UTC tham chiếu để tính độ chênh; truyền `None` để dùng hiện tại.

        Returns:
            Số ngày ngoại tuyến (>= 0.0), hoặc `None` nếu chưa có chính sách trong cache.

        Raises:
            ValueError: Nếu `now` thiếu thông tin múi giờ.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        info = self.get_policy_info()
        if info is None:
            return None
        current = _utc_now() if now is None else _parse_iso_utc(_format_utc(now))
        last_sync = _parse_iso_utc(info.last_verified_server_sync_iso)
        elapsed_days = (current - last_sync).total_seconds() / 86400.0
        return max(0.0, elapsed_days)

    # ------------------------------------------------------------------
    # Nhóm phương thức hàng đợi sự kiện ngoại tuyến 7 trường
    # ------------------------------------------------------------------

    def enqueue_event(self, event: EventRecord) -> bool:
        """Kiểm tra chặt 7 trường và đưa một sự kiện vào hàng đợi ngoại tuyến.

        Chữ ký tương thích trực tiếp với callback `DnsProxy(..., on_event=store.enqueue_event)`.

        Args:
            event: Đối tượng `EventRecord` 7 trường cần lưu.

        Returns:
            `True` nếu sự kiện mới được chèn vào hàng đợi; `False` nếu trùng `idempotency_key`.

        Raises:
            ValueError: Nếu `event` vi phạm `validate_strict()` hoặc `ts` không phải ISO-8601 UTC.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        return self.enqueue_events([event]) == 1

    def enqueue_events(self, events: Sequence[EventRecord]) -> int:
        """Kiểm tra chặt và đưa một danh sách sự kiện vào hàng đợi ngoại tuyến trong một giao dịch.

        Args:
            events: Chuỗi các `EventRecord` cần ghi.

        Returns:
            Số sự kiện mới được chèn thành công (không tính bản ghi trùng `idempotency_key`).

        Raises:
            ValueError: Nếu bất kỳ sự kiện nào vi phạm `validate_strict()` hoặc có `ts` sai định dạng.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if not events:
            return 0

        now_iso = _format_utc(_utc_now())
        prepared: list[tuple[Any, ...]] = []
        for event in events:
            event.validate_strict()
            ts_epoch = _parse_iso_utc(event.ts).timestamp()
            key = event.compute_idempotency_key()
            prepared.append(
                (
                    key,
                    event.ts,
                    ts_epoch,
                    event.device_id,
                    event.child_id,
                    event.type,
                    event.subject,
                    int(event.duration_sec),
                    event.policy_id,
                    now_iso,
                )
            )

        inserted = 0
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for row_vals in prepared:
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO event_queue (
                            idempotency_key, ts, ts_epoch, device_id, child_id,
                            type, subject, duration_sec, policy_id,
                            status, batch_id, attempt_count, created_at, synced_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, 0, ?, NULL)
                        """,
                        row_vals,
                    )
                    inserted += cur.rowcount
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
        return inserted

    @staticmethod
    def _row_to_queued_event(row: sqlite3.Row) -> QueuedEvent:
        return QueuedEvent(
            idempotency_key=str(row["idempotency_key"]),
            event=EventRecord(
                ts=str(row["ts"]),
                device_id=str(row["device_id"]),
                child_id=str(row["child_id"]),
                type=str(row["type"]),
                subject=str(row["subject"]),
                duration_sec=int(row["duration_sec"]),
                policy_id=str(row["policy_id"]),
            ),
            status=str(row["status"]),
            batch_id=row["batch_id"],
            attempt_count=int(row["attempt_count"]),
            created_at=str(row["created_at"]),
            synced_at=row["synced_at"],
        )

    def claim_pending_batch(
        self,
        limit: int = 100,
        batch_id: str | None = None,
    ) -> tuple[str, list[QueuedEvent]]:
        """Lấy nguyên tử một lô sự kiện `pending` theo thứ tự thời gian và đánh dấu `in_flight`.

        Args:
            limit: Số sự kiện tối đa trong một lô (phải >= 1, mặc định: `100`).
            batch_id: Mã lô tự chỉ định; truyền `None` để tự sinh UUID hex.

        Returns:
            Cặp `(batch_id, items)` gồm mã lô và danh sách `QueuedEvent` đã chuyển sang `in_flight`.

        Raises:
            ValueError: Nếu `limit < 1` hoặc `batch_id` rỗng khi được truyền vào.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if limit < 1:
            raise ValueError("Batch limit must be >= 1.")
        if batch_id is not None and not batch_id.strip():
            raise ValueError("batch_id must not be empty when provided.")
        resolved_batch_id = uuid.uuid4().hex if batch_id is None else batch_id.strip()

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                rows = self._conn.execute(
                    """
                    SELECT * FROM event_queue
                    WHERE status = 'pending'
                    ORDER BY ts_epoch ASC, ts ASC, idempotency_key ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                if not rows:
                    self._conn.execute("COMMIT")
                    return resolved_batch_id, []

                keys = [str(row["idempotency_key"]) for row in rows]
                placeholders = ",".join("?" for _ in keys)
                self._conn.execute(
                    f"""
                    UPDATE event_queue
                    SET status = 'in_flight',
                        batch_id = ?,
                        attempt_count = attempt_count + 1
                    WHERE idempotency_key IN ({placeholders})
                    """,
                    [resolved_batch_id, *keys],
                )
                updated_rows = self._conn.execute(
                    f"""
                    SELECT * FROM event_queue
                    WHERE idempotency_key IN ({placeholders})
                    ORDER BY ts_epoch ASC, ts ASC, idempotency_key ASC
                    """,
                    keys,
                ).fetchall()
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

        return resolved_batch_id, [self._row_to_queued_event(row) for row in updated_rows]

    def ack_batch(
        self,
        batch_id: str,
        acknowledged_keys: Sequence[str] | None = None,
    ) -> int:
        """Xác nhận các sự kiện trong lô đã được máy chủ tiếp nhận thành công.

        Args:
            batch_id: Mã lô đã lấy ra từ `claim_pending_batch()`.
            acknowledged_keys: Danh sách `idempotency_key` được xác nhận riêng lẻ; truyền `None`
                để xác nhận toàn bộ các mục `in_flight` thuộc `batch_id`.

        Returns:
            Số bản ghi đã chuyển sang trạng thái `synced`.

        Raises:
            ValueError: Nếu `batch_id` rỗng.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if not batch_id or not batch_id.strip():
            raise ValueError("batch_id must not be empty.")
        synced_iso = _format_utc(_utc_now())

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if acknowledged_keys is None:
                    cur = self._conn.execute(
                        """
                        UPDATE event_queue
                        SET status = 'synced',
                            batch_id = NULL,
                            synced_at = ?
                        WHERE status = 'in_flight' AND batch_id = ?
                        """,
                        (synced_iso, batch_id.strip()),
                    )
                    updated = cur.rowcount
                else:
                    keys = list(acknowledged_keys)
                    if not keys:
                        updated = 0
                    else:
                        placeholders = ",".join("?" for _ in keys)
                        cur = self._conn.execute(
                            f"""
                            UPDATE event_queue
                            SET status = 'synced',
                                batch_id = NULL,
                                synced_at = ?
                            WHERE status = 'in_flight'
                              AND batch_id = ?
                              AND idempotency_key IN ({placeholders})
                            """,
                            [synced_iso, batch_id.strip(), *keys],
                        )
                        updated = cur.rowcount
                self._conn.execute("COMMIT")
                return updated
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def requeue_in_flight(self, batch_id: str | None = None) -> int:
        """Đưa các sự kiện đang ở trạng thái `in_flight` trở về `pending` để gửi lại.

        Dùng khi yêu cầu HTTPS bị timeout, mất phản hồi hoặc khi Agent khởi động lại sau sự cố,
        giữ nguyên `idempotency_key` ban đầu để máy chủ khử trùng an toàn.

        Args:
            batch_id: Chỉ khôi phục các mục thuộc mã lô cụ thể; truyền `None` để khôi phục
                toàn bộ mục `in_flight`.

        Returns:
            Số bản ghi đã được đưa về trạng thái `pending`.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if batch_id is None:
                    cur = self._conn.execute(
                        """
                        UPDATE event_queue
                        SET status = 'pending', batch_id = NULL
                        WHERE status = 'in_flight'
                        """
                    )
                else:
                    cur = self._conn.execute(
                        """
                        UPDATE event_queue
                        SET status = 'pending', batch_id = NULL
                        WHERE status = 'in_flight' AND batch_id = ?
                        """,
                        (batch_id.strip(),),
                    )
                self._conn.execute("COMMIT")
                return cur.rowcount
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def count_events(
        self,
        *,
        status: str | None = None,
        child_id: str | None = None,
    ) -> int:
        """Đếm số sự kiện hiện có trong `event_queue` theo bộ lọc tùy chọn.

        Args:
            status: Lọc theo trạng thái (`"pending"`, `"in_flight"`, `"synced"`);
                truyền `None` để đếm mọi trạng thái.
            child_id: Lọc theo mã hồ sơ trẻ; truyền `None` để đếm tất cả trẻ.

        Returns:
            Số lượng bản ghi khớp điều kiện.

        Raises:
            ValueError: Nếu `status` không thuộc tập trạng thái hợp lệ.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if status is not None and status not in {"pending", "in_flight", "synced"}:
            raise ValueError(f"Invalid event status: {status}")

        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if child_id is not None:
            clauses.append("child_id = ?")
            params.append(child_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            self._ensure_open()
            row = self._conn.execute(
                f"SELECT COUNT(*) AS total FROM event_queue {where_sql}",
                params,
            ).fetchone()
            return int(row["total"])

    # ------------------------------------------------------------------
    # Nhóm phương thức dọn dữ liệu 90 ngày và xóa tức thời (F3 / NĐ 13)
    # ------------------------------------------------------------------

    def purge_expired_events(
        self,
        retention_days: int = DEFAULT_RETENTION_DAYS,
        *,
        now: datetime | None = None,
    ) -> int:
        """Xóa các sự kiện cũ hơn thời hạn lưu trữ (mặc định 90 ngày theo F3).

        Args:
            retention_days: Số ngày giữ lại tối đa (phải >= 1, mặc định: `90`).
            now: Thời điểm UTC tham chiếu; truyền `None` để lấy hiện tại.

        Returns:
            Số bản ghi sự kiện quá hạn đã bị xóa.

        Raises:
            ValueError: Nếu `retention_days < 1` hoặc `now` thiếu thông tin múi giờ.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if retention_days < 1:
            raise ValueError("retention_days must be >= 1.")
        current = _utc_now() if now is None else _parse_iso_utc(_format_utc(now))
        cutoff_epoch = (current - timedelta(days=retention_days)).timestamp()

        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "DELETE FROM event_queue WHERE ts_epoch < ?",
                    (cutoff_epoch,),
                )
                self._conn.execute("COMMIT")
                return cur.rowcount
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def wipe_child_data(
        self,
        child_id: str | None = None,
        *,
        wipe_policy: bool = True,
        wipe_credentials: bool = False,
        vacuum: bool = True,
    ) -> WipeSummary:
        """Xóa sạch dữ liệu cục bộ của trẻ ngay lập tức khi nhận lệnh `wipe_child_data`.

        Kết hợp `PRAGMA secure_delete=ON`, `VACUUM` và `PRAGMA wal_checkpoint(TRUNCATE)`
        để xóa bỏ dấu vết tên miền khỏi cả tệp `.sqlite3` lẫn tệp `-wal` trên đĩa.

        Args:
            child_id: Mã hồ sơ trẻ cần xóa dữ liệu; truyền `None` để xóa toàn bộ mọi trẻ.
            wipe_policy: `True` để xóa cả `policy_cache` gắn với `child_id` (mặc định: `True`).
            wipe_credentials: `True` để xóa luôn `device_credentials` khi gỡ thiết bị
                (mặc định: `False`).
            vacuum: `True` để chạy `VACUUM` và thu gọn WAL trên tệp đĩa (mặc định: `True`).

        Returns:
            Đối tượng `WipeSummary` ghi nhận số sự kiện và thành phần đã xóa.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                if child_id is None:
                    ev_cur = self._conn.execute("DELETE FROM event_queue")
                    pol_cur = self._conn.execute("DELETE FROM policy_cache") if wipe_policy else None
                    cred_cur = (
                        self._conn.execute("DELETE FROM device_credentials") if wipe_credentials else None
                    )
                else:
                    ev_cur = self._conn.execute("DELETE FROM event_queue WHERE child_id = ?", (child_id,))
                    pol_cur = (
                        self._conn.execute("DELETE FROM policy_cache WHERE child_id = ?", (child_id,))
                        if wipe_policy
                        else None
                    )
                    cred_cur = (
                        self._conn.execute("DELETE FROM device_credentials WHERE child_id = ?", (child_id,))
                        if wipe_credentials
                        else None
                    )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

            did_vacuum = False
            if vacuum and not self._is_memory:
                self._conn.execute("VACUUM")
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                did_vacuum = True

        return WipeSummary(
            events_deleted=ev_cur.rowcount,
            policy_deleted=bool(pol_cur is not None and pol_cur.rowcount > 0),
            credentials_deleted=bool(cred_cur is not None and cred_cur.rowcount > 0),
            vacuumed=did_vacuum,
        )

    # ------------------------------------------------------------------
    # Nhóm phương thức lưu trạng thái đồng bộ dạng khóa-giá trị
    # ------------------------------------------------------------------

    def set_sync_state(self, key: str, value: str) -> None:
        """Lưu hoặc cập nhật một giá trị trạng thái đồng bộ theo khóa.

        Args:
            key: Tên khóa trạng thái (không được rỗng, ví dụ `"last_heartbeat_utc"`).
            value: Chuỗi giá trị cần lưu.

        Raises:
            ValueError: Nếu `key` rỗng.
            LocalStoreError: Nếu kết nối đã đóng.
        """
        if not key or not key.strip():
            raise ValueError("Sync state key must not be empty.")
        now_iso = _format_utc(_utc_now())
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    """
                    INSERT INTO sync_state (key, value, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = excluded.updated_at
                    """,
                    (key.strip(), value, now_iso),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def get_sync_state(self, key: str) -> str | None:
        """Đọc giá trị trạng thái đồng bộ theo khóa.

        Args:
            key: Tên khóa trạng thái cần tra cứu.

        Returns:
            Giá trị chuỗi tương ứng hoặc `None` nếu khóa chưa tồn tại.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            row = self._conn.execute("SELECT value FROM sync_state WHERE key = ?", (key,)).fetchone()
            return None if row is None else str(row["value"])

    def delete_sync_state(self, key: str) -> bool:
        """Xóa một khóa khỏi bảng `sync_state`.

        Args:
            key: Tên khóa cần xóa.

        Returns:
            `True` nếu khóa tồn tại và đã bị xóa, ngược lại `False`.

        Raises:
            LocalStoreError: Nếu kết nối đã đóng.
        """
        with self._lock:
            self._ensure_open()
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute("DELETE FROM sync_state WHERE key = ?", (key,))
                self._conn.execute("COMMIT")
                return cur.rowcount > 0
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
