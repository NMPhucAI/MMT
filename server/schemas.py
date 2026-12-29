"""Các lược đồ Pydantic v2 kiểm tra dữ liệu vào/ra cho API OGK-Server."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from agent.shared.contracts import (
    ContentCategory,
    EventType,
    OfflineExpiryMode,
    UrgentCommandType,
)
from server.security import parse_utc_iso
from server.security_and_schemas import validate_parent_password_strength

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_VALID_CATEGORIES = {item.value for item in ContentCategory}
_VALID_EVENT_TYPES = {item.value for item in EventType}
_VALID_OFFLINE_MODES = {item.value for item in OfflineExpiryMode}
_VALID_COMMAND_TYPES = {item.value for item in UrgentCommandType}
_VALID_FEEDBACK_KINDS = {"extra_time", "unblock_domain"}
_VALID_FEEDBACK_DECISIONS = {"approved", "rejected"}


def _require_non_empty(value: str, field_name: str) -> str:
    """Loại bỏ khoảng trắng thừa và từ chối chuỗi rỗng."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"Trường '{field_name}' không được rỗng.")
    return cleaned


def _validate_domain_text(value: str) -> str:
    """Chuẩn hóa tên miền và chặn URL đầy đủ (vi phạm NT2/F2)."""
    cleaned = value.strip().rstrip(".").lower()
    if not cleaned:
        raise ValueError("Tên miền không được rỗng.")
    if "://" in cleaned or "/" in cleaned or "?" in cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("Tên miền không được chứa '://', '/', '?' hoặc khoảng trắng.")
    return cleaned


# --- Auth ---


class ParentRegisterIn(BaseModel):
    """Dữ liệu đăng ký tài khoản phụ huynh mới."""

    email: str = Field(max_length=255)
    display_name: str = Field(max_length=120)
    password: str

    @field_validator("email")
    @classmethod
    def _validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@", 1)[-1]:
            raise ValueError("Địa chỉ email không hợp lệ.")
        return cleaned

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, value: str) -> str:
        return _require_non_empty(value, "display_name")

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        validate_parent_password_strength(value)
        return value


class ParentLoginIn(BaseModel):
    """Dữ liệu đăng nhập phụ huynh (hỗ trợ TOTP khi đã bật 2FA)."""

    email: str = Field(max_length=255)
    password: str = Field(min_length=1)
    totp_code: str | None = None

    @field_validator("email")
    @classmethod
    def _normalize_email(cls, value: str) -> str:
        return _require_non_empty(value, "email").lower()


class ChildViewLoginIn(BaseModel):
    """Dữ liệu đăng nhập chế độ minh bạch read-only cho trẻ (NT5)."""

    access_code: str = Field(min_length=4, max_length=64)

    @field_validator("access_code")
    @classmethod
    def _strip_code(cls, value: str) -> str:
        return _require_non_empty(value, "access_code")


class TotpConfirmIn(BaseModel):
    """Mã OTP 6 chữ số xác nhận kích hoạt TOTP."""

    code: str

    @field_validator("code")
    @classmethod
    def _validate_code(cls, value: str) -> str:
        cleaned = value.strip().replace(" ", "")
        if len(cleaned) != 6 or not cleaned.isdigit():
            raise ValueError("Mã TOTP phải gồm đúng 6 chữ số.")
        return cleaned


# --- Children ---


class ChildCreateIn(BaseModel):
    """Dữ liệu tạo hồ sơ trẻ em."""

    display_name: str = Field(max_length=120)
    age_group: str = Field(default="6-11", max_length=16)

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, value: str) -> str:
        return _require_non_empty(value, "display_name")

    @field_validator("age_group")
    @classmethod
    def _validate_age_group(cls, value: str) -> str:
        return _require_non_empty(value, "age_group")


class ChildUpdateIn(BaseModel):
    """Dữ liệu cập nhật thông tin hồ sơ trẻ em."""

    display_name: str | None = Field(default=None, max_length=120)
    age_group: str | None = Field(default=None, max_length=16)

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty(value, "display_name")

    @field_validator("age_group")
    @classmethod
    def _validate_age_group(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _require_non_empty(value, "age_group")


# --- Enroll & Device ---


class CreateEnrollCodeIn(BaseModel):
    """Yêu cầu tạo mã ghép đôi thiết bị kèm xác nhận đồng ý của phụ huynh."""

    child_id: str = Field(max_length=64)
    parent_consent_confirmed: bool

    @field_validator("child_id")
    @classmethod
    def _validate_child_id(cls, value: str) -> str:
        return _require_non_empty(value, "child_id")

    @field_validator("parent_consent_confirmed")
    @classmethod
    def _require_consent(cls, value: bool) -> bool:
        if value is not True:
            raise ValueError("Phụ huynh phải xác nhận đồng ý trước khi tạo mã ghép đôi.")
        return value


class CreateEnrollCodeOut(BaseModel):
    """Kết quả trả về khi tạo mã ghép đôi thiết bị."""

    enroll_code: str
    child_id: str
    expires_at: str
    ttl_sec: int = 600
    parent_consent_confirmed: bool


class DeviceEnrollIn(BaseModel):
    """Dữ liệu Agent gửi lên endpoint ghép đôi thiết bị."""

    enroll_code: str
    device_fingerprint: str = Field(max_length=256)
    individual_policy_key: bool = False
    hostname: str = Field(max_length=128)

    @field_validator("enroll_code", "device_fingerprint", "hostname")
    @classmethod
    def _strip_fields(cls, value: str) -> str:
        return value.strip()


class DeviceEnrollOut(BaseModel):
    """Thông tin định danh và cặp token trả về sau khi ghép đôi thành công."""

    device_id: str
    child_id: str
    access_token: str
    refresh_token: str
    token_expires_at: str
    policy_key: str | None = None


class TokenRefreshIn(BaseModel):
    """Yêu cầu làm mới cặp token của thiết bị Agent."""

    device_id: str = Field(max_length=64)
    refresh_token: str = Field(max_length=256)

    @field_validator("device_id", "refresh_token")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        return _require_non_empty(value, "token_refresh")


class TokenRefreshOut(BaseModel):
    """Cặp token mới sau khi xoay vòng refresh token thành công (khớp TV1)."""

    device_id: str
    child_id: str
    access_token: str
    refresh_token: str
    token_expires_at: str


class VerifyUninstallIn(BaseModel):
    """Xác thực mật khẩu phụ huynh (và TOTP nếu bật) trước khi gỡ cài đặt Agent."""

    parent_email: str | None = Field(default=None, max_length=255)
    parent_password: str = Field(min_length=1)
    totp_code: str | None = None
    reason: str = Field(default="", max_length=255)


# --- Policy ---


class AppRuleIn(BaseModel):
    """Quy tắc cho phép/chặn một ứng dụng theo tên tiến trình và SHA-256."""

    process_name: str = Field(max_length=128)
    sha256: str = ""
    category: str
    allowed: bool
    reason: str = Field(max_length=255)
    set_by: str = Field(max_length=120)

    @field_validator("process_name")
    @classmethod
    def _validate_process_name(cls, value: str) -> str:
        return _require_non_empty(value, "process_name")

    @field_validator("sha256")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if cleaned and not _HEX_64_RE.match(cleaned):
            raise ValueError("sha256 phải để rỗng hoặc gồm đúng 64 ký tự hex.")
        return cleaned

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned not in _VALID_CATEGORIES:
            raise ValueError(f"Nhóm phân loại ứng dụng không hợp lệ: {cleaned}")
        return cleaned

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _require_non_empty(value, "reason")

    @field_validator("set_by")
    @classmethod
    def _validate_set_by(cls, value: str) -> str:
        return _require_non_empty(value, "set_by")


class DomainRuleIn(BaseModel):
    """Quy tắc cho phép/chặn tên miền kèm lý do giải thích minh bạch (NT4)."""

    domain: str = Field(max_length=255)
    category: str
    allowed: bool
    reason: str = Field(max_length=255)
    set_by: str = Field(max_length=120)

    @field_validator("domain")
    @classmethod
    def _validate_domain(cls, value: str) -> str:
        return _validate_domain_text(value)

    @field_validator("category")
    @classmethod
    def _validate_category(cls, value: str) -> str:
        cleaned = value.strip()
        if cleaned not in _VALID_CATEGORIES:
            raise ValueError(f"Nhóm phân loại tên miền không hợp lệ: {cleaned}")
        return cleaned

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _require_non_empty(value, "reason")

    @field_validator("set_by")
    @classmethod
    def _validate_set_by(cls, value: str) -> str:
        return _require_non_empty(value, "set_by")


class PolicyUpdateIn(BaseModel):
    """Dữ liệu phụ huynh gửi lên khi cập nhật chính sách cho trẻ."""

    offline_expiry_days: int = Field(default=7, ge=1, le=30)
    offline_mode: str = OfflineExpiryMode.TIERED_FAIL_SAFE.value
    weekday_quota_min: int = Field(default=90, ge=0, le=1440)
    weekend_quota_min: int = Field(default=120, ge=0, le=1440)
    category_budgets_min: dict[str, int] = Field(default_factory=lambda: {"gaming": 45})
    weekly_schedule_7x48: list[list[bool]] = Field(
        default_factory=lambda: [[True] * 48 for _ in range(7)]
    )
    dns_filtering: bool = True
    enforce_safesearch: bool = True
    block_doh_endpoints: bool = True
    blocked_categories: list[str] = Field(
        default_factory=lambda: [
            ContentCategory.INAPPROPRIATE.value,
            ContentCategory.SOCIAL.value,
        ]
    )
    app_rules: list[AppRuleIn] = Field(default_factory=list)
    domain_rules: list[DomainRuleIn] = Field(default_factory=list)

    @field_validator("offline_mode")
    @classmethod
    def _validate_offline_mode(cls, value: str) -> str:
        if value not in _VALID_OFFLINE_MODES:
            raise ValueError(f"offline_mode không hợp lệ: {value}")
        return value

    @field_validator("category_budgets_min")
    @classmethod
    def _validate_category_budgets(cls, value: dict[str, int]) -> dict[str, int]:
        for category, minutes in value.items():
            if category not in _VALID_CATEGORIES:
                raise ValueError(f"Nhóm ngân sách không hợp lệ: {category}")
            if minutes < 0 or minutes > 1440:
                raise ValueError(f"Ngân sách phút cho '{category}' phải nằm trong 0..1440.")
        return value

    @field_validator("weekly_schedule_7x48", mode="before")
    @classmethod
    def _validate_schedule_matrix(cls, value: Any) -> Any:
        if not isinstance(value, list) or len(value) != 7:
            raise ValueError("weekly_schedule_7x48 phải là ma trận đúng 7 ngày x 48 khung.")
        for row in value:
            if not isinstance(row, list) or len(row) != 48:
                raise ValueError("Mỗi ngày trong weekly_schedule_7x48 phải có đúng 48 khung 30 phút.")
            if not all(type(cell) is bool for cell in row):
                raise ValueError("Mỗi ô trong weekly_schedule_7x48 phải là giá trị boolean.")
        return value

    @field_validator("blocked_categories")
    @classmethod
    def _validate_blocked_categories(cls, value: list[str]) -> list[str]:
        for category in value:
            if category not in _VALID_CATEGORIES:
                raise ValueError(f"Nhóm bị chặn không hợp lệ: {category}")
        return value


# --- Events ---


class EventRecordIn(BaseModel):
    """Sự kiện tối thiểu đúng 7 trường theo hợp đồng NT2/F3 (cấm trường thừa)."""

    model_config = ConfigDict(extra="forbid")

    ts: str
    device_id: str = Field(max_length=64)
    child_id: str = Field(max_length=64)
    type: str
    subject: str = Field(max_length=255)
    duration_sec: int = Field(ge=0)
    policy_id: str = Field(max_length=64)

    @field_validator("ts")
    @classmethod
    def _validate_ts(cls, value: str) -> str:
        parse_utc_iso(value)
        return value.strip()

    @field_validator("device_id", "child_id", "policy_id")
    @classmethod
    def _validate_ids(cls, value: str) -> str:
        return _require_non_empty(value, "id")

    @field_validator("type")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        if value not in _VALID_EVENT_TYPES:
            raise ValueError(f"Loại sự kiện không hợp lệ: {value}")
        return value

    @field_validator("subject")
    @classmethod
    def _validate_subject(cls, value: str) -> str:
        cleaned = _require_non_empty(value, "subject")
        if "://" in cleaned or "/" in cleaned or "?" in cleaned:
            raise ValueError(
                "Vi phạm NT2/F3: subject chỉ được là tên tiến trình hoặc domain gốc, cấm URL đầy đủ."
            )
        return cleaned


class EventBatchItemIn(BaseModel):
    """Một phần tử sự kiện kèm khóa chống trùng trong lô đồng bộ."""

    idempotency_key: str = Field(max_length=64)
    event: EventRecordIn

    @field_validator("idempotency_key")
    @classmethod
    def _validate_key(cls, value: str) -> str:
        return _require_non_empty(value, "idempotency_key")


class EventBatchIn(BaseModel):
    """Lô sự kiện Agent đẩy lên `POST /events/batch`."""

    batch_id: str = Field(max_length=64)
    items: list[EventBatchItemIn] = Field(default_factory=list, max_length=1000)

    @field_validator("batch_id")
    @classmethod
    def _validate_batch_id(cls, value: str) -> str:
        return _require_non_empty(value, "batch_id")


class EventBatchOut(BaseModel):
    """Phản hồi xác nhận tiếp nhận và khử trùng lô sự kiện."""

    accepted_count: int
    deduplicated_count: int
    acknowledged_keys: list[str]


# --- Heartbeat / Commands / Feedback ---


class HeartbeatIn(BaseModel):
    """Báo cáo nhịp tim định kỳ từ thiết bị Agent."""

    device_id: str = Field(max_length=64)
    policy_version: int = Field(ge=0)
    used_sec_today: int = Field(ge=0)
    clock_drift_sec: float = 0.0

    @field_validator("device_id")
    @classmethod
    def _validate_device_id(cls, value: str) -> str:
        return _require_non_empty(value, "device_id")


class PendingCommandOut(BaseModel):
    """Một lệnh khẩn đang chờ Agent thực thi (đúng 4 khóa khớp TV1)."""

    cmd_id: str
    cmd_type: str
    params: dict[str, Any] = Field(default_factory=dict)
    issued_by: str


class HeartbeatOut(BaseModel):
    """Phản hồi nhịp tim gồm phiên bản chính sách, giờ server và lệnh khẩn."""

    latest_policy_version: int
    server_utc_iso: str
    pending_commands: list[PendingCommandOut]


class UrgentCommandCreateIn(BaseModel):
    """Yêu cầu phụ huynh gửi lệnh khẩn xuống thiết bị của trẻ."""

    child_id: str = Field(max_length=64)
    device_id: str | None = Field(default=None, max_length=64)
    cmd_type: str
    params: dict[str, Any] = Field(default_factory=dict)

    @field_validator("child_id")
    @classmethod
    def _validate_child_id(cls, value: str) -> str:
        return _require_non_empty(value, "child_id")

    @field_validator("cmd_type")
    @classmethod
    def _validate_cmd_type(cls, value: str) -> str:
        if value not in _VALID_COMMAND_TYPES:
            raise ValueError(f"Loại lệnh khẩn không hợp lệ: {value}")
        return value


class FeedbackSubmitIn(BaseModel):
    """Yêu cầu xin thêm giờ hoặc báo chặn nhầm từ phía trẻ (NT3)."""

    request_id: str | None = Field(default=None, max_length=64)
    kind: str
    subject: str = Field(max_length=255)
    reason_code: str = Field(max_length=64)
    created_at_iso: str | None = None

    @field_validator("kind")
    @classmethod
    def _validate_kind(cls, value: str) -> str:
        if value not in _VALID_FEEDBACK_KINDS:
            raise ValueError("kind chỉ chấp nhận 'extra_time' hoặc 'unblock_domain'.")
        return value

    @field_validator("subject")
    @classmethod
    def _validate_subject(cls, value: str) -> str:
        return _require_non_empty(value, "subject")

    @field_validator("reason_code")
    @classmethod
    def _validate_reason_code(cls, value: str) -> str:
        return _require_non_empty(value, "reason_code")

    @model_validator(mode="after")
    def _validate_unblock_domain(self) -> FeedbackSubmitIn:
        if self.kind == "unblock_domain":
            _validate_domain_text(self.subject)
        return self


class FeedbackResolveIn(BaseModel):
    """Phản hồi duyệt hoặc từ chối yêu cầu của trẻ từ phía phụ huynh."""

    decision: str
    parent_response_note: str = Field(default="", max_length=500)

    @field_validator("decision")
    @classmethod
    def _validate_decision(cls, value: str) -> str:
        if value not in _VALID_FEEDBACK_DECISIONS:
            raise ValueError("decision chỉ chấp nhận 'approved' hoặc 'rejected'.")
        return value
