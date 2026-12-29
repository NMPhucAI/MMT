"""
HỢP ĐỒNG DỮ LIỆU DÙNG CHUNG (DAY-1 FROZEN CONTRACT)
===================================================
Tệp này là "bản giao kèo" giữa 3 thành viên (TV1, TV2, TV3).
- Mọi thay đổi đối với cấu trúc lớp/trường trong tệp này PHẢI được cả 3 thống nhất.
- Cả Agent (TV1, TV2) và Server/Dashboard (TV3) đều import hoặc đối chiếu đúng lược đồ này,
  nhờ đó 3 người làm song song 100% từ Ngày 1 bằng dữ liệu Mock mà không ai phải chờ ai.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import hmac
import json
from typing import Any


class EventType(str, Enum):
    """9 loại sự kiện BẮT BUỘC theo mục 5.F3 (không tự ý thêm trường thừa vi phạm NT2)."""

    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


class ContentCategory(str, Enum):
    """6 nhóm phân loại BẮT BUỘC theo mục 5.F2."""

    EDUCATION = "education"              # Giáo dục (ưu tiên mở, kiểm tra 0 false positive)
    ENTERTAINMENT = "entertainment"      # Giải trí phù hợp lứa tuổi
    SOCIAL = "social"                    # Mạng xã hội
    GAMING = "gaming"                    # Trò chơi (áp ngân sách giờ riêng - NÊN CÓ)
    INAPPROPRIATE = "inappropriate"      # Không phù hợp lứa tuổi (mô phỏng an toàn khi test!)
    UNCLASSIFIED = "unclassified"        # Chưa phân loại


class UrgentCommandType(str, Enum):
    """Lệnh khẩn qua WebSocket (< 5 giây) theo mục 4.3, F3 và F4."""

    LOCK_NOW = "lock_now"
    UNLOCK = "unlock"
    ADD_TIME_15M = "add_time_15m"
    PARENT_PAUSE_2H = "parent_pause_2h"          # CÓ THÌ TỐT (F4)
    WIPE_CHILD_DATA = "wipe_child_data"          # BẮT BUỘC (F3: xóa đồng thời trên agent)
    SYNC_POLICY_NOW = "sync_policy_now"


class OfflineExpiryMode(str, Enum):
    """Quyết định thiết kế mục 4.3: Fail-safe phân tầng sau 7 ngày ngoại tuyến."""

    TIERED_FAIL_SAFE = "tiered_fail_safe"
    FAIL_CLOSED = "fail_closed"
    FAIL_OPEN = "fail_open"


# Danh sách miễn chặn vĩnh viễn BẮT BUỘC theo nguyên tắc NT6 (An toàn có ưu tiên tuyệt đối)
PERMANENT_EMERGENCY_ALLOWLIST: tuple[str, ...] = (
    "tongdai111.vn",       # Tổng đài quốc gia bảo vệ trẻ em 111
    "chongthurac.vn",
    "moet.gov.vn",         # Cổng thông tin Bộ Giáo dục & Đào tạo
    "dichvucong.gov.vn",   # Dịch vụ công / khẩn cấp
)


@dataclass(frozen=True)
class AppRule:
    """Quy tắc kiểm soát ứng dụng theo tên tiến trình kèm SHA-256 (mục 5.F2)."""

    process_name: str
    sha256: str
    category: str          # thuộc ContentCategory
    allowed: bool
    reason: str            # NT4: Lý do hiển thị rõ ràng cho trẻ khi bị chặn
    set_by: str            # NT4: Ai đặt ra luật đó (ví dụ: "Mẹ Lan")


@dataclass(frozen=True)
class DomainRule:
    """Quy tắc lọc tên miền và toàn bộ miền con (mục 5.F2)."""

    domain: str            # Tên miền gốc cấp 2/3 (ví dụ "game-example.test")
    category: str          # thuộc ContentCategory
    allowed: bool
    reason: str            # NT4: Lý do giải thích cho trẻ
    set_by: str            # NT4: Người đặt luật


@dataclass
class PolicyPayload:
    """
    Nội dung chính sách đồng bộ từ OGK-Server (TV3) xuống OGK-Agent (TV1 nhận -> TV2 thực thi).
    Được ký toàn vẹn bằng HMAC-SHA256 trong PolicyEnvelope (mục 5.F4).
    """

    policy_id: str
    policy_version: int
    child_id: str
    child_display_name: str
    issued_at_iso: str
    offline_expiry_days: int = 7
    offline_mode: str = OfflineExpiryMode.TIERED_FAIL_SAFE.value
    # F1: Hạn mức ngày thường / cuối tuần & ngân sách nhóm ứng dụng (phút)
    weekday_quota_min: int = 90
    weekend_quota_min: int = 120
    category_budgets_min: dict[str, int] = field(
        default_factory=lambda: {"gaming": 45}
    )
    # F1: Ma trận lịch tuần 7 ngày x 48 khung 30 phút (True = cho phép, False = khóa)
    weekly_schedule_7x48: list[list[bool]] = field(
        default_factory=lambda: [[True] * 48 for _ in range(7)]
    )
    # F2: Cưỡng chế SafeSearch & chống DoH
    dns_filtering: bool = True
    enforce_safesearch: bool = True
    block_doh_endpoints: bool = True
    # F2 & NT6: Danh sách quy tắc ứng dụng và tên miền
    emergency_allow_domains: list[str] = field(
        default_factory=lambda: list(PERMANENT_EMERGENCY_ALLOWLIST)
    )
    blocked_categories: list[str] = field(
        default_factory=lambda: [
            ContentCategory.INAPPROPRIATE.value,
            ContentCategory.SOCIAL.value,
        ]
    )
    app_rules: list[dict[str, Any]] = field(default_factory=list)
    domain_rules: list[dict[str, Any]] = field(default_factory=list)

    def canonical_json(self) -> str:
        """Chuỗi JSON chuẩn hóa (sort_keys) để tính chữ ký HMAC nhất quán giữa Server và Agent."""
        # Keep the signed representation of existing policies with filtering on.
        data = asdict(self)
        if self.dns_filtering is True:
            del data["dns_filtering"]
        return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


@dataclass
class SignedPolicyEnvelope:
    """Gói chính sách kèm chữ ký HMAC-SHA256 chống sửa đổi trên đường truyền hoặc trong cache."""

    payload: PolicyPayload
    hmac_sha256: str

    @staticmethod
    def sign(payload: PolicyPayload, secret: str) -> "SignedPolicyEnvelope":
        digest = hmac.new(
            secret.encode("utf-8"),
            payload.canonical_json().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return SignedPolicyEnvelope(payload=payload, hmac_sha256=digest)

    def verify(self, secret: str) -> bool:
        expected = hmac.new(
            secret.encode("utf-8"),
            self.payload.canonical_json().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(self.hmac_sha256, expected)


@dataclass(frozen=True)
class EventRecord:
    """
    Lược đồ sự kiện BẮT BUỘC đúng 7 trường theo mục 5.F3 & NT2 (Tối thiểu dữ liệu):
    {ts, device_id, child_id, type, subject, duration_sec, policy_id}
    TUYỆT ĐỐI không lưu URL đầy đủ, tiêu đề cửa sổ, gõ phím hay ảnh màn hình!
    """

    ts: str                # ISO-8601 UTC timestamp
    device_id: str
    child_id: str
    type: str              # Phải thuộc EventType
    subject: str           # Tên tiến trình (vd 'notepad.exe') hoặc domain cấp 2 (vd 'wikipedia.org')
    duration_sec: int      # Thời lượng (giây), 0 nếu là sự kiện tức thời
    policy_id: str

    def validate_strict(self) -> None:
        valid_types = {item.value for item in EventType}
        if self.type not in valid_types:
            raise ValueError(f"Invalid event type: {self.type}")
        if "://" in self.subject or "/" in self.subject or "?" in self.subject:
            raise ValueError(
                f"NT2/F3 violation: subject '{self.subject}' must be app name or base domain, NEVER a full URL!"
            )
        if self.duration_sec < 0:
            raise ValueError("duration_sec must be >= 0")

    def compute_idempotency_key(self) -> str:
        """Khóa chống trùng (mục 4.3) truyền ở tầng gói tin đồng bộ lô, không làm phình bảng sự kiện."""
        raw = f"{self.device_id}|{self.child_id}|{self.ts}|{self.type}|{self.subject}|{self.duration_sec}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class ChildFeedbackRequest:
    """Yêu cầu từ trẻ gửi phụ huynh (NT3: 'Xin thêm giờ' hoặc 'Em nghĩ trang này bị chặn nhầm')."""

    request_id: str
    device_id: str
    child_id: str
    kind: str              # "extra_time" | "unblock_domain"
    subject: str           # Số phút xin thêm (vd "15") hoặc tên miền bị chặn nhầm
    reason_code: str       # Mã lý do chọn sẵn (vd "finish_homework", "school_reference")
    created_at_iso: str
    status: str = "pending"
    parent_response_note: str = ""
