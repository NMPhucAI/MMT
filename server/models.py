"""Lược đồ ORM SQLAlchemy 2.0 gồm 10 bảng cho OGK-Server."""

from __future__ import annotations

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from server.database import Base


class ParentAccount(Base):
    """Tài khoản phụ huynh quản lý một hoặc nhiều hồ sơ trẻ."""

    __tablename__ = "parent_accounts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="parent", nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)

    children: Mapped[list[ChildProfile]] = relationship(
        back_populates="parent",
        cascade="all, delete-orphan",
    )


class UserSession(Base):
    """Phiên đăng nhập web của phụ huynh hoặc chế độ child-view (kèm CSRF token)."""

    __tablename__ = "user_sessions"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    session_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False)
    parent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=True,
    )
    csrf_token: Mapped[str] = mapped_column(String(128), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    expires_at: Mapped[str] = mapped_column(String(40), nullable=False)
    revoked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class ChildProfile(Base):
    """Hồ sơ trẻ em thuộc sở hữu của một phụ huynh."""

    __tablename__ = "child_profiles"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    parent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    age_group: Mapped[str] = mapped_column(String(16), default="6-11", nullable=False)
    child_view_code_hash: Mapped[str | None] = mapped_column(
        String(64),
        unique=True,
        index=True,
        nullable=True,
    )
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    updated_at: Mapped[str] = mapped_column(String(40), nullable=False)

    parent: Mapped[ParentAccount] = relationship(back_populates="children")
    devices: Mapped[list[Device]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    policies: Mapped[list[ChildPolicy]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    events: Mapped[list[EventLog]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )
    feedbacks: Mapped[list[ChildFeedback]] = relationship(
        back_populates="child",
        cascade="all, delete-orphan",
    )


class EnrollCode(Base):
    """Mã ghép đôi thiết bị một lần kèm xác nhận đồng ý của phụ huynh."""

    __tablename__ = "enroll_codes"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    code_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        nullable=False,
    )
    parent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        nullable=False,
    )
    parent_consent_confirmed: Mapped[bool] = mapped_column(Boolean, nullable=False)
    consent_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    consent_at: Mapped[str] = mapped_column(String(40), nullable=False)
    expires_at: Mapped[str] = mapped_column(String(40), nullable=False)
    used_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    used_by_device_id: Mapped[str | None] = mapped_column(String(64), nullable=True)


class Device(Base):
    """Thiết bị Windows chạy OGK-Agent đã ghép đôi với hồ sơ trẻ."""

    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    parent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    hostname: Mapped[str] = mapped_column(String(128), nullable=False)
    fingerprint_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    access_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    refresh_token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    token_expires_at: Mapped[str] = mapped_column(String(40), nullable=False)
    enrolled_at: Mapped[str] = mapped_column(String(40), nullable=False)
    last_seen_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    last_policy_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_used_sec_today: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_clock_drift_sec: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    revoked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)

    child: Mapped[ChildProfile] = relationship(back_populates="devices")


class ChildPolicy(Base):
    """Các phiên bản chính sách đã ký HMAC-SHA256 cho từng trẻ."""

    __tablename__ = "child_policies"
    __table_args__ = (
        UniqueConstraint("child_id", "policy_version", name="uq_child_policy_version"),
    )

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    policy_version: Mapped[int] = mapped_column(Integer, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    hmac_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True, nullable=False)
    updated_by: Mapped[str] = mapped_column(String(120), nullable=False)
    issued_at: Mapped[str] = mapped_column(String(40), nullable=False)

    child: Mapped[ChildProfile] = relationship(back_populates="policies")


class EventLog(Base):
    """Nhật ký sự kiện tối thiểu 7 trường theo NT2/F3 kèm khóa chống trùng."""

    __tablename__ = "events"
    __table_args__ = (
        Index("ix_events_child_ts", "child_id", "ts_epoch"),
        Index("ix_events_child_type_ts", "child_id", "type", "ts_epoch"),
    )

    idempotency_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    ts: Mapped[str] = mapped_column(String(40), nullable=False)
    ts_epoch: Mapped[float] = mapped_column(Float, index=True, nullable=False)
    device_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("devices.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    type: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    duration_sec: Mapped[int] = mapped_column(Integer, nullable=False)
    policy_id: Mapped[str] = mapped_column(String(64), nullable=False)

    child: Mapped[ChildProfile] = relationship(back_populates="events")


class DeviceCommand(Base):
    """Hàng đợi lệnh khẩn từ phụ huynh gửi xuống thiết bị Agent."""

    __tablename__ = "device_commands"

    cmd_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("devices.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    cmd_type: Mapped[str] = mapped_column(String(32), nullable=False)
    params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    issued_by: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True, nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    delivered_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    acked_at: Mapped[str | None] = mapped_column(String(40), nullable=True)


class ChildFeedback(Base):
    """Yêu cầu xin thêm giờ hoặc báo chặn nhầm từ trẻ gửi phụ huynh (NT3)."""

    __tablename__ = "child_feedbacks"

    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    device_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("devices.id", ondelete="CASCADE"),
        nullable=False,
    )
    child_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    kind: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    reason_code: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", index=True, nullable=False)
    parent_response_note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    created_at: Mapped[str] = mapped_column(String(40), nullable=False)
    resolved_at: Mapped[str | None] = mapped_column(String(40), nullable=True)
    resolved_by: Mapped[str | None] = mapped_column(String(120), nullable=True)

    child: Mapped[ChildProfile] = relationship(back_populates="feedbacks")


class AuditLog(Base):
    """Nhật ký kiểm toán các thao tác nhạy cảm (đăng nhập, sửa luật, xóa dữ liệu)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    parent_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("parent_accounts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    child_id: Mapped[str | None] = mapped_column(
        String(64),
        ForeignKey("child_profiles.id", ondelete="SET NULL"),
        index=True,
        nullable=True,
    )
    actor: Mapped[str] = mapped_column(String(180), nullable=False)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), nullable=False)
    old_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    new_value_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    ts: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
