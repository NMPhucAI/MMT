"""Tạo lược đồ khởi tạo gồm 10 bảng cho OGK-Server.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-20 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa

revision: str = "0001_initial_schema"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Tạo toàn bộ 10 bảng, khóa ngoại, ràng buộc duy nhất và chỉ mục."""
    op.create_table(
        "parent_accounts",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("totp_secret_enc", sa.Text(), nullable=True),
        sa.Column("totp_enabled", sa.Boolean(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_parent_accounts_email", "parent_accounts", ["email"], unique=True)

    op.create_table(
        "child_profiles",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("age_group", sa.String(length=16), nullable=False),
        sa.Column("child_view_code_hash", sa.String(length=64), nullable=True),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("updated_at", sa.String(length=40), nullable=False),
        sa.ForeignKeyConstraint(["parent_id"], ["parent_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_child_profiles_parent_id", "child_profiles", ["parent_id"], unique=False)
    op.create_index(
        "ix_child_profiles_child_view_code_hash",
        "child_profiles",
        ["child_view_code_hash"],
        unique=True,
    )

    op.create_table(
        "user_sessions",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("session_token_hash", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=20), nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=True),
        sa.Column("csrf_token", sa.String(length=128), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("user_agent", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("expires_at", sa.String(length=40), nullable=False),
        sa.Column("revoked_at", sa.String(length=40), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["parent_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_user_sessions_session_token_hash",
        "user_sessions",
        ["session_token_hash"],
        unique=True,
    )
    op.create_index("ix_user_sessions_parent_id", "user_sessions", ["parent_id"], unique=False)
    op.create_index("ix_user_sessions_child_id", "user_sessions", ["child_id"], unique=False)

    op.create_table(
        "enroll_codes",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("code_hash", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=False),
        sa.Column("parent_consent_confirmed", sa.Boolean(), nullable=False),
        sa.Column("consent_ip", sa.String(length=64), nullable=False),
        sa.Column("consent_at", sa.String(length=40), nullable=False),
        sa.Column("expires_at", sa.String(length=40), nullable=False),
        sa.Column("used_at", sa.String(length=40), nullable=True),
        sa.Column("used_by_device_id", sa.String(length=64), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["parent_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_enroll_codes_code_hash", "enroll_codes", ["code_hash"], unique=True)

    op.create_table(
        "devices",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=False),
        sa.Column("hostname", sa.String(length=128), nullable=False),
        sa.Column("fingerprint_hash", sa.String(length=64), nullable=False),
        sa.Column("access_token_hash", sa.String(length=64), nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=64), nullable=False),
        sa.Column("token_expires_at", sa.String(length=40), nullable=False),
        sa.Column("enrolled_at", sa.String(length=40), nullable=False),
        sa.Column("last_seen_at", sa.String(length=40), nullable=True),
        sa.Column("last_policy_version", sa.Integer(), nullable=False),
        sa.Column("last_used_sec_today", sa.Integer(), nullable=False),
        sa.Column("last_clock_drift_sec", sa.Float(), nullable=False),
        sa.Column("revoked_at", sa.String(length=40), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["parent_id"], ["parent_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_devices_child_id", "devices", ["child_id"], unique=False)
    op.create_index("ix_devices_parent_id", "devices", ["parent_id"], unique=False)
    op.create_index("ix_devices_access_token_hash", "devices", ["access_token_hash"], unique=True)
    op.create_index("ix_devices_refresh_token_hash", "devices", ["refresh_token_hash"], unique=True)

    op.create_table(
        "child_policies",
        sa.Column("id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("payload_json", sa.Text(), nullable=False),
        sa.Column("hmac_sha256", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("updated_by", sa.String(length=120), nullable=False),
        sa.Column("issued_at", sa.String(length=40), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("child_id", "policy_version", name="uq_child_policy_version"),
    )
    op.create_index("ix_child_policies_child_id", "child_policies", ["child_id"], unique=False)
    op.create_index("ix_child_policies_is_active", "child_policies", ["is_active"], unique=False)

    op.create_table(
        "events",
        sa.Column("idempotency_key", sa.String(length=64), nullable=False),
        sa.Column("ts", sa.String(length=40), nullable=False),
        sa.Column("ts_epoch", sa.Float(), nullable=False),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("type", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("duration_sec", sa.Integer(), nullable=False),
        sa.Column("policy_id", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("idempotency_key"),
    )
    op.create_index("ix_events_ts_epoch", "events", ["ts_epoch"], unique=False)
    op.create_index("ix_events_device_id", "events", ["device_id"], unique=False)
    op.create_index("ix_events_child_id", "events", ["child_id"], unique=False)
    op.create_index("ix_events_type", "events", ["type"], unique=False)
    op.create_index("ix_events_child_ts", "events", ["child_id", "ts_epoch"], unique=False)
    op.create_index(
        "ix_events_child_type_ts",
        "events",
        ["child_id", "type", "ts_epoch"],
        unique=False,
    )

    op.create_table(
        "device_commands",
        sa.Column("cmd_id", sa.String(length=64), nullable=False),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("cmd_type", sa.String(length=32), nullable=False),
        sa.Column("params_json", sa.Text(), nullable=False),
        sa.Column("issued_by", sa.String(length=120), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("delivered_at", sa.String(length=40), nullable=True),
        sa.Column("acked_at", sa.String(length=40), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("cmd_id"),
    )
    op.create_index("ix_device_commands_device_id", "device_commands", ["device_id"], unique=False)
    op.create_index("ix_device_commands_child_id", "device_commands", ["child_id"], unique=False)
    op.create_index("ix_device_commands_status", "device_commands", ["status"], unique=False)

    op.create_table(
        "child_feedbacks",
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("device_id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=255), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("parent_response_note", sa.Text(), nullable=False),
        sa.Column("created_at", sa.String(length=40), nullable=False),
        sa.Column("resolved_at", sa.String(length=40), nullable=True),
        sa.Column("resolved_by", sa.String(length=120), nullable=True),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("request_id"),
    )
    op.create_index("ix_child_feedbacks_child_id", "child_feedbacks", ["child_id"], unique=False)
    op.create_index("ix_child_feedbacks_status", "child_feedbacks", ["status"], unique=False)

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("parent_id", sa.String(length=64), nullable=False),
        sa.Column("child_id", sa.String(length=64), nullable=True),
        sa.Column("actor", sa.String(length=180), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("ip_address", sa.String(length=64), nullable=False),
        sa.Column("old_value_json", sa.Text(), nullable=True),
        sa.Column("new_value_json", sa.Text(), nullable=True),
        sa.Column("ts", sa.String(length=40), nullable=False),
        sa.ForeignKeyConstraint(["child_id"], ["child_profiles.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["parent_id"], ["parent_accounts.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_audit_logs_parent_id", "audit_logs", ["parent_id"], unique=False)
    op.create_index("ix_audit_logs_child_id", "audit_logs", ["child_id"], unique=False)
    op.create_index("ix_audit_logs_ts", "audit_logs", ["ts"], unique=False)


def downgrade() -> None:
    """Xóa toàn bộ bảng theo thứ tự ngược khóa ngoại."""
    op.drop_index("ix_audit_logs_ts", table_name="audit_logs")
    op.drop_index("ix_audit_logs_child_id", table_name="audit_logs")
    op.drop_index("ix_audit_logs_parent_id", table_name="audit_logs")
    op.drop_table("audit_logs")

    op.drop_index("ix_child_feedbacks_status", table_name="child_feedbacks")
    op.drop_index("ix_child_feedbacks_child_id", table_name="child_feedbacks")
    op.drop_table("child_feedbacks")

    op.drop_index("ix_device_commands_status", table_name="device_commands")
    op.drop_index("ix_device_commands_child_id", table_name="device_commands")
    op.drop_index("ix_device_commands_device_id", table_name="device_commands")
    op.drop_table("device_commands")

    op.drop_index("ix_events_child_type_ts", table_name="events")
    op.drop_index("ix_events_child_ts", table_name="events")
    op.drop_index("ix_events_type", table_name="events")
    op.drop_index("ix_events_child_id", table_name="events")
    op.drop_index("ix_events_device_id", table_name="events")
    op.drop_index("ix_events_ts_epoch", table_name="events")
    op.drop_table("events")

    op.drop_index("ix_child_policies_is_active", table_name="child_policies")
    op.drop_index("ix_child_policies_child_id", table_name="child_policies")
    op.drop_table("child_policies")

    op.drop_index("ix_devices_refresh_token_hash", table_name="devices")
    op.drop_index("ix_devices_access_token_hash", table_name="devices")
    op.drop_index("ix_devices_parent_id", table_name="devices")
    op.drop_index("ix_devices_child_id", table_name="devices")
    op.drop_table("devices")

    op.drop_index("ix_enroll_codes_code_hash", table_name="enroll_codes")
    op.drop_table("enroll_codes")

    op.drop_index("ix_user_sessions_child_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_parent_id", table_name="user_sessions")
    op.drop_index("ix_user_sessions_session_token_hash", table_name="user_sessions")
    op.drop_table("user_sessions")

    op.drop_index("ix_child_profiles_child_view_code_hash", table_name="child_profiles")
    op.drop_index("ix_child_profiles_parent_id", table_name="child_profiles")
    op.drop_table("child_profiles")

    op.drop_index("ix_parent_accounts_email", table_name="parent_accounts")
    op.drop_table("parent_accounts")
