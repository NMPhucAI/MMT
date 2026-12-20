"""
Trình tạo dữ liệu mẫu (Seed Data) độc lập cho Thành viên 3 (TV3).
Mô phỏng mô hình 1 Phụ huynh : 2 Trẻ : 3 Thiết bị cùng các sự kiện chuẩn 7 trường,
giúp TV3 hoàn thiện toàn bộ biểu đồ Dashboard, duyệt yêu cầu và xuất CSV mà không cần chờ Agent.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import secrets
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent.shared.contracts import EventRecord, EventType
from server.models import (
    AuditLog,
    ChildFeedback,
    ChildProfile,
    Device,
    EventLog,
    ParentAccount,
)
from server.security import PasswordHasherService, sha256_hex, utc_now, utc_now_iso
from server.services.audit_service import record_audit_log
from server.services.policy_service import create_default_policy_for_child, get_active_policy_row


def generate_sample_events() -> list[EventRecord]:
    samples = [
        EventRecord(
            ts="2026-11-30T08:15:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.DOMAIN_QUERY.value,
            subject="wikipedia.org",
            duration_sec=900,
            policy_id="pol-demo-001",
        ),
        EventRecord(
            ts="2026-11-30T08:40:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.BLOCKED_DOMAIN.value,
            subject="blocked-sim-01.example",
            duration_sec=0,
            policy_id="pol-demo-001",
        ),
        EventRecord(
            ts="2026-11-30T09:05:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.UNLOCK_REQUEST.value,
            subject="extra_time_15m",
            duration_sec=0,
            policy_id="pol-demo-001",
        ),
    ]
    for ev in samples:
        ev.validate_strict()
    return samples


def _build_recent_demo_events(policy_id_by_child: dict[str, str]) -> list[EventRecord]:
    """Sinh ~45 sự kiện hợp lệ 7 trường trải đều trong 7 ngày giờ Việt Nam gần nhất (lưu UTC Z)."""
    vn_tz = timezone(timedelta(hours=7))
    today_midnight_vn = utc_now().astimezone(vn_tz).replace(hour=0, minute=0, second=0, microsecond=0)
    templates: list[tuple[str, str, str, str, int]] = [
        ("dev-win11-01", "child-demo-binh", EventType.DOMAIN_QUERY.value, "wikipedia.org", 900),
        ("dev-win11-01", "child-demo-binh", EventType.DOMAIN_QUERY.value, "olm.vn", 1200),
        ("dev-laptop-02", "child-demo-binh", EventType.APP_STOP.value, "scratch.exe", 1080),
        ("dev-win11-01", "child-demo-binh", EventType.BLOCKED_DOMAIN.value, "social-sim.example", 0),
        ("dev-pc-03", "child-demo-an", EventType.DOMAIN_QUERY.value, "khanacademy.org", 1500),
        ("dev-pc-03", "child-demo-an", EventType.APP_STOP.value, "code.exe", 1800),
        ("dev-pc-03", "child-demo-an", EventType.QUOTA_WARNING.value, "daily_quota_80", 0),
    ]

    events: list[EventRecord] = []
    for day_offset in range(6, -1, -1):
        base_day = today_midnight_vn - timedelta(days=day_offset)
        for idx, (device_id, child_id, ev_type, subject, duration_sec) in enumerate(templates):
            if day_offset == 0 and idx >= 4:
                continue
            ts_dt = base_day + timedelta(hours=8 + idx, minutes=(day_offset * 5 + idx * 3) % 50)
            ts_iso = ts_dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
            record = EventRecord(
                ts=ts_iso,
                device_id=device_id,
                child_id=child_id,
                type=ev_type,
                subject=subject,
                duration_sec=duration_sec,
                policy_id=policy_id_by_child[child_id],
            )
            record.validate_strict()
            events.append(record)
    return events


def seed_database(
    db: Session,
    *,
    hmac_secret: str,
    password_hasher: PasswordHasherService,
) -> dict[str, Any]:
    """Khởi tạo dữ liệu demo idempotent: 1 phụ huynh, 2 trẻ, 3 thiết bị, ~45 sự kiện."""
    demo_email = "phuhuynh.demo@ogk.local"
    now_iso = utc_now_iso()

    parent = db.execute(
        select(ParentAccount).where(ParentAccount.email == demo_email)
    ).scalar_one_or_none()
    if parent is None:
        parent = ParentAccount(
            id="par-demo-lan",
            email=demo_email,
            display_name="Mẹ Lan",
            role="parent",
            password_hash=password_hasher.hash_password("DongHanhCungCon#2026"),
            totp_secret_enc=None,
            totp_enabled=False,
            is_active=True,
            created_at=now_iso,
            updated_at=now_iso,
        )
        db.add(parent)
        db.flush()

    children_spec = [
        ("child-demo-binh", "Bé Bình", "6-11", "BINH2026"),
        ("child-demo-an", "Bé An", "12-15", "AN2026"),
    ]
    policy_id_by_child: dict[str, str] = {}
    for child_id, display_name, age_group, view_code in children_spec:
        child = db.get(ChildProfile, child_id)
        if child is None:
            child = ChildProfile(
                id=child_id,
                parent_id=parent.id,
                display_name=display_name,
                age_group=age_group,
                child_view_code_hash=sha256_hex(view_code),
                created_at=now_iso,
                updated_at=now_iso,
            )
            db.add(child)
            db.flush()
        active_pol = get_active_policy_row(db, child.id)
        if active_pol is None:
            active_pol = create_default_policy_for_child(
                db,
                child=child,
                created_by=parent.display_name,
                hmac_secret=hmac_secret,
            )
        policy_id_by_child[child.id] = active_pol.id

    devices_spec = [
        ("dev-win11-01", "child-demo-binh", "BINH-WIN11"),
        ("dev-laptop-02", "child-demo-binh", "BINH-LAPTOP"),
        ("dev-pc-03", "child-demo-an", "AN-DESKTOP"),
    ]
    token_exp = (
        (utc_now() + timedelta(minutes=15))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    for device_id, child_id, hostname in devices_spec:
        if db.get(Device, device_id) is None:
            db.add(
                Device(
                    id=device_id,
                    child_id=child_id,
                    parent_id=parent.id,
                    hostname=hostname,
                    fingerprint_hash=sha256_hex(f"demo-fp-{device_id}"),
                    access_token_hash=sha256_hex(secrets.token_urlsafe(32)),
                    refresh_token_hash=sha256_hex(secrets.token_urlsafe(32)),
                    token_expires_at=token_exp,
                    enrolled_at=now_iso,
                    last_seen_at=now_iso,
                    last_policy_version=1,
                )
            )
    db.flush()

    events_inserted = 0
    for record in _build_recent_demo_events(policy_id_by_child):
        idem_key = record.compute_idempotency_key()
        if db.get(EventLog, idem_key) is None:
            ts_epoch = datetime.fromisoformat(record.ts.replace("Z", "+00:00")).timestamp()
            db.add(
                EventLog(
                    idempotency_key=idem_key,
                    ts=record.ts,
                    ts_epoch=ts_epoch,
                    device_id=record.device_id,
                    child_id=record.child_id,
                    type=record.type,
                    subject=record.subject,
                    duration_sec=record.duration_sec,
                    policy_id=record.policy_id,
                )
            )
            events_inserted += 1

    feedback_specs = [
        ("fb-demo-01", "dev-win11-01", "child-demo-binh", "extra_time", "15", "finish_homework"),
        ("fb-demo-02", "dev-pc-03", "child-demo-an", "unblock_domain", "khanacademy.org", "school_reference"),
    ]
    feedbacks_inserted = 0
    for req_id, dev_id, child_id, kind, subject, reason_code in feedback_specs:
        if db.get(ChildFeedback, req_id) is None:
            db.add(
                ChildFeedback(
                    request_id=req_id,
                    device_id=dev_id,
                    child_id=child_id,
                    kind=kind,
                    subject=subject,
                    reason_code=reason_code,
                    status="pending",
                    parent_response_note="",
                    created_at=now_iso,
                )
            )
            feedbacks_inserted += 1

    audit_count = int(
        db.execute(
            select(func.count()).select_from(AuditLog).where(AuditLog.parent_id == parent.id)
        ).scalar_one()
    )
    audit_logs_inserted = 0
    if audit_count == 0:
        for child_id, action in [
            (None, "auth.register"),
            ("child-demo-binh", "policy.update"),
            ("child-demo-an", "device.enrolled"),
        ]:
            record_audit_log(
                db,
                parent_id=parent.id,
                child_id=child_id,
                actor=parent.display_name,
                action=action,
                ip_address="127.0.0.1",
                new_value={"source": "seed_demo"},
            )
            audit_logs_inserted += 1

    db.commit()
    return {
        "parent_email": parent.email,
        "children": len(children_spec),
        "devices": len(devices_spec),
        "events_inserted": events_inserted,
        "feedbacks_inserted": feedbacks_inserted,
        "audit_logs_inserted": audit_logs_inserted,
    }


def main() -> None:
    """Chạy CLI nạp dữ liệu demo vào cơ sở dữ liệu theo cấu hình môi trường."""
    from server.config import load_settings
    from server.database import create_db_engine, create_session_factory, init_db

    settings = load_settings()
    engine = create_db_engine(settings.db_url)
    try:
        init_db(engine)
        session_factory = create_session_factory(engine)
        with session_factory() as db:
            summary = seed_database(
                db,
                hmac_secret=settings.policy_hmac_secret,
                password_hasher=PasswordHasherService(),
            )
        print("Đã nạp dữ liệu demo:", summary)
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
