"""Dịch vụ tiếp nhận lô sự kiện khử trùng, dọn retention và xóa sạch dữ liệu trẻ."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from agent.shared.contracts import EventRecord, UrgentCommandType
from server.models import ChildFeedback, ChildProfile, Device, EventLog
from server.schemas import EventBatchIn, EventBatchOut
from server.security import parse_utc_iso, utc_now
from server.services.audit_service import record_audit_log
from server.services.command_service import dispatch_urgent_command
from server.ws_hub import DeviceConnectionManager


def ingest_event_batch(
    db: Session,
    *,
    device: Device,
    batch: EventBatchIn,
) -> EventBatchOut:
    """Kiểm tra toàn bộ lô sự kiện theo NT2/F3, khử trùng theo `idempotency_key` rồi lưu 1 lần."""
    validated: list[tuple[str, EventRecord, float]] = []
    for item in batch.items:
        if item.event.device_id != device.id or item.event.child_id != device.child_id:
            raise PermissionError("Sự kiện không thuộc về thiết bị hoặc hồ sơ trẻ đã xác thực.")
        record = EventRecord(**item.event.model_dump())
        record.validate_strict()
        ts_epoch = parse_utc_iso(record.ts).timestamp()
        validated.append((item.idempotency_key, record, ts_epoch))

    if not validated:
        return EventBatchOut(accepted_count=0, deduplicated_count=0, acknowledged_keys=[])

    all_keys = list({key for key, _, _ in validated})
    existing_keys = set(
        db.execute(
            select(EventLog.idempotency_key).where(EventLog.idempotency_key.in_(all_keys))
        )
        .scalars()
        .all()
    )

    seen_keys = set(existing_keys)
    accepted_count = 0
    deduplicated_count = 0
    acknowledged_keys: list[str] = []

    for idem_key, record, ts_epoch in validated:
        if idem_key in seen_keys:
            deduplicated_count += 1
        else:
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
            seen_keys.add(idem_key)
            accepted_count += 1
        acknowledged_keys.append(idem_key)

    db.commit()
    return EventBatchOut(
        accepted_count=accepted_count,
        deduplicated_count=deduplicated_count,
        acknowledged_keys=acknowledged_keys,
    )


def purge_expired_events(
    db: Session,
    *,
    retention_days: int = 90,
    now: datetime | None = None,
) -> int:
    """Xóa các sự kiện cũ hơn `retention_days` ngày (mặc định 90 ngày theo F3)."""
    ref_now = now or utc_now()
    cutoff_epoch = (ref_now - timedelta(days=retention_days)).timestamp()
    result = db.execute(delete(EventLog).where(EventLog.ts_epoch < cutoff_epoch))
    db.commit()
    return int(result.rowcount or 0)


async def wipe_all_child_data(
    db: Session,
    *,
    child: ChildProfile,
    actor: str,
    ip_address: str,
    ws_hub: DeviceConnectionManager,
) -> dict[str, int]:
    """Xóa toàn bộ nhật ký sự kiện và phản hồi của trẻ trên Server rồi phát lệnh wipe xuống Agent."""
    events_deleted = int(
        db.execute(delete(EventLog).where(EventLog.child_id == child.id)).rowcount or 0
    )
    feedbacks_deleted = int(
        db.execute(delete(ChildFeedback).where(ChildFeedback.child_id == child.id)).rowcount or 0
    )
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=actor,
        action="data.wipe",
        ip_address=ip_address,
        new_value={
            "events_deleted": events_deleted,
            "feedbacks_deleted": feedbacks_deleted,
        },
    )
    db.commit()

    bind = db.get_bind()
    if bind is not None and bind.dialect.name == "sqlite" and ":memory:" not in str(bind.url):
        with bind.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
            conn.exec_driver_sql("PRAGMA wal_checkpoint(TRUNCATE)")

    commands = await dispatch_urgent_command(
        db,
        child=child,
        device_id=None,
        cmd_type=UrgentCommandType.WIPE_CHILD_DATA,
        params={"child_id": child.id},
        issued_by=actor,
        actor=actor,
        ip_address=ip_address,
        ws_hub=ws_hub,
        record_audit=False,
    )
    return {
        "events_deleted": events_deleted,
        "feedbacks_deleted": feedbacks_deleted,
        "devices_notified": len(commands),
    }
