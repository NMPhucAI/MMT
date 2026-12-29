"""Dịch vụ điều phối lệnh khẩn qua WebSocket/heartbeat và xử lý phản hồi NT3 của trẻ."""

from __future__ import annotations

import json
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.shared.contracts import (
    ContentCategory,
    DomainRule,
    EventRecord,
    EventType,
    PolicyPayload,
    UrgentCommandType,
)
from server.models import ChildFeedback, ChildProfile, Device, DeviceCommand, EventLog
from server.schemas import AppRuleIn, DomainRuleIn, PolicyUpdateIn
from server.security import parse_utc_iso, utc_now_iso
from server.services.audit_service import record_audit_log
from server.services.policy_service import (
    create_default_policy_for_child,
    get_active_policy_row,
    update_child_policy,
)
from server.ws_hub import DeviceConnectionManager


def _parse_extra_minutes(raw_subject: str) -> int:
    """Đọc số phút xin thêm từ `feedback.subject` (mặc định 15, giới hạn 1..120)."""
    try:
        minutes = int(raw_subject.strip())
    except ValueError:
        minutes = 15
    return max(1, min(120, minutes))


async def dispatch_urgent_command(
    db: Session,
    *,
    child: ChildProfile,
    device_id: str | None,
    cmd_type: str | UrgentCommandType,
    params: dict[str, Any] | None,
    issued_by: str,
    actor: str,
    ip_address: str,
    ws_hub: DeviceConnectionManager,
    record_audit: bool = True,
) -> list[DeviceCommand]:
    """Lưu lệnh khẩn vào DB rồi ưu tiên đẩy thời gian thực qua WebSocket nếu thiết bị online."""
    cmd_type_val = cmd_type.value if isinstance(cmd_type, UrgentCommandType) else str(cmd_type)
    params_dict = dict(params) if params is not None else {}
    if cmd_type_val == UrgentCommandType.WIPE_CHILD_DATA.value:
        params_dict = {"child_id": child.id}

    if device_id is not None:
        device = db.execute(
            select(Device).where(
                Device.id == device_id,
                Device.child_id == child.id,
                Device.revoked_at.is_(None),
            )
        ).scalar_one_or_none()
        if device is None:
            raise ValueError("Thiết bị không hợp lệ, không thuộc hồ sơ trẻ này hoặc đã bị thu hồi.")
        targets = [device]
    else:
        targets = list(
            db.execute(
                select(Device).where(
                    Device.child_id == child.id,
                    Device.revoked_at.is_(None),
                )
            )
            .scalars()
            .all()
        )

    now_iso = utc_now_iso()
    commands: list[DeviceCommand] = []
    for target in targets:
        cmd = DeviceCommand(
            cmd_id=f"cmd-{secrets.token_hex(8)}",
            device_id=target.id,
            child_id=child.id,
            cmd_type=cmd_type_val,
            params_json=json.dumps(params_dict, ensure_ascii=False),
            issued_by=issued_by,
            status="pending",
            created_at=now_iso,
        )
        db.add(cmd)
        commands.append(cmd)

    if record_audit:
        record_audit_log(
            db,
            parent_id=child.parent_id,
            child_id=child.id,
            actor=actor,
            action=f"command.{cmd_type_val}",
            ip_address=ip_address,
            new_value={
                "device_id": device_id or "all",
                "device_count": len(commands),
                "params": params_dict,
            },
        )
    db.commit()

    delivered_any = False
    for cmd in commands:
        if await ws_hub.send_command_realtime(cmd.device_id, cmd):
            cmd.status = "delivered"
            cmd.delivered_at = utc_now_iso()
            db.add(cmd)
            delivered_any = True
    if delivered_any:
        db.commit()

    return commands


def pop_pending_commands_for_heartbeat(db: Session, device_id: str) -> list[dict[str, Any]]:
    """Lấy các lệnh `pending` theo thứ tự FIFO, chuyển sang `delivered` và trả đúng 4 khóa TV1."""
    rows = list(
        db.execute(
            select(DeviceCommand)
            .where(
                DeviceCommand.device_id == device_id,
                DeviceCommand.status == "pending",
            )
            .order_by(DeviceCommand.created_at.asc(), DeviceCommand.cmd_id.asc())
        )
        .scalars()
        .all()
    )
    if not rows:
        return []

    now_iso = utc_now_iso()
    output: list[dict[str, Any]] = []
    for row in rows:
        row.status = "delivered"
        row.delivered_at = now_iso
        db.add(row)
        output.append(
            {
                "cmd_id": row.cmd_id,
                "cmd_type": row.cmd_type,
                "params": json.loads(row.params_json) if row.params_json else {},
                "issued_by": row.issued_by,
            }
        )
    db.commit()
    return output


def ack_command(db: Session, *, device_id: str, cmd_id: str) -> bool:
    """Đánh dấu thiết bị đã xác nhận thực thi xong một lệnh khẩn."""
    row = db.execute(
        select(DeviceCommand).where(
            DeviceCommand.cmd_id == cmd_id,
            DeviceCommand.device_id == device_id,
        )
    ).scalar_one_or_none()
    if row is None:
        return False

    if row.status != "acked":
        now_iso = utc_now_iso()
        row.status = "acked"
        row.acked_at = now_iso
        if row.delivered_at is None:
            row.delivered_at = now_iso
        db.add(row)
        db.commit()
    return True


async def resolve_child_feedback(
    db: Session,
    *,
    feedback: ChildFeedback,
    child: ChildProfile,
    decision: str,
    note: str,
    actor: str,
    ip_address: str,
    hmac_secret: str,
    ws_hub: DeviceConnectionManager,
) -> ChildFeedback:
    """Xử lý duyệt hoặc từ chối yêu cầu xin thêm giờ / mở chặn tên miền từ trẻ (NT3)."""
    if feedback.status != "pending":
        raise ValueError("Yêu cầu này đã được xử lý trước đó.")

    cleaned_note = note.strip()

    if decision == "approved":
        if feedback.kind == "extra_time":
            minutes = _parse_extra_minutes(feedback.subject)
            await dispatch_urgent_command(
                db,
                child=child,
                device_id=feedback.device_id,
                cmd_type=UrgentCommandType.ADD_TIME_15M,
                params={"minutes": minutes, "request_id": feedback.request_id},
                issued_by=actor,
                actor=actor,
                ip_address=ip_address,
                ws_hub=ws_hub,
                record_audit=False,
            )
            active_pol = get_active_policy_row(db, child.id)
            policy_id = "pol-none"
            if active_pol is not None:
                policy_id = str(json.loads(active_pol.payload_json).get("policy_id", "pol-none"))

            now_iso = utc_now_iso()
            event_record = EventRecord(
                ts=now_iso,
                device_id=feedback.device_id,
                child_id=child.id,
                type=EventType.OVERRIDE_GRANTED.value,
                subject=f"extra_time_{minutes}m",
                duration_sec=minutes * 60,
                policy_id=policy_id,
            )
            event_record.validate_strict()
            idem_key = event_record.compute_idempotency_key()
            existing_event = db.get(EventLog, idem_key)
            if existing_event is None:
                db.add(
                    EventLog(
                        idempotency_key=idem_key,
                        ts=event_record.ts,
                        ts_epoch=parse_utc_iso(event_record.ts).timestamp(),
                        device_id=event_record.device_id,
                        child_id=event_record.child_id,
                        type=event_record.type,
                        subject=event_record.subject,
                        duration_sec=event_record.duration_sec,
                        policy_id=event_record.policy_id,
                    )
                )
        elif feedback.kind == "unblock_domain":
            active_pol = get_active_policy_row(db, child.id)
            if active_pol is None:
                active_pol = create_default_policy_for_child(
                    db,
                    child=child,
                    created_by=actor,
                    hmac_secret=hmac_secret,
                )
                db.flush()

            current_payload = PolicyPayload(**json.loads(active_pol.payload_json))
            target_domain = feedback.subject.strip().rstrip(".").lower()
            new_rule = DomainRule(
                domain=target_domain,
                category=ContentCategory.EDUCATION.value,
                allowed=True,
                reason=cleaned_note or "Phụ huynh đã mở chặn theo yêu cầu của con",
                set_by=actor,
            )
            updated_domain_rules = [
                DomainRuleIn(**rule)
                for rule in current_payload.domain_rules
                if str(rule.get("domain", "")).strip().rstrip(".").lower() != target_domain
            ]
            updated_domain_rules.append(
                DomainRuleIn(
                    domain=new_rule.domain,
                    category=new_rule.category,
                    allowed=new_rule.allowed,
                    reason=new_rule.reason,
                    set_by=new_rule.set_by,
                )
            )
            policy_in = PolicyUpdateIn(
                offline_expiry_days=current_payload.offline_expiry_days,
                offline_mode=current_payload.offline_mode,
                weekday_quota_min=current_payload.weekday_quota_min,
                weekend_quota_min=current_payload.weekend_quota_min,
                category_budgets_min=dict(current_payload.category_budgets_min),
                weekly_schedule_7x48=[list(day) for day in current_payload.weekly_schedule_7x48],
                dns_filtering=current_payload.dns_filtering,
                enforce_safesearch=current_payload.enforce_safesearch,
                block_doh_endpoints=current_payload.block_doh_endpoints,
                blocked_categories=list(current_payload.blocked_categories),
                app_rules=[AppRuleIn(**rule) for rule in current_payload.app_rules],
                domain_rules=updated_domain_rules,
            )
            new_pol_row = update_child_policy(
                db,
                child=child,
                policy_in=policy_in,
                actor=actor,
                ip_address=ip_address,
                hmac_secret=hmac_secret,
            )
            await dispatch_urgent_command(
                db,
                child=child,
                device_id=None,
                cmd_type=UrgentCommandType.SYNC_POLICY_NOW,
                params={"policy_version": new_pol_row.policy_version},
                issued_by=actor,
                actor=actor,
                ip_address=ip_address,
                ws_hub=ws_hub,
                record_audit=False,
            )

    feedback.status = decision
    feedback.parent_response_note = cleaned_note
    feedback.resolved_at = utc_now_iso()
    feedback.resolved_by = actor
    db.add(feedback)
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=actor,
        action=f"feedback.{decision}",
        ip_address=ip_address,
        old_value={"request_id": feedback.request_id, "status": "pending"},
        new_value={
            "request_id": feedback.request_id,
            "kind": feedback.kind,
            "subject": feedback.subject,
            "status": decision,
        },
    )
    db.commit()
    db.refresh(feedback)
    return feedback
