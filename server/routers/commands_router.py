"""Router heartbeat, lệnh khẩn thời gian thực (WebSocket) và luồng phản hồi trẻ NT3."""

from __future__ import annotations

import json
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.shared.contracts import EventRecord, EventType
from server.database import get_db
from server.models import ChildFeedback, ChildProfile, Device, DeviceCommand, EventLog, ParentAccount, UserSession
from server.schemas import (
    FeedbackResolveIn,
    FeedbackSubmitIn,
    HeartbeatIn,
    HeartbeatOut,
    PendingCommandOut,
    UrgentCommandCreateIn,
)
from server.security import (
    DeviceTokenManager,
    get_authenticated_device,
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    parse_utc_iso,
    require_csrf,
    require_parent,
    utc_now_iso,
)
from server.services.command_service import (
    ack_command,
    dispatch_urgent_command,
    pop_pending_commands_for_heartbeat,
    resolve_child_feedback,
)
from server.services.policy_service import get_active_policy_row

router = APIRouter(tags=["commands-feedback"])


def _serialize_feedback(fb: ChildFeedback) -> dict[str, Any]:
    return {
        "request_id": fb.request_id,
        "device_id": fb.device_id,
        "child_id": fb.child_id,
        "kind": fb.kind,
        "subject": fb.subject,
        "reason_code": fb.reason_code,
        "status": fb.status,
        "parent_response_note": fb.parent_response_note,
        "created_at": fb.created_at,
        "resolved_at": fb.resolved_at,
        "resolved_by": fb.resolved_by,
    }


@router.post("/commands/heartbeat", response_model=HeartbeatOut)
def heartbeat(
    body: HeartbeatIn,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> HeartbeatOut:
    """Nhận nhịp tim từ Agent, cập nhật trạng thái và trả lệnh khẩn đang chờ (HTTP 200)."""
    if body.device_id != device.id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="device_id trong nội dung không khớp với token thiết bị.",
        )

    device.last_seen_at = utc_now_iso()
    device.last_policy_version = body.policy_version
    device.last_used_sec_today = body.used_sec_today
    device.last_clock_drift_sec = body.clock_drift_sec
    db.add(device)
    db.commit()

    pending = pop_pending_commands_for_heartbeat(db, device.id)
    active_pol = get_active_policy_row(db, device.child_id)
    latest_version = active_pol.policy_version if active_pol is not None else 0

    return HeartbeatOut(
        latest_policy_version=latest_version,
        server_utc_iso=utc_now_iso(),
        pending_commands=[PendingCommandOut(**cmd) for cmd in pending],
    )


@router.post("/commands/urgent", dependencies=[Depends(require_csrf)])
async def send_urgent_command(
    body: UrgentCommandCreateIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Phụ huynh phát lệnh khẩn xuống một hoặc toàn bộ thiết bị của trẻ."""
    child = get_authorized_child_or_403(db, session, body.child_id)
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id

    try:
        commands = await dispatch_urgent_command(
            db,
            child=child,
            device_id=body.device_id,
            cmd_type=body.cmd_type,
            params=body.params,
            issued_by=actor,
            actor=actor,
            ip_address=get_client_ip(request),
            ws_hub=request.app.state.ws_hub,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    return {
        "dispatched": [
            {
                "cmd_id": cmd.cmd_id,
                "device_id": cmd.device_id,
                "cmd_type": cmd.cmd_type,
                "status": cmd.status,
            }
            for cmd in commands
        ]
    }


@router.websocket("/ws/devices/{device_id}")
async def device_websocket(websocket: WebSocket, device_id: str) -> None:
    """Kênh WebSocket giữ kết nối ngắnDB để đẩy lệnh khẩn tức thời và nhận `ack`."""
    auth_header = websocket.headers.get("authorization")
    if not auth_header:
        query_token = websocket.query_params.get("token", "").strip()
        if query_token:
            auth_header = f"Bearer {query_token}"

    pending_cmds: list[DeviceCommand] = []
    with websocket.app.state.session_factory() as db:
        device = DeviceTokenManager.authenticate_bearer(db, auth_header)
        if device is None or device.id != device_id:
            valid = False
        else:
            valid = True
            device.last_seen_at = utc_now_iso()
            db.add(device)
            pending_cmds = list(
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
            db.commit()

    if not valid:
        await websocket.close(code=4401, reason="Unauthorized")
        return

    ws_hub = websocket.app.state.ws_hub
    await ws_hub.connect(device_id, websocket)

    delivered_ids: list[str] = []
    for cmd in pending_cmds:
        if await ws_hub.send_command_realtime(device_id, cmd):
            delivered_ids.append(cmd.cmd_id)

    if delivered_ids:
        now_iso = utc_now_iso()
        with websocket.app.state.session_factory() as db:
            rows = (
                db.execute(
                    select(DeviceCommand).where(
                        DeviceCommand.cmd_id.in_(delivered_ids),
                        DeviceCommand.device_id == device_id,
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                if row.status == "pending":
                    row.status = "delivered"
                    row.delivered_at = now_iso
                    db.add(row)
            db.commit()

    try:
        while True:
            message = await websocket.receive_json()
            if not isinstance(message, dict):
                continue
            msg_type = message.get("type")
            if msg_type == "ping":
                await ws_hub.send_pong(websocket)
            elif msg_type == "ack":
                cmd_id = message.get("cmd_id")
                if isinstance(cmd_id, str) and cmd_id.strip():
                    with websocket.app.state.session_factory() as db:
                        ack_command(db, device_id=device_id, cmd_id=cmd_id.strip())
    except (WebSocketDisconnect, RuntimeError):
        pass
    except Exception:
        pass
    finally:
        await ws_hub.disconnect(device_id, websocket)


@router.post("/feedback")
def submit_feedback(
    body: FeedbackSubmitIn,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Thiết bị trẻ gửi yêu cầu xin thêm giờ hoặc báo chặn nhầm (NT3)."""
    request_id = (
        body.request_id.strip()
        if body.request_id and body.request_id.strip()
        else f"fb-{secrets.token_hex(8)}"
    )
    existing = db.get(ChildFeedback, request_id)
    if existing is not None:
        if existing.device_id == device.id and existing.child_id == device.child_id:
            return _serialize_feedback(existing)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="request_id đã tồn tại cho thiết bị khác.",
        )

    if body.created_at_iso:
        try:
            created_at = (
                parse_utc_iso(body.created_at_iso)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
    else:
        created_at = utc_now_iso()

    clean_subject = (
        body.subject.strip().rstrip(".").lower()
        if body.kind == "unblock_domain"
        else body.subject.strip()
    )
    feedback = ChildFeedback(
        request_id=request_id,
        device_id=device.id,
        child_id=device.child_id,
        kind=body.kind,
        subject=clean_subject,
        reason_code=body.reason_code,
        status="pending",
        parent_response_note="",
        created_at=created_at,
    )
    db.add(feedback)

    active_pol = get_active_policy_row(db, device.child_id)
    policy_id = "pol-none"
    if active_pol is not None:
        policy_id = str(json.loads(active_pol.payload_json).get("policy_id", "pol-none"))

    event_subject = f"extra_time_{clean_subject}m" if body.kind == "extra_time" else clean_subject
    event_record = EventRecord(
        ts=created_at,
        device_id=device.id,
        child_id=device.child_id,
        type=EventType.UNLOCK_REQUEST.value,
        subject=event_subject,
        duration_sec=0,
        policy_id=policy_id,
    )
    try:
        event_record.validate_strict()
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    idem_key = event_record.compute_idempotency_key()
    if db.get(EventLog, idem_key) is None:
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

    db.commit()
    return _serialize_feedback(feedback)


@router.get("/feedback/status")
def get_feedback_status_for_device(
    request_id: str | None = None,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Agent tra cứu trạng thái xử lý các yêu cầu phản hồi đã gửi từ thiết bị mình."""
    filters = [ChildFeedback.device_id == device.id]
    if request_id is not None and request_id.strip():
        filters.append(ChildFeedback.request_id == request_id.strip())
    rows = (
        db.execute(
            select(ChildFeedback)
            .where(*filters)
            .order_by(ChildFeedback.created_at.desc())
            .limit(50)
        )
        .scalars()
        .all()
    )
    return [_serialize_feedback(row) for row in rows]


@router.get("/children/{child_id}/feedback")
def list_child_feedback(
    child_id: str,
    status_filter: str | None = Query(default=None, alias="status"),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Liệt kê các yêu cầu NT3 của một trẻ (phụ huynh và child-view)."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    filters = [ChildFeedback.child_id == child.id]
    if status_filter is not None and status_filter.strip():
        filters.append(ChildFeedback.status == status_filter.strip())
    rows = (
        db.execute(
            select(ChildFeedback)
            .where(*filters)
            .order_by(ChildFeedback.created_at.desc())
        )
        .scalars()
        .all()
    )
    return [_serialize_feedback(row) for row in rows]


@router.post("/feedback/{request_id}/resolve", dependencies=[Depends(require_csrf)])
async def resolve_feedback_endpoint(
    request_id: str,
    body: FeedbackResolveIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Phụ huynh duyệt hoặc từ chối yêu cầu xin thêm giờ / mở chặn tên miền."""
    row = db.execute(
        select(ChildFeedback, ChildProfile)
        .join(ChildProfile, ChildFeedback.child_id == ChildProfile.id)
        .where(
            ChildFeedback.request_id == request_id,
            ChildProfile.parent_id == session.parent_id,
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập yêu cầu phản hồi này.",
        )
    feedback, child = row
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id

    try:
        updated = await resolve_child_feedback(
            db,
            feedback=feedback,
            child=child,
            decision=body.decision,
            note=body.parent_response_note,
            actor=actor,
            ip_address=get_client_ip(request),
            hmac_secret=request.app.state.settings.policy_hmac_secret,
            ws_hub=request.app.state.ws_hub,
        )
    except ValueError as exc:
        status_code = (
            status.HTTP_409_CONFLICT
            if "đã được xử lý" in str(exc)
            else status.HTTP_400_BAD_REQUEST
        )
        raise HTTPException(status_code=status_code, detail=str(exc)) from exc

    return _serialize_feedback(updated)
