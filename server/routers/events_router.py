"""Router nhận lô sự kiện từ Agent, tra cứu 7 trường và xóa sạch dữ liệu trẻ."""

from __future__ import annotations

import math
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Device, EventLog, ParentAccount, UserSession
from server.schemas import EventBatchIn, EventBatchOut
from server.security import (
    get_authenticated_device,
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    require_csrf,
    require_parent,
)
from server.services.event_service import ingest_event_batch, wipe_all_child_data

router = APIRouter(tags=["events"])


@router.post("/events/batch", response_model=EventBatchOut)
def post_events_batch(
    body: EventBatchIn,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> EventBatchOut:
    """Tiếp nhận lô sự kiện 7 trường từ Agent kèm khử trùng `idempotency_key` (HTTP 200)."""
    try:
        return ingest_event_batch(db, device=device, batch=body)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc


@router.get("/children/{child_id}/events")
def list_child_events(
    child_id: str,
    page: int = 1,
    page_size: int = 20,
    event_type: str | None = None,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Liệt kê sự kiện đã tối thiểu hóa đúng 7 trường của một trẻ có phân trang."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    safe_page = max(1, page)
    safe_page_size = min(max(1, page_size), 100)

    filters = [EventLog.child_id == child.id]
    if event_type is not None and event_type.strip():
        filters.append(EventLog.type == event_type.strip())

    total = int(
        db.execute(select(func.count()).select_from(EventLog).where(*filters)).scalar_one()
    )
    total_pages = max(1, math.ceil(total / safe_page_size))
    offset = (safe_page - 1) * safe_page_size

    rows = (
        db.execute(
            select(EventLog)
            .where(*filters)
            .order_by(EventLog.ts_epoch.desc())
            .offset(offset)
            .limit(safe_page_size)
        )
        .scalars()
        .all()
    )
    items = [
        {
            "ts": row.ts,
            "device_id": row.device_id,
            "child_id": row.child_id,
            "type": row.type,
            "subject": row.subject,
            "duration_sec": row.duration_sec,
            "policy_id": row.policy_id,
        }
        for row in rows
    ]
    return {
        "items": items,
        "page": safe_page,
        "page_size": safe_page_size,
        "total": total,
        "total_pages": total_pages,
    }


@router.delete("/children/{child_id}/data", dependencies=[Depends(require_csrf)])
async def delete_child_data(
    child_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    """Xóa toàn bộ sự kiện và phản hồi của trẻ trên Server rồi đẩy lệnh wipe xuống Agent."""
    child = get_authorized_child_or_403(db, session, child_id)
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    return await wipe_all_child_data(
        db,
        child=child,
        actor=actor,
        ip_address=get_client_ip(request),
        ws_hub=request.app.state.ws_hub,
    )
