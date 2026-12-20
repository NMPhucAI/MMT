"""Router quản lý hồ sơ trẻ em và xoay mã chế độ xem minh bạch (child-view)."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import ChildProfile, ParentAccount, UserSession
from server.schemas import ChildCreateIn, ChildUpdateIn
from server.security import (
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    require_csrf,
    require_parent,
    sha256_hex,
    utc_now_iso,
)
from server.services.audit_service import record_audit_log
from server.services.policy_service import create_default_policy_for_child

router = APIRouter(prefix="/children", tags=["children"])

_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _generate_unique_view_code(db: Session) -> tuple[str, str]:
    """Sinh mã `child-view` 8 ký tự duy nhất và trả về `(mã_thô, mã_băm_sha256)`."""
    for _ in range(10):
        raw_code = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(8))
        code_hash = sha256_hex(raw_code)
        exists = db.execute(
            select(ChildProfile.id).where(ChildProfile.child_view_code_hash == code_hash)
        ).scalar_one_or_none()
        if exists is None:
            return raw_code, code_hash
    raise RuntimeError("Không thể sinh mã xem minh bạch duy nhất.")


def _serialize_child(child: ChildProfile) -> dict[str, Any]:
    return {
        "id": child.id,
        "display_name": child.display_name,
        "age_group": child.age_group,
        "has_child_view_code": child.child_view_code_hash is not None,
        "created_at": child.created_at,
        "updated_at": child.updated_at,
    }


@router.get("")
def list_children(
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Liệt kê hồ sơ trẻ theo đúng phạm vi sở hữu của phiên hiện tại."""
    if session.role == "parent":
        stmt = (
            select(ChildProfile)
            .where(ChildProfile.parent_id == session.parent_id)
            .order_by(ChildProfile.created_at.asc())
        )
    elif session.role == "child-view" and session.child_id is not None:
        stmt = select(ChildProfile).where(ChildProfile.id == session.child_id)
    elif session.role == "admin":
        stmt = select(ChildProfile).order_by(ChildProfile.created_at.asc())
    else:
        return []
    rows = db.execute(stmt).scalars().all()
    return [_serialize_child(row) for row in rows]


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_csrf)])
def create_child(
    body: ChildCreateIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Tạo hồ sơ trẻ mới kèm mã `child-view` và chính sách mặc định phiên bản 1."""
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id

    raw_code, code_hash = _generate_unique_view_code(db)
    now_iso = utc_now_iso()
    child = ChildProfile(
        id=f"child-{secrets.token_hex(6)}",
        parent_id=session.parent_id,
        display_name=body.display_name,
        age_group=body.age_group,
        child_view_code_hash=code_hash,
        created_at=now_iso,
        updated_at=now_iso,
    )
    db.add(child)
    db.flush()

    policy = create_default_policy_for_child(
        db,
        child=child,
        created_by=actor,
        hmac_secret=request.app.state.settings.policy_hmac_secret,
    )
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="child.create",
        ip_address=get_client_ip(request),
        new_value={"display_name": child.display_name, "age_group": child.age_group},
    )
    db.commit()

    data = _serialize_child(child)
    data["child_view_code"] = raw_code
    data["policy_version"] = policy.policy_version
    return data


@router.put("/{child_id}", dependencies=[Depends(require_csrf)])
def update_child(
    child_id: str,
    body: ChildUpdateIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Cập nhật tên hiển thị hoặc nhóm tuổi của hồ sơ trẻ."""
    child = get_authorized_child_or_403(db, session, child_id)
    old_value = {"display_name": child.display_name, "age_group": child.age_group}

    if body.display_name is not None:
        child.display_name = body.display_name
    if body.age_group is not None:
        child.age_group = body.age_group
    child.updated_at = utc_now_iso()
    db.add(child)

    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="child.update",
        ip_address=get_client_ip(request),
        old_value=old_value,
        new_value={"display_name": child.display_name, "age_group": child.age_group},
    )
    db.commit()
    return _serialize_child(child)


@router.delete("/{child_id}", dependencies=[Depends(require_csrf)])
async def delete_child(
    child_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Xóa hồ sơ trẻ và đóng toàn bộ kết nối WebSocket của các thiết bị liên quan."""
    child = get_authorized_child_or_403(db, session, child_id)
    device_ids = [device.id for device in child.devices]

    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="child.delete",
        ip_address=get_client_ip(request),
        old_value={"display_name": child.display_name, "device_count": len(device_ids)},
    )
    db.delete(child)
    db.commit()

    ws_hub = request.app.state.ws_hub
    for device_id in device_ids:
        await ws_hub.close_device(device_id, code=4401, reason="Child profile deleted")

    return {"deleted": True, "child_id": child_id}


@router.post("/{child_id}/child-view-code", dependencies=[Depends(require_csrf)])
def rotate_child_view_code(
    child_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Sinh lại mã đăng nhập chế độ xem minh bạch (read-only) cho trẻ."""
    child = get_authorized_child_or_403(db, session, child_id)
    raw_code, code_hash = _generate_unique_view_code(db)
    child.child_view_code_hash = code_hash
    child.updated_at = utc_now_iso()
    db.add(child)

    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="child.rotate_view_code",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"child_id": child.id, "child_view_code": raw_code}
