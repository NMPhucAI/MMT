"""Router đọc và cập nhật chính sách đã ký HMAC-SHA256 cho Agent và Dashboard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope, UrgentCommandType
from server.database import get_db
from server.models import ChildProfile, Device, ParentAccount, UserSession
from server.schemas import PolicyUpdateIn
from server.security import (
    device_policy_key,
    get_authenticated_device,
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    require_csrf,
    require_parent,
)
from server.services.command_service import dispatch_urgent_command
from server.services.policy_service import (
    create_default_policy_for_child,
    get_active_signed_policy_dict,
    update_child_policy,
)

router = APIRouter(tags=["policy"])


@router.get("/policy")
def get_device_policy(
    request: Request,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Trả gói chính sách ký HMAC-SHA256 đúng 17 trường cho OGK-Agent (khớp TV1)."""
    signed = get_active_signed_policy_dict(db, device.child_id)
    if signed is None:
        child = db.get(ChildProfile, device.child_id)
        if child is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Không tìm thấy hồ sơ trẻ.",
            )
        create_default_policy_for_child(
            db,
            child=child,
            created_by="system",
            hmac_secret=request.app.state.settings.policy_hmac_secret,
        )
        db.commit()
        signed = get_active_signed_policy_dict(db, device.child_id)
    assert signed is not None
    if device.id.startswith("win-"):
        secret = request.app.state.settings.policy_hmac_secret
        payload = PolicyPayload(**signed["payload"])
        if not SignedPolicyEnvelope(payload, signed["hmac_sha256"]).verify(secret):
            raise HTTPException(status_code=500, detail="Chữ ký chính sách không hợp lệ.")
        signed["hmac_sha256"] = SignedPolicyEnvelope.sign(
            payload, device_policy_key(secret, device.id)
        ).hmac_sha256
    return signed


@router.get("/children/{child_id}/policy")
def get_child_policy(
    child_id: str,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Xem chính sách hiện tại của trẻ (cho phép phụ huynh và chế độ child-view)."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    signed = get_active_signed_policy_dict(db, child.id)
    if signed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Chưa có chính sách cho hồ sơ trẻ này.",
        )
    return signed


@router.put("/children/{child_id}/policy", dependencies=[Depends(require_csrf)])
async def put_child_policy(
    child_id: str,
    body: PolicyUpdateIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Cập nhật chính sách mới, kiểm tra NT6, tăng version và đẩy `sync_policy_now`."""
    child = get_authorized_child_or_403(db, session, child_id)
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    ip_address = get_client_ip(request)

    try:
        new_row = update_child_policy(
            db,
            child=child,
            policy_in=body,
            actor=actor,
            ip_address=ip_address,
            hmac_secret=request.app.state.settings.policy_hmac_secret,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    await dispatch_urgent_command(
        db,
        child=child,
        device_id=None,
        cmd_type=UrgentCommandType.SYNC_POLICY_NOW,
        params={"policy_version": new_row.policy_version},
        issued_by=actor,
        actor=actor,
        ip_address=ip_address,
        ws_hub=request.app.state.ws_hub,
        record_audit=False,
    )
    signed = get_active_signed_policy_dict(db, child.id)
    assert signed is not None
    return signed
