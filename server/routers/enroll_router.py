"""Router ghép đôi thiết bị một lần, liệt kê, thu hồi và xác minh gỡ cài đặt Agent."""

from __future__ import annotations

from datetime import timedelta
import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import Device, EnrollCode, ParentAccount, UserSession
from server.schemas import (
    CreateEnrollCodeIn,
    CreateEnrollCodeOut,
    DeviceEnrollIn,
    DeviceEnrollOut,
    VerifyUninstallIn,
)
from server.security import (
    DeviceTokenManager,
    device_policy_key,
    TotpManager,
    get_authenticated_device,
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    parse_utc_iso,
    require_csrf,
    require_parent,
    sha256_hex,
    utc_now,
    utc_now_iso,
)
from server.services.audit_service import record_audit_log

router = APIRouter(tags=["enroll-devices"])

_ENROLL_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _generate_unique_enroll_code(db: Session) -> tuple[str, str]:
    """Sinh mã ghép đôi 8 ký tự duy nhất dùng một lần."""
    for _ in range(10):
        raw_code = "".join(secrets.choice(_ENROLL_ALPHABET) for _ in range(8))
        code_hash = sha256_hex(raw_code)
        exists = db.execute(
            select(EnrollCode.id).where(EnrollCode.code_hash == code_hash)
        ).scalar_one_or_none()
        if exists is None:
            return raw_code, code_hash
    raise RuntimeError("Không thể sinh mã ghép đôi duy nhất.")


@router.post("/enroll/codes", response_model=CreateEnrollCodeOut, dependencies=[Depends(require_csrf)])
def create_enroll_code(
    body: CreateEnrollCodeIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> CreateEnrollCodeOut:
    """Phụ huynh tạo mã ghép đôi 8 ký tự kèm ghi nhận đồng ý rõ ràng."""
    child = get_authorized_child_or_403(db, session, body.child_id)
    settings = request.app.state.settings
    raw_code, code_hash = _generate_unique_enroll_code(db)

    now = utc_now()
    consent_at = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    expires_at = (
        (now + timedelta(seconds=settings.enroll_code_ttl_sec))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    enroll_row = EnrollCode(
        id=f"enr-{secrets.token_hex(8)}",
        code_hash=code_hash,
        child_id=child.id,
        parent_id=session.parent_id,
        parent_consent_confirmed=True,
        consent_ip=get_client_ip(request),
        consent_at=consent_at,
        expires_at=expires_at,
    )
    db.add(enroll_row)

    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="enroll.code_created",
        ip_address=get_client_ip(request),
        new_value={"expires_at": expires_at, "parent_consent_confirmed": True},
    )
    db.commit()
    return CreateEnrollCodeOut(
        enroll_code=raw_code,
        child_id=child.id,
        expires_at=expires_at,
        ttl_sec=settings.enroll_code_ttl_sec,
        parent_consent_confirmed=True,
    )


@router.post("/enroll", response_model=DeviceEnrollOut, response_model_exclude_none=True)
def enroll_device(
    body: DeviceEnrollIn,
    request: Request,
    db: Session = Depends(get_db),
) -> DeviceEnrollOut:
    """Agent đổi mã ghép đôi 8 ký tự lấy định danh thiết bị và cặp token (HTTP 200)."""
    request.app.state.rate_limiter.enforce_or_429(
        request,
        "device_enroll",
        max_requests=10,
        window_seconds=60,
    )
    if len(body.enroll_code) != 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi phải gồm đúng 8 ký tự.",
        )
    if not body.device_fingerprint or not body.hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Thiếu device_fingerprint hoặc hostname.",
        )

    code_hash = sha256_hex(body.enroll_code.upper())
    enroll_row = db.execute(
        select(EnrollCode).where(EnrollCode.code_hash == code_hash)
    ).scalar_one_or_none()
    if enroll_row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi không tồn tại.",
        )
    if enroll_row.used_at is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã ghép đôi đã được sử dụng.",
        )
    if parse_utc_iso(enroll_row.expires_at) <= utc_now():
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Mã ghép đôi đã hết hạn.",
        )

    settings = request.app.state.settings
    access_token, refresh_token, token_expires_at = DeviceTokenManager.generate_token_pair(
        ttl_minutes=settings.device_token_ttl_min
    )
    now_iso = utc_now_iso()
    device = Device(
        id=("win-" if body.individual_policy_key else "dev-") + secrets.token_hex(8),
        child_id=enroll_row.child_id,
        parent_id=enroll_row.parent_id,
        hostname=body.hostname,
        fingerprint_hash=sha256_hex(body.device_fingerprint),
        access_token_hash=sha256_hex(access_token),
        refresh_token_hash=sha256_hex(refresh_token),
        token_expires_at=token_expires_at,
        enrolled_at=now_iso,
        last_seen_at=now_iso,
    )
    db.add(device)
    db.flush()
    claimed = db.execute(
        update(EnrollCode)
        .where(EnrollCode.code_hash == code_hash, EnrollCode.used_at.is_(None))
        .values(used_at=now_iso, used_by_device_id=device.id)
    )
    if claimed.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=400, detail="Mã ghép đôi đã được sử dụng.")
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor=device.hostname,
        action="device.enrolled",
        ip_address=get_client_ip(request),
        new_value={"device_id": device.id, "hostname": device.hostname},
    )
    db.commit()
    return DeviceEnrollOut(
        policy_key=(
            device_policy_key(settings.policy_hmac_secret, device.id)
            if body.individual_policy_key else None
        ),
        device_id=device.id,
        child_id=device.child_id,
        access_token=access_token,
        refresh_token=refresh_token,
        token_expires_at=token_expires_at,
    )


@router.get("/devices")
def list_devices(
    request: Request,
    child_id: str | None = None,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    """Liệt kê thiết bị theo đúng quyền sở hữu kèm trạng thái trực tuyến WebSocket."""
    if child_id is not None:
        child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
        stmt = select(Device).where(Device.child_id == child.id)
    elif session.role == "parent":
        stmt = select(Device).where(Device.parent_id == session.parent_id)
    elif session.role == "child-view" and session.child_id is not None:
        stmt = select(Device).where(Device.child_id == session.child_id)
    elif session.role == "admin":
        stmt = select(Device)
    else:
        return []

    ws_hub = request.app.state.ws_hub
    rows = db.execute(stmt.order_by(Device.enrolled_at.desc())).scalars().all()
    return [
        {
            "id": row.id,
            "child_id": row.child_id,
            "hostname": row.hostname,
            "enrolled_at": row.enrolled_at,
            "last_seen_at": row.last_seen_at,
            "last_policy_version": row.last_policy_version,
            "last_used_sec_today": row.last_used_sec_today,
            "last_clock_drift_sec": row.last_clock_drift_sec,
            "revoked_at": row.revoked_at,
            "online": ws_hub.is_online(row.id),
        }
        for row in rows
    ]


@router.post("/devices/{device_id}/revoke", dependencies=[Depends(require_csrf)])
async def revoke_device(
    device_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Thu hồi ngay quyền truy cập của thiết bị và đóng kết nối WebSocket đang mở."""
    device = db.execute(
        select(Device).where(
            Device.id == device_id,
            Device.parent_id == session.parent_id,
        )
    ).scalar_one_or_none()
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập thiết bị này.",
        )

    if device.revoked_at is None:
        device.revoked_at = utc_now_iso()
        db.add(device)
        parent = db.get(ParentAccount, session.parent_id)
        actor = parent.display_name if parent is not None else session.parent_id
        record_audit_log(
            db,
            parent_id=session.parent_id,
            child_id=device.child_id,
            actor=actor,
            action="device.revoked",
            ip_address=get_client_ip(request),
            new_value={"device_id": device.id, "hostname": device.hostname},
        )
        db.commit()

    await request.app.state.ws_hub.close_device(device.id, code=4401, reason="Device revoked")
    return {
        "device_id": device.id,
        "revoked": True,
        "revoked_at": device.revoked_at,
    }


@router.post("/devices/verify-uninstall")
async def verify_uninstall(
    body: VerifyUninstallIn,
    request: Request,
    device: Device = Depends(get_authenticated_device),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Xác thực mật khẩu phụ huynh (và TOTP nếu bật) trước khi cho phép gỡ cài đặt Agent."""
    lockout_key = f"uninstall:{device.parent_id}"
    login_tracker = request.app.state.login_tracker
    if login_tracker.is_locked(lockout_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Tạm khóa xác minh gỡ cài đặt 15 phút do nhập sai nhiều lần.",
        )

    parent = db.get(ParentAccount, device.parent_id)
    email_ok = (
        parent is not None
        and (
            body.parent_email is None
            or not body.parent_email.strip()
            or body.parent_email.strip().lower() == parent.email
        )
    )
    password_ok = (
        parent is not None
        and request.app.state.password_hasher.verify_password(
            parent.password_hash,
            body.parent_password,
        )
    )
    if not email_ok or not password_ok:
        just_locked = login_tracker.record_failure(lockout_key)
        if just_locked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tạm khóa xác minh gỡ cài đặt 15 phút do nhập sai nhiều lần.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thông tin xác thực phụ huynh không đúng.",
        )

    assert parent is not None
    if parent.totp_enabled:
        if not body.totp_code or not parent.totp_secret_enc:
            just_locked = login_tracker.record_failure(lockout_key)
            if just_locked:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Tạm khóa xác minh gỡ cài đặt 15 phút do nhập sai nhiều lần.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vui lòng nhập mã TOTP của phụ huynh.",
            )
        secret = request.app.state.field_cipher.decrypt_text(parent.totp_secret_enc)
        if not TotpManager.verify_code(secret, body.totp_code):
            just_locked = login_tracker.record_failure(lockout_key)
            if just_locked:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Tạm khóa xác minh gỡ cài đặt 15 phút do nhập sai nhiều lần.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mã TOTP không hợp lệ.",
            )

    login_tracker.reset(lockout_key)
    device.revoked_at = utc_now_iso()
    db.add(device)
    record_audit_log(
        db,
        parent_id=device.parent_id,
        child_id=device.child_id,
        actor=parent.email,
        action="device.uninstall",
        ip_address=get_client_ip(request),
        new_value={"device_id": device.id, "reason": body.reason.strip()},
    )
    db.commit()
    await request.app.state.ws_hub.close_device(device.id, code=4401, reason="Device uninstalled")
    return {
        "verified": True,
        "device_id": device.id,
        "revoked": True,
    }
