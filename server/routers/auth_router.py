"""Router xác thực phụ huynh, chế độ child-view, TOTP và làm mới token thiết bị."""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import ChildProfile, ParentAccount, UserSession
from server.schemas import (
    ChildViewLoginIn,
    ParentLoginIn,
    ParentRegisterIn,
    TokenRefreshIn,
    TokenRefreshOut,
    TotpConfirmIn,
)
from server.security import (
    DeviceTokenManager,
    SessionManager,
    TotpManager,
    get_client_ip,
    get_current_session,
    require_csrf,
    require_parent,
    sha256_hex,
    utc_now_iso,
)
from server.services.audit_service import record_audit_log

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_parent(
    body: ParentRegisterIn,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Đăng ký tài khoản phụ huynh mới (mật khẩu >= 10 ký tự, băm Argon2id)."""
    request.app.state.rate_limiter.enforce_or_429(
        request,
        "auth_register",
        max_requests=10,
        window_seconds=60,
    )

    existing = db.execute(
        select(ParentAccount).where(ParentAccount.email == body.email)
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email này đã được đăng ký.",
        )

    now_iso = utc_now_iso()
    parent = ParentAccount(
        id=f"par-{secrets.token_hex(8)}",
        email=body.email,
        display_name=body.display_name,
        role="parent",
        password_hash=request.app.state.password_hasher.hash_password(body.password),
        totp_secret_enc=None,
        totp_enabled=False,
        is_active=True,
        created_at=now_iso,
        updated_at=now_iso,
    )
    db.add(parent)
    db.flush()
    record_audit_log(
        db,
        parent_id=parent.id,
        child_id=None,
        actor=parent.email,
        action="auth.register",
        ip_address=get_client_ip(request),
        new_value={"email": parent.email, "display_name": parent.display_name},
    )
    db.commit()
    return {
        "id": parent.id,
        "email": parent.email,
        "display_name": parent.display_name,
        "role": parent.role,
    }


@router.post("/login")
def login_parent(
    body: ParentLoginIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Đăng nhập phụ huynh kèm khóa tạm 15 phút sau 5 lần sai và kiểm tra TOTP."""
    request.app.state.rate_limiter.enforce_or_429(
        request,
        "auth_login",
        max_requests=20,
        window_seconds=60,
    )
    login_tracker = request.app.state.login_tracker
    lockout_key = f"parent:{body.email}"
    if login_tracker.is_locked(lockout_key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Tài khoản tạm khóa 15 phút do đăng nhập sai nhiều lần.",
        )

    password_hasher = request.app.state.password_hasher
    parent = db.execute(
        select(ParentAccount).where(
            ParentAccount.email == body.email,
            ParentAccount.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if parent is None or not password_hasher.verify_password(parent.password_hash, body.password):
        just_locked = login_tracker.record_failure(lockout_key)
        if just_locked:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Tài khoản tạm khóa 15 phút do đăng nhập sai nhiều lần.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email hoặc mật khẩu không đúng.",
        )

    if parent.totp_enabled:
        if not body.totp_code or not parent.totp_secret_enc:
            just_locked = login_tracker.record_failure(lockout_key)
            if just_locked:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Tài khoản tạm khóa 15 phút do nhập sai nhiều lần.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Vui lòng nhập mã xác thực hai lớp (TOTP).",
            )
        secret = request.app.state.field_cipher.decrypt_text(parent.totp_secret_enc)
        if not TotpManager.verify_code(secret, body.totp_code):
            just_locked = login_tracker.record_failure(lockout_key)
            if just_locked:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Tài khoản tạm khóa 15 phút do nhập sai nhiều lần.",
                )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Mã xác thực TOTP không hợp lệ.",
            )

    login_tracker.reset(lockout_key)
    if password_hasher.needs_rehash(parent.password_hash):
        parent.password_hash = password_hasher.hash_password(body.password)
        parent.updated_at = utc_now_iso()
        db.add(parent)
        db.commit()

    settings = request.app.state.settings
    session_role = parent.role if parent.role in {"parent", "admin"} else "parent"
    raw_token, session = SessionManager.create_session(
        db,
        role=session_role,
        parent_id=parent.id,
        child_id=None,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=settings.session_ttl_hours,
    )
    SessionManager.set_cookie(
        response,
        raw_token,
        ttl_hours=settings.session_ttl_hours,
        secure=settings.cookie_secure,
    )
    record_audit_log(
        db,
        parent_id=parent.id,
        child_id=None,
        actor=parent.email,
        action="auth.login",
        ip_address=get_client_ip(request),
        new_value={"role": session_role},
    )
    db.commit()
    return {
        "role": session_role,
        "parent_id": parent.id,
        "email": parent.email,
        "display_name": parent.display_name,
        "csrf_token": session.csrf_token,
        "totp_enabled": parent.totp_enabled,
    }


@router.post("/logout", dependencies=[Depends(require_csrf)])
def logout(
    request: Request,
    response: Response,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Thu hồi phiên hiện tại trên server và xóa cookie trình duyệt."""
    settings = request.app.state.settings
    SessionManager.revoke_session(db, session)
    SessionManager.clear_cookie(response, secure=settings.cookie_secure)
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=session.child_id,
        actor=session.role,
        action="auth.logout",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"status": "logged_out"}


@router.get("/me")
def get_me(
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Trả về thông tin phiên làm việc hiện tại và CSRF token."""
    info: dict[str, Any] = {
        "role": session.role,
        "parent_id": session.parent_id,
        "child_id": session.child_id,
        "csrf_token": session.csrf_token,
        "expires_at": session.expires_at,
    }
    if session.role in {"parent", "admin"}:
        parent = db.get(ParentAccount, session.parent_id)
        if parent is not None:
            info["email"] = parent.email
            info["display_name"] = parent.display_name
            info["totp_enabled"] = parent.totp_enabled
    elif session.role == "child-view" and session.child_id is not None:
        child = db.get(ChildProfile, session.child_id)
        if child is not None:
            info["display_name"] = child.display_name
    return info


@router.post("/child-view/login")
def login_child_view(
    body: ChildViewLoginIn,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Đăng nhập chế độ xem minh bạch read-only cho trẻ bằng mã truy cập (NT5)."""
    request.app.state.rate_limiter.enforce_or_429(
        request,
        "child_view_login",
        max_requests=15,
        window_seconds=60,
    )
    code_hash = sha256_hex(body.access_code.strip().upper())
    child = db.execute(
        select(ChildProfile).where(ChildProfile.child_view_code_hash == code_hash)
    ).scalar_one_or_none()
    if child is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Mã xem minh bạch không đúng.",
        )

    settings = request.app.state.settings
    raw_token, session = SessionManager.create_session(
        db,
        role="child-view",
        parent_id=child.parent_id,
        child_id=child.id,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=settings.session_ttl_hours,
    )
    SessionManager.set_cookie(
        response,
        raw_token,
        ttl_hours=settings.session_ttl_hours,
        secure=settings.cookie_secure,
    )
    return {
        "role": "child-view",
        "child_id": child.id,
        "display_name": child.display_name,
        "csrf_token": session.csrf_token,
    }


@router.post("/totp/setup", dependencies=[Depends(require_csrf)])
def setup_totp(
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Sinh bí mật TOTP mới, mã hóa AES-GCM lưu tạm chờ phụ huynh xác nhận."""
    parent = db.get(ParentAccount, session.parent_id)
    if parent is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Không tìm thấy tài khoản.")

    secret = TotpManager.generate_secret()
    parent.totp_secret_enc = request.app.state.field_cipher.encrypt_text(secret)
    parent.totp_enabled = False
    parent.updated_at = utc_now_iso()
    db.add(parent)
    db.commit()
    return {
        "secret": secret,
        "provisioning_uri": TotpManager.get_provisioning_uri(secret, parent.email),
    }


@router.post("/totp/confirm", dependencies=[Depends(require_csrf)])
def confirm_totp(
    body: TotpConfirmIn,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    """Xác minh mã OTP 6 chữ số để chính thức bật bảo vệ hai lớp TOTP."""
    parent = db.get(ParentAccount, session.parent_id)
    if parent is None or not parent.totp_secret_enc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Chưa khởi tạo TOTP cho tài khoản này.",
        )

    secret = request.app.state.field_cipher.decrypt_text(parent.totp_secret_enc)
    if not TotpManager.verify_code(secret, body.code):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Mã OTP không đúng hoặc đã hết hạn.",
        )

    parent.totp_enabled = True
    parent.updated_at = utc_now_iso()
    db.add(parent)
    record_audit_log(
        db,
        parent_id=parent.id,
        child_id=None,
        actor=parent.email,
        action="auth.totp_enabled",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return {"totp_enabled": True}


@router.post("/refresh", response_model=TokenRefreshOut)
def refresh_device_token(
    body: TokenRefreshIn,
    request: Request,
    db: Session = Depends(get_db),
) -> TokenRefreshOut:
    """Xoay vòng cặp access/refresh token cho thiết bị Agent (khớp giao thức TV1)."""
    settings = request.app.state.settings
    rotated = DeviceTokenManager.rotate_refresh_token(
        db,
        device_id=body.device_id,
        refresh_token=body.refresh_token,
        ttl_minutes=settings.device_token_ttl_min,
    )
    if rotated is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiết bị không hợp lệ, đã thu hồi hoặc refresh_token sai.",
        )

    device, new_access, new_refresh, new_expires_at = rotated
    return TokenRefreshOut(
        device_id=device.id,
        child_id=device.child_id,
        access_token=new_access,
        refresh_token=new_refresh,
        token_expires_at=new_expires_at,
    )
