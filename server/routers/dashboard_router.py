"""Router giao diện Web Dashboard (Jinja2 + HTMX + Chart.js) cho Phụ huynh & Trẻ."""

from __future__ import annotations

from datetime import timedelta, timezone
import json
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent.shared.contracts import (
    PERMANENT_EMERGENCY_ALLOWLIST,
    PolicyPayload,
    UrgentCommandType,
)
from server.database import get_db
from server.models import (
    ChildFeedback,
    ChildProfile,
    Device,
    EnrollCode,
    ParentAccount,
    UserSession,
)
from server.routers.children_router import _generate_unique_view_code
from server.routers.enroll_router import _generate_unique_enroll_code
from server.schemas import ParentRegisterIn, PolicyUpdateIn
from server.security import (
    SessionManager,
    TotpManager,
    get_authorized_child_or_403,
    get_client_ip,
    get_current_session,
    get_optional_session,
    parse_utc_iso,
    require_csrf,
    require_parent,
    sha256_hex,
    utc_now,
    utc_now_iso,
)
from server.services.audit_service import list_audit_logs, record_audit_log
from server.services.command_service import dispatch_urgent_command, resolve_child_feedback
from server.services.event_service import wipe_all_child_data
from server.services.policy_service import (
    create_default_policy_for_child,
    get_active_policy_row,
    update_child_policy,
)
from server.services.report_service import (
    build_child_friendly_today_report,
    get_blocked_and_feedback_summary,
    get_daily_weekly_summary,
    get_top_apps_and_domains,
)

router = APIRouter(tags=["dashboard"])

_VN_TZ = timezone(timedelta(hours=7))

_ACTION_LABELS_VI: dict[str, str] = {
    "auth.register": "Đăng ký tài khoản phụ huynh",
    "auth.login": "Đăng nhập phụ huynh",
    "auth.logout": "Đăng xuất",
    "auth.totp_enabled": "Bật bảo vệ 2 lớp (TOTP)",
    "child.create": "Thêm hồ sơ trẻ",
    "child.update": "Cập nhật hồ sơ trẻ",
    "child.delete": "Xóa hồ sơ trẻ",
    "child.rotate_view_code": "Tạo lại mã xem minh bạch cho con",
    "enroll.code_created": "Tạo mã ghép đôi thiết bị",
    "device.enrolled": "Ghép đôi thiết bị mới",
    "device.revoked": "Thu hồi thiết bị",
    "device.uninstall": "Gỡ cài đặt OGK-Agent",
    "policy.update": "Cập nhật quy định / lịch dùng máy",
    "command.lock_now": "Gửi lệnh khóa ngay",
    "command.unlock": "Gửi lệnh mở khóa",
    "command.add_time_15m": "Cộng thêm 15 phút",
    "command.parent_pause_2h": "Tạm nghỉ quản lý 2 giờ",
    "command.sync_policy_now": "Đồng bộ chính sách mới",
    "command.wipe_child_data": "Xóa dữ liệu trên thiết bị",
    "feedback.approved": "Duyệt yêu cầu của con",
    "feedback.rejected": "Từ chối yêu cầu của con",
    "data.wipe": "Xóa toàn bộ dữ liệu theo yêu cầu phụ huynh",
}

_URGENT_COMMAND_LABELS_VI: dict[str, str] = {
    UrgentCommandType.LOCK_NOW.value: "Khóa máy ngay",
    UrgentCommandType.UNLOCK.value: "Mở khóa",
    UrgentCommandType.ADD_TIME_15M.value: "Cộng thêm 15 phút",
    UrgentCommandType.PARENT_PAUSE_2H.value: "Tạm nghỉ 2 giờ",
}

_ALLOWED_PARENT_URGENT_CMDS = set(_URGENT_COMMAND_LABELS_VI.keys())


def _fmt_vn_time(raw_iso: str | None) -> str:
    """Chuyển chuỗi ISO-8601 UTC sang định dạng giờ Việt Nam dễ đọc."""
    if not raw_iso:
        return "Chưa ghi nhận"
    try:
        dt = parse_utc_iso(raw_iso).astimezone(_VN_TZ)
        return dt.strftime("%d/%m/%Y %H:%M")
    except ValueError:
        return raw_iso


def _action_label_vi(action: str) -> str:
    """Chuyển mã hành động audit sang nhãn tiếng Việt tự nhiên."""
    return _ACTION_LABELS_VI.get(action, action)


def _get_templates(request: Request) -> Jinja2Templates:
    """Lấy đối tượng Jinja2Templates và gắn filter hiển thị một lần."""
    templates: Jinja2Templates | None = request.app.state.templates
    if templates is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Không tìm thấy thư mục giao diện dashboard/templates.",
        )
    if "fmt_vn_time" not in templates.env.filters:
        templates.env.filters["fmt_vn_time"] = _fmt_vn_time
    if "action_label_vi" not in templates.env.filters:
        templates.env.filters["action_label_vi"] = _action_label_vi
    return templates


def _render(
    request: Request,
    template_name: str,
    context: dict[str, Any],
    *,
    session: UserSession | None = None,
    status_code: int = status.HTTP_200_OK,
) -> HTMLResponse:
    """Gọi `TemplateResponse(request, name, ctx, status_code=...)` đúng chuẩn Starlette mới."""
    templates = _get_templates(request)
    full_ctx: dict[str, Any] = {
        "session_role": session.role if session is not None else None,
        "csrf_token": session.csrf_token if session is not None else "",
        "dev_mode": bool(request.app.state.settings.dev_mode),
    }
    full_ctx.update(context)
    return templates.TemplateResponse(request, template_name, full_ctx, status_code=status_code)


def _forbidden_page(request: Request, session: UserSession | None, detail: str) -> HTMLResponse:
    """Trả trang HTTP 403 gọn gàng bằng tiếng Việt khi sai quyền truy cập."""
    return _render(
        request,
        "auth/login.html",
        {
            "active_tab": "child" if (session and session.role == "child-view") else "parent",
            "error_message": detail,
        },
        session=session,
        status_code=status.HTTP_403_FORBIDDEN,
    )


def _store_pending_view_code(
    request: Request,
    session_id: str,
    child_id: str,
    raw_code: str,
) -> None:
    """Lưu tạm mã child-view 1 lần phía server (TTL 5 phút) qua bước redirect PRG."""
    now = time.monotonic()
    with request.app.state.pending_view_codes_lock:
        store: dict[tuple[str, str], tuple[str, float]] = request.app.state.pending_view_codes
        expired = [k for k, (_code, exp) in store.items() if exp <= now]
        for k in expired:
            store.pop(k, None)
        store[(session_id, child_id)] = (raw_code, now + 300.0)


def _pop_pending_view_code(
    request: Request,
    session_id: str,
    child_id: str,
) -> str | None:
    """Đọc và xóa ngay mã child-view 1 lần sau khi hiển thị trang chi tiết trẻ."""
    now = time.monotonic()
    with request.app.state.pending_view_codes_lock:
        store: dict[tuple[str, str], tuple[str, float]] = request.app.state.pending_view_codes
        entry = store.pop((session_id, child_id), None)
    if entry is None:
        return None
    raw_code, expires_at = entry
    return raw_code if expires_at > now else None


def _get_parent_actor(db: Session, session: UserSession) -> tuple[ParentAccount | None, str]:
    parent = db.get(ParentAccount, session.parent_id)
    actor = parent.display_name if parent is not None else session.parent_id
    return parent, actor


def _load_child_devices(request: Request, db: Session, child_id: str) -> list[dict[str, Any]]:
    ws_hub = request.app.state.ws_hub
    rows = (
        db.execute(
            select(Device)
            .where(Device.child_id == child_id)
            .order_by(Device.enrolled_at.desc())
        )
        .scalars()
        .all()
    )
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
            "clock_drift_warning": abs(row.last_clock_drift_sec or 0.0) > 60.0,
            "revoked_at": row.revoked_at,
            "online": ws_hub.is_online(row.id),
        }
        for row in rows
    ]


def _load_child_feedbacks(db: Session, child_id: str) -> list[ChildFeedback]:
    return list(
        db.execute(
            select(ChildFeedback)
            .where(ChildFeedback.child_id == child_id)
            .order_by(ChildFeedback.created_at.desc())
            .limit(20)
        )
        .scalars()
        .all()
    )


def _load_policy_editor_data(
    db: Session,
    request: Request,
    child: ChildProfile,
    actor: str,
) -> tuple[int, dict[str, Any]]:
    row = get_active_policy_row(db, child.id)
    if row is None:
        row = create_default_policy_for_child(
            db,
            child=child,
            created_by=actor,
            hmac_secret=request.app.state.settings.policy_hmac_secret,
        )
        db.commit()
    payload = PolicyPayload(**json.loads(row.payload_json))
    return row.policy_version, {
        "offline_expiry_days": payload.offline_expiry_days,
        "offline_mode": payload.offline_mode,
        "weekday_quota_min": payload.weekday_quota_min,
        "weekend_quota_min": payload.weekend_quota_min,
        "category_budgets_min": dict(payload.category_budgets_min),
        "weekly_schedule_7x48": [list(day) for day in payload.weekly_schedule_7x48],
        "dns_filtering": payload.dns_filtering,
        "enforce_safesearch": payload.enforce_safesearch,
        "block_doh_endpoints": payload.block_doh_endpoints,
        "blocked_categories": list(payload.blocked_categories),
        "app_rules": list(payload.app_rules),
        "domain_rules": list(payload.domain_rules),
    }


def _describe_audit_for_child(row: dict[str, Any]) -> dict[str, str]:
    """Diễn giải một bản ghi kiểm toán thành câu tiếng Việt dễ hiểu cho học sinh."""
    action = str(row.get("action", ""))
    label = _action_label_vi(action)
    new_data: dict[str, Any] = {}
    if row.get("new_value_json"):
        try:
            parsed = json.loads(row["new_value_json"])
            if isinstance(parsed, dict):
                new_data = parsed
        except (TypeError, json.JSONDecodeError):
            new_data = {}

    if action == "policy.update":
        wd = new_data.get("weekday_quota_min")
        we = new_data.get("weekend_quota_min")
        ver = new_data.get("policy_version")
        if wd is not None and we is not None:
            summary = f"Bố mẹ cập nhật quy định mới (v{ver}): ngày thường {wd} phút/ngày, cuối tuần {we} phút/ngày."
        else:
            summary = "Bố mẹ đã cập nhật quy định sử dụng máy tính cho em."
    elif action == "feedback.approved":
        if new_data.get("kind") == "extra_time":
            summary = f"Bố mẹ đồng ý cho em thêm {new_data.get('subject', '')} phút."
        else:
            summary = f"Bố mẹ đồng ý mở lại trang web {new_data.get('subject', '')}."
    elif action == "feedback.rejected":
        summary = "Bố mẹ đã xem yêu cầu của em và lần này chưa đồng ý."
    elif action == "command.lock_now":
        summary = "Bố mẹ gửi lệnh tạm khóa màn hình máy tính."
    elif action == "command.unlock":
        summary = "Bố mẹ gửi lệnh mở khóa để em tiếp tục dùng máy."
    elif action == "command.add_time_15m":
        summary = "Bố mẹ thưởng thêm 15 phút sử dụng máy tính hôm nay!"
    elif action == "command.parent_pause_2h":
        summary = "Bố mẹ tạm dừng giới hạn trong 2 giờ."
    elif action == "device.enrolled":
        summary = f"Đã kết nối thiết bị {new_data.get('hostname', 'mới')} vào hồ sơ của em."
    elif action == "device.revoked":
        summary = f"Đã ngắt kết nối thiết bị {new_data.get('hostname', '')}."
    elif action == "data.wipe":
        summary = "Bố mẹ đã xóa toàn bộ nhật ký sử dụng cũ để bảo vệ quyền riêng tư của em."
    else:
        summary = f"Thực hiện thao tác: {label}."

    return {
        "label": label,
        "summary": summary,
        "actor": str(row.get("actor", "Hệ thống")),
        "ts": str(row.get("ts", "")),
    }


def _resolve_child_for_view(
    db: Session,
    session: UserSession,
    requested_child_id: str | None,
) -> ChildProfile:
    """Xác định hồ sơ trẻ hợp lệ cho các trang `child-view` (hoặc phụ huynh xem thử)."""
    if session.role == "child-view":
        target_id = requested_child_id or session.child_id
        if not target_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Phiên xem minh bạch không gắn với hồ sơ trẻ nào.",
            )
        return get_authorized_child_or_403(db, session, target_id, allow_child_view=True)

    if session.role == "parent":
        if requested_child_id:
            return get_authorized_child_or_403(
                db,
                session,
                requested_child_id,
                allow_child_view=True,
            )
        first_child = db.execute(
            select(ChildProfile)
            .where(ChildProfile.parent_id == session.parent_id)
            .order_by(ChildProfile.created_at.asc())
            .limit(1)
        ).scalar_one_or_none()
        if first_child is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Chưa có hồ sơ trẻ nào để xem.",
            )
        return first_child

    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Không có quyền truy cập trang này.",
    )


def _format_validation_error_vi(exc: ValidationError) -> str:
    """Gom lỗi Pydantic thành thông báo tiếng Việt ngắn gọn."""
    messages: list[str] = []
    for err in exc.errors():
        raw_msg = str(err.get("msg", "Dữ liệu không hợp lệ.")).replace("Value error, ", "")
        loc = ".".join(str(part) for part in err.get("loc", []))
        if loc:
            messages.append(f"{loc}: {raw_msg}")
        else:
            messages.append(raw_msg)
    return " | ".join(messages[:3])


# --- Public & Auth HTML ---


@router.get("/", response_class=HTMLResponse)
def root_redirect(session: UserSession | None = Depends(get_optional_session)) -> RedirectResponse:
    """Điều hướng trang chủ theo trạng thái phiên hiện tại."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role == "child-view":
        return RedirectResponse(url="/child/today", status_code=status.HTTP_302_FOUND)
    return RedirectResponse(url="/parent", status_code=status.HTTP_302_FOUND)


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    tab: str = "parent",
    session: UserSession | None = Depends(get_optional_session),
) -> Response:
    """Hiển thị trang đăng nhập 2 tab (Phụ huynh & Góc của Con)."""
    if session is not None:
        target = "/child/today" if session.role == "child-view" else "/parent"
        return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)
    active_tab = "child" if tab == "child" else "parent"
    return _render(request, "auth/login.html", {"active_tab": active_tab})


@router.post("/login", response_class=HTMLResponse)
def login_submit(
    request: Request,
    email: str = Form(default=""),
    password: str = Form(default=""),
    totp_code: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    """Xử lý form đăng nhập phụ huynh (rate limit, lockout 5 lần sai, Argon2id, TOTP)."""
    rate_ok, _retry = request.app.state.rate_limiter.check_and_hit(
        get_client_ip(request),
        "web_login",
        max_requests=20,
        window_seconds=60,
    )
    normalized_email = email.strip().lower()
    if not rate_ok:
        return _render(
            request,
            "auth/login.html",
            {
                "active_tab": "parent",
                "email": normalized_email,
                "error_message": "Quá nhiều lượt thử đăng nhập. Vui lòng chờ một lát rồi thử lại.",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

    login_tracker = request.app.state.login_tracker
    lockout_key = f"parent:{normalized_email}"
    if login_tracker.is_locked(lockout_key):
        return _render(
            request,
            "auth/login.html",
            {
                "active_tab": "parent",
                "email": normalized_email,
                "error_message": "Tài khoản tạm khóa 15 phút do đăng nhập sai nhiều lần.",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

    password_hasher = request.app.state.password_hasher
    parent = db.execute(
        select(ParentAccount).where(
            ParentAccount.email == normalized_email,
            ParentAccount.is_active.is_(True),
        )
    ).scalar_one_or_none()
    if parent is None or not password_hasher.verify_password(parent.password_hash, password):
        just_locked = login_tracker.record_failure(lockout_key)
        msg = (
            "Tài khoản tạm khóa 15 phút do đăng nhập sai nhiều lần."
            if just_locked
            else "Email hoặc mật khẩu không đúng."
        )
        return _render(
            request,
            "auth/login.html",
            {"active_tab": "parent", "email": normalized_email, "error_message": msg},
            status_code=(
                status.HTTP_429_TOO_MANY_REQUESTS
                if just_locked
                else status.HTTP_401_UNAUTHORIZED
            ),
        )

    if parent.totp_enabled:
        cleaned_totp = totp_code.strip()
        if not cleaned_totp or not parent.totp_secret_enc:
            just_locked = login_tracker.record_failure(lockout_key)
            return _render(
                request,
                "auth/login.html",
                {
                    "active_tab": "parent",
                    "email": normalized_email,
                    "error_message": (
                        "Tài khoản tạm khóa 15 phút do nhập sai nhiều lần."
                        if just_locked
                        else "Tài khoản đã bật 2FA. Vui lòng nhập mã xác thực TOTP 6 chữ số."
                    ),
                },
                status_code=(
                    status.HTTP_429_TOO_MANY_REQUESTS
                    if just_locked
                    else status.HTTP_401_UNAUTHORIZED
                ),
            )
        secret = request.app.state.field_cipher.decrypt_text(parent.totp_secret_enc)
        if not TotpManager.verify_code(secret, cleaned_totp):
            just_locked = login_tracker.record_failure(lockout_key)
            return _render(
                request,
                "auth/login.html",
                {
                    "active_tab": "parent",
                    "email": normalized_email,
                    "error_message": (
                        "Tài khoản tạm khóa 15 phút do nhập sai nhiều lần."
                        if just_locked
                        else "Mã xác thực TOTP không hợp lệ."
                    ),
                },
                status_code=(
                    status.HTTP_429_TOO_MANY_REQUESTS
                    if just_locked
                    else status.HTTP_401_UNAUTHORIZED
                ),
            )

    login_tracker.reset(lockout_key)
    if password_hasher.needs_rehash(parent.password_hash):
        parent.password_hash = password_hasher.hash_password(password)
        parent.updated_at = utc_now_iso()
        db.add(parent)
        db.commit()

    settings = request.app.state.settings
    session_role = parent.role if parent.role in {"parent", "admin"} else "parent"
    raw_token, _session = SessionManager.create_session(
        db,
        role=session_role,
        parent_id=parent.id,
        child_id=None,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=settings.session_ttl_hours,
    )
    record_audit_log(
        db,
        parent_id=parent.id,
        child_id=None,
        actor=parent.email,
        action="auth.login",
        ip_address=get_client_ip(request),
        new_value={"role": session_role, "channel": "web"},
    )
    db.commit()

    redirect = RedirectResponse(url="/parent", status_code=status.HTTP_303_SEE_OTHER)
    SessionManager.set_cookie(
        redirect,
        raw_token,
        ttl_hours=settings.session_ttl_hours,
        secure=settings.cookie_secure,
    )
    return redirect


@router.get("/register", response_class=HTMLResponse)
def register_page(
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
) -> Response:
    """Hiển thị form đăng ký phụ huynh mới."""
    if session is not None:
        target = "/child/today" if session.role == "child-view" else "/parent"
        return RedirectResponse(url=target, status_code=status.HTTP_302_FOUND)
    return _render(request, "auth/register.html", {})


@router.post("/register", response_class=HTMLResponse)
def register_submit(
    request: Request,
    display_name: str = Form(default=""),
    email: str = Form(default=""),
    password: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    """Tạo tài khoản phụ huynh mới, khởi tạo phiên đăng nhập và chuyển tới `/parent`."""
    rate_ok, _retry = request.app.state.rate_limiter.check_and_hit(
        get_client_ip(request),
        "web_register",
        max_requests=10,
        window_seconds=60,
    )
    if not rate_ok:
        return _render(
            request,
            "auth/register.html",
            {
                "display_name": display_name,
                "email": email,
                "error_message": "Quá nhiều yêu cầu đăng ký. Vui lòng thử lại sau.",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

    try:
        body = ParentRegisterIn(display_name=display_name, email=email, password=password)
    except ValidationError as exc:
        return _render(
            request,
            "auth/register.html",
            {
                "display_name": display_name,
                "email": email,
                "error_message": _format_validation_error_vi(exc),
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    existing = db.execute(
        select(ParentAccount).where(ParentAccount.email == body.email)
    ).scalar_one_or_none()
    if existing is not None:
        return _render(
            request,
            "auth/register.html",
            {
                "display_name": body.display_name,
                "email": body.email,
                "error_message": "Email này đã được đăng ký.",
            },
            status_code=status.HTTP_409_CONFLICT,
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

    settings = request.app.state.settings
    raw_token, _session = SessionManager.create_session(
        db,
        role="parent",
        parent_id=parent.id,
        child_id=None,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=settings.session_ttl_hours,
    )
    redirect = RedirectResponse(url="/parent", status_code=status.HTTP_303_SEE_OTHER)
    SessionManager.set_cookie(
        redirect,
        raw_token,
        ttl_hours=settings.session_ttl_hours,
        secure=settings.cookie_secure,
    )
    return redirect


@router.post("/child-login", response_class=HTMLResponse)
def child_login_submit(
    request: Request,
    access_code: str = Form(default=""),
    db: Session = Depends(get_db),
) -> Response:
    """Đăng nhập chế độ xem minh bạch read-only cho trẻ bằng mã xem."""
    rate_ok, _retry = request.app.state.rate_limiter.check_and_hit(
        get_client_ip(request),
        "web_child_login",
        max_requests=15,
        window_seconds=60,
    )
    if not rate_ok:
        return _render(
            request,
            "auth/login.html",
            {
                "active_tab": "child",
                "error_message": "Bạn thử quá nhiều lần. Vui lòng đợi một lát rồi thử lại nhé.",
            },
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        )

    cleaned_code = access_code.strip().upper()
    if not cleaned_code:
        return _render(
            request,
            "auth/login.html",
            {
                "active_tab": "child",
                "error_message": "Em hãy nhập mã xem mà bố mẹ đưa nhé.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    code_hash = sha256_hex(cleaned_code)
    child = db.execute(
        select(ChildProfile).where(ChildProfile.child_view_code_hash == code_hash)
    ).scalar_one_or_none()
    if child is None:
        return _render(
            request,
            "auth/login.html",
            {
                "active_tab": "child",
                "error_message": "Mã xem không đúng. Em kiểm tra lại hoặc nhờ bố mẹ cấp mã mới nhé.",
            },
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    settings = request.app.state.settings
    raw_token, _session = SessionManager.create_session(
        db,
        role="child-view",
        parent_id=child.parent_id,
        child_id=child.id,
        ip_address=get_client_ip(request),
        user_agent=request.headers.get("user-agent", ""),
        ttl_hours=settings.session_ttl_hours,
    )
    redirect = RedirectResponse(url="/child/today", status_code=status.HTTP_303_SEE_OTHER)
    SessionManager.set_cookie(
        redirect,
        raw_token,
        ttl_hours=settings.session_ttl_hours,
        secure=settings.cookie_secure,
    )
    return redirect


@router.post("/logout", dependencies=[Depends(require_csrf)])
def web_logout(
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    """Thu hồi phiên hiện tại, xóa cookie và chuyển về trang `/login`."""
    settings = request.app.state.settings
    SessionManager.revoke_session(db, session)
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=session.child_id,
        actor=session.role,
        action="auth.logout",
        ip_address=get_client_ip(request),
    )
    db.commit()

    redirect = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    SessionManager.clear_cookie(redirect, secure=settings.cookie_secure)
    return redirect


@router.get("/child/privacy", response_class=HTMLResponse)
def child_privacy_page(
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
) -> HTMLResponse:
    """Trang công khai NT1 giải thích rõ những gì ứng dụng ghi nhận cho học sinh tiểu học."""
    return _render(request, "child/privacy_kids.html", {}, session=session)


# --- Child View HTML (Read-Only) ---


@router.get("/child/today", response_class=HTMLResponse)
def child_today_page(
    request: Request,
    child_id: str | None = None,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang 'Hôm nay của em' chỉ đọc (NT5), hiển thị thời gian, 20-20-20, Top 5 và lời nhắn."""
    if session is None:
        return RedirectResponse(url="/login?tab=child", status_code=status.HTTP_302_FOUND)

    try:
        child = _resolve_child_for_view(db, session, child_id)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            return _forbidden_page(request, session, str(exc.detail))
        raise

    report = build_child_friendly_today_report(db, child=child)
    return _render(request, "child/today.html", {"report": report}, session=session)


@router.get("/child/rules-history", response_class=HTMLResponse)
def child_rules_history_page(
    request: Request,
    child_id: str | None = None,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang nhật ký thay đổi luật diễn giải thân thiện cho trẻ (chỉ đọc, NT5)."""
    if session is None:
        return RedirectResponse(url="/login?tab=child", status_code=status.HTTP_302_FOUND)

    try:
        child = _resolve_child_for_view(db, session, child_id)
    except HTTPException as exc:
        if exc.status_code == status.HTTP_403_FORBIDDEN:
            return _forbidden_page(request, session, str(exc.detail))
        raise

    audit = list_audit_logs(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        page=1,
        page_size=30,
    )
    friendly_logs = [_describe_audit_for_child(item) for item in audit["items"]]
    return _render(
        request,
        "child/rules_history.html",
        {"child": child, "friendly_logs": friendly_logs},
        session=session,
    )


# --- Parent HTML ---


def _build_parent_home_context(
    request: Request,
    db: Session,
    session: UserSession,
) -> dict[str, Any]:
    parent, parent_name = _get_parent_actor(db, session)
    ws_hub = request.app.state.ws_hub
    children = (
        db.execute(
            select(ChildProfile)
            .where(ChildProfile.parent_id == session.parent_id)
            .order_by(ChildProfile.created_at.asc())
        )
        .scalars()
        .all()
    )

    is_weekend = utc_now().astimezone(_VN_TZ).weekday() >= 5
    cards: list[dict[str, Any]] = []
    for child in children:
        daily = get_daily_weekly_summary(db, child_id=child.id, days=1)
        today_minutes = float(daily["today_minutes"])
        active_pol = get_active_policy_row(db, child.id)
        policy_version = active_pol.policy_version if active_pol is not None else 0
        quota_min = 120 if is_weekend else 90
        if active_pol is not None:
            pol_data = json.loads(active_pol.payload_json)
            quota_min = int(
                pol_data.get("weekend_quota_min", 120)
                if is_weekend
                else pol_data.get("weekday_quota_min", 90)
            )
        percent_used = (
            round(min(100.0, (today_minutes / quota_min) * 100.0), 1)
            if quota_min > 0
            else 100.0
        )

        active_devices = (
            db.execute(
                select(Device).where(
                    Device.child_id == child.id,
                    Device.revoked_at.is_(None),
                )
            )
            .scalars()
            .all()
        )
        online_devices = sum(1 for dev in active_devices if ws_hub.is_online(dev.id))
        pending_count = int(
            db.execute(
                select(func.count())
                .select_from(ChildFeedback)
                .where(
                    ChildFeedback.child_id == child.id,
                    ChildFeedback.status == "pending",
                )
            ).scalar_one()
        )
        cards.append(
            {
                "child": child,
                "policy_version": policy_version,
                "today_minutes": today_minutes,
                "quota_minutes": quota_min,
                "percent_used": percent_used,
                "online_devices": online_devices,
                "total_devices": len(active_devices),
                "pending_feedback_count": pending_count,
            }
        )

    return {
        "parent_name": parent_name,
        "totp_enabled": bool(parent.totp_enabled) if parent is not None else False,
        "children_cards": cards,
    }


@router.get("/parent", response_class=HTMLResponse)
def parent_home_page(
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang tổng quan phụ huynh với thẻ từng trẻ và thanh lệnh khẩn 1 chạm."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    ctx = _build_parent_home_context(request, db, session)
    return _render(request, "parent/home.html", ctx, session=session)


@router.post("/parent/children", dependencies=[Depends(require_csrf)])
def parent_create_child_form(
    request: Request,
    display_name: str = Form(default=""),
    age_group: str = Form(default="6-11"),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> Response:
    """Tạo hồ sơ trẻ mới từ form trang tổng quan phụ huynh."""
    clean_name = display_name.strip()
    clean_age = age_group.strip() or "6-11"
    if not clean_name:
        ctx = _build_parent_home_context(request, db, session)
        ctx["flash_error"] = "Vui lòng nhập tên hiển thị của con."
        return _render(
            request,
            "parent/home.html",
            ctx,
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    _parent, actor = _get_parent_actor(db, session)
    raw_code, code_hash = _generate_unique_view_code(db)
    now_iso = utc_now_iso()
    child = ChildProfile(
        id=f"child-{secrets.token_hex(6)}",
        parent_id=session.parent_id,
        display_name=clean_name[:120],
        age_group=clean_age[:16],
        child_view_code_hash=code_hash,
        created_at=now_iso,
        updated_at=now_iso,
    )
    db.add(child)
    db.flush()
    create_default_policy_for_child(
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
    _store_pending_view_code(request, session.id, child.id, raw_code)
    return RedirectResponse(
        url=f"/parent/children/{child.id}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/parent/children/{child_id}", response_class=HTMLResponse)
def parent_child_detail_page(
    child_id: str,
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang chi tiết 1 trẻ: ghép đôi, thiết bị Online/Offline, feedback NT3, mã child-view."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    devices = _load_child_devices(request, db, child.id)
    feedbacks = _load_child_feedbacks(db, child.id)
    created_child_view_code = _pop_pending_view_code(request, session.id, child.id)
    return _render(
        request,
        "parent/child_detail.html",
        {
            "child": child,
            "devices": devices,
            "feedbacks": feedbacks,
            "created_child_view_code": created_child_view_code,
        },
        session=session,
    )


@router.get("/parent/children/{child_id}/policy", response_class=HTMLResponse)
def parent_policy_editor_page(
    child_id: str,
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Hiển thị trình chỉnh sửa chính sách kèm lưới lịch tuần 7×48 và quy tắc riêng."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    _parent, actor = _get_parent_actor(db, session)
    policy_version, policy_data = _load_policy_editor_data(db, request, child, actor)
    catalog_meta = request.app.state.catalog_metadata
    return _render(
        request,
        "parent/policy_editor.html",
        {
            "child": child,
            "parent_name": actor,
            "policy_version": policy_version,
            "policy_data": policy_data,
            "categories": catalog_meta["categories"],
            "emergency_allowlist": list(PERMANENT_EMERGENCY_ALLOWLIST),
        },
        session=session,
    )


@router.post(
    "/parent/children/{child_id}/policy",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
async def parent_policy_editor_submit(
    child_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> Response:
    """Lưu chính sách mới, kiểm tra NT6, ký HMAC-SHA256 và đẩy lệnh đồng bộ xuống Agent."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    _parent, actor = _get_parent_actor(db, session)
    catalog_meta = request.app.state.catalog_metadata
    active_pol = get_active_policy_row(db, child.id)
    current_version = active_pol.policy_version if active_pol is not None else 1

    form = await request.form()

    def _int_field(name: str, default: int) -> int:
        raw = str(form.get(name, default)).strip()
        try:
            return int(raw)
        except ValueError as exc:
            raise ValueError(f"Giá trị '{name}' phải là số nguyên.") from exc

    existing_budgets: dict[str, int] = {"gaming": 45}
    if active_pol is not None:
        try:
            existing_payload = json.loads(active_pol.payload_json)
            if isinstance(existing_payload.get("category_budgets_min"), dict):
                existing_budgets = {
                    str(k): int(v) for k, v in existing_payload["category_budgets_min"].items()
                }
        except (TypeError, ValueError, json.JSONDecodeError):
            existing_budgets = {"gaming": 45}

    # Khởi tạo snapshot dữ liệu đã nhập để giữ nguyên trên giao diện nếu có lỗi.
    submitted_data: dict[str, Any] = {
        "offline_expiry_days": 7,
        "offline_mode": str(form.get("offline_mode", "tiered_fail_safe")).strip() or "tiered_fail_safe",
        "weekday_quota_min": 90,
        "weekend_quota_min": 120,
        "category_budgets_min": dict(existing_budgets),
        "weekly_schedule_7x48": [[True] * 48 for _ in range(7)],
        "dns_filtering": form.get("dns_filtering") is not None,
        "enforce_safesearch": form.get("enforce_safesearch") is not None,
        "block_doh_endpoints": form.get("block_doh_endpoints") is not None,
        "blocked_categories": [str(item) for item in form.getlist("blocked_categories")],
        "app_rules": [],
        "domain_rules": [],
    }

    try:
        submitted_data["weekday_quota_min"] = _int_field("weekday_quota_min", 90)
        submitted_data["weekend_quota_min"] = _int_field("weekend_quota_min", 120)
        submitted_data["offline_expiry_days"] = _int_field("offline_expiry_days", 7)
        gaming_budget = _int_field("gaming_budget_min", existing_budgets.get("gaming", 45))
        merged_budgets = dict(existing_budgets)
        merged_budgets["gaming"] = gaming_budget
        submitted_data["category_budgets_min"] = merged_budgets

        raw_schedule = str(form.get("weekly_schedule_7x48_json", "")).strip()
        if raw_schedule:
            submitted_data["weekly_schedule_7x48"] = json.loads(raw_schedule)

        raw_apps = str(form.get("app_rules_json", "")).strip()
        parsed_apps = json.loads(raw_apps) if raw_apps else []
        if not isinstance(parsed_apps, list):
            raise ValueError("Danh sách quy tắc ứng dụng không hợp lệ.")
        normalized_apps: list[dict[str, Any]] = []
        for rule in parsed_apps:
            if not isinstance(rule, dict):
                raise ValueError("Một quy tắc ứng dụng không đúng định dạng.")
            item = dict(rule)
            if not str(item.get("set_by", "")).strip():
                item["set_by"] = actor
            normalized_apps.append(item)
        submitted_data["app_rules"] = normalized_apps

        raw_domains = str(form.get("domain_rules_json", "")).strip()
        parsed_domains = json.loads(raw_domains) if raw_domains else []
        if not isinstance(parsed_domains, list):
            raise ValueError("Danh sách quy tắc tên miền không hợp lệ.")
        normalized_domains: list[dict[str, Any]] = []
        for rule in parsed_domains:
            if not isinstance(rule, dict):
                raise ValueError("Một quy tắc tên miền không đúng định dạng.")
            item = dict(rule)
            if not str(item.get("set_by", "")).strip():
                item["set_by"] = actor
            normalized_domains.append(item)
        submitted_data["domain_rules"] = normalized_domains

        policy_in = PolicyUpdateIn(**submitted_data)
        new_row = update_child_policy(
            db,
            child=child,
            policy_in=policy_in,
            actor=actor,
            ip_address=get_client_ip(request),
            hmac_secret=request.app.state.settings.policy_hmac_secret,
        )
    except (json.JSONDecodeError, ValidationError, ValueError) as exc:
        err_msg = (
            _format_validation_error_vi(exc)
            if isinstance(exc, ValidationError)
            else f"Dữ liệu JSON không hợp lệ: {exc}"
            if isinstance(exc, json.JSONDecodeError)
            else str(exc)
        )
        return _render(
            request,
            "parent/policy_editor.html",
            {
                "child": child,
                "parent_name": actor,
                "policy_version": current_version,
                "policy_data": submitted_data,
                "categories": catalog_meta["categories"],
                "emergency_allowlist": list(PERMANENT_EMERGENCY_ALLOWLIST),
                "error_message": err_msg,
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    await dispatch_urgent_command(
        db,
        child=child,
        device_id=None,
        cmd_type=UrgentCommandType.SYNC_POLICY_NOW,
        params={"policy_version": new_row.policy_version},
        issued_by=actor,
        actor=actor,
        ip_address=get_client_ip(request),
        ws_hub=request.app.state.ws_hub,
        record_audit=False,
    )
    updated_version, updated_data = _load_policy_editor_data(db, request, child, actor)
    return _render(
        request,
        "parent/policy_editor.html",
        {
            "child": child,
            "parent_name": actor,
            "policy_version": updated_version,
            "policy_data": updated_data,
            "categories": catalog_meta["categories"],
            "emergency_allowlist": list(PERMANENT_EMERGENCY_ALLOWLIST),
            "success_message": (
                f"Đã lưu chính sách phiên bản v{updated_version} và gửi lệnh đồng bộ xuống thiết bị."
            ),
        },
        session=session,
    )


@router.get("/parent/children/{child_id}/reports", response_class=HTMLResponse)
def parent_reports_page(
    child_id: str,
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang báo cáo 7 ngày, Top 10 ứng dụng/tên miền, xuất CSV và nút xóa dữ liệu."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    daily = get_daily_weekly_summary(db, child_id=child.id, days=7)
    top = get_top_apps_and_domains(db, child_id=child.id, days=7, limit=10)
    blocked = get_blocked_and_feedback_summary(db, child_id=child.id, days=7)
    return _render(
        request,
        "parent/reports.html",
        {
            "child": child,
            "daily": daily,
            "top": top,
            "blocked": blocked,
        },
        session=session,
    )


@router.get("/parent/children/{child_id}/audit", response_class=HTMLResponse)
def parent_audit_logs_page(
    child_id: str,
    request: Request,
    page: int = 1,
    page_size: int = 20,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang nhật ký kiểm toán có phân trang theo từng hồ sơ trẻ."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    audit = list_audit_logs(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        page=page,
        page_size=page_size,
    )
    return _render(
        request,
        "parent/audit_logs.html",
        {"child": child, "audit": audit},
        session=session,
    )


@router.get("/parent/security", response_class=HTMLResponse)
def parent_security_page(
    request: Request,
    session: UserSession | None = Depends(get_optional_session),
    db: Session = Depends(get_db),
) -> Response:
    """Trang cài đặt bảo mật 2FA TOTP cho tài khoản phụ huynh."""
    if session is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    if session.role != "parent":
        return _forbidden_page(
            request,
            session,
            "Khu vực này chỉ dành cho tài khoản phụ huynh.",
        )
    parent = db.get(ParentAccount, session.parent_id)
    if parent is None:
        return RedirectResponse(url="/login", status_code=status.HTTP_302_FOUND)
    return _render(
        request,
        "parent/security_settings.html",
        {
            "parent_email": parent.email,
            "totp_enabled": parent.totp_enabled,
        },
        session=session,
    )


@router.post(
    "/parent/security/totp/setup",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
def parent_totp_setup_form(
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Khởi tạo khóa bí mật TOTP mới và hiển thị để phụ huynh nhập xác nhận."""
    parent = db.get(ParentAccount, session.parent_id)
    if parent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Không tìm thấy tài khoản phụ huynh.",
        )
    secret = TotpManager.generate_secret()
    parent.totp_secret_enc = request.app.state.field_cipher.encrypt_text(secret)
    parent.totp_enabled = False
    parent.updated_at = utc_now_iso()
    db.add(parent)
    db.commit()
    return _render(
        request,
        "parent/security_settings.html",
        {
            "parent_email": parent.email,
            "totp_enabled": False,
            "setup_secret": secret,
            "provisioning_uri": TotpManager.get_provisioning_uri(secret, parent.email),
        },
        session=session,
    )


@router.post(
    "/parent/security/totp/confirm",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
def parent_totp_confirm_form(
    request: Request,
    code: str = Form(default=""),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Xác nhận mã OTP 6 chữ số để chính thức bật bảo vệ 2FA."""
    parent = db.get(ParentAccount, session.parent_id)
    if parent is None or not parent.totp_secret_enc:
        return _render(
            request,
            "parent/security_settings.html",
            {
                "parent_email": parent.email if parent is not None else "",
                "totp_enabled": False,
                "error_message": "Bạn chưa khởi tạo khóa TOTP. Vui lòng nhấn 'Khởi tạo mã 2FA'.",
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    secret = request.app.state.field_cipher.decrypt_text(parent.totp_secret_enc)
    if not TotpManager.verify_code(secret, code):
        return _render(
            request,
            "parent/security_settings.html",
            {
                "parent_email": parent.email,
                "totp_enabled": False,
                "setup_secret": secret,
                "provisioning_uri": TotpManager.get_provisioning_uri(secret, parent.email),
                "error_message": "Mã OTP 6 số không đúng hoặc đã hết hạn. Vui lòng thử lại.",
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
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
    return _render(
        request,
        "parent/security_settings.html",
        {
            "parent_email": parent.email,
            "totp_enabled": True,
            "success_message": "Đã bật xác thực hai lớp (TOTP 2FA) thành công!",
        },
        session=session,
    )


# --- HTMX Partials (bắt buộc require_parent + require_csrf + chống IDOR) ---


@router.post(
    "/partials/children/{child_id}/enroll-code",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
def partial_create_enroll_code(
    child_id: str,
    request: Request,
    parent_consent_confirmed: str = Form(default=""),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Sinh mã ghép đôi 8 ký tự sau khi phụ huynh xác nhận đồng ý theo NĐ 13/2023."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    consented = parent_consent_confirmed.strip().lower() in {"true", "1", "on", "yes"}
    if not consented:
        return _render(
            request,
            "partials/enroll_code_card.html",
            {
                "child": child,
                "enroll_error": (
                    "Vui lòng đánh dấu ô xác nhận đồng ý theo Nghị định 13/2023/NĐ-CP "
                    "trước khi tạo mã ghép đôi."
                ),
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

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
    _parent, actor = _get_parent_actor(db, session)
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

    return _render(
        request,
        "partials/enroll_code_card.html",
        {
            "child": child,
            "enroll_code": raw_code,
            "enroll_ttl_sec": settings.enroll_code_ttl_sec,
        },
        session=session,
    )


@router.post(
    "/partials/children/{child_id}/child-view-code",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
def partial_rotate_child_view_code(
    child_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Sinh lại mã đăng nhập Góc của Con (read-only) qua HTMX."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    raw_code, code_hash = _generate_unique_view_code(db)
    child.child_view_code_hash = code_hash
    child.updated_at = utc_now_iso()
    db.add(child)

    _parent, actor = _get_parent_actor(db, session)
    record_audit_log(
        db,
        parent_id=session.parent_id,
        child_id=child.id,
        actor=actor,
        action="child.rotate_view_code",
        ip_address=get_client_ip(request),
    )
    db.commit()
    return _render(
        request,
        "partials/child_view_code_card.html",
        {"child": child, "child_view_code": raw_code},
        session=session,
    )


@router.post(
    "/partials/children/{child_id}/urgent",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
async def partial_urgent_command(
    child_id: str,
    request: Request,
    cmd_type: str = Form(default=""),
    device_id: str = Form(default=""),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Phát lệnh khẩn 1 chạm xuống máy của con và trả toast HTML."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    clean_cmd = cmd_type.strip()
    if clean_cmd not in _ALLOWED_PARENT_URGENT_CMDS:
        return _render(
            request,
            "partials/urgent_cmd_toast.html",
            {
                "toast_id": secrets.token_hex(4),
                "toast_level": "error",
                "toast_message": "Loại lệnh khẩn không hợp lệ.",
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    _parent, actor = _get_parent_actor(db, session)
    params: dict[str, Any] = (
        {"minutes": 15} if clean_cmd == UrgentCommandType.ADD_TIME_15M.value else {}
    )
    try:
        commands = await dispatch_urgent_command(
            db,
            child=child,
            device_id=device_id.strip() or None,
            cmd_type=clean_cmd,
            params=params,
            issued_by=actor,
            actor=actor,
            ip_address=get_client_ip(request),
            ws_hub=request.app.state.ws_hub,
        )
    except ValueError as exc:
        return _render(
            request,
            "partials/urgent_cmd_toast.html",
            {
                "toast_id": secrets.token_hex(4),
                "toast_level": "error",
                "toast_message": str(exc),
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    label = _URGENT_COMMAND_LABELS_VI[clean_cmd]
    if not commands:
        return _render(
            request,
            "partials/urgent_cmd_toast.html",
            {
                "toast_id": secrets.token_hex(4),
                "toast_level": "warning",
                "toast_message": f"{child.display_name} chưa có thiết bị hoạt động để nhận lệnh '{label}'.",
            },
            session=session,
        )

    delivered = sum(1 for cmd in commands if cmd.status == "delivered")
    return _render(
        request,
        "partials/urgent_cmd_toast.html",
        {
            "toast_id": secrets.token_hex(4),
            "toast_level": "info",
            "toast_message": (
                f"Đã gửi lệnh '{label}' cho {child.display_name} "
                f"({len(commands)} thiết bị, {delivered} nhận tức thời qua WebSocket)."
            ),
        },
        session=session,
    )


@router.post(
    "/partials/feedback/{request_id}/resolve",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
async def partial_resolve_feedback(
    request_id: str,
    request: Request,
    decision: str = Form(default=""),
    parent_response_note: str = Form(default=""),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Duyệt hoặc từ chối yêu cầu xin thêm giờ / báo chặn nhầm từ con qua HTMX."""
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
    clean_decision = decision.strip()
    if clean_decision not in {"approved", "rejected"}:
        return _render(
            request,
            "partials/feedback_list.html",
            {
                "child": child,
                "feedbacks": _load_child_feedbacks(db, child.id),
                "feedback_error": "Quyết định chỉ chấp nhận duyệt hoặc từ chối.",
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    _parent, actor = _get_parent_actor(db, session)
    try:
        await resolve_child_feedback(
            db,
            feedback=feedback,
            child=child,
            decision=clean_decision,
            note=parent_response_note[:500],
            actor=actor,
            ip_address=get_client_ip(request),
            hmac_secret=request.app.state.settings.policy_hmac_secret,
            ws_hub=request.app.state.ws_hub,
        )
    except ValueError as exc:
        return _render(
            request,
            "partials/feedback_list.html",
            {
                "child": child,
                "feedbacks": _load_child_feedbacks(db, child.id),
                "feedback_error": str(exc),
            },
            session=session,
            status_code=status.HTTP_409_CONFLICT,
        )

    return _render(
        request,
        "partials/feedback_list.html",
        {
            "child": child,
            "feedbacks": _load_child_feedbacks(db, child.id),
        },
        session=session,
    )


@router.post(
    "/partials/devices/{device_id}/revoke",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
async def partial_revoke_device(
    device_id: str,
    request: Request,
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Thu hồi quyền truy cập của thiết bị, đóng WebSocket và vẽ lại danh sách thiết bị."""
    device = db.get(Device, device_id)
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Không có quyền truy cập thiết bị này.",
        )
    child = get_authorized_child_or_403(db, session, device.child_id, allow_child_view=False)

    if device.revoked_at is None:
        device.revoked_at = utc_now_iso()
        db.add(device)
        _parent, actor = _get_parent_actor(db, session)
        record_audit_log(
            db,
            parent_id=session.parent_id,
            child_id=child.id,
            actor=actor,
            action="device.revoked",
            ip_address=get_client_ip(request),
            new_value={"device_id": device.id, "hostname": device.hostname},
        )
        db.commit()

    await request.app.state.ws_hub.close_device(device.id, code=4401, reason="Device revoked")
    return _render(
        request,
        "partials/device_list.html",
        {
            "child": child,
            "devices": _load_child_devices(request, db, child.id),
        },
        session=session,
    )


@router.post(
    "/partials/children/{child_id}/wipe",
    response_class=HTMLResponse,
    dependencies=[Depends(require_csrf)],
)
async def partial_wipe_child_data(
    child_id: str,
    request: Request,
    confirm_text: str | None = Form(default=None),
    session: UserSession = Depends(require_parent),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Xóa toàn bộ nhật ký sự kiện và phản hồi của trẻ rồi phát lệnh wipe xuống Agent."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    if not confirm_text or confirm_text.strip().upper() != "XOA":
        return _render(
            request,
            "partials/urgent_cmd_toast.html",
            {
                "toast_id": secrets.token_hex(4),
                "toast_level": "error",
                "toast_message": "Xác nhận không khớp. Vui lòng nhập chính xác chữ XOA.",
            },
            session=session,
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    _parent, actor = _get_parent_actor(db, session)
    result = await wipe_all_child_data(
        db,
        child=child,
        actor=actor,
        ip_address=get_client_ip(request),
        ws_hub=request.app.state.ws_hub,
    )
    return _render(
        request,
        "partials/urgent_cmd_toast.html",
        {
            "toast_id": secrets.token_hex(4),
            "toast_level": "warning",
            "toast_message": (
                f"Đã xóa {result['events_deleted']} sự kiện, "
                f"{result['feedbacks_deleted']} phản hồi của {child.display_name} "
                f"và gửi lệnh xóa tới {result['devices_notified']} thiết bị."
            ),
        },
        session=session,
    )
