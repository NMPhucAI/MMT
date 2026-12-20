"""Router báo cáo ngày/tuần, top ứng dụng/tên miền, xuất CSV UTF-8 BOM và audit log."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from server.database import get_db
from server.models import UserSession
from server.security import get_authorized_child_or_403, get_current_session
from server.services.audit_service import list_audit_logs
from server.services.report_service import (
    build_child_friendly_today_report,
    export_weekly_report_csv,
    get_blocked_and_feedback_summary,
    get_daily_weekly_summary,
    get_top_apps_and_domains,
)

router = APIRouter(tags=["reports-audit"])


@router.get("/reports/summary")
def report_summary(
    child_id: str,
    days: int = 7,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Tổng hợp thời lượng theo ngày/tuần, sự kiện bị chặn và báo cáo hôm nay cho trẻ."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    return {
        "daily": get_daily_weekly_summary(db, child_id=child.id, days=days),
        "blocked_and_feedback": get_blocked_and_feedback_summary(
            db,
            child_id=child.id,
            days=days,
        ),
        "today_child_view": build_child_friendly_today_report(db, child=child),
    }


@router.get("/reports/top")
def report_top(
    child_id: str,
    days: int = 7,
    limit: int = 10,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Liệt kê top ứng dụng và tên miền sử dụng nhiều nhất."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    return get_top_apps_and_domains(db, child_id=child.id, days=days, limit=limit)


@router.get("/reports/export.csv")
def export_report_csv(
    child_id: str,
    days: int = 7,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> Response:
    """Xuất tệp CSV UTF-8 có BOM chứa nhật ký sự kiện 7 trường trong `days` ngày."""
    child = get_authorized_child_or_403(db, session, child_id, allow_child_view=True)
    csv_text = export_weekly_report_csv(db, child=child, days=days)
    return Response(
        content=csv_text.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="ogk-report-{child.id}.csv"',
        },
    )


@router.get("/audit")
def get_audit_logs(
    child_id: str | None = None,
    page: int = 1,
    page_size: int = 20,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Xem nhật ký kiểm toán thao tác (chế độ `child-view` chỉ thấy đúng hồ sơ của mình)."""
    target_child_id = child_id
    target_parent_id: str | None = session.parent_id
    if session.role == "child-view":
        target_child_id = child_id if child_id is not None else session.child_id
        assert target_child_id is not None
        get_authorized_child_or_403(db, session, target_child_id, allow_child_view=True)
    elif session.role == "admin":
        target_parent_id = None
        if child_id is not None:
            get_authorized_child_or_403(db, session, child_id, allow_child_view=False)
    elif child_id is not None:
        get_authorized_child_or_403(db, session, child_id, allow_child_view=False)

    return list_audit_logs(
        db,
        parent_id=target_parent_id,
        child_id=target_child_id,
        page=page,
        page_size=page_size,
    )
