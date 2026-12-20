"""Dịch vụ tổng hợp báo cáo ngày/tuần, chế độ trẻ tự xem minh bạch và xuất CSV."""

from __future__ import annotations

from collections import defaultdict
import csv
from datetime import datetime, time, timedelta, timezone
import io
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.shared.contracts import EventType
from server.models import ChildFeedback, ChildProfile, EventLog
from server.security import utc_now
from server.services.policy_service import get_active_policy_row

_USAGE_EVENT_TYPES = (
    EventType.APP_START.value,
    EventType.APP_STOP.value,
    EventType.DOMAIN_QUERY.value,
)
_APP_EVENT_TYPES = (EventType.APP_START.value, EventType.APP_STOP.value)
_SUMMARY_COUNT_TYPES = (
    EventType.BLOCKED_DOMAIN.value,
    EventType.BLOCKED_APP.value,
    EventType.LOCKED.value,
    EventType.QUOTA_WARNING.value,
    EventType.UNLOCK_REQUEST.value,
)


_VN_TZ = timezone(timedelta(hours=7))


def _window_start_epoch(days: int) -> tuple[list[str], float]:
    """Tính danh sách ngày theo giờ Việt Nam (UTC+7) gần nhất và mốc bắt đầu (epoch giây)."""
    safe_days = min(max(1, days), 90)
    today_vn = utc_now().astimezone(_VN_TZ).date()
    day_list = [today_vn - timedelta(days=offset) for offset in range(safe_days - 1, -1, -1)]
    start_dt = datetime.combine(day_list[0], time.min, tzinfo=_VN_TZ)
    return [day.isoformat() for day in day_list], start_dt.timestamp()


def _csv_safe(value: str) -> str:
    """Chặn lỗi công thức CSV khi mở bằng Excel."""
    if value and value[0] in {"=", "+", "-", "@"}:
        return "'" + value
    return value


def get_daily_weekly_summary(
    db: Session,
    *,
    child_id: str,
    days: int = 7,
) -> dict[str, Any]:
    """Tổng hợp số phút sử dụng theo từng ngày UTC trong khoảng `days` ngày gần nhất."""
    labels, start_epoch = _window_start_epoch(days)
    totals_sec: dict[str, int] = {label: 0 for label in labels}

    rows = (
        db.execute(
            select(EventLog).where(
                EventLog.child_id == child_id,
                EventLog.ts_epoch >= start_epoch,
                EventLog.type.in_(_USAGE_EVENT_TYPES),
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        day_key = datetime.fromtimestamp(row.ts_epoch, tz=_VN_TZ).date().isoformat()
        if day_key in totals_sec:
            totals_sec[day_key] += row.duration_sec

    minutes = [round(totals_sec[label] / 60.0, 1) for label in labels]
    return {
        "labels": labels,
        "minutes": minutes,
        "today_minutes": minutes[-1],
        "week_total_minutes": round(sum(minutes), 1),
    }


def get_top_apps_and_domains(
    db: Session,
    *,
    child_id: str,
    days: int = 7,
    limit: int = 10,
) -> dict[str, Any]:
    """Liệt kê top ứng dụng và tên miền được sử dụng nhiều nhất theo thời lượng và lượt."""
    _, start_epoch = _window_start_epoch(days)
    safe_limit = min(max(1, limit), 50)

    rows = (
        db.execute(
            select(EventLog).where(
                EventLog.child_id == child_id,
                EventLog.ts_epoch >= start_epoch,
                EventLog.type.in_(_USAGE_EVENT_TYPES),
            )
        )
        .scalars()
        .all()
    )
    app_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    domain_stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])

    for row in rows:
        if row.type in _APP_EVENT_TYPES:
            app_stats[row.subject][0] += row.duration_sec
            app_stats[row.subject][1] += 1
        elif row.type == EventType.DOMAIN_QUERY.value:
            domain_stats[row.subject][0] += row.duration_sec
            domain_stats[row.subject][1] += 1

    def _format_top(stats: dict[str, list[int]]) -> list[dict[str, Any]]:
        ranked = sorted(stats.items(), key=lambda item: (-item[1][0], -item[1][1], item[0]))
        return [
            {
                "subject": subject,
                "total_minutes": round(sec / 60.0, 1),
                "hits": hits,
            }
            for subject, (sec, hits) in ranked[:safe_limit]
        ]

    return {
        "top_apps": _format_top(app_stats),
        "top_domains": _format_top(domain_stats),
    }


def get_blocked_and_feedback_summary(
    db: Session,
    *,
    child_id: str,
    days: int = 7,
) -> dict[str, Any]:
    """Đếm các sự kiện bị chặn/cảnh báo, liệt kê lượt chặn gần nhất và feedback đang chờ."""
    _, start_epoch = _window_start_epoch(days)
    counts: dict[str, int] = {event_type: 0 for event_type in _SUMMARY_COUNT_TYPES}

    rows = (
        db.execute(
            select(EventLog)
            .where(
                EventLog.child_id == child_id,
                EventLog.ts_epoch >= start_epoch,
                EventLog.type.in_(_SUMMARY_COUNT_TYPES),
            )
            .order_by(EventLog.ts_epoch.desc())
        )
        .scalars()
        .all()
    )
    recent_blocked: list[dict[str, Any]] = []
    for row in rows:
        if row.type in counts:
            counts[row.type] += 1
        if (
            row.type in {EventType.BLOCKED_DOMAIN.value, EventType.BLOCKED_APP.value}
            and len(recent_blocked) < 10
        ):
            recent_blocked.append(
                {
                    "ts": row.ts,
                    "device_id": row.device_id,
                    "child_id": row.child_id,
                    "type": row.type,
                    "subject": row.subject,
                    "duration_sec": row.duration_sec,
                    "policy_id": row.policy_id,
                }
            )

    pending_rows = (
        db.execute(
            select(ChildFeedback)
            .where(ChildFeedback.child_id == child_id, ChildFeedback.status == "pending")
            .order_by(ChildFeedback.created_at.desc())
        )
        .scalars()
        .all()
    )
    pending_feedbacks = [
        {
            "request_id": fb.request_id,
            "device_id": fb.device_id,
            "kind": fb.kind,
            "subject": fb.subject,
            "reason_code": fb.reason_code,
            "status": fb.status,
            "created_at": fb.created_at,
        }
        for fb in pending_rows
    ]
    return {
        "counts": counts,
        "recent_blocked": recent_blocked,
        "pending_feedbacks": pending_feedbacks,
    }


def build_child_friendly_today_report(
    db: Session,
    *,
    child: ChildProfile,
) -> dict[str, Any]:
    """Tạo báo cáo thân thiện hôm nay cho chế độ trẻ tự xem minh bạch (NT5)."""
    is_weekend = utc_now().astimezone(_VN_TZ).weekday() >= 5
    quota_min = 120 if is_weekend else 90
    active_pol = get_active_policy_row(db, child.id)
    if active_pol is not None:
        pol_data = json.loads(active_pol.payload_json)
        quota_min = int(
            pol_data.get("weekend_quota_min", 120)
            if is_weekend
            else pol_data.get("weekday_quota_min", 90)
        )

    daily = get_daily_weekly_summary(db, child_id=child.id, days=1)
    today_minutes = float(daily["today_minutes"])
    remaining_minutes = max(0.0, round(quota_min - today_minutes, 1))
    percent_used = (
        round(min(100.0, (today_minutes / quota_min) * 100.0), 1) if quota_min > 0 else 100.0
    )

    top_today = get_top_apps_and_domains(db, child_id=child.id, days=1, limit=5)
    fb_rows = (
        db.execute(
            select(ChildFeedback)
            .where(ChildFeedback.child_id == child.id)
            .order_by(ChildFeedback.created_at.desc())
            .limit(10)
        )
        .scalars()
        .all()
    )
    recent_feedbacks = [
        {
            "request_id": fb.request_id,
            "kind": fb.kind,
            "subject": fb.subject,
            "reason_code": fb.reason_code,
            "status": fb.status,
            "parent_response_note": fb.parent_response_note,
            "created_at": fb.created_at,
        }
        for fb in fb_rows
    ]

    return {
        "child_id": child.id,
        "child_display_name": child.display_name,
        "is_weekend": is_weekend,
        "quota_minutes": quota_min,
        "today_minutes": today_minutes,
        "remaining_minutes": remaining_minutes,
        "percent_used": percent_used,
        "top_apps": top_today["top_apps"],
        "top_domains": top_today["top_domains"],
        "recent_feedbacks": recent_feedbacks,
        "eye_care_reminder": (
            "Nhớ quy tắc 20-20-20: mỗi 20 phút nhìn xa khoảng 6 mét trong 20 giây để bảo vệ mắt nhé!"
        ),
    }


def export_weekly_report_csv(
    db: Session,
    *,
    child: ChildProfile,
    days: int = 7,
) -> str:
    """Xuất danh sách sự kiện 7 trường trong `days` ngày ra CSV UTF-8 có BOM."""
    _, start_epoch = _window_start_epoch(days)
    rows = (
        db.execute(
            select(EventLog)
            .where(EventLog.child_id == child.id, EventLog.ts_epoch >= start_epoch)
            .order_by(EventLog.ts_epoch.desc())
        )
        .scalars()
        .all()
    )

    buffer = io.StringIO()
    buffer.write("\ufeff")
    writer = csv.writer(buffer)
    writer.writerow(["ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"])
    for row in rows:
        writer.writerow(
            [
                row.ts,
                row.device_id,
                row.child_id,
                row.type,
                _csv_safe(row.subject),
                row.duration_sec,
                row.policy_id,
            ]
        )
    return buffer.getvalue()
