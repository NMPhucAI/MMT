"""Dịch vụ ghi và truy vấn nhật ký kiểm toán có che trường nhạy cảm."""

from __future__ import annotations

import json
import math
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from server.models import AuditLog
from server.security import utc_now_iso

_SENSITIVE_KEYWORDS = ("password", "token", "secret", "hash")


def _sanitize_value(value: Any) -> Any:
    """Đệ quy che các khóa chứa từ khóa nhạy cảm trong cấu trúc dữ liệu audit."""
    if isinstance(value, dict):
        sanitized: dict[Any, Any] = {}
        for key, item in value.items():
            key_lower = str(key).lower()
            if any(word in key_lower for word in _SENSITIVE_KEYWORDS):
                sanitized[key] = "***REDACTED***"
            else:
                sanitized[key] = _sanitize_value(item)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(item) for item in value]
    return value


def _sanitize_audit_payload(data: Any) -> str | None:
    """Chuyển dữ liệu audit đã che bí mật thành chuỗi JSON chuẩn hóa."""
    if data is None:
        return None
    cleaned = _sanitize_value(data)
    return json.dumps(cleaned, ensure_ascii=False, sort_keys=True)


def record_audit_log(
    db: Session,
    *,
    parent_id: str,
    child_id: str | None,
    actor: str,
    action: str,
    ip_address: str,
    old_value: Any = None,
    new_value: Any = None,
) -> AuditLog:
    """Thêm một bản ghi kiểm toán vào phiên DB hiện tại (dùng `db.flush()`)."""
    entry = AuditLog(
        parent_id=parent_id,
        child_id=child_id,
        actor=actor,
        action=action,
        ip_address=ip_address,
        old_value_json=_sanitize_audit_payload(old_value),
        new_value_json=_sanitize_audit_payload(new_value),
        ts=utc_now_iso(),
    )
    db.add(entry)
    db.flush()
    return entry


def list_audit_logs(
    db: Session,
    *,
    parent_id: str | None = None,
    child_id: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Liệt kê nhật ký kiểm toán có phân trang theo `parent_id` (hoặc toàn hệ thống cho admin)."""
    safe_page = max(1, page)
    safe_page_size = min(max(1, page_size), 100)

    filters = []
    if parent_id is not None:
        filters.append(AuditLog.parent_id == parent_id)
    if child_id is not None:
        filters.append(AuditLog.child_id == child_id)

    total = int(
        db.execute(select(func.count()).select_from(AuditLog).where(*filters)).scalar_one()
    )
    total_pages = max(1, math.ceil(total / safe_page_size))
    offset = (safe_page - 1) * safe_page_size

    rows = (
        db.execute(
            select(AuditLog)
            .where(*filters)
            .order_by(AuditLog.id.desc())
            .offset(offset)
            .limit(safe_page_size)
        )
        .scalars()
        .all()
    )

    items = [
        {
            "id": row.id,
            "parent_id": row.parent_id,
            "child_id": row.child_id,
            "actor": row.actor,
            "action": row.action,
            "ip_address": row.ip_address,
            "old_value_json": row.old_value_json,
            "new_value_json": row.new_value_json,
            "ts": row.ts,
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
