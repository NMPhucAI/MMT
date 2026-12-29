"""Dịch vụ quản lý, kiểm tra NT6 và ký HMAC-SHA256 cho chính sách của trẻ."""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import secrets
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.shared.contracts import (
    ContentCategory,
    OfflineExpiryMode,
    PERMANENT_EMERGENCY_ALLOWLIST,
    PolicyPayload,
    SignedPolicyEnvelope,
)
from server.models import ChildPolicy, ChildProfile
from server.schemas import PolicyUpdateIn
from server.security import utc_now_iso
from server.services.audit_service import record_audit_log

_FALLBACK_CATEGORIES: list[dict[str, str]] = [
    {"id": ContentCategory.EDUCATION.value, "label_vi": "Giáo dục", "default_action_6_11": "allow"},
    {
        "id": ContentCategory.ENTERTAINMENT.value,
        "label_vi": "Giải trí phù hợp lứa tuổi",
        "default_action_6_11": "allow",
    },
    {"id": ContentCategory.SOCIAL.value, "label_vi": "Mạng xã hội", "default_action_6_11": "block"},
    {
        "id": ContentCategory.GAMING.value,
        "label_vi": "Trò chơi trực tuyến",
        "default_action_6_11": "allow_with_budget",
    },
    {
        "id": ContentCategory.INAPPROPRIATE.value,
        "label_vi": "Không phù hợp lứa tuổi",
        "default_action_6_11": "block",
    },
    {
        "id": ContentCategory.UNCLASSIFIED.value,
        "label_vi": "Chưa phân loại",
        "default_action_6_11": "allow",
    },
]

_FALLBACK_DEFAULT_POLICY_6_11: dict[str, Any] = {
    "age_group": "6-11",
    "weekday_quota_min": 90,
    "weekend_quota_min": 120,
    "category_budgets_min": {"gaming": 45},
    "dns_filtering": True,
    "enforce_safesearch": True,
    "block_doh_endpoints": True,
    "blocked_categories": [
        ContentCategory.INAPPROPRIATE.value,
        ContentCategory.SOCIAL.value,
    ],
    "emergency_allow_domains": list(PERMANENT_EMERGENCY_ALLOWLIST),
}


def load_catalog_metadata(catalog_path: Path) -> dict[str, Any]:
    """Đọc metadata 6 nhóm phân loại và chính sách mặc định 6–11 từ `catalog_200.json`."""
    if catalog_path.is_file():
        try:
            raw = json.loads(catalog_path.read_text(encoding="utf-8"))
            categories = raw.get("categories") or _FALLBACK_CATEGORIES
            default_policy = raw.get("default_policy_6_11") or _FALLBACK_DEFAULT_POLICY_6_11
            return {
                "categories": categories,
                "default_policy_6_11": default_policy,
            }
        except (OSError, json.JSONDecodeError):
            pass
    return {
        "categories": list(_FALLBACK_CATEGORIES),
        "default_policy_6_11": dict(_FALLBACK_DEFAULT_POLICY_6_11),
    }


def is_emergency_domain(domain: str) -> bool:
    """Kiểm tra tên miền (hoặc miền con) có thuộc danh sách khẩn cấp NT6 hay không."""
    cleaned = domain.strip().rstrip(".").lower()
    if not cleaned:
        return False
    return any(
        cleaned == allowed or cleaned.endswith(f".{allowed}")
        for allowed in PERMANENT_EMERGENCY_ALLOWLIST
    )


def validate_policy_update(policy_in: PolicyUpdateIn) -> None:
    """Kiểm tra quy tắc NT6: cấm chặn mọi tên miền trong danh sách khẩn cấp."""
    for rule in policy_in.domain_rules:
        if not rule.allowed and is_emergency_domain(rule.domain):
            raise ValueError(
                f"Vi phạm NT6: không được phép chặn tên miền khẩn cấp '{rule.domain}'."
            )


def get_active_policy_row(db: Session, child_id: str) -> ChildPolicy | None:
    """Lấy bản ghi chính sách đang hoạt động mới nhất của một trẻ."""
    stmt = (
        select(ChildPolicy)
        .where(ChildPolicy.child_id == child_id, ChildPolicy.is_active.is_(True))
        .order_by(ChildPolicy.policy_version.desc())
        .limit(1)
    )
    return db.execute(stmt).scalar_one_or_none()


def _sign_and_build_row(
    *,
    child_id: str,
    version: int,
    payload: PolicyPayload,
    updated_by: str,
    hmac_secret: str,
) -> ChildPolicy:
    """Ký HMAC-SHA256 cho `PolicyPayload` và tạo bản ghi `ChildPolicy` mới."""
    envelope = SignedPolicyEnvelope.sign(payload, hmac_secret)
    return ChildPolicy(
        id=f"cp-{secrets.token_hex(8)}",
        child_id=child_id,
        policy_version=version,
        payload_json=payload.canonical_json(),
        hmac_sha256=envelope.hmac_sha256,
        is_active=True,
        updated_by=updated_by,
        issued_at=payload.issued_at_iso,
    )


def create_default_policy_for_child(
    db: Session,
    *,
    child: ChildProfile,
    created_by: str,
    hmac_secret: str,
) -> ChildPolicy:
    """Tạo chính sách mặc định phiên bản 1 cho trẻ 6–11 tuổi và ký HMAC-SHA256."""
    payload = PolicyPayload(
        policy_id=f"pol-{secrets.token_hex(6)}",
        policy_version=1,
        child_id=child.id,
        child_display_name=child.display_name,
        issued_at_iso=utc_now_iso(),
        offline_expiry_days=7,
        offline_mode=OfflineExpiryMode.TIERED_FAIL_SAFE.value,
        weekday_quota_min=90,
        weekend_quota_min=120,
        category_budgets_min={"gaming": 45},
        weekly_schedule_7x48=[[True] * 48 for _ in range(7)],
        dns_filtering=True,
        enforce_safesearch=True,
        block_doh_endpoints=True,
        emergency_allow_domains=list(PERMANENT_EMERGENCY_ALLOWLIST),
        blocked_categories=[
            ContentCategory.INAPPROPRIATE.value,
            ContentCategory.SOCIAL.value,
        ],
        app_rules=[],
        domain_rules=[],
    )
    row = _sign_and_build_row(
        child_id=child.id,
        version=1,
        payload=payload,
        updated_by=created_by,
        hmac_secret=hmac_secret,
    )
    db.add(row)
    db.flush()
    return row


def _summarize_policy_for_audit(payload_data: dict[str, Any], *, policy_version: int) -> dict[str, Any]:
    """Trích xuất đầy đủ các trường cấu hình trọng yếu để ghi diff cũ/mới vào audit_logs (F4)."""
    schedule = payload_data.get("weekly_schedule_7x48") or []
    slots_per_day = [
        sum(1 for slot in day if bool(slot))
        for day in schedule
        if isinstance(day, list)
    ]
    domain_rules = payload_data.get("domain_rules") or []
    app_rules = payload_data.get("app_rules") or []
    return {
        "policy_version": policy_version,
        "weekday_quota_min": payload_data.get("weekday_quota_min"),
        "weekend_quota_min": payload_data.get("weekend_quota_min"),
        "category_budgets_min": payload_data.get("category_budgets_min", {}),
        "offline_expiry_days": payload_data.get("offline_expiry_days"),
        "offline_mode": payload_data.get("offline_mode"),
        "dns_filtering": payload_data.get("dns_filtering", True),
        "enforce_safesearch": payload_data.get("enforce_safesearch"),
        "block_doh_endpoints": payload_data.get("block_doh_endpoints"),
        "blocked_categories": payload_data.get("blocked_categories", []),
        "schedule_allowed_slots": sum(slots_per_day),
        "schedule_slots_per_day": slots_per_day,
        "domain_rules_count": len(domain_rules),
        "domain_rules": [
            {
                "domain": rule.get("domain"),
                "category": rule.get("category"),
                "allowed": rule.get("allowed"),
                "reason": rule.get("reason"),
            }
            for rule in domain_rules
            if isinstance(rule, dict)
        ],
        "app_rules_count": len(app_rules),
        "app_rules": [
            {
                "process_name": rule.get("process_name"),
                "category": rule.get("category"),
                "allowed": rule.get("allowed"),
                "reason": rule.get("reason"),
                "has_sha256": bool(rule.get("sha256")),
            }
            for rule in app_rules
            if isinstance(rule, dict)
        ],
    }


def update_child_policy(
    db: Session,
    *,
    child: ChildProfile,
    policy_in: PolicyUpdateIn,
    actor: str,
    ip_address: str,
    hmac_secret: str,
) -> ChildPolicy:
    """Kiểm tra NT6, tăng `policy_version`, ký HMAC-SHA256, lưu bản mới và ghi audit."""
    validate_policy_update(policy_in)

    latest_row = db.execute(
        select(ChildPolicy)
        .where(ChildPolicy.child_id == child.id)
        .order_by(ChildPolicy.policy_version.desc())
        .limit(1)
    ).scalar_one_or_none()
    next_version = latest_row.policy_version + 1 if latest_row is not None else 1

    old_summary: dict[str, Any] | None = None
    active_rows = (
        db.execute(
            select(ChildPolicy).where(
                ChildPolicy.child_id == child.id,
                ChildPolicy.is_active.is_(True),
            )
        )
        .scalars()
        .all()
    )
    if active_rows:
        old_data = json.loads(active_rows[0].payload_json)
        old_summary = _summarize_policy_for_audit(
            old_data,
            policy_version=active_rows[0].policy_version,
        )
        for old_row in active_rows:
            old_row.is_active = False
            db.add(old_row)

    payload = PolicyPayload(
        policy_id=f"pol-{secrets.token_hex(6)}",
        policy_version=next_version,
        child_id=child.id,
        child_display_name=child.display_name,
        issued_at_iso=utc_now_iso(),
        offline_expiry_days=policy_in.offline_expiry_days,
        offline_mode=policy_in.offline_mode,
        weekday_quota_min=policy_in.weekday_quota_min,
        weekend_quota_min=policy_in.weekend_quota_min,
        category_budgets_min=dict(policy_in.category_budgets_min),
        weekly_schedule_7x48=[list(day) for day in policy_in.weekly_schedule_7x48],
        dns_filtering=policy_in.dns_filtering,
        enforce_safesearch=policy_in.enforce_safesearch,
        block_doh_endpoints=policy_in.block_doh_endpoints,
        emergency_allow_domains=list(PERMANENT_EMERGENCY_ALLOWLIST),
        blocked_categories=list(policy_in.blocked_categories),
        app_rules=[rule.model_dump() for rule in policy_in.app_rules],
        domain_rules=[rule.model_dump() for rule in policy_in.domain_rules],
    )
    new_row = _sign_and_build_row(
        child_id=child.id,
        version=next_version,
        payload=payload,
        updated_by=actor,
        hmac_secret=hmac_secret,
    )
    db.add(new_row)
    record_audit_log(
        db,
        parent_id=child.parent_id,
        child_id=child.id,
        actor=actor,
        action="policy.update",
        ip_address=ip_address,
        old_value=old_summary,
        new_value=_summarize_policy_for_audit(
            asdict(payload),
            policy_version=next_version,
        ),
    )
    db.commit()
    db.refresh(new_row)
    return new_row


def get_active_signed_policy_dict(db: Session, child_id: str) -> dict[str, Any] | None:
    """Trả về gói chính sách đang hoạt động dạng `{"payload": ..., "hmac_sha256": ...}`."""
    row = get_active_policy_row(db, child_id)
    if row is None:
        return None
    payload = PolicyPayload(**json.loads(row.payload_json))
    return {
        "payload": asdict(payload),
        "hmac_sha256": row.hmac_sha256,
    }
