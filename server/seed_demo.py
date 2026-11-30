"""
Trình tạo dữ liệu mẫu (Seed Data) độc lập cho Thành viên 3 (TV3).
Mô phỏng mô hình 1 Phụ huynh : 2 Trẻ : 3 Thiết bị cùng các sự kiện chuẩn 7 trường,
giúp TV3 hoàn thiện toàn bộ biểu đồ Dashboard, duyệt yêu cầu và xuất CSV mà không cần chờ Agent.
"""

from __future__ import annotations

from agent.shared.contracts import EventRecord, EventType


def generate_sample_events() -> list[EventRecord]:
    samples = [
        EventRecord(
            ts="2026-11-30T08:15:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.DOMAIN_QUERY.value,
            subject="wikipedia.org",
            duration_sec=900,
            policy_id="pol-demo-001",
        ),
        EventRecord(
            ts="2026-11-30T08:40:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.BLOCKED_DOMAIN.value,
            subject="blocked-sim-01.example",
            duration_sec=0,
            policy_id="pol-demo-001",
        ),
        EventRecord(
            ts="2026-11-30T09:05:00Z",
            device_id="dev-win11-01",
            child_id="child-demo-binh",
            type=EventType.UNLOCK_REQUEST.value,
            subject="extra_time_15m",
            duration_sec=0,
            policy_id="pol-demo-001",
        ),
    ]
    for ev in samples:
        ev.validate_strict()
    return samples
