"""
Bộ Unit Test của Thành viên 3 (TV3): Mật khẩu/Khóa tài khoản, Chống IDOR, Lược đồ sự kiện NT2/F3 & Seed.
Chạy bằng `pytest` hoặc `python -m unittest discover -s tests/unit`.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import os
import unittest

from agent.shared.contracts import EventRecord, EventType
from server.security_and_schemas import (
    LoginAttemptTracker,
    check_child_ownership_anti_idor,
    load_aes_gcm_key_from_env,
    validate_parent_password_strength,
)
from server.seed_demo import generate_sample_events


class TestTv3AuthAndSecurity(unittest.TestCase):
    def test_01_password_min_10_characters(self) -> None:
        with self.assertRaises(ValueError):
            validate_parent_password_strength("Short123!")
        validate_parent_password_strength("StrongPass#2026")

    def test_02_lockout_15_minutes_after_5_failed_attempts(self) -> None:
        tracker = LoginAttemptTracker()
        t0 = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
        for i in range(4):
            self.assertFalse(tracker.record_failure("parent@example.com", now=t0 + timedelta(seconds=i * 10)))
        self.assertTrue(tracker.record_failure("parent@example.com", now=t0 + timedelta(seconds=50)))
        self.assertTrue(tracker.is_locked("parent@example.com", now=t0 + timedelta(minutes=10)))
        self.assertFalse(tracker.is_locked("parent@example.com", now=t0 + timedelta(minutes=16)))

    def test_03_anti_idor_ownership_enforcement(self) -> None:
        # Phụ huynh A KHÔNG được xem dữ liệu của con Phụ huynh B
        self.assertFalse(
            check_child_ownership_anti_idor(
                requester_role="parent",
                requester_parent_id="parent-A",
                requester_child_id=None,
                target_child_parent_id="parent-B",
                target_child_id="child-of-B",
            )
        )
        # Chính Phụ huynh B xem hồ sơ con mình -> Hợp lệ
        self.assertTrue(
            check_child_ownership_anti_idor(
                requester_role="parent",
                requester_parent_id="parent-B",
                requester_child_id=None,
                target_child_parent_id="parent-B",
                target_child_id="child-of-B",
            )
        )

    def test_04_child_view_role_isolated_to_own_profile(self) -> None:
        self.assertTrue(
            check_child_ownership_anti_idor(
                requester_role="child-view",
                requester_parent_id=None,
                requester_child_id="child-1",
                target_child_parent_id="parent-A",
                target_child_id="child-1",
            )
        )
        self.assertFalse(
            check_child_ownership_anti_idor(
                requester_role="child-view",
                requester_parent_id=None,
                requester_child_id="child-1",
                target_child_parent_id="parent-A",
                target_child_id="child-2",
            )
        )

    def test_05_nt2_reject_full_url_in_event_subject(self) -> None:
        bad_event = EventRecord(
            ts="2026-11-30T10:00:00Z",
            device_id="d1",
            child_id="c1",
            type=EventType.DOMAIN_QUERY.value,
            subject="https://vi.wikipedia.org/wiki/Secret_Article?q=1",
            duration_sec=0,
            policy_id="p1",
        )
        with self.assertRaises(ValueError):
            bad_event.validate_strict()

    def test_06_aes_key_loaded_from_env_and_seed_valid(self) -> None:
        os.environ["OGK_TEST_AES_KEY"] = base64.b64encode(b"0" * 32).decode("ascii")
        key = load_aes_gcm_key_from_env("OGK_TEST_AES_KEY")
        self.assertEqual(len(key), 32)
        self.assertGreaterEqual(len(generate_sample_events()), 3)


if __name__ == "__main__":
    unittest.main()
