"""
Bộ Unit Test của Thành viên 2 (TV2): Quota, Lịch 7x48, Trừ thời gian Idle, Chống lùi giờ & Băm SHA-256.
Chạy bằng `pytest` hoặc `python -m unittest discover -s tests/unit`.
"""

from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path
import tempfile
import unittest

from agent.os_tray.enforcer_core import (
    MonotonicTimeGuard,
    ScreenTimeAccountant,
    compute_file_sha256,
    match_blocked_app,
)
from agent.shared.contracts import PolicyPayload


class TestTv2TimeAndApp(unittest.TestCase):
    def setUp(self) -> None:
        mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
        raw = json.loads(mock_path.read_text(encoding="utf-8"))
        self.policy = PolicyPayload(**raw["payload"])

    def test_01_active_time_ignores_locked_and_idle_over_5_minutes(self) -> None:
        acc = ScreenTimeAccountant(self.policy)
        acc.record_tick(60.0, session_locked=False, idle_seconds=10.0, active_app_category="gaming")
        acc.record_tick(60.0, session_locked=True, idle_seconds=0.0, active_app_category="gaming")
        acc.record_tick(60.0, session_locked=False, idle_seconds=305.0, active_app_category="gaming")
        self.assertEqual(acc.used_seconds_today, 60.0)
        self.assertEqual(acc.category_used_seconds["gaming"], 60.0)

    def test_02_detect_system_clock_rollback_3_hours(self) -> None:
        # F1 nghiệm thu: Lùi đồng hồ 3 giờ -> quota không tăng và phát hiện chỉnh giờ
        guard = MonotonicTimeGuard(initial_wall_ts=1_700_000_000.0, initial_monotonic_s=100.0)
        res_normal = guard.check_wall_clock(current_wall_ts=1_700_000_060.0, current_monotonic_s=160.0)
        self.assertFalse(res_normal.tampered)

        rolled_back_wall = 1_700_000_060.0 - 3 * 3600  # Lùi 3 tiếng
        res_tamper = guard.check_wall_clock(current_wall_ts=rolled_back_wall, current_monotonic_s=160.0)
        self.assertTrue(res_tamper.tampered)
        self.assertLess(res_tamper.drift_seconds, -10000)

    def test_03_weekly_schedule_7x48_resolution(self) -> None:
        schedule = [[True] * 48 for _ in range(7)]
        schedule[0][44] = False  # Thứ Hai 22:00 - 22:30 bị khóa
        self.policy.weekly_schedule_7x48 = schedule
        acc = ScreenTimeAccountant(self.policy)
        self.assertFalse(acc.is_allowed_by_schedule(datetime(2026, 11, 30, 22, 10)))  # 2026-11-30 là Thứ Hai
        self.assertTrue(acc.is_allowed_by_schedule(datetime(2026, 11, 30, 20, 10)))

    def test_04_detect_renamed_executable_by_sha256(self) -> None:
        # F2 nghiệm thu: Đổi tên tệp thực thi vẫn bị nhận diện đúng nhờ mã băm SHA-256
        with tempfile.TemporaryDirectory() as tmp:
            fake_exe = Path(tmp) / " innocent_study_tool.exe"
            fake_exe.write_bytes(b"DEMO_GAME_BINARY_PAYLOAD")
            digest = compute_file_sha256(fake_exe)
            self.policy.app_rules.append({
                "process_name": "original_game.exe",
                "sha256": digest,
                "category": "gaming",
                "allowed": False,
                "reason": "Trò chơi bị giới hạn trong giờ học",
                "set_by": "Bố Minh",
            })
            matched = match_blocked_app("innocent_study_tool.exe", digest, self.policy)
            self.assertIsNotNone(matched)
            self.assertEqual(matched["set_by"], "Bố Minh")

    def test_05_weekday_vs_weekend_quota(self) -> None:
        acc = ScreenTimeAccountant(self.policy)
        self.assertEqual(acc.effective_daily_quota_seconds(is_weekend=False), 90 * 60.0)
        self.assertEqual(acc.effective_daily_quota_seconds(is_weekend=True), 120 * 60.0)

    def test_06_tiered_fail_safe_after_7_days_offline(self) -> None:
        acc = ScreenTimeAccountant(self.policy)
        # Sau 8 ngày offline (> 7 ngày): hạ về quota cơ sở an toàn 60 phút nhưng không khóa 0 phút
        self.assertEqual(acc.effective_daily_quota_seconds(is_weekend=True, days_offline=8.0), 60 * 60.0)


if __name__ == "__main__":
    unittest.main()
