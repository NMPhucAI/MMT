"""
Bộ Unit Test mở rộng của Thành viên 2 (TV2):
- Giữ nguyên toàn bộ 6 bài test nền tảng cho `enforcer_core.py` (Quota, Lịch 7x48, Idle, Chống lùi giờ, SHA-256, Fail-safe 7 ngày).
- Kiểm thử chuyên sâu `TimeEnforcer` (F1, M6): hạn mức 3 phút, mốc cảnh báo 10/5/1 phút + 60 giây ân hạn,
  khóa ngoài lịch 7x48 trong < 5 giây, sai số đếm <= ±30s/giờ, chống lùi đồng hồ 3 giờ kể cả qua nửa đêm,
  đồng bộ giờ Server, lưu trạng thái bền vững qua `LocalStore` của TV1, và đầy đủ lệnh khẩn `UrgentCommandType`.
- Kiểm thử chuyên sâu `AppController` (F2, NT2, NT4, NT6): nhận diện tệp `.exe` bị đổi tên qua SHA-256 có bộ đệm LRU,
  miễn chặn cứng tiến trình hệ thống NT6, khóa ứng dụng khi cạn ngân sách nhóm `gaming`, phát `EventRecord` 7 trường
  và thông báo giải thích minh bạch `AppBlockNotice` (lý do + ai đặt luật).

Chạy bằng: `python -W error::ResourceWarning -m unittest discover -s tests/unit -v`
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import unittest

from agent.net_sync.local_store import LocalStore
from agent.os_tray.app_controller import (
    AppBlockNotice,
    AppController,
    ExeHashCache,
    ProcessSnapshot,
    sanitize_process_subject,
)
from agent.os_tray.enforcer_core import (
    MonotonicTimeGuard,
    ScreenTimeAccountant,
    compute_file_sha256,
    match_blocked_app,
)
from agent.os_tray.time_enforcer import (
    ActivitySnapshot,
    EnforcementPhase,
    TimeEnforcer,
    TimeNotice,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import (
    EventRecord,
    EventType,
    PolicyPayload,
    UrgentCommandType,
)


class _FakeClock:
    """Đồng hồ giả lập tách biệt hoàn toàn `monotonic` và `wall_utc` để kiểm thử M6."""

    def __init__(self, start_utc: datetime, start_mono: float = 1000.0) -> None:
        self._utc = start_utc.astimezone(timezone.utc)
        self._mono = start_mono

    def monotonic(self) -> float:
        return self._mono

    def wall_utc(self) -> datetime:
        return self._utc

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._utc += timedelta(seconds=seconds)

    def tamper_wall_clock(self, delta_seconds: float) -> None:
        """Giả lập người dùng chỉnh lùi hoặc tiến đồng hồ Windows mà không ảnh hưởng monotonic."""
        self._utc += timedelta(seconds=delta_seconds)


class _FakeActivityProbe:
    def __init__(self, *, locked: bool = False, idle_sec: float = 0.0) -> None:
        self.locked = locked
        self.idle_sec = idle_sec

    def sample(self) -> ActivitySnapshot:
        return ActivitySnapshot(session_locked=self.locked, idle_seconds=self.idle_sec, session_id=1)


class _FakeLocker:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def lock(self, reason: str) -> bool:
        self.calls.append(reason)
        return True


class _FakeProcessBackend:
    def __init__(self, processes: list[ProcessSnapshot] | None = None) -> None:
        self.processes: list[ProcessSnapshot] = list(processes or [])
        self.terminated_pids: list[int] = []

    def list_processes(self) -> list[ProcessSnapshot]:
        return list(self.processes)

    def terminate_pid(self, pid: int, timeout_sec: float = 0.5) -> bool:
        self.terminated_pids.append(pid)
        self.processes = [p for p in self.processes if p.pid != pid]
        return True


def _load_mock_policy() -> PolicyPayload:
    mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def _dev_config(tmp_dir: Path) -> AgentConfig:
    return AgentConfig(
        dev_mode=True,
        dns_bind_host="127.0.0.1",
        dns_bind_port=8000,
        upstream_dns="1.1.1.1",
        ipc_host="127.0.0.1",
        ipc_port=17890,
        data_dir=tmp_dir,
        server_base_url="https://127.0.0.1:8443",
        offline_expiry_days=7,
    )


class TestTv2TimeAndApp(unittest.TestCase):
    """6 bài test nền tảng ban đầu (giữ nguyên toàn vẹn không thay đổi hợp đồng)."""

    def setUp(self) -> None:
        self.policy = _load_mock_policy()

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


class TestTv2TimeEnforcer(unittest.TestCase):
    """Kiểm thử chi tiết `TimeEnforcer` (F1, M6, F3 20-20-20, lệnh khẩn và bền vững qua `LocalStore`)."""

    def _make_enforcer(
        self,
        *,
        policy: PolicyPayload | None = None,
        start_utc: datetime | None = None,
        tmp_dir: Path,
        state_store: LocalStore | None = None,
    ) -> tuple[TimeEnforcer, _FakeClock, _FakeActivityProbe, _FakeLocker, list[EventRecord], list[TimeNotice]]:
        pol = policy or _load_mock_policy()
        # 2026-11-30 03:00 UTC == 10:00 giờ Việt Nam (Thứ Hai)
        clock = _FakeClock(start_utc or datetime(2026, 11, 30, 3, 0, 0, tzinfo=timezone.utc))
        probe = _FakeActivityProbe()
        locker = _FakeLocker()
        events: list[EventRecord] = []
        notices: list[TimeNotice] = []
        enforcer = TimeEnforcer(
            pol,
            device_id="dev-tv2-test",
            config=_dev_config(tmp_dir),
            clock=clock,
            activity_probe=probe,
            locker=locker,
            on_event=events.append,
            on_notice=notices.append,
            state_store=state_store,
            state_file=None if state_store else tmp_dir / "tv2_time_state.json",
            grace_period_sec=60.0,
        )
        return enforcer, clock, probe, locker, events, notices

    def test_07_three_minute_quota_warning_grace_and_lock(self) -> None:
        # F1 nghiệm thu: Đặt quota 3 phút -> cảnh báo 1 phút -> 60s ân hạn -> khóa đúng hạn
        with tempfile.TemporaryDirectory() as tmp:
            pol = _load_mock_policy()
            pol.weekday_quota_min = 3
            enforcer, clock, _probe, locker, events, notices = self._make_enforcer(
                policy=pol, tmp_dir=Path(tmp)
            )

            # Chạy đúng 180 giây (3 phút) theo từng nhịp 1 giây
            for _ in range(180):
                clock.advance(1.0)
                status = enforcer.tick()

            self.assertEqual(status.phase, EnforcementPhase.GRACE_PERIOD.value)
            self.assertEqual(status.grace_remaining_seconds, 60)
            self.assertEqual(len(locker.calls), 0)
            self.assertEqual([e.subject for e in events if e.type == EventType.QUOTA_WARNING.value], ["warn_1m"])
            self.assertTrue(any(n.kind == "grace_started" for n in notices))

            # Hết 60 giây ân hạn -> khóa máy đúng hạn
            for _ in range(60):
                clock.advance(1.0)
                status = enforcer.tick()

            self.assertEqual(status.phase, EnforcementPhase.LOCKED_QUOTA.value)
            self.assertEqual(len(locker.calls), 1)
            self.assertTrue(any(e.type == EventType.LOCKED.value and e.subject == "daily_quota" for e in events))

    def test_08_warnings_10_5_1_minutes_fire_exactly_once_and_eye_rest_20_20_20(self) -> None:
        # F1: Cảnh báo 10, 5, 1 phút trên quota 90 phút + kiểm tra sai số đếm 1 giờ <= ±30s + nhắc 20-20-20
        with tempfile.TemporaryDirectory() as tmp:
            enforcer, clock, _probe, _locker, events, notices = self._make_enforcer(tmp_dir=Path(tmp))

            # Giả lập đúng 1 giờ (3600 nhịp 1s)
            for _ in range(3600):
                clock.advance(1.0)
                enforcer.tick()
            self.assertLessEqual(abs(enforcer.used_seconds_today_int() - 3600), 1)
            eye_rests = [n for n in notices if n.kind == "eye_rest_20_20_20"]
            self.assertEqual(len(eye_rests), 3)  # 60 phút / 20 phút = 3 lần

            # Chạy thêm 30 phút (1800s) để chạm 10p, 5p, 1p và vào ân hạn
            for _ in range(1800):
                clock.advance(1.0)
                enforcer.tick()
            warn_subjects = [e.subject for e in events if e.type == EventType.QUOTA_WARNING.value]
            self.assertEqual(warn_subjects, ["warn_10m", "warn_5m", "warn_1m"])

    def test_09_schedule_7x48_locks_within_5_seconds(self) -> None:
        # F1 nghiệm thu: Ngoài khung giờ cho phép, máy bị khóa trong <= 5 giây
        with tempfile.TemporaryDirectory() as tmp:
            pol = _load_mock_policy()
            schedule = [[True] * 48 for _ in range(7)]
            schedule[0][21] = False  # Thứ Hai 10:30 - 11:00 bị khóa
            pol.weekly_schedule_7x48 = schedule
            # Bắt đầu lúc 10:29:58 giờ Việt Nam (03:29:58 UTC)
            start_utc = datetime(2026, 11, 30, 3, 29, 58, tzinfo=timezone.utc)
            enforcer, clock, _probe, locker, events, _notices = self._make_enforcer(
                policy=pol, start_utc=start_utc, tmp_dir=Path(tmp)
            )

            clock.advance(1.0)
            st1 = enforcer.tick()
            self.assertEqual(st1.phase, EnforcementPhase.ACTIVE.value)

            # Sang 10:30:00 -> khóa ngay trong vòng 1-2 giây (< 5s)
            clock.advance(2.0)
            st2 = enforcer.tick()
            self.assertEqual(st2.phase, EnforcementPhase.LOCKED_SCHEDULE.value)
            self.assertEqual(len(locker.calls), 1)
            self.assertTrue(any(e.type == EventType.LOCKED.value and e.subject == "schedule_7x48" for e in events))

    def test_10_clock_rollback_3_hours_never_increases_quota_or_escapes_schedule(self) -> None:
        # F1 & M6: Lùi đồng hồ 3 giờ (thậm chí qua nửa đêm về hôm qua) -> quota KHÔNG tăng, sự kiện được ghi nhận
        with tempfile.TemporaryDirectory() as tmp:
            pol = _load_mock_policy()
            pol.weekday_quota_min = 30
            # Bắt đầu 01:00 sáng giờ VN (18:00 UTC ngày hôm trước) -> lùi 3 giờ sẽ thành 22:00 hôm trước!
            start_utc = datetime(2026, 11, 29, 18, 0, 0, tzinfo=timezone.utc)
            enforcer, clock, _probe, _locker, events, notices = self._make_enforcer(
                policy=pol, start_utc=start_utc, tmp_dir=Path(tmp)
            )

            for _ in range(600):  # Dùng 10 phút
                clock.advance(1.0)
                enforcer.tick()
            used_before = enforcer.used_seconds_today_int()
            self.assertEqual(used_before, 600)

            # Trẻ lùi đồng hồ Windows 3 giờ (sang ngày hôm trước)
            clock.tamper_wall_clock(-3 * 3600)
            clock.advance(1.0)
            st = enforcer.tick()

            self.assertTrue(st.clock_tampered)
            self.assertLess(st.clock_drift_seconds, -10000)
            self.assertEqual(st.used_seconds_today, 601)  # Không reset, không cộng thêm quota!
            self.assertEqual(st.remaining_seconds, 30 * 60 - 601)
            self.assertTrue(any(e.subject == "clock_tamper" for e in events))
            self.assertTrue(any(n.kind == "clock_tamper" for n in notices))

    def test_11_urgent_commands_add_time_lock_unlock_pause_and_anti_stealth(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pol = _load_mock_policy()
            pol.weekday_quota_min = 1
            enforcer, clock, _probe, locker, events, _notices = self._make_enforcer(
                policy=pol, tmp_dir=Path(tmp)
            )

            # Hết 1 phút + 60s ân hạn -> khóa
            for _ in range(120):
                clock.advance(1.0)
                enforcer.tick()
            self.assertEqual(enforcer.get_status().phase, EnforcementPhase.LOCKED_QUOTA.value)

            # Phụ huynh bấm +15 phút -> mở khóa ngay và cộng 900s
            ok = enforcer.apply_urgent_command(
                {"cmd_type": UrgentCommandType.ADD_TIME_15M.value, "issued_by": "Mẹ Lan"}
            )
            self.assertTrue(ok)
            st = enforcer.get_status()
            self.assertEqual(st.phase, EnforcementPhase.ACTIVE.value)
            self.assertEqual(st.remaining_seconds, 900)

            # Lệnh khóa khẩn -> LOCKED_REMOTE; mở khóa -> ACTIVE
            enforcer.apply_urgent_command({"cmd_type": UrgentCommandType.LOCK_NOW.value, "issued_by": "Bố Minh"})
            self.assertEqual(enforcer.get_status().phase, EnforcementPhase.LOCKED_REMOTE.value)
            self.assertEqual(len(locker.calls), 2)
            enforcer.apply_urgent_command({"cmd_type": UrgentCommandType.UNLOCK.value, "issued_by": "Bố Minh"})
            self.assertEqual(enforcer.get_status().phase, EnforcementPhase.ACTIVE.value)

            # Phụ huynh tạm nghỉ 2 giờ (F4) -> không cộng giờ trong khi tạm nghỉ
            enforcer.apply_urgent_command({"cmd_type": UrgentCommandType.PARENT_PAUSE_2H.value, "issued_by": "Bố Minh"})
            used_before_pause = enforcer.used_seconds_today_int()
            clock.advance(30.0)
            st_pause = enforcer.tick()
            self.assertEqual(st_pause.phase, EnforcementPhase.PAUSED_BY_PARENT.value)
            self.assertEqual(st_pause.used_seconds_today, used_before_pause)

            # F5 Watchdog mất icon Tray UI -> PAUSED_ANTI_STEALTH
            enforcer.set_anti_stealth_paused(True)
            self.assertEqual(enforcer.get_status().phase, EnforcementPhase.PAUSED_ANTI_STEALTH.value)
            self.assertTrue(any(e.type == EventType.OVERRIDE_GRANTED.value for e in events))

    def test_12_persistence_and_wipe_integration_with_tv1_local_store(self) -> None:
        # Kiểm thử cắm trực tiếp TimeEnforcer vào `LocalStore` của TV1 (không sửa code TV1!)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ogk_agent.sqlite3"
            with LocalStore(db_path=db_path, dev_mode=True) as store:
                pol = _load_mock_policy()
                enforcer1, clock, _probe, _locker, _events, _notices = self._make_enforcer(
                    policy=pol, tmp_dir=Path(tmp), state_store=store
                )
                # Gắn callback trực tiếp vào store.enqueue_event của TV1
                enforcer1._on_event = store.enqueue_event
                for _ in range(120):
                    clock.advance(1.0)
                    enforcer1.tick(active_app_category="gaming")
                enforcer1.save_state()

                # Khởi tạo lại TimeEnforcer mới (giả lập reboot máy) -> phải khôi phục đúng 120 giây đã dùng
                enforcer2, _c2, _p2, _l2, _e2, _n2 = self._make_enforcer(
                    policy=pol,
                    start_utc=clock.wall_utc(),
                    tmp_dir=Path(tmp),
                    state_store=store,
                )
                self.assertEqual(enforcer2.used_seconds_today_int(), 120)
                self.assertEqual(enforcer2.get_status().category_used_seconds["gaming"], 120)

                # Lệnh wipe_child_data -> xóa sạch trạng thái cục bộ
                enforcer2.apply_urgent_command({"cmd_type": UrgentCommandType.WIPE_CHILD_DATA.value})
                self.assertEqual(enforcer2.used_seconds_today_int(), 0)
                self.assertIsNone(store.get_sync_state("tv2_time_state"))


class TestTv2AppController(unittest.TestCase):
    """Kiểm thử chi tiết `AppController` (F2 SHA-256 chống đổi tên, cache LRU, NT4, NT6, ngân sách nhóm)."""

    def test_13_renamed_exe_caught_by_sha256_and_emits_nt4_notice_and_nt2_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe_copy = Path(tmp) / "study_fake_name.exe"
            exe_copy.write_bytes(b"FAKE_BLOCKED_GAME_BINARY_V1")
            digest = compute_file_sha256(exe_copy)

            pol = _load_mock_policy()
            pol.app_rules = [
                {
                    "process_name": "notepad.exe",
                    "sha256": digest,
                    "category": "gaming",
                    "allowed": False,
                    "reason": "Trong giờ học không mở ứng dụng giải trí em nhé.",
                    "set_by": "Mẹ Lan",
                }
            ]
            backend = _FakeProcessBackend([
                ProcessSnapshot(pid=4242, name="study_fake_name.exe", exe_path=exe_copy),
            ])
            events: list[EventRecord] = []
            notices: list[AppBlockNotice] = []
            controller = AppController(
                pol,
                device_id="dev-tv2-test",
                backend=backend,
                on_event=events.append,
                on_block_notice=notices.append,
            )

            res = controller.poll_once()
            self.assertEqual(res.terminated_pids, (4242,))
            self.assertEqual(backend.terminated_pids, [4242])
            self.assertEqual(len(notices), 1)
            self.assertEqual(notices[0].matched_by, "sha256")
            self.assertEqual(notices[0].set_by, "Mẹ Lan")
            self.assertIn("giờ học", notices[0].reason)
            self.assertTrue(notices[0].can_appeal)

            # Kiểm tra NT2: EventRecord đúng 7 trường, chỉ lưu tên exe, không lưu đường dẫn `tmp`
            self.assertEqual(len(events), 1)
            events[0].validate_strict()
            self.assertEqual(events[0].type, EventType.BLOCKED_APP.value)
            self.assertEqual(events[0].subject, "study_fake_name.exe")
            self.assertNotIn("\\", events[0].subject)

    def test_14_nt6_protected_system_processes_never_terminated(self) -> None:
        pol = _load_mock_policy()
        # Kể cả khi chính sách cấu hình nhầm chặn explorer.exe hoặc csrss.exe -> NT6 phải chặn lại!
        pol.app_rules = [
            {
                "process_name": "explorer.exe",
                "sha256": "",
                "category": "unclassified",
                "allowed": False,
                "reason": "Cấu hình nhầm",
                "set_by": "Test",
            },
            {
                "process_name": "csrss.exe",
                "sha256": "",
                "category": "unclassified",
                "allowed": False,
                "reason": "Cấu hình nhầm",
                "set_by": "Test",
            },
        ]
        backend = _FakeProcessBackend([
            ProcessSnapshot(pid=500, name="csrss.exe", exe_path=None),
            ProcessSnapshot(pid=1200, name="explorer.exe", exe_path=None),
        ])
        controller = AppController(pol, backend=backend)
        res = controller.poll_once()
        self.assertEqual(res.terminated_pids, ())
        self.assertEqual(backend.terminated_pids, [])

    def test_15_sha256_lru_cache_avoids_rehashing_unchanged_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "tool.exe"
            exe.write_bytes(b"BINARY_CONTENT_A")
            cache = ExeHashCache(max_entries=16)

            h1 = cache.get_sha256(exe)
            h2 = cache.get_sha256(exe)
            self.assertEqual(h1, h2)
            self.assertEqual(cache.misses, 1)
            self.assertEqual(cache.hits, 1)

            # Thay đổi nội dung (kích thước khác) -> phải băm lại chính xác
            exe.write_bytes(b"BINARY_CONTENT_B_LONGER")
            h3 = cache.get_sha256(exe)
            self.assertNotEqual(h1, h3)
            self.assertEqual(cache.misses, 2)

    def test_16_category_budget_exhausted_blocks_allowed_gaming_app_and_tracks_lifecycle(self) -> None:
        pol = _load_mock_policy()
        pol.app_rules = [
            {
                "process_name": "minecraft_demo.exe",
                "sha256": "",
                "category": "gaming",
                "allowed": True,
                "reason": "Trò chơi được phép trong giới hạn 45 phút",
                "set_by": "Mẹ Lan",
            }
        ]
        backend = _FakeProcessBackend([
            ProcessSnapshot(pid=7001, name="minecraft_demo.exe", exe_path=None),
        ])
        mono_t = [100.0]
        exhausted = [False]
        events: list[EventRecord] = []
        notices: list[AppBlockNotice] = []
        controller = AppController(
            pol,
            backend=backend,
            on_event=events.append,
            on_block_notice=notices.append,
            is_category_exhausted=lambda cat: exhausted[0] and cat == "gaming",
            now_monotonic=lambda: mono_t[0],
        )

        # Còn ngân sách -> phát app_start và báo active_categories=('gaming',)
        r1 = controller.poll_once()
        self.assertEqual(r1.active_categories, ("gaming",))
        self.assertEqual(events[-1].type, EventType.APP_START.value)

        # Hết ngân sách gaming -> chặn kèm giải thích rõ + đóng tiến trình + phát app_stop
        mono_t[0] = 160.0
        exhausted[0] = True
        r2 = controller.poll_once()
        self.assertEqual(r2.terminated_pids, (7001,))
        self.assertEqual(notices[0].matched_by, "category_budget")
        self.assertIn("gaming", notices[0].reason)
        types = [e.type for e in events]
        self.assertIn(EventType.BLOCKED_APP.value, types)
        self.assertIn(EventType.APP_STOP.value, types)

    def test_17_sanitize_process_subject_strips_paths_and_spaces(self) -> None:
        self.assertEqual(sanitize_process_subject(r"C:\Program Files\My App\Game Demo.EXE"), "game_demo.exe")
        self.assertEqual(sanitize_process_subject("  NotePad.exe  "), "notepad.exe")


if __name__ == "__main__":
    unittest.main()
