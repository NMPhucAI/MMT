"""
Lõi kiểm soát thời gian thực, chống chỉnh giờ hệ thống (M6) và kiểm tra mã băm SHA-256 ứng dụng (F1, F2).
TV2 gọi lớp này từ Windows Service (`win_service.py`) và xuất trạng thái qua IPC sang `tray_app.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
from pathlib import Path
from agent.shared.contracts import OfflineExpiryMode, PolicyPayload


IDLE_THRESHOLD_SECONDS = 300  # F1: Không tính thời gian khi không thao tác quá 5 phút (300s)
WARNING_THRESHOLDS_MIN = (10, 5, 1)  # F1: Cảnh báo trước 10, 5 và 1 phút


@dataclass
class ClockTamperResult:
    tampered: bool
    drift_seconds: float


class MonotonicTimeGuard:
    """
    M6 & F1 (BẮT BUỘC): Chống chỉnh lùi đồng hồ hệ thống để kéo dài thời gian sử dụng.
    So sánh độ trôi của đồng hồ hệ thống (wall clock) với đồng hồ đơn điệu (time.monotonic).
    """

    def __init__(self, initial_wall_ts: float, initial_monotonic_s: float, tolerance_sec: float = 60.0) -> None:
        self._base_wall = initial_wall_ts
        self._base_mono = initial_monotonic_s
        self._tolerance = tolerance_sec

    def check_wall_clock(self, current_wall_ts: float, current_monotonic_s: float) -> ClockTamperResult:
        elapsed_mono = current_monotonic_s - self._base_mono
        expected_wall = self._base_wall + elapsed_mono
        drift = current_wall_ts - expected_wall
        return ClockTamperResult(tampered=abs(drift) > self._tolerance, drift_seconds=drift)


class ScreenTimeAccountant:
    """
    Bộ đếm thời gian sử dụng thực tế bằng monotonic delta:
    - Không cộng giờ nếu máy đang khóa (session_locked=True) hoặc idle >= 300 giây.
    - Hỗ trợ lịch tuần 7x48 (mỗi ô 30 phút) và chế độ Fail-safe phân tầng sau 7 ngày mất mạng.
    """

    def __init__(self, policy: PolicyPayload) -> None:
        self.policy = policy
        self.used_seconds_today: float = 0.0
        self.category_used_seconds: dict[str, float] = {}
        self.extra_granted_seconds: float = 0.0

    def record_tick(
        self,
        monotonic_delta_sec: float,
        *,
        session_locked: bool,
        idle_seconds: float,
        active_app_category: str | None = None,
    ) -> float:
        """Cộng thời gian thực dùng trong 1 nhịp quét; trả về số giây được tính."""
        if monotonic_delta_sec <= 0 or session_locked or idle_seconds >= IDLE_THRESHOLD_SECONDS:
            return 0.0
        self.used_seconds_today += monotonic_delta_sec
        if active_app_category:
            prev = self.category_used_seconds.get(active_app_category, 0.0)
            self.category_used_seconds[active_app_category] = prev + monotonic_delta_sec
        return monotonic_delta_sec

    def effective_daily_quota_seconds(self, is_weekend: bool, days_offline: float = 0.0) -> float:
        """Tính tổng quota (giây); áp dụng Fail-safe an toàn (60 phút) nếu mất kết nối quá hạn."""
        if (
            days_offline > self.policy.offline_expiry_days
            and self.policy.offline_mode == OfflineExpiryMode.TIERED_FAIL_SAFE.value
        ):
            base_min = min(60, self.policy.weekday_quota_min)
        else:
            base_min = self.policy.weekend_quota_min if is_weekend else self.policy.weekday_quota_min
        return base_min * 60.0 + self.extra_granted_seconds

    def is_allowed_by_schedule(self, local_dt: datetime) -> bool:
        """Kiểm tra ma trận 7x48 (weekday: 0=Thứ Hai .. 6=Chủ Nhật; slot: 0..47 mỗi 30 phút)."""
        day_idx = local_dt.weekday()
        slot_idx = local_dt.hour * 2 + (1 if local_dt.minute >= 30 else 0)
        return bool(self.policy.weekly_schedule_7x48[day_idx][slot_idx])


def compute_file_sha256(exe_path: Path) -> str:
    """Tính SHA-256 của tệp thực thi để phát hiện trẻ đổi tên notepad.exe -> game.exe (F2)."""
    hasher = hashlib.sha256()
    with exe_path.open("rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest().lower()


def match_blocked_app(process_name: str, exe_sha256: str, policy: PolicyPayload) -> dict | None:
    """Đối chiếu cả tên tiến trình HOẶC mã băm SHA-256 (bắt được tệp thực thi bị đổi tên)."""
    proc_norm = process_name.strip().lower()
    sha_norm = exe_sha256.strip().lower()
    for rule in policy.app_rules:
        if rule.get("allowed", True):
            continue
        rule_name = str(rule.get("process_name", "")).strip().lower()
        rule_sha = str(rule.get("sha256", "")).strip().lower()
        if (rule_sha and sha_norm == rule_sha) or (rule_name and proc_norm == rule_name):
            return rule
    return None
