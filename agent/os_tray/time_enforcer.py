"""Bộ thực thi quản lý thời gian sử dụng, lịch 7x48, cảnh báo/ân hạn và chống chỉnh giờ (F1, M6).

Mô-đun thuộc nhánh TV2 (`/agent/os_tray/`), mở rộng trực tiếp từ các lớp lõi trong
`agent.os_tray.enforcer_core` và tuân thủ tuyệt đối hợp đồng `agent.shared.contracts`:
- Đếm thời gian thực chỉ khi phiên người dùng đang mở khóa và thời gian nhàn rỗi < 300 giây
  (đọc trên Windows qua `user32.GetLastInputInfo` + `kernel32.GetTickCount64` xử lý tràn 32-bit).
- Chống chỉnh lùi/tiến đồng hồ hệ thống (M6) bằng đồng hồ đơn điệu (`time.monotonic()`) neo với
  mốc UTC từ máy chủ mỗi nhịp tim 60 giây; mọi đánh giá lịch tuần `7x48` và sang ngày mới đều
  dựa trên đồng hồ tin cậy (`trusted_utc_now`), không phụ thuộc giờ hệ thống bị sửa.
- Phát cảnh báo đúng 1 lần tại các mốc 10 phút, 5 phút, 1 phút và mở 60 giây ân hạn đếm ngược
  để trẻ kịp lưu bài trước khi khóa màn hình an toàn (không chặn màn hình khẩn cấp OS — NT6).
- Bảo đảm an toàn khi phát triển (`OGK_DEV_MODE=1`): không khóa màn hình thật trên laptop dev.
"""

from __future__ import annotations

from collections.abc import Callable
import ctypes
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
import json
import logging
from pathlib import Path
import sys
import threading
import time
from typing import Any, Protocol

from agent.os_tray.enforcer_core import (
    IDLE_THRESHOLD_SECONDS,
    WARNING_THRESHOLDS_MIN,
    ClockTamperResult,
    MonotonicTimeGuard,
    ScreenTimeAccountant,
)
from agent.shared.config import AgentConfig
from agent.shared.contracts import (
    EventRecord,
    EventType,
    OfflineExpiryMode,
    PolicyPayload,
    UrgentCommandType,
)

logger = logging.getLogger(__name__)

DEFAULT_GRACE_PERIOD_SEC = 60.0
DEFAULT_CLOCK_TOLERANCE_SEC = 60.0
DEFAULT_EYE_REST_INTERVAL_SEC = 20 * 60.0  # Quy tắc nghỉ mắt 20-20-20 (F3 - CÓ THÌ TỐT)
STATE_SYNC_KEY = "tv2_time_state"
STATE_FALLBACK_FILENAME = "tv2_time_state.json"

if sys.platform == "win32":
    from ctypes import wintypes

    class _LastInputInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("dwTime", wintypes.DWORD),
        ]

    _USER32 = ctypes.WinDLL("user32", use_last_error=True)
    _KERNEL32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _WTSAPI32 = ctypes.WinDLL("wtsapi32", use_last_error=True)

    _USER32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LastInputInfo)]
    _USER32.GetLastInputInfo.restype = wintypes.BOOL

    _USER32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _USER32.OpenInputDesktop.restype = wintypes.HANDLE

    _USER32.CloseDesktop.argtypes = [wintypes.HANDLE]
    _USER32.CloseDesktop.restype = wintypes.BOOL

    _USER32.GetUserObjectInformationW.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _USER32.GetUserObjectInformationW.restype = wintypes.BOOL

    _USER32.LockWorkStation.argtypes = []
    _USER32.LockWorkStation.restype = wintypes.BOOL

    _KERNEL32.GetTickCount64.argtypes = []
    _KERNEL32.GetTickCount64.restype = ctypes.c_uint64

    _KERNEL32.WTSGetActiveConsoleSessionId.argtypes = []
    _KERNEL32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD

    _WTSAPI32.WTSDisconnectSession.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL]
    _WTSAPI32.WTSDisconnectSession.restype = wintypes.BOOL

    _DESKTOP_READOBJECTS = 0x0001
    _UOI_NAME = 2
    _WTS_CURRENT_SERVER_HANDLE = 0
    _INVALID_SESSION_ID = 0xFFFFFFFF


class EnforcementPhase(str, Enum):
    """Trạng thái hiện hành của bộ thực thi thời gian sử dụng."""

    ACTIVE = "active"
    GRACE_PERIOD = "grace_period"
    LOCKED_QUOTA = "locked_quota"
    LOCKED_SCHEDULE = "locked_schedule"
    LOCKED_REMOTE = "locked_remote"
    PAUSED_BY_PARENT = "paused_by_parent"
    PAUSED_ANTI_STEALTH = "paused_anti_stealth"


@dataclass(frozen=True)
class ActivitySnapshot:
    """Ảnh chụp trạng thái tương tác của phiên người dùng tại một thời điểm."""

    session_locked: bool
    idle_seconds: float
    session_id: int | None = None


@dataclass(frozen=True)
class TimeNotice:
    """Thông báo minh bạch (NT1, NT4) gửi sang IPC/Tray UI cho trẻ."""

    kind: str
    message_vi: str
    remaining_sec: float
    reason: str
    set_by: str
    ts: str
    grace_remaining_sec: float = 0.0


@dataclass(frozen=True)
class TimeEnforcerStatus:
    """Ảnh chụp trạng thái tổng quan dùng cho `GET /ipc/status` và chẩn đoán."""

    phase: str
    child_display_name: str
    policy_id: str
    policy_version: int
    used_seconds_today: int
    daily_quota_seconds: int
    remaining_seconds: int
    grace_remaining_seconds: int
    schedule_allowed: bool
    warning_level: str
    category_used_seconds: dict[str, int]
    category_remaining_seconds: dict[str, int]
    offline_fail_safe_active: bool
    days_offline: float
    clock_tampered: bool
    clock_drift_seconds: float
    parent_pause_remaining_seconds: int
    trusted_utc_iso: str


class ClockProvider(Protocol):
    """Giao diện đồng hồ cho phép tiêm đồng hồ giả lập khi kiểm thử đơn vị."""

    def monotonic(self) -> float:
        """Trả về giây đơn điệu không bị ảnh hưởng bởi lệnh chỉnh giờ hệ thống."""
        ...

    def wall_utc(self) -> datetime:
        """Trả về thời điểm UTC hiện tại theo đồng hồ hệ thống (wall clock)."""
        ...


class SystemClockProvider:
    """Đồng hồ hệ thống thực tế dùng `time.monotonic()` và `datetime.now(timezone.utc)`."""

    def monotonic(self) -> float:
        """Trả về mốc thời gian đơn điệu của hệ điều hành."""
        return time.monotonic()

    def wall_utc(self) -> datetime:
        """Trả về mốc thời gian tường hiện tại theo múi giờ UTC."""
        return datetime.now(timezone.utc)


class ActivityProbe(Protocol):
    """Giao diện đo trạng thái nhàn rỗi và khóa màn hình của người dùng."""

    def sample(self) -> ActivitySnapshot:
        """Đọc trạng thái khóa màn hình và số giây không có thao tác bàn phím/chuột."""
        ...


class WindowsActivityProbe:
    """Bộ đo hoạt động thật trên Windows dùng `GetLastInputInfo` và `OpenInputDesktop`.

    Tuân thủ tuyệt đối NT2: chỉ đọc dấu thời gian thao tác cuối cùng và tên desktop hệ thống
    (`Default` vs `Winlogon`), KHÔNG đọc phím bấm, KHÔNG đọc tiêu đề cửa sổ, KHÔNG chụp ảnh.
    """

    def sample(self) -> ActivitySnapshot:
        """Trả về `ActivitySnapshot` hiện tại của phiên tương tác Windows.

        Returns:
            `ActivitySnapshot` chứa `session_locked`, `idle_seconds` và `session_id`.
        """
        if sys.platform != "win32":
            return ActivitySnapshot(session_locked=False, idle_seconds=0.0, session_id=None)

        session_id_raw = int(_KERNEL32.WTSGetActiveConsoleSessionId())
        session_id = None if session_id_raw == _INVALID_SESSION_ID else session_id_raw
        locked = self._is_desktop_locked()
        idle_sec = self._get_idle_seconds()
        return ActivitySnapshot(session_locked=locked, idle_seconds=idle_sec, session_id=session_id)

    @staticmethod
    def _get_idle_seconds() -> float:
        """Tính số giây không thao tác, xử lý an toàn vòng tràn 32-bit của `dwTime`."""
        lii = _LastInputInfo()
        lii.cbSize = ctypes.sizeof(_LastInputInfo)
        if not _USER32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        now_tick_32 = int(_KERNEL32.GetTickCount64()) & 0xFFFFFFFF
        elapsed_ms = (now_tick_32 - int(lii.dwTime)) & 0xFFFFFFFF
        return elapsed_ms / 1000.0

    @staticmethod
    def _is_desktop_locked() -> bool:
        """Xác định màn hình Windows đang khóa nếu không mở được desktop `Default`."""
        hdesk = _USER32.OpenInputDesktop(0, False, _DESKTOP_READOBJECTS)
        if not hdesk:
            # Khi màn hình đang khóa (Winlogon) hoặc UAC/Session 0 không có desktop tương tác
            return True
        try:
            buf = ctypes.create_unicode_buffer(128)
            needed = wintypes.DWORD(0)
            ok = _USER32.GetUserObjectInformationW(
                hdesk,
                _UOI_NAME,
                buf,
                ctypes.sizeof(buf),
                ctypes.byref(needed),
            )
            if not ok:
                return False
            desktop_name = buf.value.strip().lower()
            return desktop_name != "default"
        finally:
            _USER32.CloseDesktop(hdesk)


class ScreenLocker(Protocol):
    """Giao diện thực thi khóa màn hình an toàn (không chặn màn hình khẩn cấp NT6)."""

    def lock(self, reason: str) -> bool:
        """Khóa phiên làm việc hiện tại của trẻ.

        Args:
            reason: Lý do khóa để ghi log minh bạch.

        Returns:
            `True` nếu thao tác khóa (hoặc mô phỏng ở chế độ dev) thành công.
        """
        ...


class WindowsScreenLocker:
    """Bộ khóa màn hình an toàn cho Windows, tôn trọng `OGK_DEV_MODE=1` và nguyên tắc NT6."""

    def __init__(self, *, dev_mode: bool = True, service_mode: bool = False) -> None:
        """Khởi tạo bộ khóa màn hình.

        Args:
            dev_mode: `True` để chỉ ghi log mô phỏng (không khóa laptop đang phát triển).
            service_mode: `True` khi chạy trong Session 0 (`LocalSystem`) để dùng
                `WTSDisconnectSession`; `False` khi chạy trong phiên người dùng (`LockWorkStation`).
        """
        self.dev_mode = dev_mode
        self.service_mode = service_mode
        self.simulated_lock_history: list[str] = []

    def lock(self, reason: str) -> bool:
        """Khóa màn hình Windows mà vẫn giữ nguyên màn hình khẩn cấp của hệ điều hành (NT6)."""
        if self.dev_mode or sys.platform != "win32":
            self.simulated_lock_history.append(reason)
            logger.info("[OGK_DEV_MODE] Mô phỏng khóa màn hình an toàn. Lý do: %s", reason)
            return True

        if self.service_mode:
            session_id = int(_KERNEL32.WTSGetActiveConsoleSessionId())
            if session_id == _INVALID_SESSION_ID:
                logger.warning("Không tìm thấy phiên console đang hoạt động để ngắt kết nối khóa màn hình.")
                return False
            ok = bool(_WTSAPI32.WTSDisconnectSession(_WTS_CURRENT_SERVER_HANDLE, session_id, False))
            if not ok:
                logger.error("WTSDisconnectSession thất bại (mã lỗi %s).", ctypes.get_last_error())
            return ok

        ok = bool(_USER32.LockWorkStation())
        if not ok:
            logger.error("LockWorkStation thất bại (mã lỗi %s).", ctypes.get_last_error())
        return ok


class StateStoreProtocol(Protocol):
    """Giao diện tối thiểu tương thích với `LocalStore` của TV1 để lưu trạng thái đồng hồ."""

    def set_sync_state(self, key: str, value: str) -> None:
        ...

    def get_sync_state(self, key: str) -> str | None:
        ...

    def delete_sync_state(self, key: str) -> bool:
        ...


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_utc(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        raise ValueError(f"Mốc thời gian phải có múi giờ UTC: {raw!r}")
    return parsed.astimezone(timezone.utc)


class TimeEnforcer:
    """Bộ điều phối thời gian thực, lịch 7x48, cảnh báo/ân hạn 60s và chống chỉnh giờ (F1, M6).

    Tương thích trực tiếp với các hook của TV1:
    - `on_event=local_store.enqueue_event`
    - `used_sec_provider=time_enforcer.used_seconds_today_int`
    - `on_policy_updated=time_enforcer.update_policy`
    - `on_command=time_enforcer.apply_urgent_command`
    """

    def __init__(
        self,
        policy: PolicyPayload,
        *,
        device_id: str = "dev-local",
        config: AgentConfig | None = None,
        clock: ClockProvider | None = None,
        activity_probe: ActivityProbe | None = None,
        locker: ScreenLocker | None = None,
        on_event: Callable[[EventRecord], Any] | None = None,
        on_notice: Callable[[TimeNotice], Any] | None = None,
        state_store: StateStoreProtocol | None = None,
        state_file: Path | None = None,
        tz_offset_hours: float = 7.0,
        grace_period_sec: float = DEFAULT_GRACE_PERIOD_SEC,
        clock_tolerance_sec: float = DEFAULT_CLOCK_TOLERANCE_SEC,
        eye_rest_interval_sec: float = DEFAULT_EYE_REST_INTERVAL_SEC,
        checkpoint_interval_sec: float = 30.0,
    ) -> None:
        """Khởi tạo `TimeEnforcer`.

        Args:
            policy: Chính sách `PolicyPayload` đang có hiệu lực.
            device_id: Mã thiết bị dùng khi phát `EventRecord` 7 trường.
            config: Cấu hình `AgentConfig`; nếu `None` sẽ đọc từ `AgentConfig.from_env()`.
            clock: Bộ cung cấp đồng hồ đơn điệu và đồng hồ tường (có thể tiêm giả lập).
            activity_probe: Bộ đo trạng thái nhàn rỗi và khóa màn hình.
            locker: Bộ thực thi khóa màn hình an toàn.
            on_event: Callback nhận `EventRecord` 7 trường (thường nối `LocalStore.enqueue_event`).
            on_notice: Callback nhận `TimeNotice` để đẩy sang `IpcBridge` / `Tray UI`.
            state_store: Kho lưu trạng thái tương thích `LocalStore` của TV1 (tùy chọn).
            state_file: Tệp JSON lưu checkpoint khi chạy độc lập không gắn `LocalStore`.
            tz_offset_hours: Độ lệch múi giờ địa phương tính bằng giờ (mặc định `+7.0` Việt Nam).
            grace_period_sec: Thời gian ân hạn lưu bài tính bằng giây (mặc định `60.0` theo F1).
            clock_tolerance_sec: Ngưỡng lệch đồng hồ cảnh báo gian lận (mặc định `60.0` giây theo M6).
            eye_rest_interval_sec: Chu kỳ nhắc nghỉ mắt 20-20-20 theo giây hoạt động (mặc định 1200s).
            checkpoint_interval_sec: Chu kỳ tự động lưu trạng thái xuống đĩa (mặc định 30s).

        Raises:
            ValueError: Nếu `grace_period_sec < 0` hoặc `clock_tolerance_sec <= 0`.
        """
        if grace_period_sec < 0:
            raise ValueError("grace_period_sec phải >= 0.")
        if clock_tolerance_sec <= 0:
            raise ValueError("clock_tolerance_sec phải > 0.")

        self._lock = threading.RLock()
        self._config = config or AgentConfig.from_env()
        self._device_id = device_id.strip() or "dev-local"
        self._clock: ClockProvider = clock or SystemClockProvider()
        self._probe: ActivityProbe = activity_probe or WindowsActivityProbe()
        self._locker: ScreenLocker = locker or WindowsScreenLocker(dev_mode=self._config.dev_mode)
        self._on_event = on_event
        self._on_notice = on_notice
        self._state_store = state_store
        self._state_file = state_file
        self._tz = timezone(timedelta(hours=tz_offset_hours))
        self._grace_period_sec = float(grace_period_sec)
        self._clock_tolerance_sec = float(clock_tolerance_sec)
        self._eye_rest_interval_sec = float(eye_rest_interval_sec)
        self._checkpoint_interval_sec = float(checkpoint_interval_sec)

        self._policy = policy
        self._accountant = ScreenTimeAccountant(policy)

        mono_now = self._clock.monotonic()
        wall_now = self._clock.wall_utc()
        self._anchor_mono = mono_now
        self._anchor_utc_ts = wall_now.timestamp()
        self._last_tick_mono = mono_now
        self._last_checkpoint_mono = mono_now

        self._clock_guard = MonotonicTimeGuard(
            initial_wall_ts=wall_now.timestamp(),
            initial_monotonic_s=mono_now,
            tolerance_sec=self._clock_tolerance_sec,
        )
        self._last_tamper_result = ClockTamperResult(tampered=False, drift_seconds=0.0)
        self._last_tamper_emit_mono: float | None = None

        self._phase = EnforcementPhase.ACTIVE
        self._grace_remaining_sec = 0.0
        self._fired_warnings_min: set[int] = set()
        self._days_offline = 0.0
        self._parent_pause_until_mono: float | None = None
        self._anti_stealth_paused = False
        self._active_eye_rest_accum_sec = 0.0
        self._current_quota_date = self._trusted_local_dt(mono_now).date().isoformat()
        self._last_lock_triggered_phase: EnforcementPhase | None = None

        self._load_persisted_state()

    # ------------------------------------------------------------------
    # Đồng hồ tin cậy & Chống chỉnh giờ hệ thống (M6)
    # ------------------------------------------------------------------

    def trusted_utc_now(self, mono_now: float | None = None) -> datetime:
        """Tính mốc UTC tin cậy dựa hoàn toàn trên độ chênh `time.monotonic()` từ điểm neo."""
        with self._lock:
            now_m = self._clock.monotonic() if mono_now is None else mono_now
            elapsed = max(0.0, now_m - self._anchor_mono)
            return datetime.fromtimestamp(self._anchor_utc_ts + elapsed, tz=timezone.utc)

    def _trusted_local_dt(self, mono_now: float | None = None) -> datetime:
        return self.trusted_utc_now(mono_now).astimezone(self._tz)

    def sync_server_time(self, server_utc_iso: str, *, days_offline: float = 0.0) -> ClockTamperResult:
        """Neo lại đồng hồ tin cậy theo `server_utc_iso` từ gói Heartbeat 60 giây (M6).

        Args:
            server_utc_iso: Thời điểm UTC chuẩn ISO-8601 từ `OGK-Server`.
            days_offline: Số ngày ngoại tuyến cập nhật (mặc định `0.0` khi vừa heartbeat thành công).

        Returns:
            `ClockTamperResult` phản ánh độ lệch giữa đồng hồ tường cục bộ và giờ máy chủ.
        """
        server_dt = _parse_utc(server_utc_iso)
        with self._lock:
            mono_now = self._clock.monotonic()
            wall_ts = self._clock.wall_utc().timestamp()
            server_ts = server_dt.timestamp()
            drift = wall_ts - server_ts
            tampered = abs(drift) > self._clock_tolerance_sec

            self._anchor_utc_ts = server_ts
            self._anchor_mono = mono_now
            self._days_offline = max(0.0, float(days_offline))
            self._clock_guard = MonotonicTimeGuard(
                initial_wall_ts=server_ts,
                initial_monotonic_s=mono_now,
                tolerance_sec=self._clock_tolerance_sec,
            )
            result = ClockTamperResult(tampered=tampered, drift_seconds=drift)
            self._last_tamper_result = result
            if tampered:
                self._handle_clock_tamper(result, mono_now)
            return result

    def set_days_offline(self, days_offline: float) -> None:
        """Cập nhật số ngày ngoại tuyến (thường đọc từ `LocalStore.days_offline()`)."""
        with self._lock:
            self._days_offline = max(0.0, float(days_offline))

    # ------------------------------------------------------------------
    # Cập nhật chính sách, lệnh khẩn & Anti-Stalkerware hook
    # ------------------------------------------------------------------

    @property
    def child_id(self) -> str:
        """Mã hồ sơ trẻ của chính sách hiện hành."""
        with self._lock:
            return self._policy.child_id

    def set_event_callback(self, callback: Callable[[EventRecord], Any] | None) -> None:
        """Đăng ký hoặc thay đổi callback nhận `EventRecord` 7 trường."""
        with self._lock:
            self._on_event = callback

    def set_notice_callback(self, callback: Callable[[TimeNotice], Any] | None) -> None:
        """Đăng ký hoặc thay đổi callback nhận `TimeNotice` (thường nối `IpcBridgeServer.publish_time_notice`)."""
        with self._lock:
            self._on_notice = callback

    def update_policy(self, new_policy: PolicyPayload) -> None:
        """Nạp nóng bản chính sách `PolicyPayload` mới mà vẫn bảo toàn thời gian đã dùng trong ngày."""
        with self._lock:
            self._policy = new_policy
            self._accountant.policy = new_policy
            self._rearm_warnings_if_needed()

    def set_anti_stealth_paused(self, paused: bool) -> None:
        """Tạm dừng/tiếp tục cưỡng chế theo cơ chế Watchdog chống ẩn (F5 & NT1)."""
        with self._lock:
            self._anti_stealth_paused = bool(paused)
            if self._anti_stealth_paused:
                self._phase = EnforcementPhase.PAUSED_ANTI_STEALTH
            elif self._phase == EnforcementPhase.PAUSED_ANTI_STEALTH:
                self._phase = EnforcementPhase.ACTIVE

    def apply_urgent_command(
        self,
        command: dict[str, Any],
        *,
        issued_by: str | None = None,
    ) -> bool:
        """Xử lý lệnh khẩn từ WebSocket/Heartbeat (<5s) theo `UrgentCommandType`.

        Args:
            command: Từ điển lệnh dạng `{cmd_type, params, issued_by}` hoặc `{type, ...}`.
            issued_by: Ghi đè tên người ra lệnh nếu không nằm trong `command`.

        Returns:
            `True` nếu lệnh được nhận diện và thực thi, `False` nếu là lệnh không thuộc nhánh thời gian.
        """
        raw_type = str(command.get("cmd_type") or command.get("type") or "").strip().lower()
        params = command.get("params") if isinstance(command.get("params"), dict) else {}
        actor = str(issued_by or command.get("issued_by") or "Phụ huynh")

        with self._lock:
            mono_now = self._clock.monotonic()
            ts_iso = _format_utc(self.trusted_utc_now(mono_now))

            if raw_type == UrgentCommandType.LOCK_NOW.value:
                self._phase = EnforcementPhase.LOCKED_REMOTE
                self._grace_remaining_sec = 0.0
                self._emit_event(EventType.LOCKED, "remote_lock", 0, ts_iso)
                self._emit_notice(
                    TimeNotice(
                        kind="locked",
                        message_vi=f"{actor} đã tạm khóa máy ngay lúc này.",
                        remaining_sec=self._remaining_daily_seconds(mono_now),
                        reason="Lệnh khóa khẩn từ bảng điều khiển phụ huynh",
                        set_by=actor,
                        ts=ts_iso,
                    )
                )
                self._trigger_lock_once(EnforcementPhase.LOCKED_REMOTE, f"Lệnh khóa khẩn bởi {actor}")
                return True

            if raw_type == UrgentCommandType.UNLOCK.value:
                if self._phase in {EnforcementPhase.LOCKED_REMOTE, EnforcementPhase.LOCKED_QUOTA}:
                    self._phase = EnforcementPhase.ACTIVE
                    self._last_lock_triggered_phase = None
                self._emit_event(EventType.OVERRIDE_GRANTED, "remote_unlock", 0, ts_iso)
                self._emit_notice(
                    TimeNotice(
                        kind="unlocked",
                        message_vi=f"{actor} đã mở khóa máy cho em tiếp tục sử dụng.",
                        remaining_sec=self._remaining_daily_seconds(mono_now),
                        reason="Phụ huynh mở khóa từ xa",
                        set_by=actor,
                        ts=ts_iso,
                    )
                )
                return True

            if raw_type == UrgentCommandType.ADD_TIME_15M.value:
                minutes = int(params.get("minutes", 15))
                if minutes < 1:
                    minutes = 15
                add_sec = minutes * 60
                self._accountant.extra_granted_seconds += float(add_sec)
                self._grace_remaining_sec = 0.0
                if self._phase in {EnforcementPhase.GRACE_PERIOD, EnforcementPhase.LOCKED_QUOTA}:
                    self._phase = EnforcementPhase.ACTIVE
                    self._last_lock_triggered_phase = None
                self._rearm_warnings_if_needed(mono_now)
                self._emit_event(EventType.OVERRIDE_GRANTED, "extra_time", add_sec, ts_iso)
                self._emit_notice(
                    TimeNotice(
                        kind="parent_override",
                        message_vi=f"{actor} đã cộng thêm {minutes} phút cho em!",
                        remaining_sec=self._remaining_daily_seconds(mono_now),
                        reason=f"Thưởng / đồng ý thêm {minutes} phút",
                        set_by=actor,
                        ts=ts_iso,
                    )
                )
                self.save_state()
                return True

            if raw_type == UrgentCommandType.PARENT_PAUSE_2H.value:
                minutes = int(params.get("minutes", 120))
                if minutes < 1:
                    minutes = 120
                self._parent_pause_until_mono = mono_now + minutes * 60.0
                self._phase = EnforcementPhase.PAUSED_BY_PARENT
                self._grace_remaining_sec = 0.0
                self._last_lock_triggered_phase = None
                self._emit_event(EventType.OVERRIDE_GRANTED, "parent_pause", minutes * 60, ts_iso)
                self._emit_notice(
                    TimeNotice(
                        kind="parent_override",
                        message_vi=f"{actor} đã bật chế độ tạm nghỉ kiểm soát trong {minutes} phút.",
                        remaining_sec=self._remaining_daily_seconds(mono_now),
                        reason="Chế độ tạm nghỉ của phụ huynh (có ghi log)",
                        set_by=actor,
                        ts=ts_iso,
                    )
                )
                return True

            if raw_type == UrgentCommandType.WIPE_CHILD_DATA.value:
                self.wipe_local_time_state()
                return True

            return False

    def wipe_local_time_state(self) -> None:
        """Xóa sạch bộ đếm thời gian cục bộ khi nhận lệnh `wipe_child_data` (F3)."""
        with self._lock:
            self._accountant.used_seconds_today = 0.0
            self._accountant.category_used_seconds.clear()
            self._accountant.extra_granted_seconds = 0.0
            self._fired_warnings_min.clear()
            self._grace_remaining_sec = 0.0
            self._active_eye_rest_accum_sec = 0.0
            if self._state_store is not None:
                self._state_store.delete_sync_state(STATE_SYNC_KEY)
            if self._state_file is not None and self._state_file.exists():
                self._state_file.unlink()

    # ------------------------------------------------------------------
    # Nhịp thực thi chính (gọi mỗi ~1 giây từ vòng lặp Service/Console)
    # ------------------------------------------------------------------

    def tick(self, *, active_app_category: str | None = None) -> TimeEnforcerStatus:
        """Thực thi một nhịp đo thời gian, kiểm tra chỉnh giờ, lịch 7x48, cảnh báo và ân hạn.

        Args:
            active_app_category: Nhóm ứng dụng đang sử dụng (vd `"gaming"`) để cộng ngân sách nhóm.

        Returns:
            `TimeEnforcerStatus` sau khi cập nhật nhịp hiện tại.
        """
        with self._lock:
            mono_now = self._clock.monotonic()
            delta = max(0.0, mono_now - self._last_tick_mono)
            self._last_tick_mono = mono_now
            wall_ts = self._clock.wall_utc().timestamp()

            # 1) Kiểm tra chỉnh đồng hồ hệ thống (M6)
            tamper = self._clock_guard.check_wall_clock(wall_ts, mono_now)
            self._last_tamper_result = tamper
            if tamper.tampered:
                self._handle_clock_tamper(tamper, mono_now)

            # 2) Sang ngày mới chỉ dựa trên đồng hồ tin cậy tăng tiến (không thể lùi ngày để reset)
            local_dt = self._trusted_local_dt(mono_now)
            today_str = local_dt.date().isoformat()
            if today_str > self._current_quota_date:
                self._rollover_new_day(today_str)

            # 3) Tạm dừng do Watchdog chống ẩn (F5) hoặc Phụ huynh tạm nghỉ 2h (F4)
            if self._anti_stealth_paused:
                self._phase = EnforcementPhase.PAUSED_ANTI_STEALTH
                return self._build_status(mono_now)

            if self._parent_pause_until_mono is not None:
                if mono_now < self._parent_pause_until_mono:
                    self._phase = EnforcementPhase.PAUSED_BY_PARENT
                    return self._build_status(mono_now)
                self._parent_pause_until_mono = None
                self._phase = EnforcementPhase.ACTIVE

            # 4) Nếu đang bị khóa khẩn từ xa bởi phụ huynh
            if self._phase == EnforcementPhase.LOCKED_REMOTE:
                return self._build_status(mono_now)

            # 5) Kiểm tra ma trận lịch tuần 7x48 theo giờ địa phương tin cậy (<5s khóa ngoài giờ)
            schedule_allowed = self._accountant.is_allowed_by_schedule(local_dt)
            ts_iso = _format_utc(self.trusted_utc_now(mono_now))
            if not schedule_allowed:
                if self._phase != EnforcementPhase.LOCKED_SCHEDULE:
                    self._phase = EnforcementPhase.LOCKED_SCHEDULE
                    self._grace_remaining_sec = 0.0
                    self._emit_event(EventType.LOCKED, "schedule_7x48", 0, ts_iso)
                    self._emit_notice(
                        TimeNotice(
                            kind="locked",
                            message_vi="Đã ngoài khung giờ dùng máy theo lịch gia đình. Máy sẽ tạm khóa nhé!",
                            remaining_sec=self._remaining_daily_seconds(mono_now),
                            reason="Ngoài khung giờ cho phép trong lịch tuần 7x48",
                            set_by="Lịch tuần gia đình",
                            ts=ts_iso,
                        )
                    )
                    self._trigger_lock_once(EnforcementPhase.LOCKED_SCHEDULE, "Ngoài khung giờ lịch tuần 7x48")
                return self._build_status(mono_now)

            if self._phase == EnforcementPhase.LOCKED_SCHEDULE:
                self._phase = EnforcementPhase.ACTIVE
                self._last_lock_triggered_phase = None

            # 6) Đo hoạt động thực tế (khóa màn hình hoặc idle >= 300s sẽ không cộng giờ)
            activity = self._probe.sample()
            counted = 0.0
            if self._phase == EnforcementPhase.ACTIVE:
                counted = self._accountant.record_tick(
                    delta,
                    session_locked=activity.session_locked,
                    idle_seconds=activity.idle_seconds,
                    active_app_category=active_app_category,
                )
                if counted > 0:
                    self._active_eye_rest_accum_sec += counted
                    if (
                        self._eye_rest_interval_sec > 0
                        and self._active_eye_rest_accum_sec >= self._eye_rest_interval_sec
                    ):
                        self._active_eye_rest_accum_sec = 0.0
                        self._emit_notice(
                            TimeNotice(
                                kind="eye_rest_20_20_20",
                                message_vi="Em đã nhìn màn hình 20 phút rồi! Hãy nhìn xa 6 mét trong 20 giây để bảo vệ mắt nhé.",
                                remaining_sec=self._remaining_daily_seconds(mono_now),
                                reason="Quy tắc nghỉ mắt 20-20-20 cho học sinh tiểu học",
                                set_by="OGK Đồng hành",
                                ts=ts_iso,
                            )
                        )

            # 7) Kiểm tra mốc cảnh báo 10, 5, 1 phút và giai đoạn ân hạn 60 giây (F1)
            daily_quota = self._daily_quota_seconds(mono_now)
            remaining = max(0.0, daily_quota - self._accountant.used_seconds_today)
            if self._phase == EnforcementPhase.ACTIVE:
                for thresh_min in WARNING_THRESHOLDS_MIN:
                    thresh_sec = thresh_min * 60.0
                    if thresh_sec >= daily_quota:
                        continue
                    if remaining <= thresh_sec and thresh_min not in self._fired_warnings_min:
                        self._fired_warnings_min.add(thresh_min)
                        self._emit_event(EventType.QUOTA_WARNING, f"warn_{thresh_min}m", 0, ts_iso)
                        self._emit_notice(
                            TimeNotice(
                                kind="quota_warning",
                                message_vi=f"Em còn {thresh_min} phút sử dụng máy hôm nay. Chuẩn bị lưu bài nhé!",
                                remaining_sec=remaining,
                                reason=f"Cảnh báo còn {thresh_min} phút hạn mức ngày",
                                set_by="Hạn mức thời gian ngày",
                                ts=ts_iso,
                            )
                        )

                if remaining <= 0.0:
                    if self._grace_period_sec > 0.0:
                        self._phase = EnforcementPhase.GRACE_PERIOD
                        self._grace_remaining_sec = self._grace_period_sec
                        self._emit_notice(
                            TimeNotice(
                                kind="grace_started",
                                message_vi=(
                                    f"Đã hết thời gian hôm nay rồi! Em có {int(self._grace_period_sec)} giây "
                                    "ân hạn để lưu bài học trước khi máy khóa nhé."
                                ),
                                remaining_sec=0.0,
                                reason="Bắt đầu khoảng ân hạn 60 giây lưu bài",
                                set_by="Hạn mức thời gian ngày",
                                ts=ts_iso,
                                grace_remaining_sec=self._grace_remaining_sec,
                            )
                        )
                    else:
                        self._enter_quota_lock(ts_iso)

            elif self._phase == EnforcementPhase.GRACE_PERIOD:
                self._grace_remaining_sec = max(0.0, self._grace_remaining_sec - delta)
                if self._grace_remaining_sec <= 0.0:
                    self._enter_quota_lock(ts_iso)

            # 8) Lưu checkpoint định kỳ chống mất bộ đếm khi khởi động lại máy
            if (mono_now - self._last_checkpoint_mono) >= self._checkpoint_interval_sec:
                self.save_state()
                self._last_checkpoint_mono = mono_now

            return self._build_status(mono_now)

    # ------------------------------------------------------------------
    # Truy vấn ngân sách nhóm ứng dụng & trạng thái cho TV1/TV2
    # ------------------------------------------------------------------

    def used_seconds_today_int(self) -> int:
        """Trả về tổng giây đã dùng hôm nay dạng `int` (tương thích `SyncClient.start(used_sec_provider=...)`)."""
        with self._lock:
            return int(round(self._accountant.used_seconds_today))

    def category_remaining_seconds(self, category: str) -> float | None:
        """Trả về số giây còn lại của một nhóm ứng dụng (vd `'gaming'`), hoặc `None` nếu không giới hạn."""
        with self._lock:
            budget_min = self._policy.category_budgets_min.get(category)
            if budget_min is None:
                return None
            used = self._accountant.category_used_seconds.get(category, 0.0)
            return max(0.0, float(budget_min) * 60.0 - used)

    def is_category_budget_exhausted(self, category: str) -> bool:
        """Kiểm tra ngân sách thời gian của một nhóm ứng dụng đã cạn hay chưa."""
        rem = self.category_remaining_seconds(category)
        return rem is not None and rem <= 0.0

    def get_status(self) -> TimeEnforcerStatus:
        """Lấy ảnh chụp trạng thái hiện tại để cung cấp cho `ipc_bridge.py`."""
        with self._lock:
            return self._build_status(self._clock.monotonic())

    def save_state(self) -> None:
        """Lưu bền vững bộ đếm ngày xuống `LocalStore.sync_state` hoặc tệp JSON cục bộ."""
        with self._lock:
            payload = json.dumps(
                {
                    "quota_date": self._current_quota_date,
                    "used_seconds_today": round(self._accountant.used_seconds_today, 2),
                    "category_used_seconds": {
                        k: round(v, 2) for k, v in self._accountant.category_used_seconds.items()
                    },
                    "extra_granted_seconds": round(self._accountant.extra_granted_seconds, 2),
                    "last_trusted_utc_iso": _format_utc(self.trusted_utc_now()),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
            if self._state_store is not None:
                self._state_store.set_sync_state(STATE_SYNC_KEY, payload)
            elif self._state_file is not None:
                self._state_file.parent.mkdir(parents=True, exist_ok=True)
                self._state_file.write_text(payload, encoding="utf-8")

    # ------------------------------------------------------------------
    # Các phương thức nội bộ
    # ------------------------------------------------------------------

    def _load_persisted_state(self) -> None:
        raw: str | None = None
        if self._state_store is not None:
            raw = self._state_store.get_sync_state(STATE_SYNC_KEY)
        elif self._state_file is not None and self._state_file.exists():
            raw = self._state_file.read_text(encoding="utf-8")
        if not raw:
            return
        try:
            data = json.loads(raw)
        except ValueError:
            return
        if data.get("quota_date") == self._current_quota_date:
            self._accountant.used_seconds_today = max(0.0, float(data.get("used_seconds_today", 0.0)))
            self._accountant.extra_granted_seconds = max(0.0, float(data.get("extra_granted_seconds", 0.0)))
            cats = data.get("category_used_seconds")
            if isinstance(cats, dict):
                self._accountant.category_used_seconds = {
                    str(k): max(0.0, float(v)) for k, v in cats.items()
                }
            # Đánh dấu sẵn các mốc cảnh báo đã vượt qua để không bắn lặp sau khi khởi động lại
            rem = self._remaining_daily_seconds(self._clock.monotonic())
            for thresh_min in WARNING_THRESHOLDS_MIN:
                if rem <= thresh_min * 60.0:
                    self._fired_warnings_min.add(thresh_min)

    def _rollover_new_day(self, new_date_str: str) -> None:
        self._current_quota_date = new_date_str
        self._accountant.used_seconds_today = 0.0
        self._accountant.category_used_seconds.clear()
        self._accountant.extra_granted_seconds = 0.0
        self._fired_warnings_min.clear()
        self._grace_remaining_sec = 0.0
        self._active_eye_rest_accum_sec = 0.0
        if self._phase in {EnforcementPhase.GRACE_PERIOD, EnforcementPhase.LOCKED_QUOTA}:
            self._phase = EnforcementPhase.ACTIVE
            self._last_lock_triggered_phase = None
        self.save_state()

    def _enter_quota_lock(self, ts_iso: str) -> None:
        self._phase = EnforcementPhase.LOCKED_QUOTA
        self._grace_remaining_sec = 0.0
        self._emit_event(EventType.LOCKED, "daily_quota", 0, ts_iso)
        self._emit_notice(
            TimeNotice(
                kind="locked",
                message_vi="Đã hết thời gian sử dụng máy hôm nay. Em có thể bấm 'Xin thêm giờ' gửi bố mẹ nhé.",
                remaining_sec=0.0,
                reason="Đã hết hạn mức thời gian trong ngày và hết 60 giây ân hạn",
                set_by="Hạn mức thời gian ngày",
                ts=ts_iso,
            )
        )
        self._trigger_lock_once(EnforcementPhase.LOCKED_QUOTA, "Hết hạn mức sử dụng ngày")
        self.save_state()

    def _trigger_lock_once(self, target_phase: EnforcementPhase, reason: str) -> None:
        if self._last_lock_triggered_phase == target_phase:
            return
        self._last_lock_triggered_phase = target_phase
        self._locker.lock(reason)

    def _handle_clock_tamper(self, result: ClockTamperResult, mono_now: float) -> None:
        if self._last_tamper_emit_mono is not None and (mono_now - self._last_tamper_emit_mono) < 60.0:
            return
        self._last_tamper_emit_mono = mono_now
        ts_iso = _format_utc(self.trusted_utc_now(mono_now))
        self._emit_event(EventType.QUOTA_WARNING, "clock_tamper", 0, ts_iso)
        self._emit_notice(
            TimeNotice(
                kind="clock_tamper",
                message_vi=(
                    "Hệ thống phát hiện giờ đồng hồ máy tính bị thay đổi. "
                    "OGK vẫn giữ nguyên thời gian chính xác theo đồng hồ chuẩn nhé."
                ),
                remaining_sec=self._remaining_daily_seconds(mono_now),
                reason=f"Phát hiện lệch đồng hồ hệ thống {result.drift_seconds:+.0f} giây (M6)",
                set_by="Bộ bảo vệ đồng hồ đơn điệu",
                ts=ts_iso,
            )
        )

    def _rearm_warnings_if_needed(self, mono_now: float | None = None) -> None:
        rem = self._remaining_daily_seconds(self._clock.monotonic() if mono_now is None else mono_now)
        for thresh_min in list(self._fired_warnings_min):
            if rem > thresh_min * 60.0:
                self._fired_warnings_min.discard(thresh_min)

    def _daily_quota_seconds(self, mono_now: float) -> float:
        local_dt = self._trusted_local_dt(mono_now)
        is_weekend = local_dt.weekday() >= 5
        return self._accountant.effective_daily_quota_seconds(
            is_weekend=is_weekend,
            days_offline=self._days_offline,
        )

    def _remaining_daily_seconds(self, mono_now: float) -> float:
        return max(0.0, self._daily_quota_seconds(mono_now) - self._accountant.used_seconds_today)

    def _warning_level(self, remaining_sec: float) -> str:
        if self._phase in {
            EnforcementPhase.LOCKED_QUOTA,
            EnforcementPhase.LOCKED_SCHEDULE,
            EnforcementPhase.LOCKED_REMOTE,
        }:
            return "locked"
        if self._phase == EnforcementPhase.GRACE_PERIOD:
            return "grace"
        if remaining_sec <= 60.0:
            return "1m"
        if remaining_sec <= 300.0:
            return "5m"
        if remaining_sec <= 600.0:
            return "10m"
        return "none"

    def _build_status(self, mono_now: float) -> TimeEnforcerStatus:
        daily_quota = self._daily_quota_seconds(mono_now)
        remaining = max(0.0, daily_quota - self._accountant.used_seconds_today)
        local_dt = self._trusted_local_dt(mono_now)
        cat_rem: dict[str, int] = {}
        for cat, budget_min in self._policy.category_budgets_min.items():
            used = self._accountant.category_used_seconds.get(cat, 0.0)
            cat_rem[cat] = int(max(0.0, float(budget_min) * 60.0 - used))
        pause_rem = 0
        if self._parent_pause_until_mono is not None and mono_now < self._parent_pause_until_mono:
            pause_rem = int(round(self._parent_pause_until_mono - mono_now))
        offline_fs = (
            self._days_offline > self._policy.offline_expiry_days
            and self._policy.offline_mode == OfflineExpiryMode.TIERED_FAIL_SAFE.value
        )
        return TimeEnforcerStatus(
            phase=self._phase.value,
            child_display_name=self._policy.child_display_name,
            policy_id=self._policy.policy_id,
            policy_version=self._policy.policy_version,
            used_seconds_today=int(round(self._accountant.used_seconds_today)),
            daily_quota_seconds=int(round(daily_quota)),
            remaining_seconds=int(round(remaining)),
            grace_remaining_seconds=int(round(self._grace_remaining_sec)),
            schedule_allowed=self._accountant.is_allowed_by_schedule(local_dt),
            warning_level=self._warning_level(remaining),
            category_used_seconds={
                k: int(round(v)) for k, v in self._accountant.category_used_seconds.items()
            },
            category_remaining_seconds=cat_rem,
            offline_fail_safe_active=offline_fs,
            days_offline=round(self._days_offline, 2),
            clock_tampered=self._last_tamper_result.tampered,
            clock_drift_seconds=round(self._last_tamper_result.drift_seconds, 2),
            parent_pause_remaining_seconds=pause_rem,
            trusted_utc_iso=_format_utc(self.trusted_utc_now(mono_now)),
        )

    def _emit_event(self, event_type: EventType, subject: str, duration_sec: int, ts_iso: str) -> None:
        event = EventRecord(
            ts=ts_iso,
            device_id=self._device_id,
            child_id=self._policy.child_id,
            type=event_type.value,
            subject=subject.strip().lower(),
            duration_sec=max(0, int(duration_sec)),
            policy_id=self._policy.policy_id,
        )
        event.validate_strict()
        if self._on_event is not None:
            self._on_event(event)

    def _emit_notice(self, notice: TimeNotice) -> None:
        if self._on_notice is not None:
            self._on_notice(notice)

    def to_status_dict(self) -> dict[str, Any]:
        """Xuất trạng thái hiện tại thành `dict` thuần JSON cho tầng IPC."""
        return asdict(self.get_status())
