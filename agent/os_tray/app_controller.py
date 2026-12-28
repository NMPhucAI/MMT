"""Bộ kiểm soát ứng dụng theo tiến trình và mã băm SHA-256 cho OGK-Agent (F2, NT2, NT4, NT6).

Chịu trách nhiệm:
- Quét tiến trình Windows bằng `psutil` với bộ nhớ đệm LRU cho mã băm SHA-256 theo bộ khóa
  `(exe_path, file_size, mtime_ns)` nhằm giữ mức CPU rất thấp (phục vụ thực nghiệm M4).
- Phát hiện chính xác ứng dụng bị cấm kể cả khi trẻ đổi tên tệp thực thi (vd `notepad.exe`
  -> `game.exe`) thông qua `match_blocked_app` của `enforcer_core.py`.
- Bảo vệ cứng danh sách tiến trình hệ thống Windows và tiến trình nội bộ OGK (NT6).
- Khi chặn: đóng tiến trình (`terminate` -> `kill`), ghi `EventRecord` đúng 7 trường (NT2,
  chỉ lưu tên `.exe`, KHÔNG lưu đường dẫn đầy đủ hay tiêu đề cửa sổ) và đẩy ngay `AppBlockNotice`
  chứa đầy đủ lý do + người đặt luật sang IPC/Tray UI (NT4 — không bao giờ tắt im lặng).
- Hỗ trợ kiểm soát ngân sách theo nhóm ứng dụng (`category_budgets_min`, vd `gaming: 45 phút`).
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any, Protocol

import psutil

from agent.os_tray.enforcer_core import compute_file_sha256, match_blocked_app
from agent.shared.contracts import EventRecord, EventType, PolicyPayload

logger = logging.getLogger(__name__)

# NT6: Danh sách tiến trình lõi Windows & OGK miễn chặn vĩnh viễn (không bao giờ được terminate)
NT6_PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset({
    "system",
    "system idle process",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "ctfmon.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "audiodg.exe",
    "conhost.exe",
    "ogk_service.exe",
    "ogk_tray.exe",
})


@dataclass(frozen=True)
class ProcessSnapshot:
    """Thông tin tối thiểu của một tiến trình đang chạy (tuyệt đối không có tiêu đề cửa sổ — NT2)."""

    pid: int
    name: str
    exe_path: Path | None
    create_time: float = 0.0


@dataclass(frozen=True)
class AppBlockNotice:
    """Thông báo giải thích minh bạch khi chặn ứng dụng gửi sang Tray UI (NT3, NT4)."""

    ts: str
    target_type: str
    subject: str
    matched_rule_name: str
    matched_by: str
    category: str
    reason: str
    set_by: str
    policy_id: str
    can_appeal: bool = True


@dataclass(frozen=True)
class AppPollResult:
    """Kết quả một chu kỳ quét tiến trình."""

    scanned_count: int
    blocked_notices: list[AppBlockNotice]
    active_categories: tuple[str, ...]
    terminated_pids: tuple[int, ...]


class ProcessBackend(Protocol):
    """Giao diện liệt kê và kết thúc tiến trình (cho phép tiêm giả lập khi chạy unit test)."""

    def list_processes(self) -> list[ProcessSnapshot]:
        """Lấy danh sách các tiến trình đang hoạt động."""
        ...

    def terminate_pid(self, pid: int, timeout_sec: float = 0.5) -> bool:
        """Kết thúc một tiến trình theo PID."""
        ...


class PsutilProcessBackend:
    """Backend thực tế dùng `psutil` trên Windows, chịu lỗi `AccessDenied`/`NoSuchProcess`."""

    def list_processes(self) -> list[ProcessSnapshot]:
        """Quét an toàn các tiến trình hiện tại mà không làm sập vòng lặp khi gặp tiến trình hệ thống."""
        snapshots: list[ProcessSnapshot] = []
        for proc in psutil.process_iter(["pid", "name", "exe", "create_time"]):
            try:
                info = proc.info
                raw_name = info.get("name")
                if not raw_name:
                    continue
                raw_exe = info.get("exe")
                exe_path = Path(raw_exe) if raw_exe else None
                snapshots.append(
                    ProcessSnapshot(
                        pid=int(info["pid"]),
                        name=str(raw_name),
                        exe_path=exe_path,
                        create_time=float(info.get("create_time") or 0.0),
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        return snapshots

    def terminate_pid(self, pid: int, timeout_sec: float = 0.5) -> bool:
        """Đóng nhẹ bằng `terminate()`, nếu vẫn còn sống sau `timeout_sec` thì gọi `kill()`."""
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=timeout_sec)
            except psutil.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=timeout_sec)
            return True
        except psutil.NoSuchProcess:
            return True
        except (psutil.AccessDenied, psutil.ZombieProcess, OSError) as exc:
            logger.warning("Không thể kết thúc tiến trình PID %s: %s", pid, exc)
            return False


class ExeHashCache:
    """Bộ nhớ đệm LRU cho mã băm SHA-256 theo `(exe_path, size, mtime_ns)` giúp tối ưu CPU (M4)."""

    def __init__(self, max_entries: int = 512) -> None:
        """Khởi tạo bộ đệm SHA-256.

        Args:
            max_entries: Số mục lưu tối đa trước khi loại bỏ mục cũ nhất (mặc định `512`).
        """
        if max_entries < 1:
            raise ValueError("max_entries phải >= 1.")
        self._max_entries = max_entries
        self._cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self._lock = threading.RLock()
        self.hits = 0
        self.misses = 0

    def get_sha256(self, exe_path: Path | None) -> str:
        """Trả về mã băm SHA-256 chữ thường của tệp thực thi, trả chuỗi rỗng nếu không đọc được."""
        if exe_path is None:
            return ""
        try:
            st = exe_path.stat()
        except OSError:
            return ""

        key = (str(exe_path).lower(), int(st.st_size), int(st.st_mtime_ns))
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self.hits += 1
                self._cache.move_to_end(key)
                return cached

        try:
            digest = compute_file_sha256(exe_path)
        except OSError:
            return ""

        with self._lock:
            self.misses += 1
            self._cache[key] = digest
            self._cache.move_to_end(key)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
        return digest

    def clear(self) -> None:
        """Xóa toàn bộ bộ đệm băm."""
        with self._lock:
            self._cache.clear()


def sanitize_process_subject(raw_name: str) -> str:
    """Chuẩn hóa tên tiến trình về đúng basename chữ thường, cấm chứa đường dẫn/khoảng trắng (NT2)."""
    base = Path(raw_name.strip().replace("\\", "/")).name.lower()
    cleaned = base.replace(" ", "_").replace("?", "").replace("/", "")
    return cleaned or "unknown.exe"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AppController:
    """Bộ kiểm soát ứng dụng theo danh sách quy tắc, mã băm SHA-256 và ngân sách nhóm (F2, NT4, NT6)."""

    def __init__(
        self,
        policy: PolicyPayload,
        *,
        device_id: str = "dev-local",
        backend: ProcessBackend | None = None,
        hash_cache: ExeHashCache | None = None,
        on_event: Callable[[EventRecord], Any] | None = None,
        on_block_notice: Callable[[AppBlockNotice], Any] | None = None,
        is_category_exhausted: Callable[[str], bool] | None = None,
        now_monotonic: Callable[[], float] | None = None,
        now_utc_iso: Callable[[], str] | None = None,
        notice_cooldown_sec: float = 3.0,
        dry_run: bool = False,
        protected_pids: set[int] | None = None,
    ) -> None:
        """Khởi tạo `AppController`.

        Args:
            policy: Chính sách `PolicyPayload` hiện hành.
            device_id: Mã định danh thiết bị dùng khi phát `EventRecord`.
            backend: Backend quét và đóng tiến trình (mặc định `PsutilProcessBackend`).
            hash_cache: Bộ đệm LRU cho SHA-256 (mặc định tạo mới `ExeHashCache(512)`).
            on_event: Callback nhận `EventRecord` 7 trường (`app_start`, `app_stop`, `blocked_app`).
            on_block_notice: Callback nhận `AppBlockNotice` đẩy sang `IpcBridge` / `Tray UI`.
            is_category_exhausted: Hàm kiểm tra một nhóm ứng dụng (vd `"gaming"`) đã hết ngân sách chưa.
            now_monotonic: Hàm trả mốc đơn điệu (tiêm giả lập khi kiểm thử).
            now_utc_iso: Hàm trả mốc UTC ISO-8601 (tiêm giả lập khi kiểm thử).
            notice_cooldown_sec: Khoảng chống lặp thông báo popup khi 1 app sinh nhiều tiến trình con.
            dry_run: `True` để chỉ ghi nhận quyết định chặn mà không đóng tiến trình thật.
            protected_pids: Tập PID nội bộ miễn chặn bổ sung (mặc định gồm PID & PPID hiện tại).
        """
        self._lock = threading.RLock()
        self._policy = policy
        self._device_id = device_id.strip() or "dev-local"
        self._backend: ProcessBackend = backend or PsutilProcessBackend()
        self._hash_cache = hash_cache or ExeHashCache(max_entries=512)
        self._on_event = on_event
        self._on_block_notice = on_block_notice
        self._is_category_exhausted = is_category_exhausted
        self._now_mono = now_monotonic or time.monotonic
        self._now_utc_iso = now_utc_iso or _utc_now_iso
        self._notice_cooldown_sec = float(notice_cooldown_sec)
        self._dry_run = bool(dry_run)

        base_pids = {os.getpid(), os.getppid()}
        if protected_pids:
            base_pids.update(protected_pids)
        self._protected_pids = base_pids

        # Theo dõi vòng đời tiến trình thuộc tập app_rules để phát app_start / app_stop (F3)
        self._tracked_sessions: dict[int, tuple[str, float]] = {}
        self._last_notice_mono: dict[tuple[str, str], float] = {}
        self._paused = False

    @property
    def hash_cache(self) -> ExeHashCache:
        """Truy cập bộ đệm SHA-256 để kiểm tra chỉ số hit/miss."""
        return self._hash_cache

    def set_block_notice_callback(self, callback: Callable[[AppBlockNotice], Any] | None) -> None:
        """Đăng ký hoặc thay đổi callback nhận `AppBlockNotice` (thường nối `IpcBridgeServer.publish_app_block`)."""
        with self._lock:
            self._on_block_notice = callback

    def update_policy(self, new_policy: PolicyPayload) -> None:
        """Nạp nóng bản chính sách mới mà không gián đoạn bộ đệm SHA-256."""
        with self._lock:
            self._policy = new_policy

    def set_paused(self, paused: bool) -> None:
        """Tạm dừng/tiếp tục kiểm soát ứng dụng (khi Phụ huynh tạm nghỉ 2h hoặc Watchdog F5 kích hoạt)."""
        with self._lock:
            self._paused = bool(paused)

    def _is_nt6_protected(self, snap: ProcessSnapshot) -> bool:
        if snap.pid <= 4 or snap.pid in self._protected_pids:
            return True
        return snap.name.strip().lower() in NT6_PROTECTED_PROCESS_NAMES

    def _find_matching_rule(self, proc_name: str, exe_sha: str) -> tuple[dict[str, Any] | None, str]:
        """Tìm quy tắc khớp trong `policy.app_rules` (trả về cả rule lẫn lý do khớp `sha256`/`process_name`)."""
        proc_norm = proc_name.strip().lower()
        sha_norm = exe_sha.strip().lower()
        for rule in self._policy.app_rules:
            rule_sha = str(rule.get("sha256", "")).strip().lower()
            if rule_sha and sha_norm and sha_norm == rule_sha:
                return rule, "sha256"
        for rule in self._policy.app_rules:
            rule_name = str(rule.get("process_name", "")).strip().lower()
            if rule_name and proc_norm == rule_name:
                return rule, "process_name"
        return None, ""

    def poll_once(self) -> AppPollResult:
        """Quét một nhịp toàn bộ tiến trình, chặn app vi phạm và cập nhật vòng đời `app_start`/`app_stop`."""
        with self._lock:
            if self._paused:
                return AppPollResult(scanned_count=0, blocked_notices=[], active_categories=(), terminated_pids=())

            snapshots = self._backend.list_processes()
            mono_now = self._now_mono()
            ts_iso = self._now_utc_iso()

            blocked_notices: list[AppBlockNotice] = []
            terminated_pids: list[int] = []
            active_categories: set[str] = set()
            currently_running_tracked: set[int] = set()

            # Chỉ tính SHA-256 khi có ít nhất 1 quy tắc khai báo sha256 để tiết kiệm I/O khi không cần
            has_sha_rules = any(bool(str(r.get("sha256", "")).strip()) for r in self._policy.app_rules)

            for snap in snapshots:
                if self._is_nt6_protected(snap):
                    continue

                proc_norm = snap.name.strip().lower()
                subject = sanitize_process_subject(snap.name)
                exe_sha = self._hash_cache.get_sha256(snap.exe_path) if has_sha_rules else ""

                # 1) Kiểm tra danh sách chặn bằng `match_blocked_app` (hợp đồng cốt lõi F2)
                blocked_rule = match_blocked_app(proc_norm, exe_sha, self._policy)
                matched_rule, matched_by = self._find_matching_rule(proc_norm, exe_sha)

                if blocked_rule is not None:
                    reason = str(
                        blocked_rule.get("reason")
                        or "Ứng dụng đang nằm trong danh sách tạm khóa theo thỏa thuận gia đình."
                    )
                    set_by = str(blocked_rule.get("set_by") or "Phụ huynh")
                    category = str(blocked_rule.get("category") or "unclassified")
                    rule_name = str(blocked_rule.get("process_name") or subject)
                    how = matched_by or ("sha256" if exe_sha and exe_sha == str(blocked_rule.get("sha256", "")).lower() else "process_name")

                    if self._enforce_block(
                        snap=snap,
                        subject=subject,
                        rule_name=rule_name,
                        matched_by=how,
                        category=category,
                        reason=reason,
                        set_by=set_by,
                        ts_iso=ts_iso,
                        mono_now=mono_now,
                        blocked_notices=blocked_notices,
                    ):
                        terminated_pids.append(snap.pid)
                    continue

                # 2) Nếu ứng dụng thuộc một nhóm có ngân sách thời gian riêng (vd gaming: 45 phút)
                if matched_rule is not None:
                    category = str(matched_rule.get("category") or "").strip().lower()
                    if category and self._is_category_exhausted is not None and self._is_category_exhausted(category):
                        if self._enforce_block(
                            snap=snap,
                            subject=subject,
                            rule_name=str(matched_rule.get("process_name") or subject),
                            matched_by="category_budget",
                            category=category,
                            reason=f"Ngân sách thời gian hôm nay cho nhóm '{category}' đã hết em nhé.",
                            set_by="Ngân sách nhóm ứng dụng",
                            ts_iso=ts_iso,
                            mono_now=mono_now,
                            blocked_notices=blocked_notices,
                        ):
                            terminated_pids.append(snap.pid)
                        continue

                    if category:
                        active_categories.add(category)

                    currently_running_tracked.add(snap.pid)
                    if snap.pid not in self._tracked_sessions:
                        self._tracked_sessions[snap.pid] = (subject, mono_now)
                        self._emit_event(EventType.APP_START, subject, 0, ts_iso)

            # 3) Phát sự kiện `app_stop` cho các ứng dụng đã đóng
            ended_pids = [pid for pid in self._tracked_sessions if pid not in currently_running_tracked]
            for pid in ended_pids:
                subj, started_mono = self._tracked_sessions.pop(pid)
                dur = max(0, int(round(mono_now - started_mono)))
                self._emit_event(EventType.APP_STOP, subj, dur, ts_iso)

            return AppPollResult(
                scanned_count=len(snapshots),
                blocked_notices=blocked_notices,
                active_categories=tuple(sorted(active_categories)),
                terminated_pids=tuple(terminated_pids),
            )

    def _enforce_block(
        self,
        *,
        snap: ProcessSnapshot,
        subject: str,
        rule_name: str,
        matched_by: str,
        category: str,
        reason: str,
        set_by: str,
        ts_iso: str,
        mono_now: float,
        blocked_notices: list[AppBlockNotice],
    ) -> bool:
        killed = True if self._dry_run else self._backend.terminate_pid(snap.pid)

        # Phát EventRecord 7 trường chuẩn F3/NT2
        self._emit_event(EventType.BLOCKED_APP, subject, 0, ts_iso)

        # Chống bắn trùng nhiều popup liên tiếp trong vài giây cho cùng 1 app
        dedup_key = (subject, reason)
        last_sent = self._last_notice_mono.get(dedup_key)
        if last_sent is None or (mono_now - last_sent) >= self._notice_cooldown_sec:
            self._last_notice_mono[dedup_key] = mono_now
            notice = AppBlockNotice(
                ts=ts_iso,
                target_type="app",
                subject=subject,
                matched_rule_name=rule_name,
                matched_by=matched_by,
                category=category,
                reason=reason,
                set_by=set_by,
                policy_id=self._policy.policy_id,
                can_appeal=True,
            )
            blocked_notices.append(notice)
            if self._on_block_notice is not None:
                self._on_block_notice(notice)

        return killed

    def _emit_event(self, event_type: EventType, subject: str, duration_sec: int, ts_iso: str) -> None:
        event = EventRecord(
            ts=ts_iso,
            device_id=self._device_id,
            child_id=self._policy.child_id,
            type=event_type.value,
            subject=subject,
            duration_sec=max(0, int(duration_sec)),
            policy_id=self._policy.policy_id,
        )
        event.validate_strict()
        if self._on_event is not None:
            self._on_event(event)
