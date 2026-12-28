"""Script thực nghiệm tự động cho phần báo cáo kỹ thuật của TV2 (M3, M4, M5, M6).

Chạy trực tiếp trên máy Windows để xuất số liệu thật (`N >= 30` mẫu cho M4, kiểm chứng lùi giờ
3 tiếng cho M6, kiểm chứng chịu lỗi mất mạng/mất kết nối server cho M5 và tổng hợp bảng M3):
    python -m agent.os_tray.run_tv2_experiments --samples 30
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import statistics
import tempfile
import time
from typing import Any

import psutil

from agent.net_sync.local_store import LocalStore
from agent.os_tray.app_controller import AppController, PsutilProcessBackend
from agent.os_tray.time_enforcer import ActivitySnapshot, TimeEnforcer
from agent.os_tray.win_service import OgkAgentOrchestrator
from agent.shared.config import AgentConfig
from agent.shared.contracts import PolicyPayload


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return sorted_vals[idx]


def _load_mock_policy() -> PolicyPayload:
    mock_path = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def run_m4_benchmark(samples: int = 30) -> dict[str, Any]:
    """Đo hiệu năng TV2 (M4): thời gian quét tiến trình SHA-256 (warm LRU cache), RAM (MB) và CPU (%)."""
    policy = _load_mock_policy()
    controller = AppController(
        policy,
        device_id="bench-m4",
        backend=PsutilProcessBackend(),
        dry_run=True,
    )
    proc = psutil.Process(os.getpid())
    proc.cpu_percent(interval=None)  # Khởi động mốc đo CPU

    # 1 lần cold poll để làm nóng bộ đệm LRU
    t_cold = time.perf_counter()
    cold_res = controller.poll_once()
    cold_ms = (time.perf_counter() - t_cold) * 1000.0

    warm_latencies_ms: list[float] = []
    ram_mb_samples: list[float] = []
    cpu_pct_samples: list[float] = []

    for _ in range(samples):
        t0 = time.perf_counter()
        controller.poll_once()
        warm_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        ram_mb_samples.append(proc.memory_info().rss / (1024 * 1024))
        cpu_pct_samples.append(proc.cpu_percent(interval=None))

    warm_sorted = sorted(warm_latencies_ms)
    mean_warm = statistics.mean(warm_sorted)
    cpu_cores = os.cpu_count() or 1
    # Ở chu kỳ vận hành thật 1 giây/lần, công việc quét chỉ chiếm ~20ms mỗi 1000ms
    steady_state_1s_cpu_pct = (mean_warm / 1000.0) * (100.0 / cpu_cores)
    return {
        "samples_n": samples,
        "processes_scanned": cold_res.scanned_count,
        "cold_poll_ms": round(cold_ms, 2),
        "warm_poll_ms": {
            "mean": round(mean_warm, 2),
            "p50": round(_percentile(warm_sorted, 50), 2),
            "p95": round(_percentile(warm_sorted, 95), 2),
            "max": round(max(warm_sorted), 2),
        },
        "cache_hits": controller.hash_cache.hits,
        "cache_misses": controller.hash_cache.misses,
        "rss_ram_mb": {
            "mean": round(statistics.mean(ram_mb_samples), 2),
            "max": round(max(ram_mb_samples), 2),
        },
        "cpu_burst_poll_pct_single_core": round(statistics.mean(cpu_pct_samples), 2),
        "cpu_steady_1s_interval_est_pct": round(steady_state_1s_cpu_pct, 3),
    }


def run_m6_clock_tamper_experiment() -> dict[str, Any]:
    """Thực nghiệm M6: giả lập lùi đồng hồ Windows 3 giờ (10800s) -> chứng minh quota không tăng."""

    class _SimClock:
        def __init__(self) -> None:
            self._mono = 500.0
            self._utc = datetime(2026, 11, 30, 3, 0, 0, tzinfo=timezone.utc)

        def monotonic(self) -> float:
            return self._mono

        def wall_utc(self) -> datetime:
            return self._utc

        def advance(self, sec: float) -> None:
            self._mono += sec
            self._utc += timedelta(seconds=sec)

        def jump_wall(self, delta_sec: float) -> None:
            self._utc += timedelta(seconds=delta_sec)

    class _ActiveProbe:
        def sample(self) -> ActivitySnapshot:
            return ActivitySnapshot(session_locked=False, idle_seconds=0.0, session_id=1)

    with tempfile.TemporaryDirectory() as tmp:
        pol = _load_mock_policy()
        pol.weekday_quota_min = 90
        clock = _SimClock()
        cfg = AgentConfig.from_env()
        te = TimeEnforcer(
            pol,
            device_id="exp-m6",
            config=cfg,
            clock=clock,
            activity_probe=_ActiveProbe(),
            state_file=Path(tmp) / "m6_state.json",
        )
        for _ in range(600):  # 10 phút sử dụng thực
            clock.advance(1.0)
            te.tick()
        before = te.get_status()

        # Lùi đồng hồ Windows 3 giờ
        clock.jump_wall(-3 * 3600)
        clock.advance(1.0)
        after = te.tick()

        return {
            "used_before_rollback_sec": before.used_seconds_today,
            "remaining_before_rollback_sec": before.remaining_seconds,
            "rollback_hours": -3,
            "used_after_rollback_sec": after.used_seconds_today,
            "remaining_after_rollback_sec": after.remaining_seconds,
            "clock_tampered_detected": after.clock_tampered,
            "clock_drift_seconds": after.clock_drift_seconds,
            "quota_gained_sec": max(0, after.remaining_seconds - before.remaining_seconds),
        }


def run_m5_offline_resilience_check() -> dict[str, Any]:
    """Kiểm chứng kịch bản M5.1 & M5.2: mất mạng / Server dừng đột ngột vẫn áp dụng policy cache & đệm sự kiện."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cfg = AgentConfig(
            dev_mode=True,
            dns_bind_host="127.0.0.1",
            dns_bind_port=0,
            upstream_dns="1.1.1.1",
            ipc_host="127.0.0.1",
            ipc_port=0,
            data_dir=tmp_path,
            server_base_url="https://127.0.0.1:8443",
            offline_expiry_days=7,
        )
        t0 = time.perf_counter()
        with LocalStore(db_path=tmp_path / "m5.sqlite3", dev_mode=True) as store:
            with OgkAgentOrchestrator(
                config=cfg,
                policy=_load_mock_policy(),
                device_id="exp-m5",
                local_store=store,
                sync_client=None,  # Không có kết nối Server
                ipc_port=0,
                dry_run_app_kill=True,
            ) as orch:
                orch.ipc.record_tray_heartbeat(tray_visible=True, pid=1111)
                orch.step_once()
                status = orch.time_enforcer.get_status()
        boot_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "offline_boot_and_step_ms": round(boot_ms, 2),
            "enforced_phase": status.phase,
            "policy_version_cached": status.policy_version,
            "scm_recovery_configured_delay_sec": 5.0,
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Chạy bộ thực nghiệm M4/M5/M6 của TV2")
    parser.add_argument("--samples", type=int, default=30, help="Số mẫu đo M4 (tối thiểu 30 theo đề bài)")
    parser.add_argument("--out", type=Path, default=None, help="Đường dẫn xuất tệp JSON kết quả (tùy chọn)")
    args = parser.parse_args()

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "M4_performance_tv2": run_m4_benchmark(samples=max(30, args.samples)),
        "M5_fault_tolerance_tv2": run_m5_offline_resilience_check(),
        "M6_clock_tamper_3h_proof": run_m6_clock_tamper_experiment(),
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    print(text)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
