r"""Cấu hình bảo mật cục bộ Windows: ACL `ProgramData`, SCM Recovery Options và gỡ cài đặt hợp pháp (F4, F5, M5).

Mô-đun cung cấp các hàm sinh lệnh thuần túy (kiểm thử được không cần quyền Administrator) và
các hàm thực thi có lớp bảo vệ `OGK_DEV_MODE=1` / `dry_run=True` để không bao giờ vô tình
thay đổi phân quyền hệ thống trên laptop phát triển:
- `icacls` khóa thư mục `C:\ProgramData\OGK` chỉ cho `SYSTEM` và `Administrators` toàn quyền ghi (F5).
- `icacls` cấp quyền chỉ đọc (`Users:R`) hẹp riêng cho tệp `ipc.token` để Tray UI (Standard User)
  xác thực được vào `127.0.0.1:17890` mà không sửa/xóa được token hay `ogk_agent.sqlite3`.
- `sc.exe failure` cấu hình SCM tự khởi động lại dịch vụ `OGKAgent` sau 5 giây nếu bị kill (M5).
- `schtasks.exe` đăng ký tự chạy `Tray UI` khi có phiên người dùng đăng nhập (NT1).
- Quy trình gỡ cài đặt hợp pháp bắt buộc xác thực mật khẩu phụ huynh trước khi dừng/gỡ dịch vụ (F4).
"""

from __future__ import annotations

from collections.abc import Callable
import ctypes
from dataclasses import dataclass
import logging
from pathlib import Path
import subprocess
import sys

logger = logging.getLogger(__name__)

SERVICE_NAME = "OGKAgent"
SERVICE_DISPLAY_NAME = "OGK Child Companion Service (Transparent)"
TRAY_TASK_NAME = "OGKTrayUI"
DEFAULT_PROD_DATA_DIR = Path(r"C:\ProgramData\OGK")


@dataclass(frozen=True)
class HardeningReport:
    """Kết quả thực thi (hoặc mô phỏng `dry_run`) một nhóm lệnh hệ thống Windows."""

    action: str
    executed: bool
    dry_run: bool
    success: bool
    commands: tuple[tuple[str, ...], ...]
    message: str


def is_windows_admin() -> bool:
    """Kiểm tra tiến trình hiện tại có đang chạy với đặc quyền Administrator trên Windows hay không."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def build_programdata_acl_commands(data_dir: Path = DEFAULT_PROD_DATA_DIR) -> list[list[str]]:
    """Tạo danh sách lệnh `icacls` khóa thư mục cấu hình chỉ cho `SYSTEM` & `Administrators` (F5)."""
    target = str(data_dir)
    return [
        [
            "icacls",
            target,
            "/inheritance:r",
            "/grant:r",
            "SYSTEM:(OI)(CI)F",
            "Administrators:(OI)(CI)F",
        ],
    ]


def build_ipc_token_acl_command(token_path: Path) -> list[str]:
    """Tạo lệnh `icacls` cấp quyền chỉ đọc hẹp cho `Users:R` trên duy nhất tệp `ipc.token`."""
    return [
        "icacls",
        str(token_path),
        "/inheritance:r",
        "/grant:r",
        "SYSTEM:F",
        "Administrators:F",
        "Users:R",
    ]


def build_scm_recovery_commands(
    service_name: str = SERVICE_NAME,
    *,
    first_delay_ms: int = 5000,
    second_delay_ms: int = 5000,
    subsequent_delay_ms: int = 10000,
    reset_period_sec: int = 86400,
) -> list[list[str]]:
    """Tạo lệnh `sc.exe` bật SCM Recovery Options tự khởi động lại dịch vụ trong ~5 giây (M5)."""
    actions = f"restart/{first_delay_ms}/restart/{second_delay_ms}/restart/{subsequent_delay_ms}"
    return [
        [
            "sc.exe",
            "failure",
            service_name,
            "reset=",
            str(reset_period_sec),
            "actions=",
            actions,
        ],
        [
            "sc.exe",
            "failureflag",
            service_name,
            "1",
        ],
    ]


def build_tray_autostart_command(
    pythonw_exe: Path,
    repo_root: Path,
    *,
    task_name: str = TRAY_TASK_NAME,
) -> list[str]:
    """Tạo lệnh `schtasks.exe` tự mở Tray UI (quyền User bình thường) mỗi khi trẻ đăng nhập (NT1)."""
    tr_cmd = f'"{pythonw_exe}" -m agent.os_tray.tray_app'
    return [
        "schtasks.exe",
        "/Create",
        "/TN",
        task_name,
        "/SC",
        "ONLOGON",
        "/RL",
        "LIMITED",
        "/F",
        "/TR",
        tr_cmd,
    ]


def build_remove_tray_autostart_command(task_name: str = TRAY_TASK_NAME) -> list[str]:
    """Tạo lệnh xóa tác vụ tự khởi động Tray UI khi gỡ cài đặt hợp pháp."""
    return ["schtasks.exe", "/Delete", "/TN", task_name, "/F"]


def build_uninstall_commands(
    python_exe: Path,
    *,
    service_name: str = SERVICE_NAME,
    task_name: str = TRAY_TASK_NAME,
) -> list[list[str]]:
    """Tạo chuỗi lệnh dừng và gỡ bỏ hoàn toàn dịch vụ `OGKAgent` + tác vụ Tray UI."""
    return [
        ["sc.exe", "stop", service_name],
        [str(python_exe), "-m", "agent.os_tray.win_service", "remove"],
        build_remove_tray_autostart_command(task_name),
    ]


def _run_commands(
    action: str,
    commands: list[list[str]],
    *,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    cmd_tuples = tuple(tuple(c) for c in commands)
    if dev_mode or dry_run or sys.platform != "win32":
        return HardeningReport(
            action=action,
            executed=False,
            dry_run=True,
            success=True,
            commands=cmd_tuples,
            message=f"[DRY-RUN/DEV] Đã dựng {len(commands)} lệnh cho '{action}' (không thay đổi máy thật).",
        )

    if runner is None and not is_windows_admin():
        return HardeningReport(
            action=action,
            executed=False,
            dry_run=False,
            success=False,
            commands=cmd_tuples,
            message=f"Cần chạy PowerShell bằng quyền Administrator để thực thi '{action}'.",
        )

    exec_fn = runner or (
        lambda cmd: subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=20)
    )
    for cmd in commands:
        if runner is None and cmd[0] == "icacls":
            # Built-in account names vary with the Windows display language.
            cmd = [arg.replace("SYSTEM:", "*S-1-5-18:")
                      .replace("Administrators:", "*S-1-5-32-544:")
                      .replace("Users:", "*S-1-5-32-545:") for arg in cmd]
        res = exec_fn(cmd)
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "").strip()
            return HardeningReport(
                action=action,
                executed=True,
                dry_run=False,
                success=False,
                commands=cmd_tuples,
                message=f"Lệnh thất bại (code={res.returncode}): {' '.join(cmd)} | {err}",
            )

    return HardeningReport(
        action=action,
        executed=True,
        dry_run=False,
        success=True,
        commands=cmd_tuples,
        message=f"Thực thi thành công {len(commands)} lệnh cho '{action}'.",
    )


def apply_programdata_acl(
    data_dir: Path = DEFAULT_PROD_DATA_DIR,
    *,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    """Áp dụng ACL chặt chẽ cho thư mục cấu hình `C:\\ProgramData\\OGK` (chỉ SYSTEM & Admins ghi)."""
    if not dev_mode and not dry_run:
        data_dir.mkdir(parents=True, exist_ok=True)
    return _run_commands(
        "apply_programdata_acl",
        build_programdata_acl_commands(data_dir),
        dev_mode=dev_mode,
        dry_run=dry_run,
        runner=runner,
    )


def apply_ipc_token_acl(
    token_path: Path,
    *,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    """Đặt ACL chỉ đọc cho `Users:R` trên duy nhất tệp `ipc.token` để Tray UI đọc được."""
    return _run_commands(
        "apply_ipc_token_acl",
        [build_ipc_token_acl_command(token_path)],
        dev_mode=dev_mode,
        dry_run=dry_run,
        runner=runner,
    )


def configure_scm_recovery(
    service_name: str = SERVICE_NAME,
    *,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    """Cấu hình Windows SCM tự khởi động lại dịch vụ `OGKAgent` trong 5 giây (M5)."""
    return _run_commands(
        "configure_scm_recovery",
        build_scm_recovery_commands(service_name),
        dev_mode=dev_mode,
        dry_run=dry_run,
        runner=runner,
    )


def register_tray_autostart(
    pythonw_exe: Path,
    repo_root: Path,
    *,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    """Đăng ký tự động mở Tray UI khi trẻ đăng nhập Windows (NT1)."""
    return _run_commands(
        "register_tray_autostart",
        [build_tray_autostart_command(pythonw_exe, repo_root)],
        dev_mode=dev_mode,
        dry_run=dry_run,
        runner=runner,
    )


def execute_legitimate_uninstall(
    *,
    parent_password: str,
    verifier: Callable[[str], tuple[bool, str]],
    python_exe: Path | None = None,
    dev_mode: bool = True,
    dry_run: bool = False,
    runner: Callable[[list[str]], subprocess.CompletedProcess[str]] | None = None,
) -> HardeningReport:
    """Thực thi gỡ cài đặt hợp pháp (F4): BẮT BUỘC xác thực mật khẩu phụ huynh trước khi chạy lệnh gỡ."""
    approved, msg = verifier(parent_password)
    if not approved:
        return HardeningReport(
            action="legitimate_uninstall",
            executed=False,
            dry_run=dev_mode or dry_run,
            success=False,
            commands=(),
            message=f"Từ chối gỡ cài đặt: {msg}",
        )

    py_bin = python_exe or Path(sys.executable)
    cmds = build_uninstall_commands(py_bin)
    return _run_commands(
        "legitimate_uninstall",
        cmds,
        dev_mode=dev_mode,
        dry_run=dry_run,
        runner=runner,
    )
