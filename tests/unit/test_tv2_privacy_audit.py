"""Kiểm toán tĩnh tuân thủ NT1-NT6 & Danh mục cấm cho toàn bộ nhánh TV2 (`/agent/os_tray/`).

Đảm bảo mọi mã nguồn thuộc nhánh TV2 tuyệt đối KHÔNG gọi API đọc tiêu đề cửa sổ,
chụp màn hình, keylogger hay cơ chế chạy ẩn kiểu stalkerware.
"""

from __future__ import annotations

import ast
from pathlib import Path
import unittest

OS_TRAY_DIR = Path(__file__).resolve().parents[2] / "agent" / "os_tray"

FORBIDDEN_IDENTIFIERS: dict[str, str] = {
    "GetWindowText": "Vi phạm NT2: cấm đọc tiêu đề cửa sổ",
    "GetWindowTextW": "Vi phạm NT2: cấm đọc tiêu đề cửa sổ",
    "GetWindowTextA": "Vi phạm NT2: cấm đọc tiêu đề cửa sổ",
    "GetWindowTextLength": "Vi phạm NT2: cấm đọc tiêu đề cửa sổ",
    "SetWindowsHookEx": "Vi phạm Danh mục cấm: cấm hook bàn phím/chuột (keylogger)",
    "SetWindowsHookExW": "Vi phạm Danh mục cấm: cấm hook bàn phím/chuột (keylogger)",
    "ImageGrab": "Vi phạm NT2: cấm chụp ảnh màn hình",
    "BitBlt": "Vi phạm NT2: cấm chụp ảnh màn hình",
    "stealth_mode": "Vi phạm F5/NT1: cấm chế độ ẩn",
    "hide_tray": "Vi phạm F5/NT1: cấm ẩn biểu tượng khay hệ thống",
}

FORBIDDEN_IMPORTS: dict[str, str] = {
    "pynput": "Vi phạm Danh mục cấm: thư viện ghi nhận phím bấm",
    "keyboard": "Vi phạm Danh mục cấm: thư viện hook bàn phím toàn cục",
    "mss": "Vi phạm NT2: thư viện chụp ảnh màn hình",
    "pyautogui": "Vi phạm NT2: thư viện chụp màn hình / tự động hóa giao diện",
    "pygetwindow": "Vi phạm NT2: thư viện đọc tiêu đề cửa sổ",
}


def scan_os_tray_privacy(target_dir: Path = OS_TRAY_DIR) -> list[str]:
    """Quét AST toàn bộ tệp `.py` trong `target_dir` và trả về danh sách vi phạm (nếu có)."""
    violations: list[str] = []
    for py_file in sorted(target_dir.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in FORBIDDEN_IMPORTS:
                        violations.append(f"{py_file.name}:{node.lineno}: import '{alias.name}' ({FORBIDDEN_IMPORTS[root]})")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                if root in FORBIDDEN_IMPORTS:
                    violations.append(
                        f"{py_file.name}:{node.lineno}: from '{node.module}' ({FORBIDDEN_IMPORTS[root]})"
                    )
            elif isinstance(node, ast.Name) and node.id in FORBIDDEN_IDENTIFIERS:
                violations.append(
                    f"{py_file.name}:{node.lineno}: identifier '{node.id}' ({FORBIDDEN_IDENTIFIERS[node.id]})"
                )
            elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_IDENTIFIERS:
                violations.append(
                    f"{py_file.name}:{node.lineno}: attribute '.{node.attr}' ({FORBIDDEN_IDENTIFIERS[node.attr]})"
                )
    return violations


class TestTv2PrivacyAudit(unittest.TestCase):
    def test_os_tray_contains_zero_forbidden_apis(self) -> None:
        violations = scan_os_tray_privacy()
        self.assertEqual(violations, [], msg="Phát hiện API cấm trong /agent/os_tray/:\n" + "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
