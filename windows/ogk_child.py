"""Windows entry points for installation, the SCM and the visible tray."""
from dataclasses import replace
import os
from pathlib import Path
import re
import secrets
import socket
import sys
import time
import uuid

from cryptography import x509
from agent.net_sync.local_store import LocalStore
from agent.net_sync.sync_client import SyncClient, SyncClientConfig, SyncAuthError
from agent.os_tray.win_service import compute_cert_sha256_pin
from agent.shared.config import AgentConfig
from agent.shared.family_network import family_address


def pair(folder, code, port=8443, *, dev_mode=False):
    cert = folder / "OGK.crt"
    names = x509.load_pem_x509_certificate(cert.read_bytes()).extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    address, = names.get_values_for_type(x509.IPAddress)
    if not family_address(address):
        raise ValueError("Hãy dùng bộ cài từ mạng riêng hoặc Tailscale của gia đình.")
    config = SyncClientConfig(
        base_url=f"https://{address}:{port}", ca_cert_path=cert,
        pinned_cert_sha256=(compute_cert_sha256_pin(cert),), hmac_secret=secrets.token_hex(32),
    )
    with LocalStore(folder / "ogk_agent.sqlite3", dev_mode=dev_mode) as store:
        with SyncClient(config=config, store=store) as client:
            result = client.enroll(code, f"{socket.gethostname()}-{uuid.getnode():012x}",
                                   individual_policy_key=True)
        if not re.fullmatch("[0-9a-f]{64}", result.policy_key or ""):
            raise ValueError("Máy phụ huynh không hỗ trợ khóa riêng cho thiết bị.")
        config = replace(config, hmac_secret=result.policy_key)
        with SyncClient(config=config, store=store) as client:
            policy = client.fetch_and_apply_policy().policy
            if policy.child_id != result.credentials.child_id:
                raise ValueError("Hồ sơ nhận được không khớp với thiết bị.")
        (folder / ".env").write_text(
            f"OGK_SERVER_BASE_URL={config.base_url}\nOGK_CA_CERT_PATH={cert}\n"
            f"OGK_PINNED_CERT_SHA256={config.pinned_cert_sha256[0]}\n"
            f"OGK_POLICY_HMAC_SECRET={config.hmac_secret}\n", encoding="utf-8",
        )
        return policy


def wizard(folder):
    import tkinter as tk
    from tkinter import ttk, messagebox
    root = tk.Tk()
    root.title("OGK | Ghép đôi máy con")
    root.resizable(False, False)
    panel = ttk.Frame(root, padding=24)
    panel.pack()
    ttk.Label(panel, text="Nhập mã ghép đôi", font=("Segoe UI", 16, "bold")).pack(anchor="w")
    ttk.Label(panel, text="Dùng mã 8 ký tự trong hồ sơ của con trên máy phụ huynh.\n"
              "Chỉ tiếp tục nếu bạn là phụ huynh hoặc người giám hộ.\n"
              "OGK sẽ tự chạy, hiển thị biểu tượng, đồng bộ hoạt động,\n"
              "áp dụng giới hạn thời gian và ứng dụng trên máy này.").pack(pady=12)
    entry = ttk.Entry(panel, font=("Consolas", 18), justify="center")
    entry.pack(fill="x")
    entry.focus_set()
    done = False

    def submit():
        nonlocal done
        code = entry.get().strip().upper()
        if not re.fullmatch("[A-Z0-9]{8}", code):
            messagebox.showwarning("Kiểm tra mã", "Nhập đủ 8 chữ cái hoặc chữ số.")
            return
        button.configure(state="disabled", text="Đang kết nối…")
        root.update_idletasks()
        try:
            pair(folder, code)
        except SyncAuthError:
            messagebox.showerror("Mã không hợp lệ", "Hãy tạo mã mới trên máy phụ huynh.")
        except Exception as exc:
            messagebox.showerror("Không ghép đôi được", "Kiểm tra mạng, tường lửa và mở OGK trên "
                                 "máy phụ huynh. Nếu mã đã dùng, hãy tạo mã mới.\n" + str(exc))
        else:
            done = True
            root.destroy()
            return
        button.configure(state="normal", text="Ghép đôi và cài đặt")

    button = ttk.Button(panel, text="Ghép đôi và cài đặt", command=submit, padding=8)
    button.pack(fill="x", pady=(12, 0))
    root.mainloop()
    return 0 if done else 2


def main():
    for name in list(os.environ):
        if name.startswith("OGK_"):
            del os.environ[name]
    os.environ["OGK_DEV_MODE"] = "0"
    folder = AgentConfig.from_env().data_dir
    if sys.argv[1:] == ["--restore-dns"]:
        from agent.os_tray.family_dns import restore_dns
        restore_dns()
        return 0
    if sys.argv[1:] == ["--pair"]:
        return wizard(folder)
    if sys.argv[1:] == ["--tray"]:
        import win32api
        import win32con
        import win32security
        handle = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            groups = win32security.GetTokenInformation(handle, win32security.TokenGroups)
            if any(win32security.ConvertSidToStringSid(sid) == "S-1-5-32-544" for sid, _ in groups):
                return 0
        finally:
            handle.Close()
        from agent.os_tray.tray_app import main as tray
        from tkinter import messagebox
        for _ in range(90):
            try:
                (folder / "ipc.token").read_bytes()
                break
            except OSError:
                time.sleep(1)
        else:
            messagebox.showerror("OGK", "Không kết nối được dịch vụ. Hãy báo cho phụ huynh.")
            return 1
        sys.argv[1:] = ["--show"]
        tray()
        return 0
    if sys.argv[1:] == ["--service"]:
        import servicemanager
        from agent.os_tray.win_service import OgkWindowsService
        OgkWindowsService.family_install = True
        servicemanager.Initialize()
        servicemanager.PrepareToHostSingle(OgkWindowsService)
        servicemanager.StartServiceCtrlDispatcher()
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
