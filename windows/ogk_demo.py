"""Windows demo launcher. Keep both simulations isolated from real OGK data."""
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import webbrowser
from contextlib import contextmanager
from pathlib import Path
from tkinter import messagebox, ttk

EMAIL = "phuhuynh.demo@ogk.local"
PASSWORD = "DongHanhCungCon#2026"


@contextmanager
def dashboard():
    import uvicorn
    from server.app import create_app
    from server.config import ServerSettings
    from server.database import init_db
    from server.seed_demo import seed_database

    with tempfile.TemporaryDirectory() as folder, socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        host, port = sock.getsockname()
        settings = ServerSettings(
            dev_mode=True, host=host, port=port, cookie_secure=False,
            db_url=f"sqlite:///{Path(folder).as_posix()}/demo.db",
            policy_hmac_secret=secrets.token_hex(32), aes_gcm_key=secrets.token_bytes(32),
        )
        app = create_app(settings)
        server = uvicorn.Server(uvicorn.Config(
            app, host=host, port=port, log_config=None, access_log=False,
            loop="asyncio", http="h11", ws="none", timeout_graceful_shutdown=2,
        ))
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]})
        try:
            init_db(app.state.engine)
            with app.state.session_factory() as db:
                seed_database(db, hmac_secret=settings.policy_hmac_secret,
                              password_hasher=app.state.password_hasher)
            worker.start()
            deadline = time.monotonic() + 20
            while not server.started:
                if not worker.is_alive() or time.monotonic() > deadline:
                    raise RuntimeError("Không mở được bảng phụ huynh. Hãy thử mở lại OGK.")
                time.sleep(0.05)
            yield f"http://{host}:{port}/login"
        finally:
            server.should_exit = True
            if worker.is_alive():
                worker.join()
            app.state.engine.dispose()


def launcher(url):
    root = tk.Tk()
    root.title("OGK | Dùng thử")
    root.resizable(False, False)
    panel = ttk.Frame(root, padding=24)
    panel.pack()

    def label(text, size=10, weight="normal"):
        ttk.Label(panel, text=text, font=("Segoe UI", size, weight),
                  foreground="#173451").pack(anchor="w", pady=4)

    def open_parent():
        if not webbrowser.open(url):
            messagebox.showinfo("Mở trình duyệt", f"Truy cập {url}")

    def open_child():
        cmd = [sys.executable]
        if not getattr(sys, "frozen", False):
            cmd.extend(["-m", "windows.ogk_demo"])
        try:
            child = subprocess.Popen([*cmd, "--child"])
        except OSError as error:
            messagebox.showerror("Không mở được giao diện trẻ em", str(error))
            return
        button.configure(state="disabled")

        def check():
            if child.poll() is None:
                root.after(500, check)
            else:
                button.configure(state="normal")
        check()

    label("Dùng thử OGK", 18, "bold")
    label("Hai giao diện dùng dữ liệu mẫu riêng và không đồng bộ.")
    ttk.Button(panel, text="Mở bảng phụ huynh trong trình duyệt",
               command=open_parent, padding=9).pack(fill="x", pady=(16, 6))
    for title, value in [("Email", EMAIL), ("Mật khẩu", PASSWORD)]:
        row = ttk.Frame(panel)
        row.pack(fill="x", pady=3)
        ttk.Label(row, text=title, width=11).pack(side="left")
        ttk.Label(row, text=value).pack(side="left")

        def copy(text=value):
            root.clipboard_clear()
            root.clipboard_append(text)
        ttk.Button(row, text="Sao chép", command=copy).pack(side="right")
    label("Cần Internet để tải giao diện web và biểu đồ.", 9)
    ttk.Separator(panel).pack(fill="x", pady=14)
    button = ttk.Button(panel, text="Mở giao diện trẻ em", command=open_child, padding=9)
    button.pack(fill="x")
    label("Đóng cửa sổ này sẽ dừng bảng phụ huynh và xóa dữ liệu mẫu.\n"
          "Đóng cửa sổ trẻ em riêng để thoát phần đó.", 9)
    root.mainloop()


def main():
    if "--child" in sys.argv:
        with tempfile.TemporaryDirectory() as folder:
            os.environ.update(OGK_DEV_MODE="1", OGK_DATA_DIR=folder)
            from agent.os_tray.tray_app import run_demo_mode
            run_demo_mode()
    else:
        with dashboard() as url:
            launcher(url)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        messagebox.showerror("OGK | Không thể chạy bản thử", str(exc))
        raise SystemExit(1)
