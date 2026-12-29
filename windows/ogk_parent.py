"""Run a private family dashboard and a separate TLS listener for paired PCs."""
import asyncio
import ipaddress
import os
from pathlib import Path
import secrets
import socket
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
import webbrowser
import zipfile

import psutil
import uvicorn
from agent.shared.family_network import TAILSCALE, family_address
from fastapi import Depends
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import FileResponse, Response

from server.app import create_app
from server.config import ServerSettings
from server.security import require_parent
from server.tls_cert import generate_server_tls_cert


DEVICE_PATHS = {
    "/enroll", "/auth/refresh", "/policy", "/events/batch", "/commands/heartbeat",
    "/feedback", "/feedback/status", "/devices/verify-uninstall", "/health",
}


def devices_only(app):
    async def endpoint(scope, receive, send):
        path = scope["path"]
        if scope["type"] == "websocket":
            if not path.startswith("/ws/devices/"):
                return await send({"type": "websocket.close"})
        elif path not in DEVICE_PATHS:
            return await Response(status_code=404)(scope, receive, send)
        await app(scope, receive, send)
    return endpoint


def network_choices():
    choices = {}
    for name, records in psutil.net_if_addrs().items():
        for record in records:
            if record.family != socket.AF_INET:
                continue
            ip = ipaddress.ip_address(record.address)
            if ip.is_loopback or ip.is_link_local or ip.is_unspecified or not family_address(ip):
                continue
            if ip in TAILSCALE and "tailscale" not in name.lower():
                continue
            choices[f"{name} - {ip}"] = str(ip)
    return choices


def prepare(folder, address, port, installer):
    folder.mkdir(parents=True, exist_ok=True)
    ip = ipaddress.ip_address(address)
    if not family_address(ip):
        raise ValueError("Chỉ hỗ trợ mạng riêng hoặc Tailscale.")
    tls_dir = folder / "tailscale" / str(ip) if ip in TAILSCALE else folder
    tls_dir.mkdir(parents=True, exist_ok=True)
    cert = tls_dir / "server.crt"
    key = tls_dir / "server.key"
    secret = folder / "keys.bin"
    db = folder / "family.db"
    if not secret.exists() and not db.exists():
        with secret.open("xb") as f:
            f.write(secrets.token_bytes(64))
    keys = secret.read_bytes()
    if len(keys) != 64:
        raise ValueError("Tệp khóa gia đình bị lỗi. Hãy khôi phục bản sao lưu.")
    if not cert.exists() and not key.exists():
        generate_server_tls_cert(tls_dir, san_ips=(address,), valid_days=1825)
    from cryptography import x509
    names = x509.load_pem_x509_certificate(cert.read_bytes()).extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value
    if ipaddress.ip_address(address) not in names.get_values_for_type(x509.IPAddress):
        raise ValueError("Địa chỉ mạng đã thay đổi. Hãy dùng lại IP đã đăng ký: " +
                         str(names.get_values_for_type(x509.IPAddress)[0]))
    settings = ServerSettings(
        dev_mode=False, host=address, port=port, db_url=f"sqlite:///{db.as_posix()}",
        policy_hmac_secret=keys[:32].hex(), aes_gcm_key=keys[32:],
        tls_cert_path=cert, tls_key_path=key, cookie_secure=False,
    )
    app = create_app(settings)
    app.state.templates.env.globals["family_assets"] = (
        Path(__file__).parent / "dashboard/static/vendor/style.css"
    ).is_file()
    if installer.is_file():
        package = folder / "OGK-Con.zip"
        with zipfile.ZipFile(package, "w") as archive:
            archive.write(installer, "OGK-Setup.exe")
            archive.write(cert, "OGK.crt")
        app.state.templates.env.globals["family_package"] = True

        @app.get("/family/package", dependencies=[Depends(require_parent)])
        def download():
            return FileResponse(package, filename=package.name, headers={"Cache-Control": "no-store"})
    return app


class FamilyServer:
    def __init__(self, app, web, lan):
        cfg = app.state.settings
        options = dict(log_config=None, access_log=False, proxy_headers=False,
                       http="h11", loop="asyncio", timeout_graceful_shutdown=3)
        local = TrustedHostMiddleware(app, allowed_hosts=["127.0.0.1"])
        self.web = uvicorn.Server(uvicorn.Config(local, ws="none", **options))
        self.lan = uvicorn.Server(uvicorn.Config(
            devices_only(app), lifespan="off", ws="websockets-sansio",
            ssl_certfile=str(cfg.tls_cert_path), ssl_keyfile=str(cfg.tls_key_path), **options,
        ))
        self.url = f"http://127.0.0.1:{web.getsockname()[1]}"
        self.error = None
        self.thread = threading.Thread(target=self.run, args=(web, lan))

    def run(self, web, lan):
        async def serve():
            async with asyncio.TaskGroup() as group:
                group.create_task(self.web.serve(sockets=[web]))
                group.create_task(self.lan.serve(sockets=[lan]))
        try:
            asyncio.run(serve())
        except BaseException as exc:
            self.error = exc

    def __enter__(self):
        self.thread.start()
        deadline = time.monotonic() + 25
        while not (self.web.started and self.lan.started):
            if not self.thread.is_alive() or time.monotonic() > deadline:
                self.stop()
                raise RuntimeError(f"Không thể mở máy chủ OGK. {self.error or ''}")
            time.sleep(.05)
        return self

    def stop(self):
        self.web.should_exit = self.lan.should_exit = True
        self.thread.join()

    def __exit__(self, *_):
        self.stop()


def main():
    root = tk.Tk()
    root.title("OGK | Máy phụ huynh")
    root.resizable(False, False)
    frame = ttk.Frame(root, padding=24)
    frame.pack()
    ttk.Label(frame, text="Kết nối gia đình", font=("Segoe UI", 17, "bold")).pack(anchor="w")
    ttk.Label(frame, text="Máy con trên Azure? Chọn Tailscale trên máy này.").pack(pady=10)
    ips = network_choices()
    if not ips:
        raise RuntimeError("Hãy kết nối Wi-Fi hoặc Tailscale rồi mở lại OGK.")
    network = ttk.Combobox(frame, values=list(ips), width=42, state="readonly")
    network.current(0)
    network.pack(fill="x")
    folder = Path(os.environ["LOCALAPPDATA"]) / "OGK-Parent"
    installer = Path(__file__).with_name("OGK-Setup.exe")
    if not getattr(sys, "frozen", False):
        installer = Path(__file__).resolve().parents[1] / "dist/OGK-Setup.exe"
    status = tk.StringVar(value="Khi Windows hỏi, chỉ cho phép trên mạng riêng.")
    ttk.Label(frame, textvariable=status, wraplength=350).pack(pady=12)
    running = None

    def start():
        nonlocal running
        if running:
            webbrowser.open(running.url)
            return
        address = ips[network.get()]
        try:
            with socket.socket() as web, socket.socket() as lan:
                web.bind(("127.0.0.1", 0))
                lan.bind((address, 8443))
                first = not (folder / "family.db").exists()
                app = prepare(folder, address, 8443, installer)
                with FamilyServer(app, web, lan) as server:
                    running = server
                    network.configure(state="disabled")
                    button.configure(text="Mở lại bảng phụ huynh")
                    status.set("Đang chạy. Giữ cửa sổ này mở để đồng bộ.\n" + server.url +
                               ("" if installer.is_file() else "\nĐặt OGK-Setup.exe cạnh ứng dụng rồi mở lại để tạo gói cho con."))
                    webbrowser.open(server.url + ("/register" if first else "/"))
                    root.wait_window()
        except Exception as exc:
            messagebox.showerror("Không thể mở OGK", str(exc))

    button = ttk.Button(frame, text="Bắt đầu", padding=9, command=start)
    button.pack(fill="x")
    root.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        messagebox.showerror("OGK", str(error))
        sys.exit(1)
