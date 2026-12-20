"""Điểm khởi tạo ứng dụng FastAPI và máy chủ HTTPS cho OGK-Server."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
import ssl
import threading

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import uvicorn

from server.config import ServerSettings, load_settings
from server.database import create_db_engine, create_session_factory, init_db
from server.routers import (
    auth_router,
    children_router,
    commands_router,
    dashboard_router,
    enroll_router,
    events_router,
    policy_router,
    reports_router,
)
from server.security import (
    AesGcmFieldCipher,
    IpRateLimiter,
    PasswordHasherService,
    utc_now_iso,
)
from server.security_and_schemas import LoginAttemptTracker
from server.services.policy_service import load_catalog_metadata
from server.tasks import MaintenanceScheduler
from server.tls_cert import generate_server_tls_cert
from server.ws_hub import DeviceConnectionManager

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
_DASHBOARD_TEMPLATES_DIR = _PROJECT_ROOT / "dashboard" / "templates"
_DASHBOARD_STATIC_DIR = _PROJECT_ROOT / "dashboard" / "static"


def create_app(settings: ServerSettings | None = None) -> FastAPI:
    """Khởi tạo thực thể FastAPI hoàn chỉnh kèm DB, tác vụ nền, WS hub và 7 API router."""
    cfg = settings if settings is not None else load_settings()
    engine = create_db_engine(cfg.db_url)
    session_factory = create_session_factory(engine)
    scheduler = MaintenanceScheduler(
        session_factory,
        retention_days=cfg.retention_days,
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        init_db(engine)
        await scheduler.start()
        try:
            yield
        finally:
            await scheduler.stop()
            engine.dispose()

    app = FastAPI(
        title="OGK-Server API",
        version="1.0.0",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.password_hasher = PasswordHasherService()
    app.state.field_cipher = AesGcmFieldCipher(cfg.aes_gcm_key)
    app.state.rate_limiter = IpRateLimiter()
    app.state.login_tracker = LoginAttemptTracker()
    app.state.ws_hub = DeviceConnectionManager()
    app.state.scheduler = scheduler
    app.state.catalog_metadata = load_catalog_metadata(cfg.catalog_json_path)
    app.state.pending_view_codes_lock = threading.Lock()
    app.state.pending_view_codes = {}
    app.state.templates = (
        Jinja2Templates(directory=str(_DASHBOARD_TEMPLATES_DIR))
        if _DASHBOARD_TEMPLATES_DIR.is_dir()
        else None
    )

    if _DASHBOARD_STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(_DASHBOARD_STATIC_DIR)), name="static")

    @app.middleware("http")
    async def security_headers_middleware(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        if request.url.scheme == "https":
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        return response

    app.include_router(auth_router.router)
    app.include_router(children_router.router)
    app.include_router(enroll_router.router)
    app.include_router(policy_router.router)
    app.include_router(events_router.router)
    app.include_router(commands_router.router)
    app.include_router(reports_router.router)
    app.include_router(dashboard_router.router)

    @app.get("/health", tags=["system"])
    def health_check() -> dict[str, str]:
        """Kiểm tra nhanh tình trạng sẵn sàng của OGK-Server."""
        return {
            "status": "ok",
            "service": "ogk-server",
            "utc_now": utc_now_iso(),
        }

    return app


def run_server() -> None:
    """Nạp cấu hình, tự sinh chứng chỉ TLS dev nếu thiếu và chạy uvicorn HTTPS."""
    cfg = load_settings()
    if cfg.tls_cert_path is not None and cfg.tls_key_path is not None:
        cert_path = cfg.tls_cert_path
        key_path = cfg.tls_key_path
    else:
        cert_dir = _PROJECT_ROOT / "server" / ".certs"
        cert_path = cert_dir / "server.crt"
        key_path = cert_dir / "server.key"
        if not cert_path.is_file() or not key_path.is_file():
            info = generate_server_tls_cert(cert_dir)
            print(f"Đã sinh chứng chỉ TLS dev. SHA-256 DER Pin: {info.sha256_der_hex}")

    uvicorn.run(
        "server.app:create_app",
        factory=True,
        host=cfg.host,
        port=cfg.port,
        ssl_certfile=str(cert_path),
        ssl_keyfile=str(key_path),
        ssl_version=ssl.PROTOCOL_TLS_SERVER,
    )


if __name__ == "__main__":
    run_server()
