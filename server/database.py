"""Cấu hình SQLAlchemy 2.0 và SQLite WAL cho OGK-Server."""

from __future__ import annotations

from collections.abc import Generator
from typing import Any

from fastapi import Request
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    """Lớp cơ sở cho toàn bộ ORM model của OGK-Server."""


def create_db_engine(db_url: str) -> Engine:
    """Tạo SQLAlchemy Engine; bật PRAGMA an toàn và WAL cho SQLite."""
    is_sqlite = db_url.startswith("sqlite")
    is_memory = ":memory:" in db_url

    if not is_sqlite:
        return create_engine(db_url)

    engine_kwargs: dict[str, Any] = {
        "connect_args": {"check_same_thread": False, "timeout": 5.0},
    }
    if is_memory:
        engine_kwargs["poolclass"] = StaticPool

    engine = create_engine(db_url, **engine_kwargs)

    @event.listens_for(engine, "connect")
    def _configure_sqlite_pragmas(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA secure_delete=ON")
            if not is_memory:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Tạo factory sinh phiên làm việc SQLAlchemy chuẩn cho ứng dụng."""
    return sessionmaker(
        bind=engine,
        class_=Session,
        autocommit=False,
        autoflush=False,
        expire_on_commit=False,
    )


def get_db(request: Request) -> Generator[Session, None, None]:
    """Dependency FastAPI cấp phát một DB session cho mỗi request."""
    session_factory: sessionmaker[Session] = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db(engine: Engine) -> None:
    """Đăng ký metadata từ `server.models` và tạo toàn bộ bảng còn thiếu."""
    import server.models  # noqa: F401

    Base.metadata.create_all(bind=engine)
