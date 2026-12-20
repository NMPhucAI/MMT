"""Tác vụ nền định kỳ dọn dẹp dữ liệu hết hạn cho OGK-Server."""

from __future__ import annotations

import asyncio
from datetime import timedelta
import logging

from sqlalchemy import delete
from sqlalchemy.orm import Session, sessionmaker

from server.models import AuditLog, ChildFeedback, EnrollCode, UserSession
from server.security import utc_now
from server.services.event_service import purge_expired_events

logger = logging.getLogger(__name__)


class MaintenanceScheduler:
    """Bộ lập lịch nền xóa sự kiện quá hạn retention, session cũ và mã ghép đôi hết hạn."""

    def __init__(
        self,
        session_factory: sessionmaker[Session],
        *,
        retention_days: int = 90,
        interval_seconds: float = 3600.0,
    ) -> None:
        self._session_factory = session_factory
        self._retention_days = retention_days
        self._interval_seconds = interval_seconds
        self._stop_event: asyncio.Event | None = None
        self._task: asyncio.Task[None] | None = None

    def run_once(self) -> dict[str, int]:
        """Thực thi một lượt dọn dữ liệu quá hạn đồng bộ trong phiên DB ngắn."""
        now = utc_now()
        retention_cutoff = (
            (now - timedelta(days=self._retention_days))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        session_cutoff = (
            (now - timedelta(days=7))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        enroll_cutoff = (
            (now - timedelta(hours=24))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )

        with self._session_factory() as db:
            events_purged = purge_expired_events(
                db,
                retention_days=self._retention_days,
                now=now,
            )
            fb_result = db.execute(
                delete(ChildFeedback).where(ChildFeedback.created_at < retention_cutoff)
            )
            audit_result = db.execute(
                delete(AuditLog).where(AuditLog.ts < retention_cutoff)
            )
            ses_result = db.execute(
                delete(UserSession).where(UserSession.expires_at < session_cutoff)
            )
            enroll_result = db.execute(
                delete(EnrollCode).where(
                    EnrollCode.used_at.is_(None),
                    EnrollCode.expires_at < enroll_cutoff,
                )
            )
            db.commit()
            return {
                "events_purged": events_purged,
                "feedbacks_purged": int(fb_result.rowcount or 0),
                "audit_logs_purged": int(audit_result.rowcount or 0),
                "sessions_purged": int(ses_result.rowcount or 0),
                "enroll_codes_purged": int(enroll_result.rowcount or 0),
            }

    async def start(self) -> None:
        """Khởi động vòng lặp dọn dẹp chạy nền."""
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop(), name="ogk-maintenance-scheduler")

    async def stop(self) -> None:
        """Dừng gọn vòng lặp dọn dẹp chạy nền."""
        if self._stop_event is not None:
            self._stop_event.set()
        if self._task is not None:
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            finally:
                self._task = None
                self._stop_event = None

    async def _loop(self) -> None:
        assert self._stop_event is not None
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(
                    self._stop_event.wait(),
                    timeout=self._interval_seconds,
                )
                break
            except TimeoutError:
                pass
            try:
                await asyncio.to_thread(self.run_once)
            except Exception:
                logger.exception("Lỗi khi chạy lượt dọn dẹp định kỳ.")
