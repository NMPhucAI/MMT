"""Quản lý kết nối WebSocket thời gian thực từ OGK-Agent."""

from __future__ import annotations

import asyncio
import json

from fastapi import WebSocket

from server.models import DeviceCommand
from server.security import utc_now_iso


class DeviceConnectionManager:
    """Lưu trữ kết nối WebSocket đang hoạt động và đẩy lệnh khẩn theo `device_id`."""

    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}
        self._lock = asyncio.Lock()

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        """Chấp nhận kết nối mới và đăng ký vào bảng ánh xạ thiết bị."""
        await websocket.accept()
        previous: WebSocket | None = None
        async with self._lock:
            previous = self._connections.get(device_id)
            self._connections[device_id] = websocket
        if previous is not None and previous is not websocket:
            try:
                await previous.close(code=4000, reason="Replaced by new connection")
            except Exception:
                pass

    async def disconnect(self, device_id: str, websocket: WebSocket) -> None:
        """Xóa kết nối khỏi bảng nếu đúng thực thể WebSocket đang đăng ký."""
        async with self._lock:
            if self._connections.get(device_id) is websocket:
                self._connections.pop(device_id, None)

    def is_online(self, device_id: str) -> bool:
        """Kiểm tra nhanh thiết bị hiện có kết nối WebSocket hay không."""
        return device_id in self._connections

    async def close_device(
        self,
        device_id: str,
        *,
        code: int = 4401,
        reason: str = "Device revoked",
    ) -> None:
        """Đóng cưỡng bức kết nối WebSocket của thiết bị khi thu hồi hoặc xóa hồ sơ."""
        async with self._lock:
            websocket = self._connections.pop(device_id, None)
        if websocket is not None:
            try:
                await websocket.close(code=code, reason=reason)
            except Exception:
                pass

    async def send_command_realtime(self, device_id: str, command: DeviceCommand) -> bool:
        """Gửi một lệnh khẩn qua WebSocket; trả `False` nếu thiết bị offline hoặc lỗi gửi."""
        async with self._lock:
            websocket = self._connections.get(device_id)
        if websocket is None:
            return False

        params = json.loads(command.params_json) if command.params_json else {}
        message = {
            "type": "command",
            "cmd_id": command.cmd_id,
            "cmd_type": command.cmd_type,
            "params": params,
            "issued_by": command.issued_by,
            "issued_at_iso": command.created_at,
        }
        try:
            await websocket.send_json(message)
            return True
        except Exception:
            await self.disconnect(device_id, websocket)
            return False

    async def send_pong(self, websocket: WebSocket) -> None:
        """Trả lời khung `ping` từ Agent kèm thời gian UTC hiện tại của Server."""
        await websocket.send_json({"type": "pong", "server_utc_iso": utc_now_iso()})
