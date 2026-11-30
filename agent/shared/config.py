"""Cấu hình chạy chung cho OGK-Agent (hỗ trợ OGK_DEV_MODE an toàn trên laptop cá nhân)."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path


@dataclass(frozen=True)
class AgentConfig:
    dev_mode: bool
    dns_bind_host: str
    dns_bind_port: int
    upstream_dns: str
    ipc_host: str
    ipc_port: int
    data_dir: Path
    server_base_url: str
    offline_expiry_days: int

    @classmethod
    def from_env(cls) -> "AgentConfig":
        dev_mode = os.getenv("OGK_DEV_MODE", "1") == "1"
        if dev_mode:
            # Chế độ DEV trên máy thật: KHÔNG chiếm cổng 53 thật, lưu vào local_runtime/
            dns_port = int(os.getenv("OGK_DNS_PORT", "5353"))
            data_dir = Path(os.getenv("OGK_DATA_DIR", "./local_runtime/agent_data")).resolve()
        else:
            # Chế độ PROD trên Máy ảo Windows sạch: cổng 53 chuẩn + ProgramData có ACL
            dns_port = 53
            program_data = os.getenv("PROGRAMDATA", r"C:\ProgramData")
            data_dir = Path(program_data) / "OGK"

        return cls(
            dev_mode=dev_mode,
            dns_bind_host="127.0.0.1",
            dns_bind_port=dns_port,
            upstream_dns=os.getenv("OGK_UPSTREAM_DNS", "1.1.1.1"),
            ipc_host="127.0.0.1",
            ipc_port=int(os.getenv("OGK_IPC_PORT", "17890")),
            data_dir=data_dir,
            server_base_url=os.getenv("OGK_SERVER_BASE_URL", "https://127.0.0.1:8443"),
            offline_expiry_days=int(os.getenv("OGK_OFFLINE_EXPIRY_DAYS", "7")),
        )
