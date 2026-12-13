"""
Server giả lập tối giản (Mock Server) dành riêng cho Thành viên 1 (TV1).
Chạy độc lập để TV1 tự test:
1. Ghép đôi mã 8 ký tự (/enroll)
2. Nhịp tim 60s (/heartbeat) & tải chính sách có chữ ký HMAC (/policy)
3. Đồng bộ lô sự kiện offline có kiểm tra idempotency_key (/events)
mà KHÔNG cần đợi Thành viên 3 làm xong OGK-Server thật.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope


def build_signed_mock_policy(secret: str = "dev-hmac-secret") -> dict[str, Any]:
    """Tạo gói chính sách mẫu đã ký HMAC-SHA256 từ tệp `mock_policy.json`.

    Args:
        secret: Khóa bí mật dùng để ký HMAC-SHA256 (mặc định: `"dev-hmac-secret"`).

    Returns:
        Từ điển gồm hai khóa `payload` (dữ liệu chính sách) và `hmac_sha256` (chữ ký hex).

    Raises:
        OSError: Nếu không đọc được tệp `agent/shared/mock_policy.json`.
        json.JSONDecodeError: Nếu nội dung tệp mẫu không phải JSON hợp lệ.
        KeyError: Nếu tệp mẫu thiếu khóa `payload`.
    """
    mock_path = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    payload = PolicyPayload(**raw["payload"])
    envelope = SignedPolicyEnvelope.sign(payload, secret)
    return {
        "payload": raw["payload"],
        "hmac_sha256": envelope.hmac_sha256,
    }
