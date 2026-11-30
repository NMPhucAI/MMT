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
from agent.shared.contracts import PolicyPayload, SignedPolicyEnvelope


def build_signed_mock_policy(secret: str = "dev-hmac-secret") -> dict:
    mock_path = Path(__file__).resolve().parents[1] / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    payload = PolicyPayload(**raw["payload"])
    envelope = SignedPolicyEnvelope.sign(payload, secret)
    return {
        "payload": raw["payload"],
        "hmac_sha256": envelope.hmac_sha256,
    }
