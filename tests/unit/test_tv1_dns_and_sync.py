"""
Bộ Unit Test của Thành viên 1 (TV1): DNS Proxy, Miễn chặn NT6, SafeSearch, DoH & Chữ ký HMAC Policy.
Chạy bằng `pytest` hoặc `python -m unittest discover -s tests/unit`.
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from agent.net_sync.dns_engine import DnsPolicyEvaluator
from agent.shared.contracts import EventRecord, EventType, PolicyPayload, SignedPolicyEnvelope


class TestTv1DnsAndSync(unittest.TestCase):
    def setUp(self) -> None:
        mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
        raw = json.loads(mock_path.read_text(encoding="utf-8"))
        self.policy = PolicyPayload(**raw["payload"])
        self.evaluator = DnsPolicyEvaluator(self.policy)

    def test_01_block_exact_and_subdomain(self) -> None:
        res_exact = self.evaluator.evaluate("blocked-sim-01.example")
        res_sub = self.evaluator.evaluate("deep.sub.blocked-sim-01.example.")
        self.assertEqual(res_exact.action, "BLOCK")
        self.assertEqual(res_sub.action, "BLOCK")
        self.assertIn("6–11 tuổi", res_sub.reason)

    def test_02_zero_false_positive_on_education_and_partial_suffix(self) -> None:
        res_edu = self.evaluator.evaluate("vi.wikipedia.org")
        res_not_matching = self.evaluator.evaluate("notblocked-sim-01.example")
        self.assertEqual(res_edu.action, "ALLOW")
        self.assertEqual(res_not_matching.action, "ALLOW")

    def test_03_nt6_emergency_allowlist_always_wins(self) -> None:
        # Kể cả khi phụ huynh vô tình thêm tongdai111.vn vào danh sách chặn, NT6 vẫn bắt buộc mở!
        tampered = PolicyPayload(
            policy_id="p-nt6",
            policy_version=2,
            child_id="c1",
            child_display_name="Bé An",
            issued_at_iso="2026-11-30T00:00:00Z",
            domain_rules=[{"domain": "tongdai111.vn", "category": "social", "allowed": False, "reason": "Nhầm", "set_by": "P"}],
        )
        ev = DnsPolicyEvaluator(tampered)
        self.assertEqual(ev.evaluate("tongdai111.vn").action, "ALLOW")
        self.assertEqual(ev.evaluate("sub.moet.gov.vn").action, "ALLOW")

    def test_04_safesearch_redirect_and_doh_canary_nxdomain(self) -> None:
        res_google = self.evaluator.evaluate("www.google.com")
        res_canary = self.evaluator.evaluate("use-application-dns.net")
        res_doh = self.evaluator.evaluate("dns.google")
        self.assertEqual(res_google.action, "SAFESEARCH_REDIRECT")
        self.assertEqual(res_google.redirect_target, "forcesafesearch.google.com")
        self.assertEqual(res_canary.action, "NXDOMAIN_CANARY")
        self.assertEqual(res_doh.action, "BLOCK")

    def test_05_policy_hmac_integrity_verification(self) -> None:
        secret = "super-secret-lab-hmac-key"
        signed = SignedPolicyEnvelope.sign(self.policy, secret)
        self.assertTrue(signed.verify(secret))
        signed.payload.weekday_quota_min = 999  # Giả lập kẻ tấn công sửa quota trong cache
        self.assertFalse(signed.verify(secret))

    def test_06_offline_event_idempotency_key_deterministic(self) -> None:
        ev1 = EventRecord("2026-11-30T10:00:00Z", "dev1", "child1", EventType.DOMAIN_QUERY.value, "moet.gov.vn", 0, "p1")
        ev2 = EventRecord("2026-11-30T10:00:00Z", "dev1", "child1", EventType.DOMAIN_QUERY.value, "moet.gov.vn", 0, "p1")
        self.assertEqual(ev1.compute_idempotency_key(), ev2.compute_idempotency_key())


if __name__ == "__main__":
    unittest.main()
