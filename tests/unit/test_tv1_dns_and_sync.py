"""
Bộ Unit Test của Thành viên 1 (TV1): DNS Proxy, Miễn chặn NT6, SafeSearch, DoH & Chữ ký HMAC Policy.
Chạy bằng `pytest` hoặc `python -m unittest discover -s tests/unit`.
"""

from __future__ import annotations

import json
from pathlib import Path
import unittest

from agent.net_sync.dns_engine import (
    DEFAULT_CATALOG_PATH,
    DEFAULT_TEST_DOMAINS_PATH,
    DnsPolicyEvaluator,
    load_catalog,
    load_catalog_data,
    load_default_policy_6_11,
)
from agent.shared.contracts import ContentCategory, EventRecord, EventType, PolicyPayload, SignedPolicyEnvelope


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

    def test_07_catalog_200_structure_safety_and_default_policy(self) -> None:
        raw = load_catalog_data(DEFAULT_CATALOG_PATH)
        entries = raw["entries"]
        catalog = load_catalog(DEFAULT_CATALOG_PATH)

        self.assertGreaterEqual(len(entries), 200)
        self.assertEqual(len(entries), len(catalog))

        expected_categories = {item.value for item in ContentCategory}
        self.assertEqual({item["id"] for item in raw["categories"]}, expected_categories)
        self.assertEqual(set(catalog.values()), expected_categories)

        for cat in expected_categories:
            self.assertGreater(sum(1 for v in catalog.values() if v == cat), 0)

        inappropriate_domains = [d for d, cat in catalog.items() if cat == ContentCategory.INAPPROPRIATE.value]
        self.assertTrue(inappropriate_domains)
        self.assertTrue(all(d.endswith(".example") for d in inappropriate_domains))

        default_policy = load_default_policy_6_11()
        self.assertEqual(default_policy.weekday_quota_min, 90)
        self.assertEqual(default_policy.weekend_quota_min, 120)
        self.assertEqual(default_policy.category_budgets_min.get("gaming"), 45)
        self.assertTrue(default_policy.enforce_safesearch)
        self.assertTrue(default_policy.block_doh_endpoints)
        self.assertEqual(
            set(default_policy.blocked_categories),
            {ContentCategory.INAPPROPRIATE.value, ContentCategory.SOCIAL.value},
        )

    def test_08_test_domains_60_appendix_counts_and_safety(self) -> None:
        raw = json.loads(DEFAULT_TEST_DOMAINS_PATH.read_text(encoding="utf-8"))
        items = raw["domains"]
        catalog = load_catalog(DEFAULT_CATALOG_PATH)

        self.assertEqual(len(items), 60)
        self.assertEqual(len({item["domain"] for item in items}), 60)

        counts: dict[str, int] = {}
        for item in items:
            counts[item["group"]] = counts.get(item["group"], 0) + 1
        self.assertEqual(
            counts,
            {
                "education": 20,
                "entertainment": 10,
                "social": 8,
                "gaming": 7,
                "doh": 5,
                "inappropriate_simulated": 10,
            },
        )

        sim_domains = [item["domain"] for item in items if item["group"] == "inappropriate_simulated"]
        self.assertTrue(all(d.endswith(".example") for d in sim_domains))

        for item in items:
            if item["group"] != "doh":
                self.assertEqual(catalog.get(item["domain"]), item["category"])

    def test_09_evaluate_60_domains_meets_f2_metrics(self) -> None:
        raw = json.loads(DEFAULT_TEST_DOMAINS_PATH.read_text(encoding="utf-8"))
        items = raw["domains"]
        default_policy = load_default_policy_6_11()
        evaluator = DnsPolicyEvaluator(default_policy)

        for item in items:
            decision = evaluator.evaluate(item["domain"])
            self.assertEqual(decision.action, item["expected_action_6_11"], msg=item["domain"])

        block_targets = [item["domain"] for item in items if item["expected_action_6_11"] == "BLOCK"]
        self.assertEqual(len(block_targets), 23)
        root_blocked = sum(1 for d in block_targets if evaluator.evaluate(d).action == "BLOCK")
        sub_blocked = sum(1 for d in block_targets if evaluator.evaluate(f"sub.{d}").action == "BLOCK")
        self.assertGreaterEqual(root_blocked / len(block_targets), 0.95)
        self.assertGreaterEqual(sub_blocked / len(block_targets), 0.95)

        edu_domains = [item["domain"] for item in items if item["group"] == "education"]
        self.assertEqual(len(edu_domains), 20)
        edu_fp_root = sum(1 for d in edu_domains if evaluator.evaluate(d).action != "ALLOW")
        edu_fp_sub = sum(1 for d in edu_domains if evaluator.evaluate(f"www.{d}").action != "ALLOW")
        self.assertEqual(edu_fp_root, 0)
        self.assertEqual(edu_fp_sub, 0)

        gaming_domains = [item["domain"] for item in items if item["group"] == "gaming"]
        strict_policy = load_default_policy_6_11()
        strict_policy.blocked_categories.append(ContentCategory.GAMING.value)
        strict_eval = DnsPolicyEvaluator(strict_policy)
        self.assertTrue(all(strict_eval.evaluate(d).action == "BLOCK" for d in gaming_domains))

        no_catalog_eval = DnsPolicyEvaluator(default_policy, catalog={})
        self.assertEqual(no_catalog_eval.evaluate("facebook.com").action, "ALLOW")
        self.assertEqual(no_catalog_eval.evaluate("blocked-sim-01.example").action, "ALLOW")


if __name__ == "__main__":
    unittest.main()
