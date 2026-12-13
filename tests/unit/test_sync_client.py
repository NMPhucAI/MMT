from __future__ import annotations

import ssl
import tempfile
import unittest
from pathlib import Path
import httpx

from agent.net_sync.mock_server_stub import (
    MockSyncServer,
    build_signed_mock_policy,
    generate_self_signed_cert,
)


class TestSyncClient(unittest.TestCase):
    def test_01_generate_cert_and_mock_server_https_lifecycle(self) -> None:
        signed = build_signed_mock_policy("unit-secret")
        self.assertIn("payload", signed)
        self.assertEqual(len(signed["hmac_sha256"]), 64)

        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            self.assertTrue(cert.cert_path.exists())
            self.assertTrue(cert.key_path.exists())
            self.assertEqual(len(cert.sha256_hex), 64)

            with MockSyncServer(hmac_secret="unit-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-01", code="AB12CD34", ttl_sec=600)
                ctx = ssl.create_default_context(cafile=str(server.cert_path))
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                with httpx.Client(verify=ctx, trust_env=False) as client:
                    ok_resp = client.post(
                        f"{server.base_url}/enroll",
                        json={
                            "enroll_code": code,
                            "device_fingerprint": "a" * 64,
                            "hostname": "PC-KIDS-01",
                        },
                    )
                    self.assertEqual(ok_resp.status_code, 200)
                    body = ok_resp.json()
                    self.assertEqual(body["child_id"], "child-01")
                    self.assertTrue(body["device_id"])
                    self.assertTrue(body["access_token"])
                    self.assertTrue(body["refresh_token"])

                    reuse_resp = client.post(
                        f"{server.base_url}/enroll",
                        json={
                            "enroll_code": code,
                            "device_fingerprint": "a" * 64,
                            "hostname": "PC-KIDS-01",
                        },
                    )
                    self.assertEqual(reuse_resp.status_code, 400)

                    expired = server.issue_enroll_code(child_id="child-01", code="EX99EX99", ttl_sec=-1)
                    exp_resp = client.post(
                        f"{server.base_url}/enroll",
                        json={
                            "enroll_code": expired,
                            "device_fingerprint": "a" * 64,
                            "hostname": "PC-KIDS-01",
                        },
                    )
                    self.assertEqual(exp_resp.status_code, 410)
