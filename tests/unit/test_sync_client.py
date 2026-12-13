from __future__ import annotations

import os
import ssl
import tempfile
import unittest
from unittest.mock import patch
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

    def test_02_tls_pinning_accepts_valid_and_rotated_pins(self) -> None:
        from agent.net_sync.sync_client import (
            PinnedHTTPTransport,
            normalize_cert_pin,
            parse_cert_pins,
        )

        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            colon_pin = "sha256:" + ":".join(
                cert.sha256_hex[i : i + 2].upper() for i in range(0, 64, 2)
            )
            self.assertEqual(normalize_cert_pin(colon_pin), cert.sha256_hex)
            rotated = parse_cert_pins(f"{'0' * 64}, {colon_pin}")
            self.assertEqual(rotated, ("0" * 64, cert.sha256_hex))

            with MockSyncServer(cert_material=cert) as server:
                code = server.issue_enroll_code(code="PIN12345")
                transport = PinnedHTTPTransport(
                    pinned_cert_sha256=rotated,
                    ca_cert_path=server.cert_path,
                )
                with httpx.Client(transport=transport, trust_env=False) as client:
                    resp = client.post(
                        f"{server.base_url}/enroll",
                        json={
                            "enroll_code": code,
                            "device_fingerprint": "b" * 64,
                            "hostname": "PC-PIN-OK",
                        },
                    )
                    self.assertEqual(resp.status_code, 200)

                pin_only_transport = PinnedHTTPTransport(
                    pinned_cert_sha256=[cert.sha256_hex],
                    ca_cert_path=None,
                    verify_ca=False,
                )
                code2 = server.issue_enroll_code(code="PIN67890")
                with httpx.Client(transport=pin_only_transport, trust_env=False) as client:
                    resp2 = client.post(
                        f"{server.base_url}/enroll",
                        json={
                            "enroll_code": code2,
                            "device_fingerprint": "c" * 64,
                            "hostname": "PC-PIN-ONLY",
                        },
                    )
                    self.assertEqual(resp2.status_code, 200)

    def test_03_tls_pinning_rejects_mitm_before_sending_http_and_rejects_plaintext(self) -> None:
        from agent.net_sync.sync_client import (
            CertificatePinningError,
            PinnedHTTPTransport,
            SyncClientConfig,
        )

        with self.assertRaises(ValueError):
            SyncClientConfig(
                base_url="http://127.0.0.1:8443",
                pinned_cert_sha256=("a" * 64,),
                hmac_secret="secret",
            )
        with self.assertRaises(ValueError):
            PinnedHTTPTransport(pinned_cert_sha256=[])
        with self.assertRaises(ValueError):
            PinnedHTTPTransport(pinned_cert_sha256=["not-a-valid-sha256"])

        with tempfile.TemporaryDirectory() as tmp:
            cert_a = generate_self_signed_cert(Path(tmp) / "a")
            cert_b = generate_self_signed_cert(Path(tmp) / "b")
            with MockSyncServer(cert_material=cert_b) as mitm_server:
                transport = PinnedHTTPTransport(
                    pinned_cert_sha256=[cert_a.sha256_hex],
                    ca_cert_path=mitm_server.cert_path,
                )
                with httpx.Client(transport=transport, trust_env=False) as client:
                    with self.assertRaises(CertificatePinningError):
                        client.post(
                            f"{mitm_server.base_url}/enroll",
                            headers={"Authorization": "Bearer secret-must-not-leak"},
                            json={
                                "enroll_code": "LEAK0001",
                                "device_fingerprint": "d" * 64,
                                "hostname": "PC-MITM",
                            },
                        )
                self.assertEqual(mitm_server.http_request_count, 0)

    def test_03b_config_from_env_and_transport_guards(self) -> None:
        from agent.net_sync.sync_client import (
            CertificatePinningError,
            PinnedHTTPTransport,
            SyncClientConfig,
            normalize_cert_pin,
            parse_cert_pins,
        )

        pin_a = "a" * 64
        pin_b = "b" * 64
        self.assertEqual(normalize_cert_pin(f"SHA256/{pin_a.upper()}"), pin_a)
        self.assertEqual(
            parse_cert_pins(f"{pin_a}; sha256/{pin_a.upper()}; {pin_b}"),
            (pin_a, pin_b),
        )

        with self.assertRaises(ValueError):
            SyncClientConfig(
                base_url="https://sync.example.test",
                pinned_cert_sha256=(pin_a,),
                hmac_secret="   ",
            )
        with self.assertRaises(ValueError):
            SyncClientConfig(
                base_url="https://sync.example.test",
                pinned_cert_sha256=(pin_a,),
                hmac_secret="secret",
                timeout_sec=0,
            )
        with self.assertRaises(ValueError):
            SyncClientConfig(
                base_url="https://sync.example.test",
                pinned_cert_sha256=(pin_a,),
                hmac_secret="secret",
                refresh_endpoint="auth/refresh",
            )

        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                SyncClientConfig.from_env()

        with patch.dict(
            os.environ,
            {"OGK_PINNED_CERT_SHA256": pin_a},
            clear=True,
        ):
            with self.assertRaises(ValueError):
                SyncClientConfig.from_env()

        with patch.dict(
            os.environ,
            {
                "OGK_PINNED_CERT_SHA256": pin_a,
                "OGK_POLICY_HMAC_SECRET": "env-secret",
                "OGK_VERIFY_CA": "invalid-bool",
            },
            clear=True,
        ):
            with self.assertRaises(ValueError):
                SyncClientConfig.from_env()

        with patch.dict(
            os.environ,
            {
                "OGK_SERVER_BASE_URL": "https://sync.local:8443/",
                "OGK_PINNED_CERT_SHA256": f"sha256/{pin_a}; {pin_b}",
                "OGK_POLICY_HMAC_SECRET": "env-secret",
                "OGK_CA_CERT_PATH": "./ca.pem",
                "OGK_VERIFY_CA": "0",
                "OGK_SYNC_TIMEOUT_SEC": "5.5",
                "OGK_HEARTBEAT_INTERVAL_SEC": "30",
            },
            clear=True,
        ):
            cfg = SyncClientConfig.from_env()
            self.assertEqual(cfg.base_url, "https://sync.local:8443")
            self.assertEqual(cfg.pinned_cert_sha256, (pin_a, pin_b))
            self.assertEqual(cfg.hmac_secret, "env-secret")
            self.assertEqual(cfg.ca_cert_path, Path("./ca.pem"))
            self.assertFalse(cfg.verify_ca)
            self.assertEqual(cfg.timeout_sec, 5.5)
            self.assertEqual(cfg.heartbeat_interval_sec, 30.0)

        with patch.dict(
            os.environ,
            {
                "OGK_PINNED_CERT_SHA256": pin_a,
                "OGK_POLICY_HMAC_SECRET": "env-secret",
            },
            clear=True,
        ):
            default_cfg = SyncClientConfig.from_env()
            self.assertTrue(default_cfg.verify_ca)
            self.assertIsNone(default_cfg.ca_cert_path)

        with PinnedHTTPTransport([pin_a], verify_ca=True) as default_ca_transport:
            self.assertEqual(
                default_ca_transport._ssl_context.minimum_version,
                ssl.TLSVersion.TLSv1_2,
            )
            self.assertTrue(default_ca_transport._ssl_context.check_hostname)
            self.assertEqual(
                default_ca_transport._ssl_context.verify_mode,
                ssl.CERT_REQUIRED,
            )

        with PinnedHTTPTransport([pin_a], verify_ca=False) as pin_only_transport:
            self.assertEqual(
                pin_only_transport._ssl_context.minimum_version,
                ssl.TLSVersion.TLSv1_2,
            )
            with httpx.Client(transport=pin_only_transport, trust_env=False) as client:
                with self.assertRaises(ValueError):
                    client.get("http://127.0.0.1:8443/enroll")

        with tempfile.TemporaryDirectory() as tmp:
            cert_a = generate_self_signed_cert(Path(tmp) / "a")
            cert_b = generate_self_signed_cert(Path(tmp) / "b")
            with MockSyncServer(cert_material=cert_b) as server:
                with PinnedHTTPTransport(
                    pinned_cert_sha256=[cert_a.sha256_hex],
                    ca_cert_path=server.cert_path,
                ) as ca_transport:
                    self.assertEqual(
                        ca_transport._ssl_context.minimum_version,
                        ssl.TLSVersion.TLSv1_2,
                    )

                with PinnedHTTPTransport(
                    pinned_cert_sha256=[cert_a.sha256_hex],
                    ca_cert_path=None,
                    verify_ca=False,
                ) as pin_only_mismatch_transport:
                    with httpx.Client(
                        transport=pin_only_mismatch_transport,
                        trust_env=False,
                    ) as client:
                        with self.assertRaises(CertificatePinningError):
                            client.post(
                                f"{server.base_url}/enroll",
                                headers={"Authorization": "Bearer secret-must-not-leak"},
                                json={
                                    "enroll_code": "PIN00001",
                                    "device_fingerprint": "e" * 64,
                                    "hostname": "PC-PIN-MISMATCH",
                                },
                            )
                self.assertEqual(server.http_request_count, 0)
