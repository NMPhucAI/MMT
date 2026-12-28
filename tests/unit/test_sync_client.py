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

    def test_04_enroll_persists_encrypted_credentials_and_handles_invalid_code(self) -> None:
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore, hash_device_fingerprint
        from agent.net_sync.sync_client import SyncAuthError, SyncClient, SyncClientConfig

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-an", code="ABCD1234")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(Path(tmp) / "agent.sqlite3", protector=protector) as store:
                    with SyncClient(cfg, store) as sync:
                        res = sync.enroll("ABCD1234", raw_fingerprint="hw-uuid-001", hostname="WIN11-AN")
                        self.assertEqual(res.credentials.child_id, "child-an")
                        self.assertEqual(
                            res.credentials.device_fingerprint_hash,
                            hash_device_fingerprint("hw-uuid-001"),
                        )
                        loaded = store.load_credentials()
                        self.assertIsNotNone(loaded)
                        assert loaded is not None
                        self.assertEqual(loaded.device_id, res.credentials.device_id)
                        self.assertEqual(loaded.access_token, res.credentials.access_token)

                        with self.assertRaises(SyncAuthError):
                            sync.enroll("WRONG999", raw_fingerprint="hw-uuid-001", hostname="WIN11-AN")

    def test_05_fetch_policy_verifies_hmac_rejects_tamper_and_downgrade(self) -> None:
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.local_store import (
            AesGcmSecretProtector,
            LocalStore,
            PolicyDowngradeError,
            PolicyIntegrityError,
        )
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig

        protector = AesGcmSecretProtector(b"K" * 32)
        applied: list[int] = []
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="POL12345")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(cfg, store, on_policy_updated=lambda p: applied.append(p.policy_version)) as sync:
                        sync.enroll(code, raw_fingerprint="hw-02", hostname="WIN11-02")

                        pol_v2 = load_default_policy_6_11()
                        pol_v2.policy_version = 2
                        pol_v2.child_id = "child-demo-binh"
                        server.set_policy(pol_v2, tamper_hmac=False)
                        res = sync.fetch_and_apply_policy()
                        self.assertEqual(res.policy.policy_version, 2)
                        self.assertEqual(applied, [2])

                        pol_v3_bad = load_default_policy_6_11()
                        pol_v3_bad.policy_version = 3
                        pol_v3_bad.child_id = "child-demo-binh"
                        server.set_policy(pol_v3_bad, tamper_hmac=True)
                        with self.assertRaises(PolicyIntegrityError):
                            sync.fetch_and_apply_policy()
                        self.assertEqual(applied, [2])
                        cached = store.load_policy("sync-secret")
                        assert cached is not None
                        self.assertEqual(cached.payload.policy_version, 2)

                        pol_v1_old = load_default_policy_6_11()
                        pol_v1_old.policy_version = 1
                        pol_v1_old.child_id = "child-demo-binh"
                        server.set_policy(pol_v1_old, tamper_hmac=False)
                        with self.assertRaises(PolicyDowngradeError):
                            sync.fetch_and_apply_policy()
                        self.assertEqual(applied, [2])

    def test_06_startup_policy_fallback_on_empty_or_tampered_cache(self) -> None:
        import sqlite3
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig
        from agent.shared.contracts import SignedPolicyEnvelope

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "agent.sqlite3"
            cfg = SyncClientConfig(
                base_url="https://127.0.0.1:8443",
                pinned_cert_sha256=("a" * 64,),
                hmac_secret="sync-secret",
            )
            with LocalStore(db_path, protector=protector) as store:
                with SyncClient(cfg, store) as sync:
                    empty_res = sync.resolve_startup_policy()
                    self.assertTrue(empty_res.used_fallback)
                    self.assertEqual(empty_res.reason, "cache_empty")
                    self.assertTrue(empty_res.policy.enforce_safesearch)
                    self.assertTrue(empty_res.policy.block_doh_endpoints)

                    pol = load_default_policy_6_11()
                    pol.policy_version = 5
                    store.save_policy(SignedPolicyEnvelope.sign(pol, "sync-secret"), "sync-secret")
                    valid_res = sync.resolve_startup_policy()
                    self.assertFalse(valid_res.used_fallback)
                    self.assertEqual(valid_res.policy.policy_version, 5)

                    raw_conn = sqlite3.connect(db_path)
                    try:
                        raw_conn.execute(
                            "UPDATE policy_cache SET payload_json = REPLACE(payload_json, '90', '999') WHERE id = 1"
                        )
                        raw_conn.commit()
                    finally:
                        raw_conn.close()

                    with self.assertLogs("agent.net_sync.sync_client", level="WARNING") as log_cm:
                        tampered_res = sync.resolve_startup_policy()
                    self.assertTrue(any("cache" in msg.lower() or "toàn vẹn" in msg.lower() for msg in log_cm.output))
                    self.assertTrue(tampered_res.used_fallback)
                    self.assertEqual(tampered_res.reason, "cache_integrity_error")
                    self.assertEqual(tampered_res.policy.weekday_quota_min, 90)

    def test_07_auto_refresh_token_on_401_and_revoked_failure(self) -> None:
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncAuthError, SyncClient, SyncClientConfig

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="REF12345")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(cfg, store) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-03", hostname="WIN11-03")
                        old_access = enrolled.credentials.access_token

                        server.expire_access_token(enrolled.credentials.device_id)
                        pol_res = sync.fetch_and_apply_policy()
                        self.assertGreaterEqual(pol_res.policy.policy_version, 1)

                        updated_creds = store.load_credentials()
                        assert updated_creds is not None
                        self.assertNotEqual(updated_creds.access_token, old_access)

                        server.revoke_device(enrolled.credentials.device_id)
                        with self.assertRaises(SyncAuthError):
                            sync.fetch_and_apply_policy()

    def test_07b_client_edge_cases_and_injected_http_client(self) -> None:
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import (
            SyncAuthError,
            SyncClient,
            SyncClientConfig,
            SyncNetworkError,
            SyncProtocolError,
        )

        protector = AesGcmSecretProtector(b"K" * 32)
        cfg = SyncClientConfig(
            base_url="https://sync.example.test",
            pinned_cert_sha256=("a" * 64,),
            hmac_secret="sync-secret",
        )

        scenario = {"mode": "ok"}

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/enroll":
                if scenario["mode"] == "bad_json":
                    return httpx.Response(200, content=b"not-json")
                if scenario["mode"] == "server_err":
                    return httpx.Response(503, json={"detail": "down"})
            if request.url.path == "/policy":
                if scenario["mode"] == "forbidden":
                    return httpx.Response(403, json={"detail": "forbidden"})
                if scenario["mode"] == "server_err":
                    return httpx.Response(502, json={"detail": "bad gateway"})
                if scenario["mode"] == "bad_policy_shape":
                    return httpx.Response(200, json={"payload": "not-a-dict", "hmac_sha256": "abc"})
            return httpx.Response(404, json={"detail": "not found"})

        injected = httpx.Client(
            base_url=cfg.base_url,
            transport=httpx.MockTransport(handler),
            trust_env=False,
        )
        try:
            with LocalStore(":memory:", protector=protector) as store:
                with SyncClient(cfg, store, http_client=injected) as sync:
                    with self.assertRaises(ValueError):
                        sync.enroll("SHORT", raw_fingerprint="hw-04", hostname="WIN11-04")
                    with self.assertRaises(ValueError):
                        sync.enroll("ABCD1234", raw_fingerprint="hw-04", hostname="   ")
                    with self.assertRaises(SyncAuthError):
                        sync.refresh_tokens()
                    with self.assertRaises(SyncAuthError):
                        sync.fetch_and_apply_policy()

                    scenario["mode"] = "bad_json"
                    with self.assertRaises(SyncProtocolError):
                        sync.enroll("ABCD1234", raw_fingerprint="hw-04", hostname="WIN11-04")

                    scenario["mode"] = "server_err"
                    with self.assertRaises(SyncNetworkError):
                        sync.enroll("ABCD1234", raw_fingerprint="hw-04", hostname="WIN11-04")

                    store.save_credentials(
                        device_id="dev-1",
                        child_id="child-1",
                        device_fingerprint_hash="f" * 64,
                        hostname="WIN11-04",
                        access_token="tok-1",
                        refresh_token="ref-1",
                    )

                    scenario["mode"] = "forbidden"
                    with self.assertRaises(SyncAuthError):
                        sync.fetch_and_apply_policy()

                    scenario["mode"] = "server_err"
                    with self.assertRaises(SyncNetworkError):
                        sync.fetch_and_apply_policy()

                    scenario["mode"] = "bad_policy_shape"
                    with self.assertRaises(SyncProtocolError):
                        sync.fetch_and_apply_policy()

                    cb_versions: list[int] = []
                    cmds: list[dict[str, object]] = []
                    sync.set_policy_callback(lambda p: cb_versions.append(p.policy_version))
                    sync.set_command_callback(lambda c: cmds.append(c))
                    self.assertEqual(cmds, [])

            self.assertFalse(injected.is_closed)
        finally:
            injected.close()

        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="UPD12345")
                live_cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                pol = load_default_policy_6_11()
                pol.policy_version = 4
                pol.child_id = "child-demo-binh"
                server.set_policy(pol, tamper_hmac=False)
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(live_cfg, store) as sync:
                        sync.enroll(code, raw_fingerprint="hw-05", hostname="WIN11-05")
                        first = sync.fetch_and_apply_policy()
                        second = sync.fetch_and_apply_policy()
                        self.assertTrue(first.updated)
                        self.assertFalse(second.updated)

    def test_08_heartbeat_updates_sync_timestamp_clock_drift_and_pulls_newer_policy(self) -> None:
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig

        protector = AesGcmSecretProtector(b"K" * 32)
        applied_versions: list[int] = []
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="HB123456")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(
                        cfg, store, on_policy_updated=lambda p: applied_versions.append(p.policy_version)
                    ) as sync:
                        sync.enroll(code, raw_fingerprint="hw-04", hostname="WIN11-04")
                        hb1 = sync.send_heartbeat(used_sec_today=120)
                        self.assertTrue(hb1.policy_updated)
                        self.assertEqual(applied_versions, [1])
                        self.assertIsNotNone(store.get_sync_state("last_heartbeat_utc"))
                        self.assertIsNotNone(store.get_sync_state("last_clock_drift_sec"))

                        hb2 = sync.send_heartbeat(used_sec_today=180)
                        self.assertFalse(hb2.policy_updated)
                        self.assertEqual(applied_versions, [1])

                        pol_v4 = load_default_policy_6_11()
                        pol_v4.policy_version = 4
                        pol_v4.child_id = "child-demo-binh"
                        server.set_policy(pol_v4)

                        hb3 = sync.send_heartbeat(used_sec_today=240)
                        self.assertTrue(hb3.policy_updated)
                        self.assertEqual(hb3.latest_policy_version, 4)
                        self.assertEqual(applied_versions, [1, 4])

    def test_09_heartbeat_dispatches_commands_and_handles_wipe_child_data(self) -> None:
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig
        from agent.shared.contracts import EventRecord, EventType, UrgentCommandType

        protector = AesGcmSecretProtector(b"K" * 32)
        seen_cmds: list[str] = []
        applied_ids: list[str] = []
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="CMD12345")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(
                        cfg,
                        store,
                        on_policy_updated=lambda p: applied_ids.append(p.policy_id),
                        on_command=lambda cmd: seen_cmds.append(str(cmd["cmd_type"])),
                    ) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-05", hostname="WIN11-05")
                        sync.fetch_and_apply_policy()
                        store.enqueue_event(
                            EventRecord(
                                ts="2026-12-13T05:00:00Z",
                                device_id=enrolled.credentials.device_id,
                                child_id="child-demo-binh",
                                type=EventType.DOMAIN_QUERY.value,
                                subject="wikipedia.org",
                                duration_sec=0,
                                policy_id="pol-demo-001",
                            )
                        )
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.ADD_TIME_15M.value,
                            params={"minutes": 15},
                        )
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.WIPE_CHILD_DATA.value,
                            params={"child_id": "child-demo-binh"},
                        )

                        hb = sync.send_heartbeat()
                        self.assertEqual(len(hb.pending_commands), 2)
                        self.assertEqual(
                            seen_cmds,
                            [UrgentCommandType.ADD_TIME_15M.value, UrgentCommandType.WIPE_CHILD_DATA.value],
                        )
                        self.assertEqual(store.count_events(child_id="child-demo-binh"), 0)
                        self.assertIsNone(store.get_policy_info())
                        self.assertEqual(applied_ids[-1], "pol-default-6-11")

    def test_09b_heartbeat_deduplicates_policy_fetch_across_version_and_sync_command(self) -> None:
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig, SyncNetworkError
        from agent.shared.contracts import UrgentCommandType

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="DEDUP123")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                applied_versions: list[int] = []
                seen_cmds: list[str] = []
                fetch_calls = 0

                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(
                        cfg,
                        store,
                        on_policy_updated=lambda p: applied_versions.append(p.policy_version),
                        on_command=lambda cmd: seen_cmds.append(str(cmd["cmd_type"])),
                    ) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-dedup", hostname="WIN11-DEDUP")
                        sync.fetch_and_apply_policy()
                        applied_versions.clear()

                        orig_fetch = sync.fetch_and_apply_policy

                        def _counting_fetch(*args: object, **kwargs: object) -> object:
                            nonlocal fetch_calls
                            fetch_calls += 1
                            return orig_fetch(*args, **kwargs)  # type: ignore[arg-type]

                        sync.fetch_and_apply_policy = _counting_fetch  # type: ignore[method-assign]

                        # 1) Phiên bản tăng (v1 -> v2) KÈM lệnh sync_policy_now trong cùng 1 Heartbeat -> chỉ tải & áp dụng 1 lần
                        pol_v2 = load_default_policy_6_11()
                        pol_v2.policy_version = 2
                        pol_v2.child_id = "child-demo-binh"
                        server.set_policy(pol_v2)
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.SYNC_POLICY_NOW.value,
                            params={"policy_version": 2},
                        )

                        hb1 = sync.send_heartbeat(used_sec_today=60)
                        self.assertTrue(hb1.policy_updated)
                        self.assertEqual(fetch_calls, 1)
                        self.assertEqual(applied_versions, [2])
                        self.assertEqual(seen_cmds, [UrgentCommandType.SYNC_POLICY_NOW.value])

                        # 2) Không tăng phiên bản nhưng có 2 lệnh sync_policy_now liên tiếp -> vẫn đồng bộ cưỡng bức đúng 1 lần
                        seen_cmds.clear()
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.SYNC_POLICY_NOW.value,
                            params={"policy_version": 2},
                        )
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.SYNC_POLICY_NOW.value,
                            params={"policy_version": 2},
                        )

                        hb2 = sync.send_heartbeat(used_sec_today=120)
                        self.assertTrue(hb2.policy_updated)
                        self.assertEqual(fetch_calls, 2)
                        self.assertEqual(applied_versions, [2, 2])
                        self.assertEqual(len(seen_cmds), 2)

                        # 3) Thử lại sau lỗi mạng khi tải v3 -> Heartbeat kế tiếp vẫn tải lại thành công đúng 1 lần
                        pol_v3 = load_default_policy_6_11()
                        pol_v3.policy_version = 3
                        pol_v3.child_id = "child-demo-binh"
                        server.set_policy(pol_v3)
                        server.queue_command(
                            enrolled.credentials.device_id,
                            UrgentCommandType.SYNC_POLICY_NOW.value,
                            params={"policy_version": 3},
                        )

                        fail_once = {"flag": True}

                        def _flaky_fetch(*args: object, **kwargs: object) -> object:
                            if fail_once["flag"]:
                                fail_once["flag"] = False
                                raise SyncNetworkError("simulated transient network failure")
                            return _counting_fetch(*args, **kwargs)

                        sync.fetch_and_apply_policy = _flaky_fetch  # type: ignore[method-assign]
                        with self.assertRaises(SyncNetworkError):
                            sync.send_heartbeat(used_sec_today=150)

                        hb3 = sync.send_heartbeat(used_sec_today=180)
                        self.assertTrue(hb3.policy_updated)
                        self.assertEqual(fetch_calls, 3)
                        self.assertEqual(applied_versions, [2, 2, 3])

    def test_10_flush_events_requeues_on_failure_and_deduplicates_on_retry(self) -> None:
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig, SyncNetworkError
        from agent.shared.contracts import EventRecord, EventType

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="EVT12345")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(cfg, store) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-06", hostname="WIN11-06")
                        for idx in range(10):
                            store.enqueue_event(
                                EventRecord(
                                    ts=f"2026-12-13T05:00:{idx:02d}Z",
                                    device_id=enrolled.credentials.device_id,
                                    child_id="child-demo-binh",
                                    type=EventType.DOMAIN_QUERY.value,
                                    subject=f"edu-{idx}.wikipedia.org",
                                    duration_sec=0,
                                    policy_id="pol-demo-001",
                                )
                            )

                        server.inject_events_failure(status_code=500, store_before_fail=True, count=1)
                        with self.assertRaises(SyncNetworkError):
                            sync.flush_events(batch_size=10)

                        self.assertEqual(store.count_events(status="pending"), 10)
                        self.assertEqual(store.count_events(status="in_flight"), 0)
                        self.assertEqual(len(server.stored_events), 10)

                        retry_res = sync.flush_events(batch_size=10)
                        self.assertEqual(retry_res.batches_sent, 1)
                        self.assertEqual(retry_res.accepted_count, 0)
                        self.assertEqual(retry_res.deduplicated_count, 10)
                        self.assertEqual(retry_res.acked_count, 10)
                        self.assertEqual(store.count_events(status="synced"), 10)
                        self.assertEqual(len(server.stored_events), 10)

    def test_11_background_sync_loop_recovers_in_flight_and_purges_expired_events(self) -> None:
        from datetime import datetime, timedelta, timezone
        import time
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig
        from agent.shared.contracts import EventRecord, EventType

        protector = AesGcmSecretProtector(b"K" * 32)
        now_utc = datetime.now(timezone.utc)
        old_iso = (now_utc - timedelta(days=120)).isoformat().replace("+00:00", "Z")
        fresh_iso = now_utc.isoformat().replace("+00:00", "Z")
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="sync-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="BG123456")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="sync-secret",
                    ca_cert_path=server.cert_path,
                    heartbeat_interval_sec=0.05,
                )
                with LocalStore(":memory:", protector=protector) as store:
                    with SyncClient(cfg, store) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-07", hostname="WIN11-07")
                        store.enqueue_event(
                            EventRecord(
                                ts=old_iso,
                                device_id=enrolled.credentials.device_id,
                                child_id="child-demo-binh",
                                type=EventType.DOMAIN_QUERY.value,
                                subject="old-record.org",
                                duration_sec=0,
                                policy_id="pol-demo-001",
                            )
                        )
                        store.enqueue_event(
                            EventRecord(
                                ts=fresh_iso,
                                device_id=enrolled.credentials.device_id,
                                child_id="child-demo-binh",
                                type=EventType.DOMAIN_QUERY.value,
                                subject="fresh-record.org",
                                duration_sec=0,
                                policy_id="pol-demo-001",
                            )
                        )
                        store.claim_pending_batch(limit=10)
                        self.assertEqual(store.count_events(status="in_flight"), 2)

                        sync.start()
                        try:
                            deadline = time.monotonic() + 2.0
                            while time.monotonic() < deadline and store.count_events(status="synced") < 1:
                                time.sleep(0.02)
                        finally:
                            sync.stop()

                        self.assertEqual(store.count_events(status="synced"), 1)
                        self.assertEqual(store.count_events(), 1)
                        self.assertEqual(len(server.stored_events), 1)

    def test_12_e2e_dns_proxy_local_store_sync_client_and_hot_reload(self) -> None:
        import time
        from dnslib import RCODE
        from agent.net_sync.dns_engine import load_default_policy_6_11
        from agent.net_sync.dns_proxy import DnsProxy, query_dns
        from agent.net_sync.local_store import AesGcmSecretProtector, LocalStore
        from agent.net_sync.sync_client import SyncClient, SyncClientConfig
        from agent.shared.contracts import ContentCategory

        protector = AesGcmSecretProtector(b"K" * 32)
        with tempfile.TemporaryDirectory() as tmp:
            cert = generate_self_signed_cert(Path(tmp))
            with MockSyncServer(hmac_secret="e2e-secret", cert_material=cert) as server:
                code = server.issue_enroll_code(child_id="child-demo-binh", code="E2E12345")
                cfg = SyncClientConfig(
                    base_url=server.base_url,
                    pinned_cert_sha256=(server.cert_sha256,),
                    hmac_secret="e2e-secret",
                    ca_cert_path=server.cert_path,
                )
                with LocalStore(Path(tmp) / "e2e.sqlite3", protector=protector) as store:
                    with SyncClient(cfg, store) as sync:
                        enrolled = sync.enroll(code, raw_fingerprint="hw-e2e", hostname="WIN11-E2E")
                        startup = sync.resolve_startup_policy()
                        self.assertTrue(startup.used_fallback)

                        proxy = DnsProxy(
                            policy=startup.policy,
                            host="127.0.0.1",
                            port=0,
                            on_event=store.enqueue_event,
                            device_id=enrolled.credentials.device_id,
                        )
                        proxy.start()
                        try:
                            sync.set_policy_callback(proxy.update_policy)
                            bound_port = proxy.address[1]
                            r1 = query_dns("facebook.com", host="127.0.0.1", port=bound_port)
                            self.assertEqual(r1.header.rcode, RCODE.NXDOMAIN)

                            deadline = time.monotonic() + 2.0
                            while time.monotonic() < deadline and store.count_events(status="pending") < 1:
                                time.sleep(0.02)
                            self.assertGreaterEqual(store.count_events(status="pending"), 1)

                            flush_res = sync.flush_events()
                            self.assertGreaterEqual(flush_res.accepted_count, 1)
                            self.assertEqual(store.count_events(status="pending"), 0)

                            strict_v2 = load_default_policy_6_11()
                            strict_v2.policy_version = 2
                            strict_v2.child_id = "child-demo-binh"
                            strict_v2.blocked_categories.append(ContentCategory.GAMING.value)
                            server.set_policy(strict_v2)

                            hb = sync.send_heartbeat()
                            self.assertTrue(hb.policy_updated)

                            r2 = query_dns("roblox.com", host="127.0.0.1", port=bound_port)
                            self.assertEqual(r2.header.rcode, RCODE.NXDOMAIN)
                        finally:
                            proxy.stop()
