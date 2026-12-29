"""Bộ kiểm thử tích hợp API đầy đủ cho Đợt 2 nhánh Thành viên 3 (OGK-Server)."""

from __future__ import annotations

from dataclasses import fields
from datetime import timedelta
import hashlib
from pathlib import Path
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi.testclient import TestClient
import pyotp
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from agent.shared.contracts import (
    EventRecord,
    EventType,
    PolicyPayload,
    SignedPolicyEnvelope,
)
from server.app import create_app
from server.config import ServerSettings
from server.models import AuditLog, ChildFeedback, DeviceCommand, EnrollCode, EventLog, ParentAccount
from server.security import AesGcmFieldCipher, PasswordHasherService, sha256_hex, utc_now, utc_now_iso
from server.seed_demo import seed_database
from server.tls_cert import generate_server_tls_cert

_HMAC_SECRET = "test-hmac-secret-key-for-ogk-server-2026"
_JWT_SECRET = "test-jwt-secret-key-for-ogk-server-2026"
_AES_KEY = b"0123456789abcdef0123456789abcdef"


def _make_settings() -> ServerSettings:
    return ServerSettings(
        dev_mode=True,
        host="127.0.0.1",
        port=8443,
        db_url="sqlite:///:memory:",
        policy_hmac_secret=_HMAC_SECRET,
        aes_gcm_key=_AES_KEY,
        jwt_secret=_JWT_SECRET,
        cookie_secure=False,
    )


def _register_and_login(
    client: TestClient,
    email: str,
    password: str = "DongHanhCungCon#2026",
    display_name: str = "Phụ huynh Test",
) -> tuple[str, str]:
    reg = client.post(
        "/auth/register",
        json={"email": email, "display_name": display_name, "password": password},
    )
    assert reg.status_code == 201, reg.text
    login = client.post(
        "/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200, login.text
    data = login.json()
    return data["parent_id"], data["csrf_token"]


def _create_child_and_enroll(
    client: TestClient,
    csrf_token: str,
    display_name: str = "Bé Minh",
) -> tuple[dict[str, object], dict[str, object]]:
    headers = {"X-CSRF-Token": csrf_token}
    child_resp = client.post(
        "/children",
        json={"display_name": display_name, "age_group": "6-11"},
        headers=headers,
    )
    assert child_resp.status_code == 201, child_resp.text
    child = child_resp.json()

    code_resp = client.post(
        "/enroll/codes",
        json={"child_id": child["id"], "parent_consent_confirmed": True},
        headers=headers,
    )
    assert code_resp.status_code == 200, code_resp.text
    enroll_code = code_resp.json()["enroll_code"]

    enroll_resp = client.post(
        "/enroll",
        json={
            "enroll_code": enroll_code,
            "device_fingerprint": "fp-test-device-001",
            "hostname": "PC-HOC-TAP",
        },
    )
    assert enroll_resp.status_code == 200, enroll_resp.text
    return child, enroll_resp.json()


class TestTv3ServerApi(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(_make_settings())
        self.client_cm = TestClient(self.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self) -> None:
        self.client_cm.__exit__(None, None, None)

    def test_07_register_login_cookie_flags_lockout_and_logout(self) -> None:
        reg = self.client.post(
            "/auth/register",
            json={
                "email": "parent1@ogk.local",
                "display_name": "Mẹ Mai",
                "password": "StrongPassword#2026",
            },
        )
        self.assertEqual(reg.status_code, 201)

        dup = self.client.post(
            "/auth/register",
            json={
                "email": "parent1@ogk.local",
                "display_name": "Mẹ Mai",
                "password": "StrongPassword#2026",
            },
        )
        self.assertEqual(dup.status_code, 409)

        # 5 lần đăng nhập sai liên tiếp -> khóa tạm 429
        for i in range(4):
            bad = self.client.post(
                "/auth/login",
                json={"email": "parent1@ogk.local", "password": "WrongPassword!"},
            )
            self.assertEqual(bad.status_code, 401, f"Lần {i + 1} phải trả 401")
        locked = self.client.post(
            "/auth/login",
            json={"email": "parent1@ogk.local", "password": "WrongPassword!"},
        )
        self.assertEqual(locked.status_code, 429)

        # Reset tracker để kiểm tra login thành công, cookie flags và logout revoke server-side
        self.app.state.login_tracker.reset("parent:parent1@ogk.local")
        login = self.client.post(
            "/auth/login",
            json={"email": "parent1@ogk.local", "password": "StrongPassword#2026"},
        )
        self.assertEqual(login.status_code, 200)
        set_cookie = login.headers.get("set-cookie", "")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("samesite=lax", set_cookie.lower())

        csrf = login.json()["csrf_token"]
        me_before = self.client.get("/auth/me")
        self.assertEqual(me_before.status_code, 200)

        out = self.client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
        self.assertEqual(out.status_code, 200)
        me_after = self.client.get("/auth/me")
        self.assertEqual(me_after.status_code, 401)

    def test_08_csrf_blocks_missing_token_and_allows_valid_token(self) -> None:
        _, csrf = _register_and_login(self.client, "csrf@ogk.local")
        blocked = self.client.post(
            "/children",
            json={"display_name": "Bé CSRF", "age_group": "6-11"},
        )
        self.assertEqual(blocked.status_code, 403)

        allowed = self.client.post(
            "/children",
            json={"display_name": "Bé CSRF", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(allowed.status_code, 201)

    def test_09_aes_gcm_cipher_and_totp_2fa_flow(self) -> None:
        cipher = AesGcmFieldCipher(_AES_KEY)
        enc = cipher.encrypt_text("bi-mat-totp-test")
        self.assertEqual(cipher.decrypt_text(enc), "bi-mat-totp-test")
        with self.assertRaises(ValueError):
            cipher.decrypt_text(enc[:-2] + ("AA" if not enc.endswith("AA") else "BB"))

        _, csrf = _register_and_login(self.client, "totp@ogk.local")
        setup = self.client.post("/auth/totp/setup", headers={"X-CSRF-Token": csrf})
        self.assertEqual(setup.status_code, 200)
        secret = setup.json()["secret"]
        self.assertIn("otpauth://", setup.json()["provisioning_uri"])

        otp = pyotp.TOTP(secret).now()
        confirm = self.client.post(
            "/auth/totp/confirm",
            json={"code": otp},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(confirm.status_code, 200)
        self.assertTrue(confirm.json()["totp_enabled"])

        self.client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
        no_otp = self.client.post(
            "/auth/login",
            json={"email": "totp@ogk.local", "password": "DongHanhCungCon#2026"},
        )
        self.assertEqual(no_otp.status_code, 401)

        with_otp = self.client.post(
            "/auth/login",
            json={
                "email": "totp@ogk.local",
                "password": "DongHanhCungCon#2026",
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(with_otp.status_code, 200)

    def test_10_anti_idor_and_child_view_read_only_isolation(self) -> None:
        _, csrf_a = _register_and_login(self.client, "parent_a@ogk.local", display_name="A")
        child_a = self.client.post(
            "/children",
            json={"display_name": "Con A", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf_a},
        ).json()
        self.client.post("/auth/logout", headers={"X-CSRF-Token": csrf_a})

        _, csrf_b = _register_and_login(self.client, "parent_b@ogk.local", display_name="B")
        child_b = self.client.post(
            "/children",
            json={"display_name": "Con B", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf_b},
        ).json()

        # Phụ huynh B không được xem hồ sơ / chính sách của Con A
        self.assertEqual(
            self.client.get(f"/children/{child_a['id']}/policy").status_code,
            403,
        )
        self.assertEqual(
            self.client.get(f"/children/{child_a['id']}/events").status_code,
            403,
        )
        self.client.post("/auth/logout", headers={"X-CSRF-Token": csrf_b})

        # child-view của Con B chỉ xem được Con B, không sửa được chính sách và không xem Con A
        cv_login = self.client.post(
            "/auth/child-view/login",
            json={"access_code": child_b["child_view_code"]},
        )
        self.assertEqual(cv_login.status_code, 200)
        cv_csrf = cv_login.json()["csrf_token"]
        self.assertEqual(self.client.get(f"/children/{child_b['id']}/policy").status_code, 200)
        self.assertEqual(self.client.get(f"/children/{child_b['id']}/events").status_code, 200)
        self.assertEqual(self.client.get(f"/audit").status_code, 200)
        self.assertEqual(self.client.get(f"/children/{child_a['id']}/policy").status_code, 403)
        self.assertEqual(
            self.client.put(
                f"/children/{child_b['id']}/policy",
                json={"weekday_quota_min": 180},
                headers={"X-CSRF-Token": cv_csrf},
            ).status_code,
            403,
        )

    def test_11_enroll_lifecycle_refresh_and_revoke(self) -> None:
        _, csrf = _register_and_login(self.client, "enroll@ogk.local")
        child = self.client.post(
            "/children",
            json={"display_name": "Bé Enroll", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf},
        ).json()

        # Thiếu xác nhận đồng ý -> 422
        no_consent = self.client.post(
            "/enroll/codes",
            json={"child_id": child["id"], "parent_consent_confirmed": False},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(no_consent.status_code, 422)

        code = self.client.post(
            "/enroll/codes",
            json={"child_id": child["id"], "parent_consent_confirmed": True},
            headers={"X-CSRF-Token": csrf},
        ).json()["enroll_code"]

        enrolled = self.client.post(
            "/enroll",
            json={
                "enroll_code": code,
                "device_fingerprint": "fp-abc",
                "hostname": "WIN11-TEST",
            },
        )
        self.assertEqual(enrolled.status_code, 200)
        dev = enrolled.json()

        # Tái sử dụng mã đã dùng -> 400
        reused = self.client.post(
            "/enroll",
            json={
                "enroll_code": code,
                "device_fingerprint": "fp-xyz",
                "hostname": "WIN11-OTHER",
            },
        )
        self.assertEqual(reused.status_code, 400)

        # Mã hết hạn -> 410
        expired_code = self.client.post(
            "/enroll/codes",
            json={"child_id": child["id"], "parent_consent_confirmed": True},
            headers={"X-CSRF-Token": csrf},
        ).json()["enroll_code"]
        with self.app.state.session_factory() as db:
            row = db.execute(
                select(EnrollCode).where(EnrollCode.code_hash == sha256_hex(expired_code))
            ).scalar_one()
            row.expires_at = (
                (utc_now() - timedelta(minutes=5))
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            db.commit()
        exp_resp = self.client.post(
            "/enroll",
            json={
                "enroll_code": expired_code,
                "device_fingerprint": "fp-exp",
                "hostname": "WIN11-EXP",
            },
        )
        self.assertEqual(exp_resp.status_code, 410)

        # Refresh xoay vòng token -> 200
        refreshed = self.client.post(
            "/auth/refresh",
            json={"device_id": dev["device_id"], "refresh_token": dev["refresh_token"]},
        )
        self.assertEqual(refreshed.status_code, 200)
        new_dev = refreshed.json()
        self.assertNotEqual(new_dev["access_token"], dev["access_token"])
        self.assertNotEqual(new_dev["refresh_token"], dev["refresh_token"])

        # Heartbeat sai device_id -> 401
        bad_hb = self.client.post(
            "/commands/heartbeat",
            json={
                "device_id": "dev-wrong",
                "policy_version": 1,
                "used_sec_today": 60,
                "clock_drift_sec": 0.0,
            },
            headers={"Authorization": f"Bearer {new_dev['access_token']}"},
        )
        self.assertEqual(bad_hb.status_code, 401)

        # Thu hồi thiết bị -> access & refresh đều bị 401
        rev = self.client.post(
            f"/devices/{dev['device_id']}/revoke",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(rev.status_code, 200)
        self.assertEqual(
            self.client.get(
                "/policy",
                headers={"Authorization": f"Bearer {new_dev['access_token']}"},
            ).status_code,
            401,
        )
        self.assertEqual(
            self.client.post(
                "/auth/refresh",
                json={"device_id": dev["device_id"], "refresh_token": new_dev["refresh_token"]},
            ).status_code,
            401,
        )

    def test_12_policy_18_fields_hmac_versioning_and_nt6_emergency_protection(self) -> None:
        _, csrf = _register_and_login(self.client, "policy@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)
        bearer = {"Authorization": f"Bearer {dev['access_token']}"}

        pol_resp = self.client.get("/policy", headers=bearer)
        self.assertEqual(pol_resp.status_code, 200)
        pol_json = pol_resp.json()
        expected_fields = {f.name for f in fields(PolicyPayload)}
        self.assertEqual(len(expected_fields), 18)
        self.assertEqual(set(pol_json["payload"].keys()), expected_fields)
        envelope = SignedPolicyEnvelope(
            payload=PolicyPayload(**pol_json["payload"]),
            hmac_sha256=pol_json["hmac_sha256"],
        )
        self.assertTrue(envelope.verify(_HMAC_SECRET))
        self.assertEqual(pol_json["payload"]["policy_version"], 1)

        # Cập nhật hợp lệ -> version 1 -> 2
        upd = self.client.put(
            f"/children/{child['id']}/policy",
            json={
                "weekday_quota_min": 60,
                "weekend_quota_min": 90,
                "domain_rules": [
                    {
                        "domain": "game-demo.test",
                        "category": "gaming",
                        "allowed": False,
                        "reason": "Trong giờ học",
                        "set_by": "Mẹ Lan",
                    }
                ],
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(upd.status_code, 200)
        self.assertEqual(upd.json()["payload"]["policy_version"], 2)

        # Chặn tên miền khẩn cấp NT6 -> 422
        bad_nt6 = self.client.put(
            f"/children/{child['id']}/policy",
            json={
                "domain_rules": [
                    {
                        "domain": "sub.tongdai111.vn",
                        "category": "unclassified",
                        "allowed": False,
                        "reason": "Thử chặn sai quy định",
                        "set_by": "Test",
                    }
                ]
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(bad_nt6.status_code, 422)

    def test_13_events_batch_validation_ownership_and_idempotency(self) -> None:
        _, csrf = _register_and_login(self.client, "events@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)
        bearer = {"Authorization": f"Bearer {dev['access_token']}"}
        now_iso = utc_now_iso()

        # URL đầy đủ -> 422
        url_bad = self.client.post(
            "/events/batch",
            json={
                "batch_id": "b1",
                "items": [
                    {
                        "idempotency_key": "k-url",
                        "event": {
                            "ts": now_iso,
                            "device_id": dev["device_id"],
                            "child_id": child["id"],
                            "type": EventType.DOMAIN_QUERY.value,
                            "subject": "https://example.com/secret?a=1",
                            "duration_sec": 10,
                            "policy_id": "pol-1",
                        },
                    }
                ],
            },
            headers=bearer,
        )
        self.assertEqual(url_bad.status_code, 422)

        # Trường thừa vi phạm NT2 -> 422
        extra_bad = self.client.post(
            "/events/batch",
            json={
                "batch_id": "b2",
                "items": [
                    {
                        "idempotency_key": "k-extra",
                        "event": {
                            "ts": now_iso,
                            "device_id": dev["device_id"],
                            "child_id": child["id"],
                            "type": EventType.DOMAIN_QUERY.value,
                            "subject": "wikipedia.org",
                            "duration_sec": 10,
                            "policy_id": "pol-1",
                            "window_title": "Bi mat",
                        },
                    }
                ],
            },
            headers=bearer,
        )
        self.assertEqual(extra_bad.status_code, 422)

        # Sai device_id -> 403
        wrong_owner = self.client.post(
            "/events/batch",
            json={
                "batch_id": "b3",
                "items": [
                    {
                        "idempotency_key": "k-owner",
                        "event": {
                            "ts": now_iso,
                            "device_id": "dev-khac",
                            "child_id": child["id"],
                            "type": EventType.DOMAIN_QUERY.value,
                            "subject": "wikipedia.org",
                            "duration_sec": 10,
                            "policy_id": "pol-1",
                        },
                    }
                ],
            },
            headers=bearer,
        )
        self.assertEqual(wrong_owner.status_code, 403)

        # Gửi 2 lần cùng idempotency_key -> lần 2 khử trùng hết
        ev = EventRecord(
            ts=now_iso,
            device_id=dev["device_id"],
            child_id=child["id"],
            type=EventType.DOMAIN_QUERY.value,
            subject="wikipedia.org",
            duration_sec=300,
            policy_id="pol-1",
        )
        key = ev.compute_idempotency_key()
        payload = {
            "batch_id": "b-ok",
            "items": [
                {
                    "idempotency_key": key,
                    "event": {
                        "ts": ev.ts,
                        "device_id": ev.device_id,
                        "child_id": ev.child_id,
                        "type": ev.type,
                        "subject": ev.subject,
                        "duration_sec": ev.duration_sec,
                        "policy_id": ev.policy_id,
                    },
                }
            ],
        }
        first = self.client.post("/events/batch", json=payload, headers=bearer)
        self.assertEqual(first.status_code, 200)
        self.assertEqual(first.json()["accepted_count"], 1)
        self.assertEqual(first.json()["deduplicated_count"], 0)

        second = self.client.post("/events/batch", json=payload, headers=bearer)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(second.json()["accepted_count"], 0)
        self.assertEqual(second.json()["deduplicated_count"], 1)

    def test_14_retention_90_days_and_wipe_child_data(self) -> None:
        _, csrf = _register_and_login(self.client, "wipe@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)

        old_dt = utc_now() - timedelta(days=95)
        recent_dt = utc_now() - timedelta(days=2)
        with self.app.state.session_factory() as db:
            db.add(
                EventLog(
                    idempotency_key="k-old-95",
                    ts=old_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                    ts_epoch=old_dt.timestamp(),
                    device_id=dev["device_id"],
                    child_id=child["id"],
                    type=EventType.DOMAIN_QUERY.value,
                    subject="old.example",
                    duration_sec=60,
                    policy_id="pol-1",
                )
            )
            db.add(
                EventLog(
                    idempotency_key="k-recent-2",
                    ts=recent_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
                    ts_epoch=recent_dt.timestamp(),
                    device_id=dev["device_id"],
                    child_id=child["id"],
                    type=EventType.DOMAIN_QUERY.value,
                    subject="recent.example",
                    duration_sec=120,
                    policy_id="pol-1",
                )
            )
            db.commit()

        purged = self.app.state.scheduler.run_once()
        self.assertEqual(purged["events_purged"], 1)

        wipe_resp = self.client.delete(
            f"/children/{child['id']}/data",
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(wipe_resp.status_code, 200)
        self.assertEqual(wipe_resp.json()["events_deleted"], 1)

        # Kiểm tra lệnh wipe_child_data có params["child_id"] và audit không lộ domain
        hb = self.client.post(
            "/commands/heartbeat",
            json={
                "device_id": dev["device_id"],
                "policy_version": 1,
                "used_sec_today": 0,
                "clock_drift_sec": 0.0,
            },
            headers={"Authorization": f"Bearer {dev['access_token']}"},
        )
        self.assertEqual(hb.status_code, 200)
        cmds = hb.json()["pending_commands"]
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0]["cmd_type"], "wipe_child_data")
        self.assertEqual(cmds[0]["params"], {"child_id": child["id"]})

        with self.app.state.session_factory() as db:
            wipe_audit = db.execute(
                select(AuditLog).where(AuditLog.action == "data.wipe")
            ).scalar_one()
            self.assertNotIn("recent.example", wipe_audit.new_value_json or "")

    def test_15_websocket_auth_realtime_lock_now_and_ack(self) -> None:
        _, csrf = _register_and_login(self.client, "ws@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)

        # Token sai -> bị đóng 4401
        with self.assertRaises(WebSocketDisconnect) as ctx:
            with self.client.websocket_connect(f"/ws/devices/{dev['device_id']}?token=bad-token"):
                pass
        self.assertEqual(ctx.exception.code, 4401)

        with self.client.websocket_connect(
            f"/ws/devices/{dev['device_id']}?token={dev['access_token']}"
        ) as ws:
            ws.send_json({"type": "ping"})
            pong = ws.receive_json()
            self.assertEqual(pong["type"], "pong")

            dispatch = self.client.post(
                "/commands/urgent",
                json={
                    "child_id": child["id"],
                    "device_id": dev["device_id"],
                    "cmd_type": "lock_now",
                    "params": {"reason": "Đến giờ ngủ"},
                },
                headers={"X-CSRF-Token": csrf},
            )
            self.assertEqual(dispatch.status_code, 200)
            msg = ws.receive_json()
            self.assertEqual(msg["type"], "command")
            self.assertEqual(msg["cmd_type"], "lock_now")

            ws.send_json({"type": "ack", "cmd_id": msg["cmd_id"]})
            # Đảm bảo frame ack đã được server xử lý trước khi đóng WS
            ws.send_json({"type": "ping"})
            self.assertEqual(ws.receive_json()["type"], "pong")

        with self.app.state.session_factory() as db:
            cmd = db.get(DeviceCommand, msg["cmd_id"])
            assert cmd is not None
            self.assertEqual(cmd.status, "acked")
            self.assertIsNotNone(cmd.acked_at)

    def test_16_feedback_nt3_extra_time_and_unblock_domain(self) -> None:
        _, csrf = _register_and_login(self.client, "fb@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)
        bearer = {"Authorization": f"Bearer {dev['access_token']}"}
        parent_headers = {"X-CSRF-Token": csrf}

        # 1) extra_time -> duyệt -> phát add_time_15m + ghi override_granted
        fb_time = self.client.post(
            "/feedback",
            json={
                "kind": "extra_time",
                "subject": "15",
                "reason_code": "finish_homework",
            },
            headers=bearer,
        )
        self.assertEqual(fb_time.status_code, 200)
        res_time = self.client.post(
            f"/feedback/{fb_time.json()['request_id']}/resolve",
            json={"decision": "approved", "parent_response_note": "Con làm xong bài nhé"},
            headers=parent_headers,
        )
        self.assertEqual(res_time.status_code, 200)
        self.assertEqual(res_time.json()["status"], "approved")

        # 2) unblock_domain -> duyệt -> update policy v2 + SYNC_POLICY_NOW
        fb_dom = self.client.post(
            "/feedback",
            json={
                "kind": "unblock_domain",
                "subject": "tailieu.edu.vn",
                "reason_code": "school_reference",
            },
            headers=bearer,
        )
        self.assertEqual(fb_dom.status_code, 200)
        res_dom = self.client.post(
            f"/feedback/{fb_dom.json()['request_id']}/resolve",
            json={"decision": "approved", "parent_response_note": "Mở để học tập"},
            headers=parent_headers,
        )
        self.assertEqual(res_dom.status_code, 200)

        pol = self.client.get("/policy", headers=bearer).json()["payload"]
        self.assertEqual(pol["policy_version"], 2)
        self.assertTrue(
            any(r["domain"] == "tailieu.edu.vn" and r["allowed"] is True for r in pol["domain_rules"])
        )

        hb = self.client.post(
            "/commands/heartbeat",
            json={
                "device_id": dev["device_id"],
                "policy_version": 1,
                "used_sec_today": 100,
                "clock_drift_sec": 0.0,
            },
            headers=bearer,
        )
        cmd_types = [c["cmd_type"] for c in hb.json()["pending_commands"]]
        self.assertIn("add_time_15m", cmd_types)
        self.assertIn("sync_policy_now", cmd_types)

        with self.app.state.session_factory() as db:
            overrides = db.execute(
                select(EventLog).where(
                    EventLog.child_id == child["id"],
                    EventLog.type == EventType.OVERRIDE_GRANTED.value,
                )
            ).scalars().all()
            self.assertEqual(len(overrides), 1)

    def test_17_csv_bom_verify_uninstall_and_seed_idempotent(self) -> None:
        _, csrf = _register_and_login(self.client, "misc@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)

        csv_resp = self.client.get(f"/reports/export.csv?child_id={child['id']}&days=7")
        self.assertEqual(csv_resp.status_code, 200)
        self.assertTrue(csv_resp.content.startswith(b"\xef\xbb\xbf"))

        summary = self.client.get(f"/reports/summary?child_id={child['id']}&days=7")
        self.assertEqual(summary.status_code, 200)
        top = self.client.get(f"/reports/top?child_id={child['id']}&days=7")
        self.assertEqual(top.status_code, 200)

        # Verify uninstall thành công -> thu hồi thiết bị + ghi audit
        verify = self.client.post(
            "/devices/verify-uninstall",
            json={
                "parent_email": "misc@ogk.local",
                "parent_password": "DongHanhCungCon#2026",
                "reason": "Đổi máy mới",
            },
            headers={"Authorization": f"Bearer {dev['access_token']}"},
        )
        self.assertEqual(verify.status_code, 200)
        self.assertTrue(verify.json()["revoked"])
        self.assertEqual(
            self.client.get(
                "/policy",
                headers={"Authorization": f"Bearer {dev['access_token']}"},
            ).status_code,
            401,
        )

        # Seed demo idempotent chạy 2 lần không lỗi và không nhân đôi sự kiện
        hasher = PasswordHasherService()
        with self.app.state.session_factory() as db:
            s1 = seed_database(db, hmac_secret=_HMAC_SECRET, password_hasher=hasher)
            s2 = seed_database(db, hmac_secret=_HMAC_SECRET, password_hasher=hasher)
        self.assertGreaterEqual(s1["events_inserted"], 40)
        self.assertEqual(s2["events_inserted"], 0)
        self.assertEqual(s2["feedbacks_inserted"], 0)
        self.assertEqual(s2["audit_logs_inserted"], 0)

    def test_18_tls_cert_generation_and_sha256_pin(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            info = generate_server_tls_cert(
                Path(tmp_dir),
                common_name="ogk-test.local",
                san_ips=("127.0.0.1", "192.168.1.10"),
                san_dns=("localhost", "ogk-test.local"),
                valid_days=30,
            )
            self.assertTrue(info.cert_path.is_file())
            self.assertTrue(info.key_path.is_file())
            self.assertEqual(len(info.sha256_der_hex), 64)

            cert = x509.load_pem_x509_certificate(info.cert_path.read_bytes())
            recomputed = hashlib.sha256(
                cert.public_bytes(serialization.Encoding.DER)
            ).hexdigest()
            self.assertEqual(info.sha256_der_hex, recomputed)

            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH, eku)

            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            self.assertEqual(len(san.get_values_for_type(x509.IPAddress)), 2)
            self.assertIn("ogk-test.local", san.get_values_for_type(x509.DNSName))

    def test_19_retention_purges_feedbacks_and_audit_logs_after_90_days(self) -> None:
        _, csrf = _register_and_login(self.client, "ret90@ogk.local")
        child, dev = _create_child_and_enroll(self.client, csrf)

        old_iso = (
            (utc_now() - timedelta(days=95))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        recent_iso = (
            (utc_now() - timedelta(days=2))
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        with self.app.state.session_factory() as db:
            parent_row = db.execute(
                select(ParentAccount).where(ParentAccount.email == "ret90@ogk.local")
            ).scalar_one()
            db.add(
                ChildFeedback(
                    request_id="fb-old-95",
                    device_id=dev["device_id"],
                    child_id=child["id"],
                    kind="extra_time",
                    subject="15",
                    reason_code="finish_homework",
                    status="approved",
                    parent_response_note="",
                    created_at=old_iso,
                )
            )
            db.add(
                ChildFeedback(
                    request_id="fb-recent-2",
                    device_id=dev["device_id"],
                    child_id=child["id"],
                    kind="extra_time",
                    subject="15",
                    reason_code="finish_homework",
                    status="pending",
                    parent_response_note="",
                    created_at=recent_iso,
                )
            )
            db.add(
                AuditLog(
                    parent_id=parent_row.id,
                    child_id=child["id"],
                    actor="system",
                    action="policy.update",
                    ip_address="127.0.0.1",
                    ts=old_iso,
                )
            )
            db.commit()

        purged = self.app.state.scheduler.run_once()
        self.assertEqual(purged["feedbacks_purged"], 1)
        self.assertEqual(purged["audit_logs_purged"], 1)
        with self.app.state.session_factory() as db:
            self.assertIsNone(db.get(ChildFeedback, "fb-old-95"))
            self.assertIsNotNone(db.get(ChildFeedback, "fb-recent-2"))

    def test_20_admin_role_rbac_policy_audit_diff_and_feedback_anti_oracle(self) -> None:
        parent_id, csrf = _register_and_login(self.client, "owner@ogk.local", display_name="Mẹ Chủ")
        child, dev = _create_child_and_enroll(self.client, csrf, display_name="Bé Chủ")

        # Cập nhật chính sách kèm lịch, ngân sách và SafeSearch -> audit lưu đầy đủ diff cũ/mới
        custom_schedule = [[s >= 14 and s < 42 for s in range(48)] for _ in range(7)]
        upd = self.client.put(
            f"/children/{child['id']}/policy",
            json={
                "weekday_quota_min": 80,
                "weekend_quota_min": 100,
                "category_budgets_min": {"gaming": 30, "entertainment": 40},
                "weekly_schedule_7x48": custom_schedule,
                "enforce_safesearch": False,
                "block_doh_endpoints": True,
                "domain_rules": [
                    {
                        "domain": "sample-game.test",
                        "category": "gaming",
                        "allowed": False,
                        "reason": "Trong giờ học",
                        "set_by": "Mẹ Chủ",
                    }
                ],
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(upd.status_code, 200, upd.text)

        audit_resp = self.client.get(f"/audit?child_id={child['id']}")
        self.assertEqual(audit_resp.status_code, 200)
        pol_audits = [row for row in audit_resp.json()["items"] if row["action"] == "policy.update"]
        self.assertEqual(len(pol_audits), 1)
        self.assertIn("schedule_allowed_slots", pol_audits[0]["new_value_json"])
        self.assertIn("sample-game.test", pol_audits[0]["new_value_json"])
        self.assertIn("entertainment", pol_audits[0]["new_value_json"])
        self.assertIn('"enforce_safesearch": false', pol_audits[0]["new_value_json"])
        self.assertIn('"enforce_safesearch": true', pol_audits[0]["old_value_json"])

        # Anti-IDOR oracle trên feedback resolve: mã không tồn tại cũng trả 403 đồng nhất
        nonexistent_fb = self.client.post(
            "/feedback/fb-khong-ton-tai/resolve",
            json={"decision": "approved", "parent_response_note": ""},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(nonexistent_fb.status_code, 403)

        # Tạo tài khoản vai trò admin và kiểm tra quyền kỹ thuật (đọc audit/children/devices, không sửa policy phụ huynh)
        self.client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
        now_iso = utc_now_iso()
        with self.app.state.session_factory() as db:
            db.add(
                ParentAccount(
                    id="adm-tech-01",
                    email="admin@ogk.local",
                    display_name="Quản trị Kỹ thuật",
                    role="admin",
                    password_hash=self.app.state.password_hasher.hash_password("AdminStrongPass#2026"),
                    totp_secret_enc=None,
                    totp_enabled=False,
                    is_active=True,
                    created_at=now_iso,
                    updated_at=now_iso,
                )
            )
            db.commit()

        adm_login = self.client.post(
            "/auth/login",
            json={"email": "admin@ogk.local", "password": "AdminStrongPass#2026"},
        )
        self.assertEqual(adm_login.status_code, 200, adm_login.text)
        self.assertEqual(adm_login.json()["role"], "admin")
        adm_csrf = adm_login.json()["csrf_token"]

        me = self.client.get("/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.json()["role"], "admin")
        self.assertEqual(me.json()["email"], "admin@ogk.local")

        # Admin xem được audit liên-phụ-huynh, danh sách trẻ & thiết bị
        all_audits = self.client.get("/audit")
        self.assertEqual(all_audits.status_code, 200)
        self.assertTrue(any(row["parent_id"] == parent_id for row in all_audits.json()["items"]))
        self.assertTrue(any(c["id"] == child["id"] for c in self.client.get("/children").json()))
        self.assertTrue(any(d["id"] == dev["device_id"] for d in self.client.get("/devices").json()))

        # Admin KHÔNG được tự ý sửa chính sách gia đình của phụ huynh (require_parent -> 403)
        adm_mutate = self.client.put(
            f"/children/{child['id']}/policy",
            json={"weekday_quota_min": 200},
            headers={"X-CSRF-Token": adm_csrf},
        )
        self.assertEqual(adm_mutate.status_code, 403)

        # Kiểm tra ServerSettings chấp nhận bỏ qua jwt_secret (vì dùng opaque token băm SHA-256)
        minimal_cfg = ServerSettings(
            dev_mode=True,
            host="127.0.0.1",
            port=8443,
            db_url="sqlite:///:memory:",
            policy_hmac_secret=_HMAC_SECRET,
            aes_gcm_key=_AES_KEY,
        )
        self.assertEqual(minimal_cfg.jwt_secret, "")

    def test_21_verify_uninstall_missing_totp_triggers_lockout_429(self) -> None:
        _, csrf = _register_and_login(self.client, "uninst2fa@ogk.local")
        setup = self.client.post("/auth/totp/setup", headers={"X-CSRF-Token": csrf})
        secret = setup.json()["secret"]
        self.client.post(
            "/auth/totp/confirm",
            json={"code": pyotp.TOTP(secret).now()},
            headers={"X-CSRF-Token": csrf},
        )
        _child, dev = _create_child_and_enroll(self.client, csrf)
        bearer = {"Authorization": f"Bearer {dev['access_token']}"}

        for _ in range(4):
            resp = self.client.post(
                "/devices/verify-uninstall",
                json={"parent_password": "DongHanhCungCon#2026"},
                headers=bearer,
            )
            self.assertEqual(resp.status_code, 401)
        fifth = self.client.post(
            "/devices/verify-uninstall",
            json={"parent_password": "DongHanhCungCon#2026"},
            headers=bearer,
        )
        self.assertEqual(fifth.status_code, 429)


if __name__ == "__main__":
    unittest.main()
