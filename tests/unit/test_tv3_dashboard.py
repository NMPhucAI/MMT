"""Kiểm thử toàn diện Web Dashboard Phụ huynh & Trẻ (Đợt 3 — Thành viên 3)."""

from __future__ import annotations

import json
import re
import unittest

from fastapi.testclient import TestClient
import pyotp
from sqlalchemy import select

from server.app import create_app
from server.config import ServerSettings
from server.models import (
    ChildFeedback,
    ChildPolicy,
    Device,
    DeviceCommand,
    EnrollCode,
    EventLog,
)

_HMAC_SECRET = "test-hmac-secret-dashboard-2026"
_JWT_SECRET = "test-jwt-secret-dashboard-2026"
_AES_KEY = b"abcdef0123456789abcdef0123456789"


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


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "Không tìm thấy csrf_token trong HTML!"
    return match.group(1)


class TestTv3Dashboard(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app(_make_settings())
        self.client_cm = TestClient(self.app)
        self.client = self.client_cm.__enter__()

    def tearDown(self) -> None:
        self.client_cm.__exit__(None, None, None)

    def _register_parent_via_form(
        self,
        email: str,
        display_name: str = "Mẹ Lan",
        password: str = "DongHanhCungCon#2026",
    ) -> str:
        resp = self.client.post(
            "/register",
            data={
                "display_name": display_name,
                "email": email,
                "password": password,
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 303, resp.text)
        self.assertEqual(resp.headers["location"], "/parent")
        home = self.client.get("/parent")
        self.assertEqual(home.status_code, 200)
        return _extract_csrf(home.text)

    def _create_child_via_form(self, csrf: str, display_name: str = "Bé Minh") -> str:
        resp = self.client.post(
            "/parent/children",
            data={
                "csrf_token": csrf,
                "display_name": display_name,
                "age_group": "6-11",
            },
            follow_redirects=False,
        )
        self.assertEqual(resp.status_code, 303, resp.text)
        location = resp.headers["location"]
        self.assertTrue(location.startswith("/parent/children/"))
        return location.rsplit("/", 1)[-1]

    def test_01_public_pages_and_root_redirect(self) -> None:
        root = self.client.get("/", follow_redirects=False)
        self.assertEqual(root.status_code, 302)
        self.assertEqual(root.headers["location"], "/login")

        unauth_parent = self.client.get("/parent", follow_redirects=False)
        self.assertEqual(unauth_parent.status_code, 302)
        self.assertEqual(unauth_parent.headers["location"], "/login")

        for path in ("/login", "/register", "/child/privacy"):
            resp = self.client.get(path)
            self.assertEqual(resp.status_code, 200, f"Lỗi khi mở {path}")

        privacy = self.client.get("/child/privacy")
        self.assertIn("tongdai111.vn", privacy.text)
        self.assertIn("111", privacy.text)

    def test_02_register_home_and_static_assets(self) -> None:
        csrf = self._register_parent_via_form("parent.web@ogk.local")
        self.assertTrue(len(csrf) >= 16)

        home = self.client.get("/parent")
        self.assertEqual(home.status_code, 200)
        self.assertIn("hx-headers=", home.text)
        self.assertIn(csrf, home.text)

        for asset in (
            "/static/js/schedule_grid.js",
            "/static/js/charts.js",
            "/static/css/custom.css",
        ):
            resp = self.client.get(asset)
            self.assertEqual(resp.status_code, 200, f"Thiếu static asset {asset}")
            self.assertTrue(len(resp.text) > 50)

    def test_03_create_child_csrf_protection(self) -> None:
        csrf = self._register_parent_via_form("parent.csrf@ogk.local")

        missing_csrf = self.client.post(
            "/parent/children",
            data={"display_name": "Bé Không CSRF", "age_group": "6-11"},
        )
        self.assertEqual(missing_csrf.status_code, 403)

        child_id = self._create_child_via_form(csrf, "Bé Bình")
        detail = self.client.get(f"/parent/children/{child_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("Bé Bình", detail.text)
        self.assertIn("Nghị định 13/2023/NĐ-CP", detail.text)

    def test_04_policy_editor_update_and_nt6_block_prevention(self) -> None:
        csrf = self._register_parent_via_form("parent.pol@ogk.local")
        child_id = self._create_child_via_form(csrf, "Bé An")

        get_pol = self.client.get(f"/parent/children/{child_id}/policy")
        self.assertEqual(get_pol.status_code, 200)
        self.assertIn("tongdai111.vn", get_pol.text)
        self.assertIn("initScheduleGrid", get_pol.text)
        for field in ("dns_filtering", "enforce_safesearch"):
            self.assertRegex(get_pol.text, rf'name="{field}"[^>]*checked')

        custom_schedule = [[s >= 14 and s < 42 for s in range(48)] for _ in range(7)]
        save_ok = self.client.post(
            f"/parent/children/{child_id}/policy",
            data={
                "csrf_token": csrf,
                "weekday_quota_min": "75",
                "weekend_quota_min": "110",
                "gaming_budget_min": "30",
                "offline_expiry_days": "7",
                "offline_mode": "tiered_fail_safe",
                "enforce_safesearch": "true",
                "block_doh_endpoints": "true",
                "blocked_categories": ["inappropriate", "social"],
                "weekly_schedule_7x48_json": json.dumps(custom_schedule),
                "app_rules_json": json.dumps([]),
                "domain_rules_json": json.dumps(
                    [
                        {
                            "domain": "game-demo.test",
                            "category": "gaming",
                            "allowed": False,
                            "reason": "Trong giờ học",
                            "set_by": "Mẹ Lan",
                        }
                    ]
                ),
            },
        )
        self.assertEqual(save_ok.status_code, 200, save_ok.text)
        self.assertIn("v2", save_ok.text)

        with self.app.state.session_factory() as db:
            pol = db.execute(
                select(ChildPolicy).where(
                    ChildPolicy.child_id == child_id,
                    ChildPolicy.is_active.is_(True),
                )
            ).scalar_one()
            self.assertEqual(pol.policy_version, 2)
            payload = json.loads(pol.payload_json)
            self.assertEqual(payload["weekday_quota_min"], 75)
            self.assertFalse(payload["dns_filtering"])
            self.assertTrue(payload["enforce_safesearch"])
            self.assertEqual(payload["weekend_quota_min"], 110)
            self.assertFalse(payload["weekly_schedule_7x48"][0][0])
            self.assertTrue(payload["weekly_schedule_7x48"][0][14])

        # Thử chặn tongdai111.vn -> phải báo lỗi và KHÔNG tăng version trong DB
        save_nt6_fail = self.client.post(
            f"/parent/children/{child_id}/policy",
            data={
                "csrf_token": csrf,
                "weekday_quota_min": "60",
                "weekend_quota_min": "100",
                "gaming_budget_min": "20",
                "offline_expiry_days": "7",
                "offline_mode": "tiered_fail_safe",
                "weekly_schedule_7x48_json": json.dumps(custom_schedule),
                "app_rules_json": json.dumps([]),
                "domain_rules_json": json.dumps(
                    [
                        {
                            "domain": "tongdai111.vn",
                            "category": "education",
                            "allowed": False,
                            "reason": "Thử chặn trái phép",
                            "set_by": "Mẹ Lan",
                        }
                    ]
                ),
            },
        )
        self.assertEqual(save_nt6_fail.status_code, 400)
        self.assertIn("NT6", save_nt6_fail.text)
        self.assertIn('value="60"', save_nt6_fail.text)

        with self.app.state.session_factory() as db:
            pol = db.execute(
                select(ChildPolicy).where(
                    ChildPolicy.child_id == child_id,
                    ChildPolicy.is_active.is_(True),
                )
            ).scalar_one()
            self.assertEqual(pol.policy_version, 2)
            payload = json.loads(pol.payload_json)
            self.assertEqual(payload["weekday_quota_min"], 75)

    def test_05_reports_and_audit_pages(self) -> None:
        csrf = self._register_parent_via_form("parent.rep@ogk.local")
        child_id = self._create_child_via_form(csrf, "Bé Chi")

        reports = self.client.get(f"/parent/children/{child_id}/reports")
        self.assertEqual(reports.status_code, 200)
        self.assertIn("weekly-usage-chart", reports.text)
        self.assertIn("renderUsageChart", reports.text)
        self.assertIn(f"/reports/export.csv?child_id={child_id}", reports.text)
        self.assertIn("Xóa toàn bộ dữ liệu của con tôi", reports.text)

        audit = self.client.get(f"/parent/children/{child_id}/audit?page=1&page_size=10")
        self.assertEqual(audit.status_code, 200)
        self.assertIn("child.create", audit.text)

    def test_06_htmx_partials_enroll_urgent_feedback_revoke_wipe(self) -> None:
        csrf = self._register_parent_via_form("parent.htmx@ogk.local")
        child_id = self._create_child_via_form(csrf, "Bé Nam")

        # 1) Enroll code thiếu consent -> báo lỗi và không tạo bản ghi DB
        no_consent = self.client.post(
            f"/partials/children/{child_id}/enroll-code",
            data={"csrf_token": csrf},
        )
        self.assertEqual(no_consent.status_code, 400)
        self.assertIn("Nghị định 13/2023/NĐ-CP", no_consent.text)
        with self.app.state.session_factory() as db:
            self.assertEqual(db.execute(select(EnrollCode)).scalars().all(), [])

        # 2) Có consent -> sinh mã 8 ký tự
        with_consent = self.client.post(
            f"/partials/children/{child_id}/enroll-code",
            data={"csrf_token": csrf, "parent_consent_confirmed": "true"},
        )
        self.assertEqual(with_consent.status_code, 200, with_consent.text)
        code_match = re.search(r"text-3xl font-bold[^>]*>([A-Z0-9]{8})</p>", with_consent.text)
        self.assertIsNotNone(code_match, with_consent.text)
        enroll_code = code_match.group(1)

        # Ghép đôi thiết bị thật qua API /enroll
        enr_resp = self.client.post(
            "/enroll",
            json={
                "enroll_code": enroll_code,
                "device_fingerprint": "fp-dash-test-01",
                "hostname": "NAM-LAPTOP",
            },
        )
        self.assertEqual(enr_resp.status_code, 200, enr_resp.text)
        device_id = enr_resp.json()["device_id"]
        device_token = enr_resp.json()["access_token"]

        # Gửi heartbeat có lệch đồng hồ > 60s để kiểm tra badge cảnh báo
        hb = self.client.post(
            "/commands/heartbeat",
            json={
                "device_id": device_id,
                "policy_version": 1,
                "used_sec_today": 600,
                "clock_drift_sec": 120.0,
            },
            headers={"Authorization": f"Bearer {device_token}"},
        )
        self.assertEqual(hb.status_code, 200)

        detail = self.client.get(f"/parent/children/{child_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn("NAM-LAPTOP", detail.text)
        self.assertIn("Lệch đồng hồ", detail.text)

        # 3) Gửi lệnh khẩn lock_now qua partial
        urgent = self.client.post(
            f"/partials/children/{child_id}/urgent",
            data={"csrf_token": csrf, "cmd_type": "lock_now"},
        )
        self.assertEqual(urgent.status_code, 200, urgent.text)
        self.assertIn("Khóa máy ngay", urgent.text)
        with self.app.state.session_factory() as db:
            cmds = db.execute(
                select(DeviceCommand).where(DeviceCommand.child_id == child_id)
            ).scalars().all()
            self.assertTrue(any(c.cmd_type == "lock_now" for c in cmds))

        # 4) Tạo feedback từ thiết bị trẻ & duyệt qua partial
        fb_resp = self.client.post(
            "/feedback",
            json={
                "kind": "extra_time",
                "subject": "15",
                "reason_code": "finish_homework",
            },
            headers={"Authorization": f"Bearer {device_token}"},
        )
        self.assertEqual(fb_resp.status_code, 200, fb_resp.text)
        req_id = fb_resp.json()["request_id"]

        resolve_resp = self.client.post(
            f"/partials/feedback/{req_id}/resolve",
            data={
                "csrf_token": csrf,
                "decision": "approved",
                "parent_response_note": "Hoàn thành bài xong nghỉ mắt nhé!",
            },
        )
        self.assertEqual(resolve_resp.status_code, 200, resolve_resp.text)
        self.assertIn("Đã duyệt", resolve_resp.text)
        self.assertIn("Hoàn thành bài xong nghỉ mắt nhé!", resolve_resp.text)
        with self.app.state.session_factory() as db:
            fb_row = db.get(ChildFeedback, req_id)
            self.assertIsNotNone(fb_row)
            self.assertEqual(fb_row.status, "approved")

        # 5) Thu hồi thiết bị
        revoke = self.client.post(
            f"/partials/devices/{device_id}/revoke",
            data={"csrf_token": csrf},
        )
        self.assertEqual(revoke.status_code, 200, revoke.text)
        self.assertIn("Đã thu hồi", revoke.text)
        with self.app.state.session_factory() as db:
            dev_row = db.get(Device, device_id)
            self.assertIsNotNone(dev_row)
            self.assertIsNotNone(dev_row.revoked_at)

        # 6) Wipe toàn bộ dữ liệu trẻ (cần xóa sạch EventLog)
        with self.app.state.session_factory() as db:
            ev_count_before = len(
                db.execute(select(EventLog).where(EventLog.child_id == child_id)).scalars().all()
            )
            self.assertGreater(ev_count_before, 0)

        wipe = self.client.post(
            f"/partials/children/{child_id}/wipe",
            data={"csrf_token": csrf, "confirm_text": "XOA"},
        )
        self.assertEqual(wipe.status_code, 200, wipe.text)
        self.assertIn("Đã xóa", wipe.text)
        with self.app.state.session_factory() as db:
            self.assertEqual(
                db.execute(select(EventLog).where(EventLog.child_id == child_id)).scalars().all(),
                [],
            )
            self.assertEqual(
                db.execute(
                    select(ChildFeedback).where(ChildFeedback.child_id == child_id)
                ).scalars().all(),
                [],
            )

    def test_07_child_view_flow_and_rbac(self) -> None:
        csrf_parent = self._register_parent_via_form("parent.childview@ogk.local")
        child_id = self._create_child_via_form(csrf_parent, "Bé Hoa")

        rot = self.client.post(
            f"/partials/children/{child_id}/child-view-code",
            data={"csrf_token": csrf_parent},
        )
        self.assertEqual(rot.status_code, 200, rot.text)
        m = re.search(r"text-2xl font-bold[^>]*>([A-Z0-9]{8})</p>", rot.text)
        self.assertIsNotNone(m, rot.text)
        view_code = m.group(1)

        # Đăng xuất phụ huynh
        out = self.client.post("/logout", data={"csrf_token": csrf_parent}, follow_redirects=False)
        self.assertEqual(out.status_code, 303)

        # Đăng nhập bằng mã Góc của Con
        child_login = self.client.post(
            "/child-login",
            data={"access_code": view_code},
            follow_redirects=False,
        )
        self.assertEqual(child_login.status_code, 303, child_login.text)
        self.assertEqual(child_login.headers["location"], "/child/today")

        today = self.client.get("/child/today")
        self.assertEqual(today.status_code, 200)
        self.assertIn("20-20-20", today.text)
        self.assertNotIn("Xóa toàn bộ dữ liệu", today.text)
        self.assertNotIn("Thu hồi", today.text)

        history = self.client.get("/child/rules-history")
        self.assertEqual(history.status_code, 200)
        self.assertIn("Bé Hoa", history.text)

        # child-view truy cập trang phụ huynh và partial -> bị 403
        blocked_parent = self.client.get("/parent")
        self.assertEqual(blocked_parent.status_code, 403)

        child_csrf = _extract_csrf(today.text)
        blocked_partial = self.client.post(
            f"/partials/children/{child_id}/urgent",
            data={"csrf_token": child_csrf, "cmd_type": "lock_now"},
        )
        self.assertEqual(blocked_partial.status_code, 403)

    def test_08_anti_idor_cross_parent_and_logout(self) -> None:
        # Tạo phụ huynh B và con của B trên cùng TestClient rồi xóa cookie để đăng nhập phụ huynh A
        csrf_b = self._register_parent_via_form("parent.b@ogk.local", "Bố B", "StrongPasswordB#2026")
        child_b_id = self._create_child_via_form(csrf_b, "Bé B")
        self.client.cookies.clear()

        # Phụ huynh A truy cập hồ sơ và báo cáo con B -> 403
        csrf_a = self._register_parent_via_form("parent.a@ogk.local", "Mẹ A")
        self.assertEqual(self.client.get(f"/parent/children/{child_b_id}").status_code, 403)
        self.assertEqual(self.client.get(f"/parent/children/{child_b_id}/reports").status_code, 403)
        self.assertEqual(
            self.client.post(
                f"/partials/children/{child_b_id}/urgent",
                data={"csrf_token": csrf_a, "cmd_type": "lock_now"},
            ).status_code,
            403,
        )

        # Kiểm tra bật TOTP 2FA qua HTML form
        sec_page = self.client.get("/parent/security")
        self.assertEqual(sec_page.status_code, 200)
        setup_resp = self.client.post(
            "/parent/security/totp/setup",
            data={"csrf_token": csrf_a},
        )
        self.assertEqual(setup_resp.status_code, 200)
        secret_match = re.search(r"([A-Z2-7]{32})", setup_resp.text)
        self.assertIsNotNone(secret_match)
        otp_code = pyotp.TOTP(secret_match.group(1)).now()
        confirm_resp = self.client.post(
            "/parent/security/totp/confirm",
            data={"csrf_token": csrf_a, "code": otp_code},
        )
        self.assertEqual(confirm_resp.status_code, 200)
        self.assertIn("Đã bật 2FA", confirm_resp.text)

        # Logout hủy phiên -> truy cập lại /parent bị redirect /login
        logout_resp = self.client.post(
            "/logout",
            data={"csrf_token": csrf_a},
            follow_redirects=False,
        )
        self.assertEqual(logout_resp.status_code, 303)
        self.assertEqual(logout_resp.headers["location"], "/login")

        after_logout = self.client.get("/parent", follow_redirects=False)
        self.assertEqual(after_logout.status_code, 302)
        self.assertEqual(after_logout.headers["location"], "/login")

    def test_09_prg_view_code_once_wipe_requires_xoa_budget_preserve_and_prod_login(self) -> None:
        csrf = self._register_parent_via_form("parent.regress@ogk.local")
        child_id = self._create_child_via_form(csrf, "Bé Lan")

        # 1) Lần tải đầu sau tạo trẻ hiển thị mã child-view ban đầu, lần tải lại tự ẩn (one-time PRG flash)
        first_detail = self.client.get(f"/parent/children/{child_id}")
        self.assertEqual(first_detail.status_code, 200)
        self.assertIn("Mã xem minh bạch ban đầu cho con:", first_detail.text)
        m_code = re.search(r"select-all\">([A-Z0-9]{8})</strong>", first_detail.text)
        self.assertIsNotNone(m_code, first_detail.text)
        initial_view_code = m_code.group(1)

        second_detail = self.client.get(f"/parent/children/{child_id}")
        self.assertEqual(second_detail.status_code, 200)
        self.assertNotIn("Mã xem minh bạch ban đầu cho con:", second_detail.text)

        # 2) Policy Editor giữ nguyên các khóa ngân sách nhóm khác khi lưu trên Web
        api_upd = self.client.put(
            f"/children/{child_id}/policy",
            json={"category_budgets_min": {"gaming": 45, "entertainment": 30}},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(api_upd.status_code, 200, api_upd.text)

        web_save = self.client.post(
            f"/parent/children/{child_id}/policy",
            data={
                "csrf_token": csrf,
                "weekday_quota_min": "85",
                "weekend_quota_min": "115",
                "gaming_budget_min": "25",
                "offline_expiry_days": "7",
                "offline_mode": "tiered_fail_safe",
                "enforce_safesearch": "true",
                "block_doh_endpoints": "true",
            },
        )
        self.assertEqual(web_save.status_code, 200, web_save.text)
        with self.app.state.session_factory() as db:
            pol = db.execute(
                select(ChildPolicy).where(
                    ChildPolicy.child_id == child_id,
                    ChildPolicy.is_active.is_(True),
                )
            ).scalar_one()
            budgets = json.loads(pol.payload_json)["category_budgets_min"]
            self.assertEqual(budgets.get("gaming"), 25)
            self.assertEqual(budgets.get("entertainment"), 30)

        # 3) Wipe bắt buộc nhập chính xác "XOA" phía server (trống hoặc thiếu -> 400)
        wipe_missing = self.client.post(
            f"/partials/children/{child_id}/wipe",
            data={"csrf_token": csrf},
        )
        self.assertEqual(wipe_missing.status_code, 400)
        wipe_empty = self.client.post(
            f"/partials/children/{child_id}/wipe",
            data={"csrf_token": csrf, "confirm_text": "   "},
        )
        self.assertEqual(wipe_empty.status_code, 400)

        # 4) Mã child-view ban đầu đăng nhập được vào Góc của Con
        self.client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
        child_login = self.client.post(
            "/child-login",
            data={"access_code": initial_view_code},
            follow_redirects=False,
        )
        self.assertEqual(child_login.status_code, 303)
        self.assertEqual(child_login.headers["location"], "/child/today")

        # 5) Ở chế độ PROD (dev_mode=False), trang /login KHÔNG hiển thị mật khẩu demo
        prod_settings = ServerSettings(
            dev_mode=False,
            host="127.0.0.1",
            port=8443,
            db_url="sqlite:///:memory:",
            policy_hmac_secret="prod-hmac-secret-at-least-32-chars-long-2026",
            aes_gcm_key=_AES_KEY,
            cookie_secure=False,
        )
        with TestClient(create_app(prod_settings)) as prod_client:
            prod_login = prod_client.get("/login")
            self.assertEqual(prod_login.status_code, 200)
            self.assertNotIn("DongHanhCungCon#2026", prod_login.text)


if __name__ == "__main__":
    unittest.main()
