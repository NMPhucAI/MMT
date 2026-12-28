"""
Bộ Unit & Integration Test cho Bước 2 của TV2:
- `agent/os_tray/ipc_bridge.py`: bảo mật loopback & `X-OGK-Local-Token` (401), trạng thái đồng hồ,
  hàng đợi thông báo NT4 (cả `AppBlockNotice`, `TimeNotice` lẫn `DnsDecision` thật từ TV1),
  yêu cầu trẻ NT3 (`extra_time`, `report-false-positive` làm sạch URL theo NT2), phản hồi phụ huynh (IT-04),
  màn hình minh bạch NT1/NT5/NT6 đọc trực tiếp từ `LocalStore` của TV1, Watchdog chống ẩn F5,
  và gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh (F4).
- `agent/os_tray/tray_app.py`: `TrayUiController` đầu–cuối qua IPC, tạo biểu tượng màu Pillow,
  định dạng thời gian và chú thích tooltip tiếng Việt.

Chạy bằng: `python -W error::ResourceWarning -m unittest discover -s tests/unit -v`
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

import httpx

from agent.net_sync.dns_engine import DnsPolicyEvaluator
from agent.net_sync.local_store import LocalStore
from agent.os_tray.app_controller import AppBlockNotice
from agent.os_tray.ipc_bridge import (
    AuditRecordView,
    IPC_TOKEN_HEADER,
    IpcBridgeClient,
    IpcBridgeServer,
    read_ipc_token,
)
from agent.os_tray.time_enforcer import TimeEnforcer, TimeNotice
from agent.os_tray.tray_app import (
    TrayUiController,
    build_tooltip_text,
    create_tray_icon_image,
    format_duration_vi,
)
from agent.os_tray.ui_theme import ASSETS_UI_DIR, UiAssetPack
from agent.shared.config import AgentConfig
from agent.shared.contracts import (
    ChildFeedbackRequest,
    EventRecord,
    EventType,
    PERMANENT_EMERGENCY_ALLOWLIST,
    PolicyPayload,
)


def _load_mock_policy() -> PolicyPayload:
    mock_path = Path(__file__).resolve().parents[2] / "agent" / "shared" / "mock_policy.json"
    raw = json.loads(mock_path.read_text(encoding="utf-8"))
    return PolicyPayload(**raw["payload"])


def _dev_config(tmp_dir: Path) -> AgentConfig:
    return AgentConfig(
        dev_mode=True,
        dns_bind_host="127.0.0.1",
        dns_bind_port=8000,
        upstream_dns="1.1.1.1",
        ipc_host="127.0.0.1",
        ipc_port=0,
        data_dir=tmp_dir,
        server_base_url="https://127.0.0.1:8443",
        offline_expiry_days=7,
    )


class TestTv2IpcAndTray(unittest.TestCase):
    def test_01_ipc_rejects_non_loopback_and_enforces_local_token_401(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            with self.assertRaises(ValueError):
                IpcBridgeServer(host="0.0.0.0", port=0, config=cfg)
            with self.assertRaises(ValueError):
                IpcBridgeClient(base_url="http://192.168.1.5:17890", token="abc")

            with IpcBridgeServer(config=cfg, port=0) as server:
                self.assertTrue(server.token_path.exists())
                self.assertEqual(read_ipc_token(server.token_path), server.token)

                with httpx.Client(base_url=server.base_url, trust_env=False) as raw_client:
                    # Thiếu Header X-OGK-Local-Token -> 401
                    r_no_tok = raw_client.get("/ipc/status")
                    self.assertEqual(r_no_tok.status_code, 401)

                    # Sai token -> 401
                    r_bad_tok = raw_client.post(
                        "/ipc/tray-heartbeat",
                        headers={IPC_TOKEN_HEADER: "wrong-token"},
                        json={"tray_visible": True},
                    )
                    self.assertEqual(r_bad_tok.status_code, 401)

                    # Đúng token -> 200
                    r_ok = raw_client.get("/ipc/status", headers={IPC_TOKEN_HEADER: server.token})
                    self.assertEqual(r_ok.status_code, 200)

            # Sau stop(): tệp ipc.token được dọn sạch
            self.assertFalse(server.token_path.exists())

    def test_02_notices_pipeline_app_time_and_tv1_dns_decision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            policy = _load_mock_policy()
            enforcer = TimeEnforcer(policy, device_id="dev-ipc-02", config=cfg)

            with IpcBridgeServer(config=cfg, port=0, device_id="dev-ipc-02", time_enforcer=enforcer) as server:
                # 1) Thông báo chặn ứng dụng từ TV2 AppController (NT4)
                server.publish_app_block(
                    AppBlockNotice(
                        ts="2026-12-20T08:00:00Z",
                        target_type="app",
                        subject="game_demo.exe",
                        matched_rule_name="game_demo.exe",
                        matched_by="sha256",
                        category="gaming",
                        reason="Đang trong giờ học tối",
                        set_by="Mẹ Lan",
                        policy_id=policy.policy_id,
                    )
                )
                # 2) Thông báo chặn tên miền trực tiếp từ DnsPolicyEvaluator thật của TV1!
                dns_eval = DnsPolicyEvaluator(policy)
                decision = dns_eval.evaluate("sub.blocked-sim-01.example")
                published_dns = server.publish_dns_decision(decision, policy)
                self.assertIsNotNone(published_dns)
                # Miền được phép (NT6) không phát popup chặn
                allow_dec = dns_eval.evaluate("tongdai111.vn")
                self.assertIsNone(server.publish_dns_decision(allow_dec, policy))

                # 3) Thông báo nhắc nghỉ mắt 20-20-20 từ TimeEnforcer
                server.publish_time_notice(
                    TimeNotice(
                        kind="eye_rest_20_20_20",
                        message_vi="Nhìn xa 6 mét 20 giây nhé!",
                        remaining_sec=3000,
                        reason="20-20-20",
                        set_by="OGK Đồng hành",
                        ts="2026-12-20T08:20:00Z",
                    )
                )

                with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
                    ctrl = TrayUiController(client)
                    snap1 = ctrl.poll_updates()
                    self.assertTrue(snap1.connected)
                    self.assertEqual(len(snap1.new_notices), 3)
                    self.assertEqual(
                        [n["kind"] for n in snap1.new_notices],
                        ["blocked_app", "blocked_domain", "eye_rest_20_20_20"],
                    )
                    self.assertEqual(snap1.new_notices[1]["subject"], "blocked-sim-01.example")
                    self.assertTrue(snap1.new_notices[1]["can_appeal"])
                    self.assertTrue(bool(snap1.new_notices[1]["set_by"]))

                    # Poll lần 2 không lặp lại thông báo cũ nhờ cursor after_seq
                    snap2 = ctrl.poll_updates()
                    self.assertEqual(snap2.new_notices, [])

    def test_03_child_requests_nt3_sanitization_nt2_and_parent_reply_it04(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _dev_config(tmp_path)
            policy = _load_mock_policy()
            enforcer = TimeEnforcer(policy, device_id="dev-ipc-03", config=cfg)
            received_reqs: list[ChildFeedbackRequest] = []

            with LocalStore(db_path=tmp_path / "ogk_agent.sqlite3", dev_mode=True) as store:
                with IpcBridgeServer(
                    config=cfg,
                    port=0,
                    device_id="dev-ipc-03",
                    time_enforcer=enforcer,
                    local_store=store,
                    on_event=store.enqueue_event,
                    on_child_request=received_reqs.append,
                ) as server:
                    with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
                        ctrl = TrayUiController(client)

                        # Trẻ bấm "Xin thêm giờ" 15 phút
                        r_time = ctrl.submit_extra_time(
                            minutes=15,
                            reason_code="finish_homework",
                            note="Em đang làm nốt bài tập Toán",
                        )
                        self.assertEqual(r_time["status"], "pending")
                        self.assertEqual(received_reqs[0].kind, "extra_time")
                        self.assertEqual(received_reqs[0].subject, "15")

                        # Trẻ báo trang bị chặn nhầm dù có dán nhầm full URL -> phải làm sạch theo NT2!
                        r_appeal = ctrl.submit_appeal(
                            target_type="domain",
                            subject="https://hocmai.example.edu.vn/bai-tap?id=99&secret=1",
                            reason_code="school_reference",
                        )
                        self.assertEqual(r_appeal["subject"], "hocmai.example.edu.vn")
                        self.assertEqual(received_reqs[1].subject, "hocmai.example.edu.vn")

                        # Kiểm tra cả 2 EventRecord 7 trường đã lưu sạch trong LocalStore của TV1
                        self.assertEqual(store.count_events(status="pending"), 2)

                        # Phụ huynh phản hồi đồng ý (IT-04) -> Tray UI nhận ngay thông báo parent_reply
                        server.publish_parent_reply(
                            r_time["request_id"],
                            status="approved",
                            note="Mẹ cộng thêm 15 phút làm bài nhé!",
                            actor="Mẹ Lan",
                        )
                        snap = ctrl.poll_updates()
                        self.assertEqual(len(snap.new_notices), 1)
                        self.assertEqual(snap.new_notices[0]["kind"], "parent_reply")
                        self.assertIn("Mẹ cộng thêm 15 phút", snap.new_notices[0]["message_vi"])

    def test_04_transparency_screen_reads_tv1_local_store_audit_and_nt6_helpline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = _dev_config(tmp_path)
            policy = _load_mock_policy()
            enforcer = TimeEnforcer(policy, device_id="dev-ipc-04", config=cfg)

            with LocalStore(db_path=tmp_path / "ogk_agent.sqlite3", dev_mode=True) as store:
                today_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                store.enqueue_events([
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-04",
                        child_id=policy.child_id,
                        type=EventType.APP_STOP.value,
                        subject="scratch.exe",
                        duration_sec=600,
                        policy_id=policy.policy_id,
                    ),
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-04",
                        child_id=policy.child_id,
                        type=EventType.DOMAIN_QUERY.value,
                        subject="wikipedia.org",
                        duration_sec=0,
                        policy_id=policy.policy_id,
                    ),
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-04",
                        child_id=policy.child_id,
                        type=EventType.BLOCKED_DOMAIN.value,
                        subject="blocked-sim-01.example",
                        duration_sec=0,
                        policy_id=policy.policy_id,
                    ),
                ])

                with IpcBridgeServer(
                    config=cfg,
                    port=0,
                    device_id="dev-ipc-04",
                    time_enforcer=enforcer,
                    local_store=store,
                ) as server:
                    server.set_audit_records([
                        AuditRecordView(
                            ts=today_iso,
                            actor="Mẹ Lan",
                            action="Đổi hạn mức ngày thường",
                            old_value="60 phút",
                            new_value="90 phút",
                        )
                    ])
                    with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
                        ctrl = TrayUiController(client)
                        data = ctrl.fetch_transparency()

                        summary = data["today_summary"]
                        self.assertEqual(summary["blocked_count"], 1)
                        self.assertEqual(summary["top_apps"][0]["subject"], "scratch.exe")
                        self.assertEqual(summary["top_apps"][0]["duration_sec"], 600)
                        self.assertEqual(summary["top_domains"][0]["subject"], "wikipedia.org")
                        self.assertEqual(len(data["recent_audit"]), 1)
                        self.assertEqual(data["recent_audit"][0]["actor"], "Mẹ Lan")

                        # Kiểm tra NT6: Tổng đài 111 hiện hữu trong màn hình minh bạch
                        helpline = data["privacy_explainer"]["emergency_helpline"]
                        self.assertIn("111", helpline["phone"])
                        for dom in PERMANENT_EMERGENCY_ALLOWLIST:
                            self.assertIn(dom, helpline["allowlist_domains"])

    def test_04b_ipc_sqlite_readonly_uri_handles_special_chars_in_path(self) -> None:
        """Đường dẫn chứa `#`, khoảng trắng, `%` và tiếng Việt vẫn đọc đủ thống kê và giữ `?mode=ro`."""
        import sqlite3

        with tempfile.TemporaryDirectory() as tmp:
            tricky_dir = Path(tmp) / "Thư mục #1 100% kiểm thử"
            tricky_dir.mkdir(parents=True, exist_ok=True)
            cfg = _dev_config(tricky_dir)
            policy = _load_mock_policy()
            today_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

            with LocalStore(db_path=tricky_dir / "ogk_agent.sqlite3", dev_mode=True) as store:
                enforcer = TimeEnforcer(policy, device_id="dev-ipc-uri", config=cfg, state_store=store)
                store.enqueue_events([
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-uri",
                        child_id=policy.child_id,
                        type=EventType.APP_STOP.value,
                        subject="scratch.exe",
                        duration_sec=420,
                        policy_id=policy.policy_id,
                    ),
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-uri",
                        child_id=policy.child_id,
                        type=EventType.DOMAIN_QUERY.value,
                        subject="wikipedia.org",
                        duration_sec=0,
                        policy_id=policy.policy_id,
                    ),
                    EventRecord(
                        ts=today_iso,
                        device_id="dev-ipc-uri",
                        child_id=policy.child_id,
                        type=EventType.BLOCKED_DOMAIN.value,
                        subject="blocked-sim-uri.example",
                        duration_sec=0,
                        policy_id=policy.policy_id,
                    ),
                ])

                with IpcBridgeServer(
                    config=cfg,
                    port=0,
                    device_id="dev-ipc-uri",
                    time_enforcer=enforcer,
                    local_store=store,
                ) as server:
                    with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
                        ctrl = TrayUiController(client)
                        req = ctrl.submit_extra_time(minutes=15, reason_code="finish_homework")
                        server.publish_parent_reply(
                            req["request_id"],
                            status="approved",
                            note="Mẹ đồng ý",
                            actor="Mẹ Lan",
                        )

                        data = ctrl.fetch_transparency()
                        summary = data["today_summary"]
                        self.assertEqual(summary["blocked_count"], 1)
                        self.assertEqual(summary["top_apps"][0]["subject"], "scratch.exe")
                        self.assertEqual(summary["top_apps"][0]["duration_sec"], 420)
                        self.assertEqual(summary["top_domains"][0]["subject"], "wikipedia.org")
                        matched_req = next(
                            r for r in data["child_requests"] if r["request_id"] == req["request_id"]
                        )
                        self.assertEqual(matched_req["status"], "approved")

                # Xác nhận URI chỉ đọc thực sự chặn thao tác ghi xuống SQLite
                ro_uri = IpcBridgeServer._build_sqlite_readonly_uri(store.db_path)  # type: ignore[arg-type]
                self.assertIn("%23", ro_uri)
                self.assertIn("%25", ro_uri)
                self.assertTrue(ro_uri.endswith("?mode=ro"))
                ro_conn = sqlite3.connect(ro_uri, uri=True, timeout=2.0)
                try:
                    cnt = ro_conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()[0]
                    self.assertGreaterEqual(cnt, 3)
                    with self.assertRaises(sqlite3.OperationalError):
                        ro_conn.execute("CREATE TABLE should_fail (id INTEGER)")
                finally:
                    ro_conn.close()

    def test_05_anti_stealth_tray_heartbeat_watchdog_and_legitimate_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _dev_config(Path(tmp))
            mono = [100.0]
            unavailable_alerts: list[str] = []
            events: list[EventRecord] = []

            def verify_parent_pwd(pwd: str) -> tuple[bool, str]:
                if pwd == "DongHanhCungCon#2026":
                    return True, "Xác thực mật khẩu phụ huynh thành công."
                return False, "Sai mật khẩu phụ huynh."

            with IpcBridgeServer(
                config=cfg,
                port=0,
                device_id="dev-ipc-05",
                on_event=events.append,
                on_tray_unavailable=unavailable_alerts.append,
                uninstall_verifier=verify_parent_pwd,
                now_monotonic=lambda: mono[0],
            ) as server:
                # Chưa có heartbeat -> Watchdog báo chưa khỏe
                self.assertFalse(server.is_tray_healthy())

                with IpcBridgeClient(base_url=server.base_url, token=server.token) as client:
                    ctrl = TrayUiController(client, pid=1234)
                    self.assertTrue(ctrl.send_heartbeat(tray_visible=True, session_id=1))
                    self.assertTrue(server.is_tray_healthy(timeout_sec=45.0, now_mono=120.0))

                    # Quá hạn 45 giây không có heartbeat -> Watchdog phát hiện mất Tray UI
                    self.assertFalse(server.is_tray_healthy(timeout_sec=45.0, now_mono=150.0))

                    # Tray UI báo không hiển thị được icon (tray_visible=False) -> kích hoạt cảnh báo F5 ngay!
                    mono[0] = 155.0
                    self.assertTrue(ctrl.send_heartbeat(tray_visible=False, session_id=1))
                    self.assertFalse(server.is_tray_healthy(now_mono=156.0))
                    self.assertEqual(len(unavailable_alerts), 1)

                    # F4 NÊN CÓ: Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh
                    ok_bad, msg_bad = ctrl.submit_uninstall(parent_password="sai_mat_khau")
                    self.assertFalse(ok_bad)
                    self.assertIn("Sai", msg_bad)
                    self.assertEqual(len(events), 0)

                    ok_good, _msg_good = ctrl.submit_uninstall(
                        parent_password="DongHanhCungCon#2026",
                        reason="Hoàn tất cài lại máy",
                    )
                    self.assertTrue(ok_good)
                    self.assertEqual(len(events), 1)
                    self.assertEqual(events[0].subject, "legitimate_uninstall")

    def test_06_tray_visual_helpers_icons_and_vietnamese_formatting(self) -> None:
        self.assertEqual(format_duration_vi(45), "45 giây")
        self.assertEqual(format_duration_vi(900), "15 phút")
        self.assertEqual(format_duration_vi(5400), "1 giờ 30 phút")

        self.assertIn("1 giờ 30 phút", build_tooltip_text({"phase": "active", "remaining_seconds": 5400}))
        self.assertIn("42 giây", build_tooltip_text({"phase": "grace_period", "grace_remaining_seconds": 42}))
        self.assertIn("tạm khóa", build_tooltip_text({"phase": "locked_quota"}))

        img_normal = create_tray_icon_image("none", size=64)
        img_warn = create_tray_icon_image("1m", size=64)
        self.assertEqual(img_normal.size, (64, 64))
        self.assertEqual(img_normal.mode, "RGBA")
        self.assertNotEqual(img_normal.tobytes(), img_warn.tobytes())

    def test_07_casual_3d_ui_theme_assets_hidpi_and_fallback(self) -> None:
        pack = UiAssetPack(ASSETS_UI_DIR)
        expected_assets = (
            "background",
            "avatar_child",
            "logo_ogk",
            "btn_blue",
            "btn_orange",
            "btn_teal",
            "btn_red",
            "pb_track",
            "pb_fill",
            "pb_thumb",
            "badge_ribbon",
            "tab_active",
            "pill_navy",
            "input_box",
            "icon_clock",
            "icon_chart",
            "icon_shield_heart",
            "icon_clock_plus",
            "icon_alert_orange",
            "icon_gear_lock",
            "icon_gamepad",
            "icon_check_green",
            "icon_shield_111",
            "icon_domain",
            "icon_app",
            "icon_book_pencil",
            "icon_chalkboard",
            "icon_star_heart",
            "icon_note_pencil",
        )
        for name in expected_assets:
            im = pack.get(name)
            self.assertIsNotNone(im, f"Thiếu asset UI bắt buộc: {name}.png")
            assert im is not None
            self.assertEqual(im.mode, "RGBA")

        # Kiểm tra dựng HiDPI (1.25x) cho nền, lời chào, thanh tiến trình và nút có ruy-băng
        backdrop = pack.render_backdrop(1300, 775, scale=1.25)
        self.assertEqual(backdrop.size, (1300, 775))
        self.assertEqual(backdrop.mode, "RGBA")

        greet = pack.render_greeting_banner("Bé Bình (Lớp 4)", max_width=520, scale=1.25)
        self.assertEqual(greet.size, (650, 135))

        bars = {r: pack.render_progress_bar(612, 26, r) for r in (0.0, 0.05, 0.5, 1.0)}
        for r, pbar in bars.items():
            self.assertEqual(pbar.width, 612)
            self.assertGreaterEqual(pbar.height, int(26 * 1.55))
            self.assertEqual(pbar.mode, "RGBA")
        # Chứng minh lớp fill được CROP từ fill_full (không bị kéo dãn ngang khi đổi %):
        # 12px đầu trái của thanh tại 5% và 100% khớp nhau hoàn toàn (chưa bị nút trượt che)
        self.assertEqual(
            bars[0.05].crop((0, 0, 12, bars[0.05].height)).tobytes(),
            bars[1.0].crop((0, 0, 12, bars[1.0].height)).tobytes(),
        )
        self.assertTrue(bool(pack._pb_layer_cache))

        btn_norm = pack.render_glossy_button("blue", 320, 70, "Xin thêm giờ (NT3)", icon_name="icon_clock_plus", state="normal")
        btn_hov = pack.render_glossy_button("blue", 320, 70, "Xin thêm giờ (NT3)", icon_name="icon_clock_plus", state="hover")
        self.assertEqual(btn_norm.size, (320, 70))
        self.assertNotEqual(btn_norm.tobytes(), btn_hov.tobytes())

        btn_rib = pack.render_glossy_button(
            "orange",
            334,
            70,
            "Em nghĩ bị chặn nhầm (NT3)",
            icon_name="icon_alert_orange",
            ribbon_text="Báo lỗi",
        )
        self.assertGreater(btn_rib.height, 70)
        self.assertEqual(btn_rib.height, 70 + pack.ribbon_top_pad(70))

        nav_act = pack.render_sidebar_nav_button(220, 48, "Đồng hồ của em", icon_name="icon_clock", active=True)
        nav_idle = pack.render_sidebar_nav_button(220, 48, "Đồng hồ của em", icon_name="icon_clock", active=False, hovered=True)
        self.assertEqual(nav_act.size, (220, 48))
        self.assertNotEqual(nav_act.tobytes(), nav_idle.tobytes())

        chip = pack.render_gaming_chip("Ngân sách nhóm ứng dụng — gaming: còn 45 phút", max_width=610, height=38)
        self.assertEqual(chip.height, 38)
        self.assertLessEqual(chip.width, 610)

        # Kiểm tra bộ dựng 2 Popup mới (Header bar, cụm Pill 2.5D & Thẻ Radio Card)
        hdr_b = pack.render_popup_header_bar("blue", 480, 52, "Xin thêm giờ — Gửi tới Ba/Mẹ", icon_name="icon_clock")
        hdr_o = pack.render_popup_header_bar("orange", 480, 52, "Báo mục bị chặn nhầm gửi Ba/Mẹ", icon_name="icon_alert_orange")
        self.assertEqual(hdr_b.size, (480, 52))
        self.assertEqual(hdr_o.size, (480, 52))

        pill_0 = pack.render_pill_segment_bar(
            "orange",
            432,
            50,
            [("Trang web (Domain)", "icon_domain"), ("Ứng dụng (App)", "icon_app")],
            selected_index=0,
        )
        pill_1 = pack.render_pill_segment_bar(
            "orange",
            432,
            50,
            [("Trang web (Domain)", "icon_domain"), ("Ứng dụng (App)", "icon_app")],
            selected_index=1,
        )
        self.assertEqual(pill_0.size, (432, 50))
        self.assertNotEqual(pill_0.tobytes(), pill_1.tobytes())

        rc_sel = pack.render_radio_card("blue", 432, 48, "Em đang làm dở bài tập trên máy", icon_name="icon_book_pencil", selected=True)
        rc_unsel = pack.render_radio_card("blue", 432, 48, "Em đang làm dở bài tập trên máy", icon_name="icon_book_pencil", selected=False)
        self.assertEqual(rc_sel.size, (432, 48))
        self.assertNotEqual(rc_sel.tobytes(), rc_unsel.tobytes())

        # Kiểm tra chế độ dự phòng an toàn khi thư mục asset trống
        with tempfile.TemporaryDirectory() as empty_dir:
            fallback = UiAssetPack(Path(empty_dir))
            self.assertEqual(fallback.render_backdrop(640, 360).size, (640, 360))
            self.assertEqual(fallback.render_progress_bar(300, 32, 0.4).width, 300)
            self.assertEqual(fallback.render_glossy_button("red", 200, 48, "Xác nhận gỡ cài đặt").size, (200, 48))
            self.assertEqual(fallback.render_sidebar_nav_button(200, 44, "Minh bạch & An toàn", icon_name="icon_shield_heart", active=True).size, (200, 44))
            self.assertEqual(fallback.render_popup_header_bar("blue", 400, 48, "Test").size, (400, 48))
            self.assertEqual(fallback.render_pill_segment_bar("blue", 360, 44, [("15 phút", None), ("30 phút", None)], 0).size, (360, 44))
            self.assertEqual(fallback.render_radio_card("orange", 360, 48, "Lý do mẫu", selected=True).size, (360, 48))


if __name__ == "__main__":
    unittest.main()
