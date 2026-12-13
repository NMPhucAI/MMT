"""Bộ kiểm thử đơn vị và tích hợp cục bộ cho `agent.net_sync.local_store` (TV1)."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import socketserver
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

from dnslib import A, QTYPE, RCODE, RR

from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.dns_proxy import DnsProxy, query_dns
from agent.net_sync.local_store import (
    AesGcmSecretProtector,
    DpapiSecretProtector,
    LocalStore,
    LocalStoreError,
    PolicyDowngradeError,
    PolicyIntegrityError,
    SCHEMA_VERSION,
    SecretProtectionError,
    hash_device_fingerprint,
)
from agent.shared.contracts import EventRecord, EventType, PolicyPayload, SignedPolicyEnvelope


class _FakeUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        from dnslib import DNSRecord

        query = DNSRecord.parse(data)
        reply = query.reply()
        if query.q.qtype in (QTYPE.A, QTYPE.ANY):
            reply.add_answer(RR(query.q.qname, QTYPE.A, ttl=30, rdata=A("192.0.2.55")))
        sock.sendto(reply.pack(), self.client_address)


class _FakeUpstream(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _FakeUpstreamHandler)


def _make_policy(
    *,
    policy_id: str = "pol-1",
    policy_version: int = 1,
    child_id: str = "child-an",
    weekday_quota_min: int = 90,
) -> PolicyPayload:
    return PolicyPayload(
        policy_id=policy_id,
        policy_version=policy_version,
        child_id=child_id,
        child_display_name="Bé An",
        issued_at_iso="2026-12-10T00:00:00Z",
        weekday_quota_min=weekday_quota_min,
    )


def _make_event(
    *,
    ts: str = "2026-12-10T10:00:00Z",
    device_id: str = "dev-01",
    child_id: str = "child-an",
    event_type: str = EventType.BLOCKED_DOMAIN.value,
    subject: str = "blocked-sim-01.example",
    duration_sec: int = 0,
    policy_id: str = "pol-1",
) -> EventRecord:
    return EventRecord(
        ts=ts,
        device_id=device_id,
        child_id=child_id,
        type=event_type,
        subject=subject,
        duration_sec=duration_sec,
        policy_id=policy_id,
    )


def _read_all_sqlite_disk_bytes(db_path: Path) -> bytes:
    chunks = bytearray()
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(f"{db_path}{suffix}")
        if candidate.exists():
            chunks.extend(candidate.read_bytes())
    return bytes(chunks)


class TestLocalStore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmpdir.name)
        self.db_path = self.tmp_path / "ogk_agent.sqlite3"
        self.aes_key = b"0123456789abcdef0123456789abcdef"
        self.aes_protector = AesGcmSecretProtector(self.aes_key)
        self.hmac_secret = "tv1-lab-hmac-secret-32-bytes-key"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_01_file_initialization_wal_secure_delete_and_reopen_persistence(self) -> None:
        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            self.assertEqual(store.db_path, self.db_path.resolve())
            store.set_sync_state("last_heartbeat_utc", "2026-12-11T03:00:00Z")
            self.assertEqual(store.get_sync_state("last_heartbeat_utc"), "2026-12-11T03:00:00Z")
            self.assertTrue(store.delete_sync_state("last_heartbeat_utc"))
            self.assertIsNone(store.get_sync_state("last_heartbeat_utc"))
            store.set_sync_state("clock_drift_sec", "1.25")

            # Kiểm tra trực tiếp PRAGMA trên kết nối nội bộ
            journal_mode = store._conn.execute("PRAGMA journal_mode").fetchone()[0]
            secure_delete = store._conn.execute("PRAGMA secure_delete").fetchone()[0]
            user_version = store._conn.execute("PRAGMA user_version").fetchone()[0]
            self.assertEqual(str(journal_mode).lower(), "wal")
            self.assertEqual(int(secure_delete), 1)
            self.assertEqual(int(user_version), SCHEMA_VERSION)

        # Đóng và mở lại để xác nhận dữ liệu bền vững trên đĩa
        with LocalStore(self.db_path, protector=self.aes_protector) as reopened:
            self.assertEqual(reopened.get_sync_state("clock_drift_sec"), "1.25")

        # Xác nhận thao tác sau khi đóng sẽ báo lỗi rõ ràng
        with self.assertRaises(LocalStoreError):
            reopened.get_sync_state("clock_drift_sec")

    def test_02_policy_hmac_verify_downgrade_protection_and_tamper_detection(self) -> None:
        p_v1 = _make_policy(policy_id="pol-1", policy_version=1, weekday_quota_min=90)
        p_v2 = _make_policy(policy_id="pol-2", policy_version=2, weekday_quota_min=60)
        env_v1 = SignedPolicyEnvelope.sign(p_v1, self.hmac_secret)
        env_v2 = SignedPolicyEnvelope.sign(p_v2, self.hmac_secret)

        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            self.assertIsNone(store.load_policy(self.hmac_secret))
            self.assertIsNone(store.days_offline())

            # Chữ ký sai phải bị từ chối ngay khi lưu
            bad_env = SignedPolicyEnvelope(payload=p_v1, hmac_sha256="0" * 64)
            with self.assertRaises(PolicyIntegrityError):
                store.save_policy(bad_env, self.hmac_secret)
            self.assertIsNone(store.load_policy(self.hmac_secret))

            # Lưu v2 hợp lệ
            sync_time = "2026-12-01T00:00:00Z"
            saved = store.save_policy(env_v2, self.hmac_secret, synced_at_iso=sync_time)
            self.assertEqual(saved.policy_version, 2)
            loaded = store.load_policy(self.hmac_secret)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.payload.policy_id, "pol-2")
            self.assertEqual(loaded.payload.weekday_quota_min, 60)

            # Kiểm tra tính số ngày ngoại tuyến và touch_policy_sync
            ref_now = datetime(2026, 12, 9, 0, 0, 0, tzinfo=timezone.utc)
            self.assertAlmostEqual(store.days_offline(now=ref_now) or 0.0, 8.0, places=3)
            self.assertTrue(store.touch_policy_sync("2026-12-08T12:00:00Z"))
            self.assertAlmostEqual(store.days_offline(now=ref_now) or 0.0, 0.5, places=3)

            # Chặn hạ phiên bản từ v2 xuống v1 khi cùng child_id
            with self.assertRaises(PolicyDowngradeError):
                store.save_policy(env_v1, self.hmac_secret)

            # Cho phép khi truyền allow_downgrade=True
            store.save_policy(env_v1, self.hmac_secret, allow_downgrade=True)
            self.assertEqual(store.get_policy_info().policy_version, 1)  # type: ignore[union-attr]

        # Giả lập kẻ tấn công mở tệp SQLite trên đĩa và sửa hạn mức trong payload_json (T01)
        raw_conn = sqlite3.connect(str(self.db_path))
        try:
            row = raw_conn.execute("SELECT payload_json FROM policy_cache WHERE id = 1").fetchone()
            tampered_dict = json.loads(row[0])
            tampered_dict["weekday_quota_min"] = 999
            raw_conn.execute(
                "UPDATE policy_cache SET payload_json = ? WHERE id = 1",
                (json.dumps(tampered_dict, ensure_ascii=False, sort_keys=True),),
            )
            raw_conn.commit()
        finally:
            raw_conn.close()

        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            with self.assertRaises(PolicyIntegrityError):
                store.load_policy(self.hmac_secret)

    def test_03_credentials_encryption_at_rest_aes_gcm_and_dpapi(self) -> None:
        secret_access = "OGK_ACCESS_TOKEN_SECRET_9911223344"
        secret_refresh = "OGK_REFRESH_TOKEN_SECRET_5566778899"
        fp_hash = hash_device_fingerprint("WIN-HW-UUID-ABC-123")
        self.assertEqual(len(fp_hash), 64)

        # 1. Kiểm thử AES-GCM + nạp khóa từ biến môi trường
        key_b64 = base64.b64encode(self.aes_key).decode("ascii")
        with mock.patch.dict(os.environ, {"OGK_AES_GCM_KEY_B64": key_b64}):
            env_protector = AesGcmSecretProtector.from_env()
            self.assertEqual(env_protector.scheme, "aes_gcm")

        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            self.assertIsNone(store.load_credentials())
            store.save_credentials(
                device_id="dev-win-01",
                child_id="child-an",
                device_fingerprint_hash=fp_hash,
                hostname="LAPTOP-AN",
                access_token=secret_access,
                refresh_token=secret_refresh,
                token_expires_at="2026-12-11T04:00:00Z",
            )
            creds = store.load_credentials()
            self.assertIsNotNone(creds)
            assert creds is not None
            self.assertEqual(creds.access_token, secret_access)
            self.assertEqual(creds.refresh_token, secret_refresh)
            self.assertEqual(creds.protection_scheme, "aes_gcm")

            # Cập nhật access_token mới, giữ nguyên refresh_token
            new_access = "OGK_ACCESS_TOKEN_ROTATED_77889900"
            updated = store.update_tokens(
                access_token=new_access,
                token_expires_at="2026-12-11T05:00:00Z",
            )
            self.assertEqual(updated.access_token, new_access)
            self.assertEqual(updated.refresh_token, secret_refresh)

        # Kiểm tra trực tiếp byte thô trên đĩa: token bản rõ không được xuất hiện
        disk_bytes = _read_all_sqlite_disk_bytes(self.db_path)
        self.assertNotIn(secret_access.encode("utf-8"), disk_bytes)
        self.assertNotIn(secret_refresh.encode("utf-8"), disk_bytes)
        self.assertNotIn(new_access.encode("utf-8"), disk_bytes)

        # Giải mã bằng khóa AES sai phải phát sinh SecretProtectionError
        wrong_protector = AesGcmSecretProtector(b"fedcba9876543210fedcba9876543210")
        with LocalStore(self.db_path, protector=wrong_protector) as wrong_store:
            with self.assertRaises(SecretProtectionError):
                wrong_store.load_credentials()

        # 2. Kiểm thử Windows DPAPI thật trên Windows
        if sys.platform == "win32":
            dpapi_db = self.tmp_path / "dpapi_agent.sqlite3"
            dpapi_protector = DpapiSecretProtector(local_machine=False)
            self.assertEqual(dpapi_protector.scheme, "dpapi_user")
            with LocalStore(dpapi_db, protector=dpapi_protector) as dpapi_store:
                dpapi_store.save_credentials(
                    device_id="dev-dpapi-01",
                    child_id="child-an",
                    device_fingerprint_hash=fp_hash,
                    hostname="PC-DPAPI",
                    access_token=secret_access,
                    refresh_token=secret_refresh,
                )
                loaded = dpapi_store.load_credentials()
                self.assertIsNotNone(loaded)
                assert loaded is not None
                self.assertEqual(loaded.access_token, secret_access)
                self.assertEqual(loaded.refresh_token, secret_refresh)
                self.assertEqual(loaded.protection_scheme, "dpapi_user")
                self.assertTrue(dpapi_store.clear_credentials())
                self.assertIsNone(dpapi_store.load_credentials())

            dpapi_disk_bytes = _read_all_sqlite_disk_bytes(dpapi_db)
            self.assertNotIn(secret_access.encode("utf-8"), dpapi_disk_bytes)
            self.assertNotIn(secret_refresh.encode("utf-8"), dpapi_disk_bytes)

    def test_04_event_queue_validation_dedup_and_retry_lifecycle(self) -> None:
        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            # Vi phạm NT2 (URL đầy đủ) phải bị chặn trước khi ghi
            bad_url_event = _make_event(subject="https://example.com/secret/page?q=1")
            with self.assertRaises(ValueError):
                store.enqueue_event(bad_url_event)

            # Loại sự kiện không hợp lệ hoặc thời lượng âm phải bị từ chối
            with self.assertRaises(ValueError):
                store.enqueue_event(_make_event(event_type="keystroke_log"))
            with self.assertRaises(ValueError):
                store.enqueue_event(_make_event(duration_sec=-5))
            with self.assertRaises(ValueError):
                store.enqueue_event(_make_event(ts="2026-12-10T10:00:00"))  # thiếu múi giờ

            ev1 = _make_event(ts="2026-12-10T10:00:01Z", subject="alpha-sim.example")
            ev2 = _make_event(ts="2026-12-10T10:00:02Z", subject="beta-sim.example")
            ev3 = _make_event(ts="2026-12-10T10:00:03Z", subject="gamma-sim.example")

            self.assertTrue(store.enqueue_event(ev1))
            # Ghi trùng cùng sự kiện phải được khử trùng bằng idempotency_key
            self.assertFalse(store.enqueue_event(ev1))
            self.assertEqual(store.enqueue_events([ev1, ev2, ev3]), 2)
            self.assertEqual(store.count_events(status="pending"), 3)

            # Lấy lô 2 sự kiện cũ nhất theo thứ tự thời gian
            batch_id_1, items_1 = store.claim_pending_batch(limit=2)
            self.assertEqual(len(items_1), 2)
            self.assertEqual([item.event.subject for item in items_1], ["alpha-sim.example", "beta-sim.example"])
            self.assertTrue(all(item.status == "in_flight" and item.attempt_count == 1 for item in items_1))
            self.assertEqual(store.count_events(status="in_flight"), 2)
            self.assertEqual(store.count_events(status="pending"), 1)

            # Mô phỏng mất phản hồi mạng -> khôi phục in_flight về pending để gửi lại
            requeued = store.requeue_in_flight(batch_id_1)
            self.assertEqual(requeued, 2)
            self.assertEqual(store.count_events(status="pending"), 3)

            # Lấy lại lô mới: giữ nguyên idempotency_key cũ và attempt_count tăng lên 2
            batch_id_2, items_2 = store.claim_pending_batch(limit=2)
            self.assertEqual(
                [item.idempotency_key for item in items_2],
                [item.idempotency_key for item in items_1],
            )
            self.assertTrue(all(item.attempt_count == 2 for item in items_2))

            # Xác nhận 1 mục trong lô, mục còn lại đưa về pending và xác nhận sau
            acked_partial = store.ack_batch(batch_id_2, [items_2[0].idempotency_key])
            self.assertEqual(acked_partial, 1)
            self.assertEqual(store.count_events(status="synced"), 1)
            self.assertEqual(store.count_events(status="in_flight"), 1)

            self.assertEqual(store.requeue_in_flight(), 1)
            batch_id_3, items_3 = store.claim_pending_batch(limit=10)
            self.assertEqual(len(items_3), 2)
            self.assertEqual(store.ack_batch(batch_id_3), 2)
            self.assertEqual(store.count_events(status="synced"), 3)
            self.assertEqual(store.count_events(status="pending"), 0)

    def test_05_retention_90_days_and_immediate_wipe_child_data(self) -> None:
        now = datetime(2026, 12, 11, 0, 0, 0, tzinfo=timezone.utc)
        old_ts = (now - timedelta(days=91)).isoformat().replace("+00:00", "Z")
        recent_ts = (now - timedelta(days=10)).isoformat().replace("+00:00", "Z")
        target_domain = "unique-wiped-domain-98765.example"
        other_domain = "keep-other-child-domain.example"

        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            pol_an = SignedPolicyEnvelope.sign(_make_policy(child_id="child-an"), self.hmac_secret)
            store.save_policy(pol_an, self.hmac_secret)

            store.enqueue_events(
                [
                    _make_event(ts=old_ts, child_id="child-an", subject="expired-91-days.example"),
                    _make_event(ts=recent_ts, child_id="child-an", subject=target_domain),
                    _make_event(ts=recent_ts, child_id="child-binh", subject=other_domain),
                ]
            )
            # Đưa một sự kiện của child-an sang trạng thái synced để kiểm chứng wipe xóa cả pending và synced
            batch_id, claimed = store.claim_pending_batch(limit=10)
            an_keys = [item.idempotency_key for item in claimed if item.event.subject == target_domain]
            store.ack_batch(batch_id, an_keys)
            store.requeue_in_flight(batch_id)

            # Dọn dữ liệu quá 90 ngày chỉ xóa bản ghi 91 ngày tuổi
            purged = store.purge_expired_events(retention_days=90, now=now)
            self.assertEqual(purged, 1)
            self.assertEqual(store.count_events(), 2)

            # Xóa dữ liệu riêng của child-an: giữ lại child-binh, xóa sạch policy và sự kiện của child-an
            summary = store.wipe_child_data("child-an", wipe_policy=True, vacuum=True)
            self.assertEqual(summary.events_deleted, 1)
            self.assertTrue(summary.policy_deleted)
            self.assertFalse(summary.credentials_deleted)
            self.assertTrue(summary.vacuumed)
            self.assertEqual(store.count_events(child_id="child-an"), 0)
            self.assertEqual(store.count_events(child_id="child-binh"), 1)
            self.assertIsNone(store.load_policy(self.hmac_secret))

        # Kiểm tra byte thô trên đĩa: tên miền đã wipe không còn tồn tại trong .sqlite3 và -wal
        disk_bytes = _read_all_sqlite_disk_bytes(self.db_path)
        self.assertNotIn(target_domain.encode("utf-8"), disk_bytes)
        self.assertIn(other_domain.encode("utf-8"), disk_bytes)

    def test_06_integration_with_dns_proxy_persists_valid_events(self) -> None:
        upstream = _FakeUpstream()
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        policy = load_default_policy_6_11()
        with LocalStore(self.db_path, protector=self.aes_protector) as store:
            proxy = DnsProxy(
                policy=policy,
                host="127.0.0.1",
                port=0,
                upstream=upstream.server_address,
                on_event=store.enqueue_event,
                device_id="dev-integration-01",
            )
            proxy.start()
            try:
                host, port = proxy.address
                blocked_reply = query_dns("m.facebook.com", host=host, port=port)
                allowed_reply = query_dns("vi.wikipedia.org", host=host, port=port)
                self.assertEqual(blocked_reply.header.rcode, RCODE.NXDOMAIN)
                self.assertEqual(allowed_reply.header.rcode, RCODE.NOERROR)
            finally:
                proxy.stop()
                upstream.shutdown()
                upstream.server_close()
                up_thread.join(timeout=2)

            _, queued = store.claim_pending_batch(limit=10)
            self.assertEqual(len(queued), 2)
            by_subject = {item.event.subject: item.event for item in queued}
            self.assertIn("facebook.com", by_subject)
            self.assertIn("wikipedia.org", by_subject)
            self.assertEqual(by_subject["facebook.com"].type, EventType.BLOCKED_DOMAIN.value)
            self.assertEqual(by_subject["wikipedia.org"].type, EventType.DOMAIN_QUERY.value)
            for item in queued:
                item.event.validate_strict()
                self.assertEqual(item.idempotency_key, item.event.compute_idempotency_key())

    def test_07_multithreaded_concurrent_writes_and_sync_worker(self) -> None:
        errors: list[Exception] = []
        total_expected = 4 * 25
        acked_total = 0
        acked_lock = threading.Lock()
        writers_done = threading.Event()

        with LocalStore(self.db_path, protector=self.aes_protector) as store:

            def writer(worker_idx: int) -> None:
                try:
                    for seq in range(25):
                        ts = (
                            datetime(2026, 12, 11, 1, worker_idx, seq, tzinfo=timezone.utc)
                            .isoformat()
                            .replace("+00:00", "Z")
                        )
                        store.enqueue_event(
                            _make_event(
                                ts=ts,
                                subject=f"w{worker_idx}-s{seq}.example",
                            )
                        )
                except Exception as exc:
                    errors.append(exc)

            def sync_worker() -> None:
                nonlocal acked_total
                try:
                    while True:
                        batch_id, items = store.claim_pending_batch(limit=10)
                        if items:
                            count = store.ack_batch(batch_id)
                            with acked_lock:
                                acked_total += count
                        elif writers_done.is_set():
                            break
                except Exception as exc:
                    errors.append(exc)

            writer_threads = [threading.Thread(target=writer, args=(idx,)) for idx in range(4)]
            sync_thread = threading.Thread(target=sync_worker)
            sync_thread.start()
            for t in writer_threads:
                t.start()
            for t in writer_threads:
                t.join(timeout=10)
            writers_done.set()
            sync_thread.join(timeout=10)

            self.assertEqual(errors, [])
            self.assertEqual(acked_total, total_expected)
            self.assertEqual(store.count_events(status="synced"), total_expected)
            self.assertEqual(store.count_events(status="pending"), 0)
            self.assertEqual(store.count_events(status="in_flight"), 0)


if __name__ == "__main__":
    unittest.main()
