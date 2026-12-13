# Module `agent/net_sync` (Nhánh 1 - TV1)

## Trách nhiệm của module

Module `agent/net_sync` đảm nhiệm tầng lọc mạng DNS cục bộ, kho lưu trữ SQLite ngoại tuyến và giao thức đồng bộ phía `OGK-Agent`.

- Lọc tên miền gốc và tên miền con qua DNS Proxy UDP/TCP cục bộ (`dns_engine.py`, `dns_proxy.py`), cưỡng chế SafeSearch, xử lý DoH canary/endpoints và đảm bảo ưu tiên tuyệt đối cho danh sách miễn chặn khẩn cấp NT6.
- Quản lý danh mục 220 tên miền phân loại 6 nhóm (`catalog_200.json`) và bộ kiểm thử 60 tên miền an toàn (`test_domains_60.json`).
- Lưu trữ bền vững chính sách đã ký `HMAC-SHA256`, chứng chỉ thiết bị được mã hóa (Windows DPAPI hoặc AES-GCM) và hàng đợi sự kiện 7 trường ngoại tuyến (`local_store.py`).
- Cung cấp hàm giả lập gói chính sách ký HMAC, máy chủ HTTPS giả lập (`mock_server_stub.py`) và kịch bản kiểm chứng F2 đầu-cuối (`demo_dns_f2.py`).
- Thực hiện đồng bộ HTTPS TLS 1.2+ có ghim chứng chỉ SHA-256, ghép đôi thiết bị, làm mới token, nhịp tim 60 giây, đồng bộ lô sự kiện và nạp nóng chính sách (`sync_client.py`).
- Thành phần đang ở trạng thái chưa chốt triển khai (sẽ cập nhật tài liệu trong PR tương ứng): `ws_listener.py` (kênh WebSocket lệnh khẩn dưới 5 giây).

## Quy ước dữ liệu và định danh

- Mọi cấu trúc trao đổi tuân theo hợp đồng dùng chung tại [contracts.py](file:///c:/linhtinh/MMT/agent/shared/contracts.py): `PolicyPayload`, `SignedPolicyEnvelope`, `EventRecord` (đúng 7 trường, cấm URL đầy đủ) và `ContentCategory`.
- Định danh sự kiện chống trùng (`idempotency_key`) là mã băm SHA-256 tính từ `EventRecord.compute_idempotency_key()`.
- Định danh dấu vân tay thiết bị lưu trong SQLite phải là mã băm SHA-256 tạo bởi `hash_device_fingerprint()`.
- Thời gian lưu và trao đổi bắt buộc ở chuẩn ISO-8601 có múi giờ UTC (ví dụ `2026-12-11T03:00:00Z`).
- Đường dẫn cơ sở dữ liệu mặc định lấy từ `AgentConfig.from_env().data_dir / "ogk_agent.sqlite3"` (`local_runtime/agent_data/` khi `OGK_DEV_MODE=1`, `C:\ProgramData\OGK\` khi `OGK_DEV_MODE=0`).

## Thành phần dùng chung giữa các module

### `local_store.py`

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `LocalStore(db_path=None, protector=None, dev_mode=None)` | Quản lý kết nối SQLite chế độ WAL + `secure_delete`, an toàn đa luồng. | `OSError`, `sqlite3.Error`, `SecretProtectionError` |
| `save_policy(envelope, hmac_secret, synced_at_iso=None, allow_downgrade=False)` | Xác minh `HMAC-SHA256` và lưu bản chính sách hợp lệ vào `policy_cache`. | `ValueError`, `PolicyIntegrityError`, `PolicyDowngradeError` |
| `load_policy(hmac_secret)` | Đọc chính sách từ đĩa và xác minh lại `HMAC-SHA256`. | `ValueError`, `PolicyIntegrityError`, `LocalStoreError` |
| `touch_policy_sync(synced_at_iso=None)` / `days_offline(now=None)` | Cập nhật mốc đồng bộ và tính số ngày ngoại tuyến cho chế độ Fail-safe 7 ngày. | `ValueError`, `LocalStoreError` |
| `save_credentials(...)` / `load_credentials()` / `update_tokens(...)` / `clear_credentials()` | Lưu và giải mã cặp token thiết bị bằng `DpapiSecretProtector` hoặc `AesGcmSecretProtector`. | `ValueError`, `SecretProtectionError`, `LocalStoreError` |
| `enqueue_event(event)` / `enqueue_events(events)` | Kiểm tra `validate_strict()` và ghi sự kiện 7 trường vào `event_queue` (khử trùng theo `idempotency_key`). | `ValueError`, `LocalStoreError` |
| `claim_pending_batch(limit=100, batch_id=None)` / `ack_batch(...)` / `requeue_in_flight(...)` | Quản lý vòng đời lô sự kiện `pending -> in_flight -> synced` chịu lỗi mất phản hồi. | `ValueError`, `LocalStoreError` |
| `purge_expired_events(retention_days=90, now=None)` | Xóa sự kiện quá thời hạn lưu trữ 90 ngày. | `ValueError`, `LocalStoreError` |
| `wipe_child_data(child_id=None, wipe_policy=True, wipe_credentials=False, vacuum=True)` | Xóa sạch dữ liệu cục bộ của trẻ kèm `VACUUM` và `wal_checkpoint(TRUNCATE)`. | `LocalStoreError` |

### `dns_engine.py` và `dns_proxy.py`

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `DnsPolicyEvaluator(policy, catalog=None)` | Đánh giá truy vấn DNS theo thứ tự ưu tiên NT6, DoH, SafeSearch, `domain_rules`, `blocked_categories`. | `OSError`, `ValueError` |
| `load_default_catalog()` / `load_default_policy_6_11()` | Nạp danh mục mặc định 220 tên miền và chính sách mặc định cho trẻ 6-11 tuổi. | `OSError`, `ValueError` |
| `DnsProxy(policy, host, port, upstream, catalog, on_decision, on_event, device_id)` | Chạy DNS Proxy UDP/TCP, hỗ trợ `start()`, `stop()`, `update_policy()` và `update_catalog()`. | `ValueError`, `RuntimeError`, `OSError` |
| `query_dns(name, host, port, qtype, tcp, timeout)` | Gửi một truy vấn DNS thử qua UDP hoặc TCP và trả về `DNSRecord`. | `TimeoutError`, `OSError`, `DNSError` |

### `sync_client.py`

Tài liệu API chi tiết được cài đặt tại [sync_client.py](file:///c:/linhtinh/MMT/agent/net_sync/sync_client.py).

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `SyncClientConfig(...)` / `SyncClientConfig.from_env()` | Cấu hình bất biến (HTTPS bắt buộc, danh sách pin SHA-256, khóa HMAC, chu kỳ nhịp tim) và nạp từ biến môi trường. | `ValueError` |
| `normalize_cert_pin(pin)` / `parse_cert_pins(raw)` | Chuẩn hóa chuỗi SHA-256 hex 64 ký tự và phân tích danh sách pin hỗ trợ xoay vòng khóa. | `ValueError` |
| `PinnedHTTPTransport(pinned_cert_sha256, ca_cert_path, verify_ca, limits)` | Transport `httpx` ép buộc HTTPS TLS 1.2+ và kiểm tra mã băm SHA-256 chứng chỉ trước khi gửi byte HTTP. | `ValueError`, `CertificatePinningError` |
| `SyncClient(config, store, on_policy_updated, on_command, http_client)` | Máy khách đồng bộ HTTPS an toàn luồng gắn với `LocalStore` và các callback nạp nóng chính sách/lệnh khẩn. | `ValueError`, `CertificatePinningError` |
| `set_policy_callback(callback)` / `set_command_callback(callback)` | Đăng ký hoặc thay đổi callback nạp nóng chính sách và xử lý lệnh khẩn tại thời gian chạy. | - |
| `resolve_startup_policy()` | Nạp chính sách từ cache hoặc chuyển về chính sách an toàn mặc định 6-11 tuổi khi cache rỗng hoặc hỏng toàn vẹn. | `LocalStoreError` |
| `enroll(enroll_code, raw_fingerprint, hostname=None)` | Ghép đôi thiết bị bằng mã 8 ký tự, băm SHA-256 vân tay phần cứng và lưu token mã hóa vào `LocalStore`. | `ValueError`, `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError` |
| `refresh_tokens()` | Làm mới cặp `access_token` và `refresh_token` khi hết hạn và cập nhật xuống `LocalStore`. | `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError` |
| `fetch_and_apply_policy(synced_at_iso=None, allow_downgrade=False)` | Tải gói chính sách mới, xác minh HMAC-SHA256, chống hạ cấp phiên bản và gọi callback cập nhật. | `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError`, `PolicyIntegrityError`, `PolicyDowngradeError` |
| `send_heartbeat(used_sec_today=0, clock_drift_sec=None)` | Gửi nhịp tim 60 giây, đo độ lệch đồng hồ, tự kéo chính sách mới và xử lý lệnh khẩn (bao gồm `WIPE_CHILD_DATA` và `SYNC_POLICY_NOW`). | `ValueError`, `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError`, `PolicyIntegrityError`, `PolicyDowngradeError` |
| `flush_events(batch_size=None, max_batches=10)` | Đẩy từng lô sự kiện `pending` với `idempotency_key` và hoàn trả `in_flight` về `pending` nếu gặp lỗi. | `ValueError`, `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError` |
| `sync_once(used_sec_today=0)` | Chạy một chu kỳ đồng bộ đầy đủ gồm khôi phục `in_flight`, xóa sự kiện quá hạn, gửi nhịp tim và đẩy lô sự kiện. | `ValueError` |
| `start(used_sec_provider=None)` / `stop(timeout=5.0)` / `close()` | Khởi chạy hoặc dừng luồng nền đồng bộ định kỳ và giải phóng kết nối HTTP nội bộ. | `RuntimeError`, `ValueError` |
| `EnrollResult`, `PolicySyncResult`, `StartupPolicyResult`, `HeartbeatResult`, `EventFlushResult`, `SyncCycleResult` | Các lớp dữ liệu kết quả bất biến trả về từ các phương thức đồng bộ của `SyncClient`. | - |
| `SyncError`, `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError` | Hệ thống ngoại lệ phân loại lỗi ghim chứng chỉ, xác thực, kết nối mạng và giao thức đồng bộ. | - |

### `mock_server_stub.py`

Máy chủ HTTPS giả lập và công cụ sinh chứng chỉ phục vụ kiểm thử nội bộ được cài đặt tại [mock_server_stub.py](file:///c:/linhtinh/MMT/agent/net_sync/mock_server_stub.py).

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `build_signed_mock_policy(secret="dev-hmac-secret")` | Tạo gói chính sách mẫu đã ký `HMAC-SHA256` từ `agent/shared/mock_policy.json`. | `OSError`, `json.JSONDecodeError`, `KeyError` |
| `generate_self_signed_cert(output_dir, common_name, san_ips, san_dns, valid_days)` | Sinh cặp chứng chỉ X.509 tự ký ECDSA P-256 (`server.crt`, `server.key`) và mã SHA-256 DER. | `ValueError`, `OSError` |
| `TlsCertificateMaterial` | Lớp dữ liệu bất biến lưu `cert_path`, `key_path` và chuỗi hex `sha256_hex`. | - |
| `MockSyncServer(host, port, hmac_secret, cert_material, work_dir)` | Máy chủ HTTPS TLS 1.2+ giả lập `/enroll`, `/auth/refresh`, `/commands/heartbeat`, `/policy` và `/events/batch`, hỗ trợ `issue_enroll_code()`, `set_policy()`, `queue_command()`, `expire_access_token()`, `revoke_device()` và `inject_events_failure()`. | `RuntimeError`, `ValueError`, `KeyError`, `OSError` |

## Ví dụ tích hợp `SyncClient`, `LocalStore` và `DnsProxy`

Đoạn mã sau minh họa cách khởi tạo kho lưu trữ, nạp chính sách khởi động an toàn, gắn callback nạp nóng cho DNS Proxy và chạy vòng lặp đồng bộ nền.

```python
from pathlib import Path
from agent.net_sync.dns_proxy import DnsProxy
from agent.net_sync.local_store import LocalStore
from agent.net_sync.sync_client import SyncClient, SyncClientConfig

cfg = SyncClientConfig(
    base_url="https://127.0.0.1:8443",
    pinned_cert_sha256=("<sha256-hex-64-ky-tu>",),
    hmac_secret="thay-bang-khoa-tu-bien-moi-truong",
    ca_cert_path=Path("server.crt"),
)

with LocalStore() as store:
    with SyncClient(cfg, store) as sync:
        creds = store.load_credentials()
        if creds is None:
            creds = sync.enroll("AB12CD34", raw_fingerprint="hw-uuid-001").credentials

        startup = sync.resolve_startup_policy()
        proxy = DnsProxy(
            policy=startup.policy,
            host="127.0.0.1",
            port=8000,
            on_event=store.enqueue_event,
            device_id=creds.device_id,
        )
        proxy.start()
        try:
            sync.set_policy_callback(proxy.update_policy)
            sync.start()
            # ... Agent hoạt động và tự đồng bộ chính sách/sự kiện theo chu kỳ ...
        finally:
            sync.stop()
            proxy.stop()
```

## Lệnh kiểm thử nhanh

```powershell
python -B -W error::ResourceWarning -m unittest tests.unit.test_sync_client -v
python -B -m unittest discover -s tests/unit -v
python -B -m agent.net_sync.demo_dns_f2
```
