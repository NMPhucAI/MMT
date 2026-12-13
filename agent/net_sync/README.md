# Module `agent/net_sync` (Nhánh 1 - TV1)

## Trách nhiệm của module

Module `agent/net_sync` đảm nhiệm tầng lọc mạng DNS cục bộ, kho lưu trữ SQLite ngoại tuyến và giao thức đồng bộ phía `OGK-Agent`.

- Lọc tên miền gốc và tên miền con qua DNS Proxy UDP/TCP cục bộ (`dns_engine.py`, `dns_proxy.py`), cưỡng chế SafeSearch, xử lý DoH canary/endpoints và đảm bảo ưu tiên tuyệt đối cho danh sách miễn chặn khẩn cấp NT6.
- Quản lý danh mục 220 tên miền phân loại 6 nhóm (`catalog_200.json`) và bộ kiểm thử 60 tên miền an toàn (`test_domains_60.json`).
- Lưu trữ bền vững chính sách đã ký `HMAC-SHA256`, chứng chỉ thiết bị được mã hóa (Windows DPAPI hoặc AES-GCM) và hàng đợi sự kiện 7 trường ngoại tuyến (`local_store.py`).
- Cung cấp hàm giả lập gói chính sách ký HMAC (`mock_server_stub.py`) và kịch bản kiểm chứng F2 đầu-cuối (`demo_dns_f2.py`).
- Các thành phần đang ở trạng thái chưa chốt triển khai (sẽ cập nhật tài liệu trong PR tương ứng): `sync_client.py` (HTTPS + Certificate Pinning + Heartbeat) và `ws_listener.py` (kênh WebSocket lệnh khẩn dưới 5 giây).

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

## Ví dụ tích hợp `DnsProxy` và `LocalStore`

```python
from agent.net_sync.dns_engine import load_default_policy_6_11
from agent.net_sync.dns_proxy import DnsProxy
from agent.net_sync.local_store import LocalStore
from agent.shared.contracts import SignedPolicyEnvelope

hmac_secret = "thay-bang-khoa-tu-bien-moi-truong"
policy = load_default_policy_6_11()

with LocalStore() as store:
    store.save_policy(SignedPolicyEnvelope.sign(policy, hmac_secret), hmac_secret)
    verified = store.load_policy(hmac_secret)
    assert verified is not None

    proxy = DnsProxy(
        policy=verified.payload,
        host="127.0.0.1",
        port=8000,
        on_event=store.enqueue_event,
        device_id="dev-win-01",
    )
    proxy.start()
    try:
        batch_id, items = store.claim_pending_batch(limit=50)
        if items:
            store.ack_batch(batch_id)
    finally:
        proxy.stop()
```

## Lệnh kiểm thử nhanh

```powershell
python -B -m unittest discover -s tests/unit -v
python -B -m agent.net_sync.demo_dns_f2
```
