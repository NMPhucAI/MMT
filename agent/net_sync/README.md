# Module `agent/net_sync` (Nhánh 1 - TV1)

## Trách nhiệm của module

Module `agent/net_sync` đảm nhiệm tầng lọc mạng DNS cục bộ, kho lưu trữ SQLite ngoại tuyến và giao thức đồng bộ phía `OGK-Agent`.

- Lọc tên miền gốc và tên miền con qua DNS Proxy UDP/TCP cục bộ (`dns_engine.py`, `dns_proxy.py`), cưỡng chế SafeSearch, xử lý DoH canary/endpoints và đảm bảo ưu tiên tuyệt đối cho danh sách miễn chặn khẩn cấp NT6.
- Quản lý danh mục 220 tên miền phân loại 6 nhóm (`catalog_200.json`) và bộ kiểm thử 60 tên miền an toàn (`test_domains_60.json`).
- Lưu trữ bền vững chính sách đã ký `HMAC-SHA256`, chứng chỉ thiết bị được mã hóa (Windows DPAPI hoặc AES-GCM) và hàng đợi sự kiện 7 trường ngoại tuyến (`local_store.py`).
- Cung cấp hàm giả lập gói chính sách ký HMAC, máy chủ HTTPS giả lập (`mock_server_stub.py`) và kịch bản kiểm chứng F2 đầu-cuối (`demo_dns_f2.py`).
- Thực hiện đồng bộ HTTPS TLS 1.2+ có ghim chứng chỉ SHA-256, ghép đôi thiết bị, làm mới token, nhịp tim 60 giây, đồng bộ lô sự kiện và nạp nóng chính sách (`sync_client.py`).
- Lắng nghe lệnh khẩn thời gian thực dưới 5 giây qua kênh WSS TLS 1.2+ có ghim chứng chỉ SHA-256 trên event loop `asyncio` đơn luồng, chỉ gửi `ack` sau khi thực thi thành công, giới hạn tối đa một lần refresh token cho mỗi đợt bị từ chối xác thực, tự kết nối lại và xử lý `wipe_child_data` / `sync_policy_now` (`ws_listener.py`).
- Cung cấp script PowerShell khóa DNS card mạng về `127.0.0.1` cùng Windows Defender Firewall chặn DNS/DoT chiều ra và script khôi phục giữ đúng chế độ `Automatic`/`Static` theo `InterfaceGuid` với ghi sao lưu nguyên tử (`scripts/dns_backup_common.ps1`, `scripts/lock_dns_firewall.ps1`, `scripts/restore_dns_firewall.ps1`).
- Cung cấp script đo hiệu năng M4 (`benchmark_m4.py`) lấy thống kê `p50`/`p95` cho độ trễ DNS, độ trễ áp dụng policy qua WSS so với Heartbeat theo cùng biên đo (`server_publish_to_agent_applied_and_stored`), bộ nhớ RSS và CPU tiến trình.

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

### `ws_listener.py`

Tài liệu API chi tiết được cài đặt tại [ws_listener.py](file:///c:/linhtinh/MMT/agent/net_sync/ws_listener.py).

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `WsListenerConfig(...)` / `from_sync_config(sync_cfg)` / `from_env()` | Cấu hình bất biến (ép `wss://`, danh sách pin SHA-256, CA, timeout, chu kỳ `ping`, backoff reconnect). | `ValueError` |
| `WsListener(config, store, sync_client, on_command, on_command_observed, on_policy_updated, on_state_change, connect_fn)` | Máy khách WebSocket TLS 1.2+ có ghim chứng chỉ SHA-256 trước HTTP Upgrade, mặc định chạy `websockets.asyncio.client` (`websockets>=15.0` với `proxy=None`) trên event loop đơn luồng, xác thực bằng header `Authorization: Bearer`. Chỉ gửi `ack` sau khi thực thi thành công và giới hạn một lần refresh cho mỗi đợt bị từ chối xác thực (`401`/`403`/`4401`) cho tới khi có bằng chứng phiên hợp lệ (`pong` hoặc lệnh hợp lệ). | `ValueError` |
| `start()` / `stop(timeout=5.0)` / `close()` | Khởi chạy hoặc dừng luồng lắng nghe nền an toàn (ngắt chờ backoff ngay lập tức) và đóng sạch socket/event loop. | `RuntimeError`, `ValueError` |
| `verify_connection_once()` | Kiểm tra một lần bắt tay TLS pinning, xác thực Bearer và cặp `ping`/`pong`. | `CertificatePinningError`, `SyncAuthError`, `SyncNetworkError`, `SyncProtocolError` |
| `build_ws_url(device_id)` / `wait_connected(timeout=5.0)` / `get_state()` / `get_command_error(cmd_id)` | Dựng URL thiết bị, chờ phiên đã xác minh sẵn sàng, đọc trạng thái `WsListenerState` (có `last_command_error`) và tra cứu lỗi thực thi theo `cmd_id`. | `ValueError` |
| `set_command_callback` / `set_command_observer_callback` / `set_policy_callback` / `set_state_callback` | Cập nhật handler thực thi bắt buộc, callback chỉ quan sát sau thành công, callback nạp nóng chính sách và callback theo dõi trạng thái kết nối. | - |
| `WsCommandEvent` / `WsListenerState` | Các lớp dữ liệu bất biến cho lệnh khẩn nhận được (lưu ID đã thành công trước khi gửi `ack`, khử trùng 256 `cmd_id` gần nhất) và trạng thái listener. | - |
| `VALID_URGENT_COMMAND_TYPES` | Tập hằng số 6 loại lệnh khẩn hợp lệ theo `UrgentCommandType`. | - |

Lưu ý giới hạn giao thức TV3 hiện tại: phía `OGK-Server` chuyển lệnh đã gửi sang trạng thái `delivered` và heartbeat chỉ trả các lệnh `pending`.
Vì vậy khi lệnh thất bại chưa được gửi `ack`, `WsListener` bảo đảm không đánh dấu thành công, ghi nhận lỗi theo `cmd_id` và sẽ thực thi lại nếu nhận lại cùng `cmd_id`, nhưng server chưa tự động phát lại lệnh `delivered`.

### `scripts/` và `benchmark_m4.py`

| Tệp | Chức năng chính |
|---|---|
| [dns_backup_common.ps1](file:///c:/linhtinh/MMT/agent/net_sync/scripts/dns_backup_common.ps1) | Các hàm bọc cmdlet hệ thống và logic thuần quản lý backup DNS schema v2 (`InterfaceGuid`, chế độ `Automatic`/`Static` đọc từ registry `Tcpip`/`Tcpip6` `NameServer` riêng cho IPv4 và IPv6), kiểm tra địa chỉ IP và `AddressFamily` (đủ 4 octet IPv4, hỗ trợ IPv6 rút gọn/scope ID, từ chối null/trống/sai kiểu cho cả v1 và v2), ghi nguyên tử có đọc kiểm tra lại và đọc tương thích ngược backup v1 cũ. |
| [lock_dns_firewall.ps1](file:///c:/linhtinh/MMT/agent/net_sync/scripts/lock_dns_firewall.ps1) | Đọc và hợp nhất bản sao DNS gốc theo `InterfaceGuid` (không ghi đè card cũ bằng `127.0.0.1`, cảnh báo nếu `-ForceBackup` lưu lại DNS loopback), ghi nguyên tử và xác minh xong trước khi đổi DNS hay Firewall; dừng khóa nếu người dùng từ chối bước tạo thư mục hoặc ghi backup bắt buộc (vẫn giữ `-WhatIf` ở chế độ mô phỏng). Mặc định dùng `-LocalUser` SDDL loại trừ `LocalSystem` vì luật Block của Windows Firewall luôn ưu tiên hơn Allow. |
| [restore_dns_firewall.ps1](file:///c:/linhtinh/MMT/agent/net_sync/scripts/restore_dns_firewall.ps1) | Đọc, xác minh schema backup, khớp card theo `InterfaceGuid` (v1 khớp theo tên card) và lập danh sách thao tác trước khi xóa luật nhóm `OGK-DNS-Guard` hoặc ghi DNS; giữ nguyên DNS/Firewall/backup nếu file lỗi hoặc không có card khớp `-InterfaceAlias`. Chỉ đánh dấu card hoàn tất khi cả IPv4 và IPv6 được thực thi và xác minh thành công, giữ nguyên bản ghi gốc nếu bị từ chối/lỗi ngay cả khi truyền `-RemoveBackup`. |
| [benchmark_m4.py](file:///c:/linhtinh/MMT/agent/net_sync/benchmark_m4.py) | Đo lường M4 với `N = 50` mẫu mặc định (hỗ trợ `--offline-mock`, `--samples`, `--upstream-host`, `--output-json`). Cả WSS (`sync_policy_now`, gồm cả bước gửi WSS có hủy future quá hạn) và Heartbeat (`send_heartbeat()` tức thời) đo cùng biên `server_publish_to_agent_applied_and_stored` với một đồng hồ monotonic và hạn chót thống nhất cho toàn bộ mẫu, chuẩn hóa lỗi thành `PolicyBenchmarkError`; báo cáo JSON/Markdown ghi rõ chế độ Heartbeat chưa bao gồm thời gian chờ chu kỳ 60 giây. |

### `mock_server_stub.py`

Máy chủ HTTPS giả lập và công cụ sinh chứng chỉ phục vụ kiểm thử nội bộ được cài đặt tại [mock_server_stub.py](file:///c:/linhtinh/MMT/agent/net_sync/mock_server_stub.py).

| Lớp / Hàm | Chức năng chính | Lỗi có thể phát sinh |
|---|---|---|
| `build_signed_mock_policy(secret="dev-hmac-secret")` | Tạo gói chính sách mẫu đã ký `HMAC-SHA256` từ `agent/shared/mock_policy.json`. | `OSError`, `json.JSONDecodeError`, `KeyError` |
| `generate_self_signed_cert(output_dir, common_name, san_ips, san_dns, valid_days)` | Sinh cặp chứng chỉ X.509 tự ký ECDSA P-256 (`server.crt`, `server.key`) và mã SHA-256 DER. | `ValueError`, `OSError` |
| `TlsCertificateMaterial` | Lớp dữ liệu bất biến lưu `cert_path`, `key_path` và chuỗi hex `sha256_hex`. | - |
| `MockSyncServer(host, port, hmac_secret, cert_material, work_dir)` | Máy chủ HTTPS TLS 1.2+ giả lập `/enroll`, `/auth/refresh`, `/commands/heartbeat`, `/policy` và `/events/batch`, hỗ trợ `issue_enroll_code()`, `set_policy()`, `queue_command()`, `expire_access_token()`, `revoke_device()` và `inject_events_failure()`. | `RuntimeError`, `ValueError`, `KeyError`, `OSError` |

## Ví dụ tích hợp `SyncClient`, `WsListener`, `LocalStore` và `DnsProxy`

Đoạn mã sau minh họa cách khởi tạo kho lưu trữ, nạp chính sách khởi động an toàn, gắn callback nạp nóng cho DNS Proxy, chạy vòng lặp đồng bộ nền và kênh WebSocket nhận lệnh khẩn.

```python
from pathlib import Path
from agent.net_sync.dns_proxy import DnsProxy
from agent.net_sync.local_store import LocalStore
from agent.net_sync.sync_client import SyncClient, SyncClientConfig
from agent.net_sync.ws_listener import WsListener, WsListenerConfig

cfg = SyncClientConfig(
    base_url="https://127.0.0.1:8443",
    pinned_cert_sha256=("<sha256-hex-64-ky-tu>",),
    hmac_secret="thay-bang-khoa-tu-bien-moi-truong",
    ca_cert_path=Path("server.crt"),
)
ws_cfg = WsListenerConfig.from_sync_config(cfg)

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
        with WsListener(ws_cfg, store, sync_client=sync, on_policy_updated=proxy.update_policy) as ws:
            try:
                sync.set_policy_callback(proxy.update_policy)
                sync.start()
                ws.start()
                # ... Agent hoạt động, tự đồng bộ chính sách/sự kiện và nhận lệnh khẩn ...
            finally:
                ws.stop()
                sync.stop()
                proxy.stop()
```

Lưu ý: nếu đăng ký cùng hàm `proxy.update_policy` cho cả `SyncClient` và `WsListener`, lệnh `sync_policy_now` sẽ nạp nóng chính sách hai lần liên tiếp nhưng vẫn an toàn (idempotent).
Nếu muốn tránh nạp lại trùng, chỉ truyền `on_policy_updated` ở `SyncClient` và gọi callback mặc định khi `wipe_child_data` trong `on_command`.

## Lệnh kiểm thử nhanh

```powershell
python -B -W error::ResourceWarning -m unittest tests.unit.test_ws_listener tests.unit.test_benchmark_m4 -v
python -B -W error::ResourceWarning -m unittest tests.unit.test_sync_client -v
python -B -m unittest discover -s tests/unit -v
python -B -m unittest discover -s tests/integration -v
python -B -m agent.net_sync.demo_dns_f2
python -B -m agent.net_sync.benchmark_m4 --samples 50 --offline-mock
$ProgressPreference = 'SilentlyContinue'; Import-Module Pester -RequiredVersion 3.4.0; Invoke-Pester -Script tests/unit/test_dns_firewall_scripts.Tests.ps1 -PassThru
```
