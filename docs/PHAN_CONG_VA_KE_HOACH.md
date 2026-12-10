# KẾ HOẠCH PHÂN CÔNG ĐỘC LẬP & ĐẶC TẢ HỢP ĐỒNG DỰ ÁN OGK (03 SINH VIÊN — 06 TUẦN)

> **Mục tiêu cốt lõi:** Chia đều khối lượng **33.3% – 33.3% – 33.3%** cho 3 thành viên có nền tảng Python tương đồng, đảm bảo **từ Tuần 1 đến hết Tuần 3 không ai phải chờ code của ai**, không xung đột Git (mỗi người sở hữu thư mục riêng), bao phủ **100% yêu cầu BẮT BUỘC + trọn bộ NÊN CÓ + điểm cộng nhẹ**, và mỗi cá nhân đều nắm vững một mảng kỹ thuật mạng/bảo mật/hệ thống để trả lời **vấn đáp cá nhân**.

---

## 1. Nguyên tắc "Không Chờ Đợi Nhau" (Zero-Blocking Architecture)

Thay vì đợi Server xong mới làm Agent hay đợi Agent xong mới làm UI, nhóm khóa cứng tệp hợp đồng [agent/shared/contracts.py](../agent/shared/contracts.py) ngay Ngày 1 và tách biên giới bằng **3 lớp giả lập (Mock)**:

1. **Ranh giới 1 (`Server ↔ Agent Sync`):**
   - Hợp đồng: `SignedPolicyEnvelope` (ký `HMAC-SHA256`), `EventRecord` (đúng 7 trường chuẩn F3), `UrgentCommandType`.
   - Cách làm độc lập: **TV1** chạy [mock_server_stub.py](../agent/net_sync/mock_server_stub.py) để tự test đồng bộ/WebSocket; **TV3** chạy [seed_demo.py](../server/seed_demo.py) để bơm dữ liệu mẫu vào SQLite làm xong toàn bộ API & biểu đồ Dashboard mà không cần Agent thật.
2. **Ranh giới 2 (`Agent Network/Cache ↔ Agent OS/Enforcer`):**
   - Hợp đồng: Tệp JSON chính sách chuẩn [mock_policy.json](../agent/shared/mock_policy.json) và hàng đợi sự kiện cục bộ `EventRecord`.
   - Cách làm độc lập: **TV1** nạp thẳng `mock_policy.json` vào `DnsPolicyEvaluator` để lọc DNS cổng `8000`/`53`; **TV2** nạp thẳng `mock_policy.json` vào `ScreenTimeAccountant` & `AppController` để đếm giờ, chặn `.exe` bằng `SHA-256` và hiển thị `Tray UI`.
3. **Ranh giới 3 (`Windows Service SYSTEM ↔ Tray UI User`):**
   - Hợp đồng: HTTP nội bộ `http://127.0.0.1:17890` kèm Header `X-OGK-Local-Token`.
   - Cách làm độc lập: **TV2** sở hữu trọn vẹn cả 2 đầu của kênh IPC này nên tự chủ 100%.

### Quy tắc Phân vùng Git (Chống Merge Conflict tuyệt đối)
| Thành viên | Thư mục được toàn quyền sửa đổi | Tệp kiểm thử riêng | Tệp cấm tự ý sửa một mình |
|---|---|---|---|
| **Thành viên 1 (TV1)** | `/agent/net_sync/` | `/tests/unit/test_tv1_dns_and_sync.py` | `/agent/shared/contracts.py` (chỉ sửa khi cả 3 đồng ý) |
| **Thành viên 2 (TV2)** | `/agent/os_tray/` | `/tests/unit/test_tv2_time_and_app.py` | `/agent/shared/contracts.py` |
| **Thành viên 3 (TV3)** | `/server/`, `/dashboard/` | `/tests/unit/test_tv3_auth_and_security.py` | `/agent/shared/contracts.py` |

---

## 2. Phân công Chi tiết Từng Thành viên (Đầy đủ Code + Test + Báo cáo + Vấn đáp)

### THÀNH VIÊN 1 — Phụ trách Mạng DNS, Giao thức Đồng bộ Agent & Thực nghiệm Mạng (33.3%)

#### A. Hạng mục Mã nguồn (`/agent/net_sync/`)
1. **DNS Proxy cục bộ `127.0.0.1:53` (`dns_proxy.py` + `dns_engine.py`):**
   - Lắng nghe UDP & TCP cổng `53` (hoặc `8000` khi `OGK_DEV_MODE=1`) bằng `dnslib`, chuyển tiếp truy vấn hợp lệ lên Upstream DNS (`1.1.1.1`/`8.8.8.8`) có bộ nhớ đệm TTL ngắn.
   - Chặn chính xác tên miền gốc và toàn bộ tên miền con (`*.domain`) với tỉ lệ chặn `≥ 95%` trên 50 miền test và `0%` dương tính giả trên 20 miền giáo dục (F2).
   - **Ưu tiên tuyệt đối NT6:** Miễn chặn cứng mọi lúc cho `tongdai111.vn`, cổng trường học, dịch vụ khẩn cấp.
   - **Cưỡng chế SafeSearch (F2 — BẮT BUỘC):** Trả bản ghi CNAME/IP ép `forcesafesearch.google.com`, `strict.bing.com` (kiểm chứng được bằng `nslookup` và trình duyệt).
   - **Đối phó DoH & Đổi DNS thủ công (F2 — NÊN CÓ):** Trả `NXDOMAIN` cho miền canary (`use-application-dns.net`), chặn danh sách điểm cuối DoH phổ biến (`dns.google`, `cloudflare-dns.com`...), viết script PowerShell khóa DNS card mạng về `127.0.0.1` + Windows Firewall chặn cổng `53/853` chiều ra trừ tiến trình Python của Service.
2. **Dữ liệu Phân loại & Bộ Kiểm thử An toàn (`catalog_200.json`, `test_domains_60.json`):**
   - Xây dựng danh mục **≥ 200 mục** chia đủ 6 nhóm (*giáo dục, giải trí, mạng xã hội, trò chơi, không phù hợp lứa tuổi, chưa phân loại*) kèm chính sách mặc định cho trẻ 6–11 tuổi.
   - Chuẩn bị bộ **60 tên miền kiểm thử chuẩn Phụ lục** (20 giáo dục + 10 giải trí thiếu nhi + 8 MXH + 7 game + 5 DoH + 10 miền mô phỏng `.example`/tự tạo). **TUYỆT ĐỐI không chứa tên miền người lớn thật (tránh bị trừ 10 điểm!).**
3. **Giao thức Đồng bộ, WebSocket & Kho SQLite cục bộ (`sync_client.py`, `ws_listener.py`, `local_store.py`):**
   - Ghép đôi thiết bị bằng mã 8 ký tự kèm `device_fingerprint`; lưu `access_token` (15p) + `refresh_token` mã hóa bằng Windows **DPAPI** / AES-GCM.
   - Kết nối HTTPS TLS 1.2+ có **ghim chứng chỉ (Certificate Pinning — F5)**, từ chối kết nối ngay nếu SHA-256 chứng chỉ Server sai khác.
   - Nhịp tim **Heartbeat 60s**: gửi trạng thái + `policy_version`, nếu lệch gọi `GET /policy` và **kiểm tra chữ ký HMAC-SHA256** trước khi lưu vào SQLite cục bộ.
   - Kết nối **WebSocket nhận lệnh khẩn `< 5s`** (`lock_now`, `unlock`, `add_time_15m`, `parent_pause_2h`, `wipe_child_data`).
   - Hàng đợi sự kiện ngoại tuyến trong SQLite cục bộ, đẩy theo lô kèm `idempotency_key` khi có mạng lại; xóa sạch tức thời khi nhận lệnh `wipe_child_data` (F3).

#### B. Kiểm thử & Báo cáo của TV1
- Viết ≥ 6 unit test trong `test_tv1_dns_and_sync.py` + đồng chủ trì kịch bản tích hợp `IT-01`, `IT-03`, `IT-05`.
- Viết chính các mục **M1** (Sơ đồ gói tin + ảnh chụp Wireshark), **M2** (Bảng so sánh 4 phương án chặn theo 5 tiêu chí), **M3** (5 kỹ thuật vượt rào tầng mạng: đổi DNS, DoH, DoT, VPN, IP trực tiếp) và **M4** (Đo CPU/RAM, độ trễ DNS `p50/p95` ≥ 30 mẫu, độ trễ áp policy) trong `BaoCaoKyThuatMang.pdf`.
- Chương 2 (Giao thức đồng bộ & Cơ chế lọc DNS) trong `BaoCao.docx`.

---

### THÀNH VIÊN 2 — Phụ trách Hệ thống Windows, Quản lý Thời gian/Tiến trình & Tray UI Minh bạch (33.3%)

#### A. Hạng mục Mã nguồn (`/agent/os_tray/`)
1. **Windows Service & Đặc quyền Cục bộ (`win_service.py`, `INSTALL_SERVICE.md`):**
   - Đóng gói dịch vụ chạy dưới `LocalSystem` bằng `pywin32` (`win32serviceutil`), cấu hình **SCM Service Recovery Options** tự khởi động lại trong vài giây nếu bị kết thúc bất thường.
   - Thiết lập phân quyền ACL cho thư mục `C:\ProgramData\OGK` sao cho chỉ `SYSTEM` và `Administrators` có quyền ghi; hướng dẫn tạo tài khoản Windows chuẩn (Standard User) cho trẻ (F5).
   - **Cơ chế chống lạm dụng Stalkerware bắt buộc (F5 & NT1):** Kiểm tra sự hiện diện của `Tray UI` khi có phiên trẻ đăng nhập hoạt động; **nếu không thể hiển thị biểu tượng khay hệ thống, Agent phải tự dừng thực thi và ghi log rõ ràng**.
2. **Bộ Đếm Thời gian Thực, Lịch 7×48 & Chống Chỉnh Giờ (`time_enforcer.py`, `enforcer_core.py`):**
   - Quản lý hạn mức theo ngày riêng cho **ngày thường và cuối tuần**, cộng thêm **ngân sách theo nhóm ứng dụng** (NÊN CÓ — ví dụ Học tập không giới hạn, Trò chơi 45 phút).
   - Thực thi ma trận lịch tuần **7×48 (độ phân giải 30 phút)**, ngoài khung giờ cho phép khóa máy trong **< 5 giây** (dùng `WTSDisconnectSession` / `LockWorkStation` không bao giờ chặn màn hình khẩn cấp hệ điều hành - NT6).
   - Đếm thời gian thực dùng sai số `≤ ±30 giây/giờ`: dừng cộng giờ khi màn hình đang khóa hoặc không có thao tác chuột/phím quá **5 phút** (`GetLastInputInfo`).
   - Phát cảnh báo ở các mốc **10, 5, 1 phút** kèm **60 giây ân hạn** đếm ngược để trẻ kịp lưu bài học.
   - **Chống chỉnh đồng hồ hệ thống (F1, M6):** Dùng `time.monotonic()` đối chiếu với giờ hệ thống và giờ Server mỗi nhịp tim; lùi giờ 3 tiếng không làm tăng thêm 1 giây quota nào và phát sinh sự kiện cảnh báo.
   - Thực thi chế độ hết hạn **Fail-safe phân tầng sau 7 ngày ngoại tuyến** (Mục 4.3).
3. **Kiểm soát Ứng dụng bằng SHA-256 (`app_controller.py`):**
   - Dùng `psutil` theo dõi tiến trình mới, tính và cache mã băm **SHA-256** của tệp `.exe` (đổi tên `notepad.exe` thành `game.exe` vẫn nhận diện chính xác — F2).
   - Khi chặn: kết thúc tiến trình và gọi ngay cửa sổ giải thích rõ **lý do + ai đặt luật** (NT4, không bao giờ tắt im lặng!).
4. **Giao diện Khay hệ thống cho Trẻ & IPC cục bộ (`ipc_bridge.py`, `tray_app.py`):**
   - Kênh HTTP nội bộ `127.0.0.1:17890` có Local Token xác thực giữa Service và Tray UI.
   - `pystray` + `CustomTkinter`: Icon luôn hiện + thông báo lúc khởi động (NT1); đồng hồ thời gian còn lại; nút **"Xin thêm giờ"** và **"Em nghĩ trang này bị chặn nhầm"** gửi lên phụ huynh và hiển thị phản hồi (NT3).
   - Cửa sổ **"Ứng dụng này ghi nhận gì về em"** (văn phong học sinh cấp 1 - NT1), cửa sổ **"Hôm nay em đã dùng gì"** + xem nhật ký đổi luật của bố mẹ (NT5).
   - Tính năng **Nhắc nghỉ mắt 20-20-20** (CÓ THÌ TỐT - F3) và hộp thoại **Gỡ cài đặt hợp pháp bằng mật khẩu phụ huynh** có ghi sự kiện gỡ (NÊN CÓ - F4).

#### B. Kiểm thử & Báo cáo của TV2
- Viết ≥ 6 unit test trong `test_tv2_time_and_app.py` + đồng chủ trì kịch bản tích hợp `IT-02`, `IT-04`.
- Viết chính các mục **M3** (4 kỹ thuật vượt rào mức hệ điều hành: Safe Mode, Boot USB, tài khoản Windows khác, kill tiến trình), **M5** (Khả năng chịu lỗi 3 kịch bản: mất mạng, tắt server, kill agent + thời gian hồi phục) và **M6** (Đồng bộ thời gian & Monotonic clock) trong `BaoCaoKyThuatMang.pdf`.
- Chương 3 (Kiến trúc Agent trên Windows & Trải nghiệm minh bạch cho trẻ) trong `BaoCao.docx` + viết `/README.md` cài đặt máy sạch 15 phút.

---

### THÀNH VIÊN 3 — Phụ trách OGK-Server, Bảo mật/Pháp lý & Web Dashboard Phụ huynh/Trẻ (33.3%)

#### A. Hạng mục Mã nguồn (`/server/` & `/dashboard/`)
1. **OGK-Server Core & Mô hình Dữ liệu `1:n:m` (`server/app.py`, `models.py`, `routers/`):**
   - FastAPI + Uvicorn chạy **TLS 1.2+** (kèm script sinh chứng chỉ CA tự ký cho IP LAN/Tailscale phòng lab) + SQLite chế độ **WAL** + SQLAlchemy + Migration + `seed_demo.py`.
   - Mô hình dữ liệu chuẩn `1 phụ huynh : n trẻ : m thiết bị` (F4); phân trang và giới hạn tần suất (**Rate Limit** theo IP).
   - Hiện thực đầy đủ nhóm endpoint chuẩn mục 4.1:
     - `/auth`: Đăng ký, đăng nhập, đăng xuất hủy phiên, TOTP 2FA tùy chọn.
     - `/enroll`: Sinh mã ghép 8 ký tự (hết hạn cứng 10 phút, ghi nhận dấu mốc đồng ý của cha mẹ theo Nghị định 13/2023), cấp `device_id` + `access_token` (15p) + `refresh_token` + thu hồi khi gỡ thiết bị.
     - `/policy`: Phát hành chính sách đánh số `policy_version` tăng dần kèm chữ ký toàn vẹn **HMAC-SHA256**.
     - `/events`: Nhận sự kiện theo lô (kiểm tra chặt đúng 7 trường F3, chống trùng bằng `idempotency_key`), **tác vụ nền tự động xóa dữ liệu quá 90 ngày** và API **"Xóa toàn bộ dữ liệu của con tôi"** (xóa trên Server + đẩy lệnh xóa cache xuống Agent).
     - `/commands` & **WebSocket `/ws/devices/{device_id}`**: Đẩy lệnh khẩn `< 5 giây` (*Khóa ngay*, *Mở khóa*, *+15 phút*, *Tạm nghỉ 2 giờ*) và xử lý yêu cầu xin giờ/báo chặn nhầm từ trẻ.
     - `/reports` & `/audit`: Thống kê ngày/tuần, Top 10 app/domain, số lần chặn, xuất **CSV/PDF** (NÊN CÓ - F3); ghi **Nhật ký kiểm toán** mọi thay đổi chính sách (*ai, lúc nào, từ IP nào, giá trị cũ → mới*).
2. **Bảo mật & Phân quyền Chống IDOR (F5 — BẮT BUỘC):**
   - Băm mật khẩu bằng **Argon2id** (`argon2-cffi`), bắt buộc `≥ 10 ký tự`, **khóa tạm 15 phút sau 5 lần đăng nhập sai**.
   - Phiên làm việc dùng Cookie `HttpOnly`, `Secure`, `SameSite=Lax`, hạn 12 giờ, chống **CSRF** cho mọi thao tác ghi.
   - Mã hóa trường nhạy cảm trong DB bằng **AES-GCM** (khóa lấy từ biến môi trường, không hardcode); băm bí mật thiết bị.
   - Phân quyền 3 vai trò (`parent`, `child-view`, `admin`) có kiểm tra `parent_id` / `child_id` trực tiếp ở câu truy vấn SQL để chống **IDOR**.
3. **Web Dashboard Phụ huynh & Màn hình Minh bạch cho Trẻ (`/dashboard/` — Jinja2 + HTMX + Chart.js):**
   - Giao diện responsive dùng mượt trên **trình duyệt điện thoại**: quản lý trẻ/thiết bị, tạo mã ghép 8 ký tự, chỉnh quota ngày thường/cuối tuần & ngân sách nhóm app, bấm chọn lưới lịch tuần `7×48`, bật/tắt nhóm nội dung, bấm lệnh khẩn 1 chạm, duyệt yêu cầu của con, xem biểu đồ trực quan, tải báo cáo tuần CSV, nút xóa toàn bộ dữ liệu.
   - Chế độ xem dành cho trẻ (`child-view` — NT5, F3): Trang **"Hôm nay em đã dùng gì"** (ngôn ngữ thân thiện, minh họa trực quan) và bảng lịch sử thay đổi luật của phụ huynh.

#### B. Kiểm thử & Báo cáo của TV3
- Viết ≥ 6 unit test trong `test_tv3_auth_and_security.py` + viết khung runner kiểm thử tích hợp API/WebSocket.
- Hoàn thiện trọn vẹn `/docs/PRIVACY.md` (bảng dữ liệu + bản cho trẻ tiểu học, ánh xạ Luật Trẻ em 2016 & Nghị định 13/2023/NĐ-CP) và `/docs/THREATMODEL.md` (STRIDE ≥ 8 mối đe dọa + ASVS).
- Chương 1 (Tổng quan, Triết lý minh bạch NT1–NT6 & Khung pháp lý Việt Nam — LO5) và Chương 4 (Thiết kế Server, Bảo mật F5 & Kết quả kiểm thử) trong `BaoCao.docx`.

---

## 3. Đặc tả Giao thức API & IPC Ngắn gọn (Cầu nối giữa 3 Nhánh)

| Chiều gọi | Giao thức & Đường dẫn | Dữ liệu gửi chính | Dữ liệu phản hồi chính |
|---|---|---|---|
| `Agent (TV1) → Server (TV3)` | `POST /enroll` | `{enroll_code, device_fingerprint, hostname}` | `{device_id, child_id, access_token, refresh_token}` |
| `Agent (TV1) → Server (TV3)` | `POST /commands/heartbeat` (60s/lần) | `{device_id, policy_version, used_sec_today, clock_drift_sec}` | `{latest_policy_version, server_utc_iso, pending_commands[]}` |
| `Agent (TV1) → Server (TV3)` | `GET /policy` | Header `Authorization: Bearer <device_access_token>` | `SignedPolicyEnvelope {payload, hmac_sha256}` |
| `Agent (TV1) → Server (TV3)` | `POST /events/batch` | `{batch_id, items: [{idempotency_key, event: EventRecord}]}` | `{accepted_count, deduplicated_count}` |
| `Agent (TV1) ↔ Server (TV3)` | `WSS /ws/devices/{device_id}` | Kết nối giữ sống có xác thực token thiết bị | Push tức thời (<5s): `{cmd_id, cmd_type, params, issued_by}` |
| `Tray UI (TV2) ↔ Service (TV2)` | `HTTP 127.0.0.1:17890/ipc/*` | Header `X-OGK-Local-Token`: `/status`, `/request-unlock`, `/uninstall` | `{remaining_sec, next_warning, active_blocks[], recent_audit[]}` |

---

## 4. Lộ trình 6 Tuần Không Chờ Đợi

| Tuần | Mục tiêu chung | Thành viên 1 (Mạng & Sync) | Thành viên 2 (Windows OS & Tray) | Thành viên 3 (Server & Web UI) |
|---|---|---|---|---|
| **Tuần 1** | Chốt Contract & chạy Mock độc lập | Dựng UDP/TCP DNS Proxy cổng `8000` (`DEV_MODE`) với `mock_policy.json`; gom bộ 200 mục + 60 miền test an toàn. | Dựng bộ đếm giờ thực + idle >5p + monotonic clock + quét SHA-256 `.exe` chạy với `mock_policy.json`. | Khởi tạo DB SQLite WAL, Auth Argon2id/Cookie/CSRF, RBAC chống IDOR và `seed_demo.py`. |
| **Tuần 2** | Hoàn thiện Lõi Nghiệp vụ từng nhánh | Thêm ép SafeSearch, chặn DoH canary/endpoints, lưu SQLite cục bộ + kiểm tra HMAC policy với `mock_server_stub`. | Xây dựng `Tray UI` (`pystray` + `CustomTkinter`) + IPC cục bộ: đồng hồ, popup lý do chặn, xin thêm giờ, 20-20-20. | Hoàn thiện API `/enroll`, `/policy` (ký HMAC), `/events` (chống trùng, xóa 90 ngày) và WebSocket hub. |
| **Tuần 3** | Đóng gói Bảo mật & Giao diện hoàn chỉnh | Hoàn thiện `sync_client` (TLS Cert Pinning, refresh token, offline queue) + khóa DNS/Firewall trên Máy ảo Windows. | Đóng gói `LocalSystem` Windows Service (`pywin32`), ACL `ProgramData`, SCM tự bật lại, watchdog mất icon tự dừng, gỡ bằng mật khẩu. | Hoàn thiện toàn bộ giao diện Jinja2 + HTMX + Chart.js cho Phụ huynh (mobile) & `child-view` cho Trẻ + xuất CSV. |
| **Tuần 4** | **Ghép nối Tích hợp (Plug-in)** qua LAN/Tailscale | Trỏ `sync_client` từ Mock sang `OGK-Server` thật của TV3; nối `local_store` với Service của TV2. | Ghép `win_service.py` gọi vòng đời `dns_proxy` + `ws_listener` của TV1; test lệnh khẩn WS khóa/cộng giờ `< 5s`. | Cấp chứng chỉ TLS nội bộ cho IP LAN/Tailscale; chạy trọn bộ 5 kịch bản tích hợp `IT-01..IT-05`. |
| **Tuần 5** | Thực nghiệm M1–M6 & Kiểm thử Sâu | Bắt gói tin Wireshark (M1), viết bảng M2, test 5 bypass mạng (M3), chạy script đo 50 mẫu hiệu năng DNS/CPU/RAM (M4). | Test 4 bypass OS (Safe Mode, kill service... - M3), đo 3 kịch bản chịu lỗi (M5), chụp log chống lùi đồng hồ 3 giờ (M6). | Rà soát bảo mật F5, hoàn chỉnh `PRIVACY.md`, `THREATMODEL.md`, kiểm tra xóa đồng thời Server + Agent. |
| **Tuần 6** | Diễn tập "Máy sạch 15 phút", Quay Video & Vấn đáp | Kiểm tra bộ dữ liệu nộp (0% domain nhạy cảm!), xuất `BaoCaoKyThuatMang.pdf`. | Khôi phục Snapshot Máy ảo Windows sạch, bấm giờ cài từ đầu `< 15 phút` theo `README.md`. | Biên tập `BaoCao.docx` (20–30 trang), cùng nhóm quay `/demo/video.mp4` (5–7 phút) và vấn đáp thử chéo nhau. |

---

## 5. Bộ Câu hỏi Chuẩn bị Vấn đáp Cá nhân (LO1 – LO6)

Để cả 3 không bị bất ngờ khi giảng viên hỏi chéo, mỗi bạn cần nắm chắc phần mình làm VÀ hiểu 5 câu hỏi cốt lõi sau:
1. **Vì sao chọn DNS Proxy cục bộ thay vì sửa tệp `hosts` hay dùng HTTPS MITM Proxy? (M2, LO2, NT2):**
   - Tệp `hosts` không chặn được wildcard miền con (`*.domain`), không ghi nhận được sự kiện `blocked_domain` kèm lý do giải thích (NT4). HTTPS MITM Proxy đòi hỏi cài Root CA giải mã lưu lượng TLS của trẻ, vi phạm nghiêm trọng nguyên tắc tối thiểu dữ liệu (NT2) và phá vỡ ghim chứng chỉ của ứng dụng khác. DNS Proxy `127.0.0.1:53` vừa chặn được tên miền con trước khi bắt tay TLS, vừa ép được CNAME SafeSearch, vừa ghi nhận đúng tên miền cấp 2 mà không đọc nội dung hay URL đầy đủ.
2. **Nếu trẻ đổi DNS sang `8.8.8.8`, bật DoH trên Chrome hoặc đổi tên `game.exe` thành `notepad.exe` thì sao? (M3, F2, LO3):**
   - Tài khoản trẻ là Standard User nên không sửa được cấu hình card mạng; kèm luật Firewall chặn cổng `53`/`853` chiều ra đối với mọi tiến trình trừ `OGK-Agent`. Với DoH: trả `NXDOMAIN` cho miền canary và chặn IP/domain các DoH resolver phổ biến (nêu rõ giới hạn nếu trẻ dùng VPN cổng 443 chưa biết trước). Với đổi tên `.exe`: đối chiếu bằng mã băm `SHA-256` nội dung tệp nhị phân.
3. **Làm sao chống trẻ lùi giờ Windows 3 tiếng để chơi tiếp mà vẫn đếm đúng giờ thực dùng? (M6, F1):**
   - Thời lượng sử dụng được cộng bằng độ chênh của đồng hồ đơn điệu (`time.monotonic()`), hoàn toàn miễn nhiễm với lệnh đổi giờ hệ thống; đồng thời so sánh độ lệch với giờ chuẩn của Server trong mỗi gói Heartbeat 60s để ghi log can thiệp giờ.
4. **Sau 7 ngày mất mạng, vì sao nhóm chọn "Fail-safe phân tầng" thay vì Fail-open hay Fail-closed? (Mục 4.3, LO6):**
   - Fail-open tạo lỗ hổng cho trẻ tự ngắt kết nối tới Server để gỡ sạch kiểm soát; Fail-closed khóa chết máy làm trẻ mất công cụ học tập nếu máy chủ gặp sự cố. Fail-safe phân tầng giữ nguyên màng lọc độc hại + SafeSearch nhưng vẫn mở nhóm Giáo dục và danh sách khẩn cấp **NT6 (Tổng đài 111)** với hạn mức mặc định an toàn.
5. **Khung pháp lý Việt Nam (Nghị định 13/2023/NĐ-CP & Luật Trẻ em 2016) thể hiện ở dòng code nào? (LO5):**
   - Luồng `/enroll` mã 8 ký tự xác lập sự đồng ý rõ ràng của cha mẹ (Điều 20 NĐ 13/2023); `EventRecord` khóa cứng 7 trường cấm lưu URL/tiêu đề cửa sổ (tối thiểu dữ liệu); nút *"Xóa toàn bộ dữ liệu của con tôi"* thực thi quyền xóa dữ liệu trên cả Server lẫn Agent; watchdog tự dừng Agent nếu mất icon khay hệ thống chống lạm dụng làm stalkerware.
