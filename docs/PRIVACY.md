# Chính sách Quyền riêng tư & Tối thiểu Dữ liệu (`PRIVACY.md`)

> **Triết lý bắt buộc:** OGK là công cụ hỗ trợ cha mẹ đồng hành cùng con, **tuyệt đối không phải phần mềm theo dõi lén**. Thiết kế tuân thủ **Luật Trẻ em 2016 (Điều 21, 54)** và **Nghị định 13/2023/NĐ-CP về Bảo vệ dữ liệu cá nhân (Điều 20 — Dữ liệu cá nhân của trẻ em)**.

---

## DNS trên máy con dùng bản gia đình

Lọc website và SafeSearch được bật mặc định cho hồ sơ mới.
Khi ít nhất một mục đang hoạt động, các truy vấn DNS thông thường qua OGK có thể đến máy chủ Cloudflare (1.1.1.1) bằng DNS không mã hóa.
Máy chủ DNS có thể thấy tên miền được hỏi và địa chỉ IP nguồn của kết nối.
Quy tắc áp dụng cho toàn máy Windows, kể cả tài khoản quản trị.
Phụ huynh có thể tắt cả hai mục trong Chính sách để dùng lại DNS của Windows.
Khi proxy gặp lỗi, Windows có thể dùng DNS ban đầu và tạm ngừng lọc.

## Phần 1 — Bảng Ánh xạ Dữ liệu Đầy đủ (Dành cho Phụ huynh & Kiểm toán)

Nguyên tắc: *Mọi trường không giải thích được mục đích cụ thể đều đã bị loại bỏ khỏi lược đồ cơ sở dữ liệu.*

| Bảng / Lược đồ | Trường dữ liệu | Mục đích sử dụng cụ thể | Thời hạn lưu trữ | Ai được quyền xem |
|---|---|---|---|---|
| `parent_accounts` | `id`, `email`, `display_name`, `role`, `password_hash` (Argon2id), `totp_secret_enc` (AES-GCM, tùy chọn), `totp_enabled`, `is_active`, `created_at`, `updated_at` | Xác thực và quản lý tài khoản phụ huynh; bật 2FA TOTP tùy chọn (bí mật TOTP mã hóa AES-GCM) | Đến khi xóa tài khoản phụ huynh | Chính phụ huynh đó (không bao giờ trả `password_hash` hay `totp_secret_enc` ra API) |
| `user_sessions` | `id`, `session_token_hash` (SHA-256), `role`, `parent_id`, `child_id` (tùy chọn), `csrf_token`, `ip_address`, `user_agent`, `created_at`, `expires_at`, `revoked_at` | Duy trì phiên đăng nhập web `parent` / `child-view`, kiểm tra CSRF và thu hồi phiên phía server khi đăng xuất | TTL **12 giờ**; `MaintenanceScheduler` tự dọn bản ghi hết hạn quá **7 ngày** | Nội bộ máy chủ xác thực (phụ huynh/trẻ chỉ nhận cookie `HttpOnly` và `csrf_token` của phiên mình) |
| `child_profiles` | `id`, `parent_id`, `display_name`, `age_group`, `child_view_code_hash` (SHA-256), `created_at`, `updated_at` | Quản lý hồ sơ từng trẻ (mô hình `1:n:m`) và xác thực mã đăng nhập xem minh bạch `child-view` (NT5) | Đến khi phụ huynh xóa hồ sơ trẻ (`CASCADE` sang thiết bị, chính sách, sự kiện, phản hồi) | Phụ huynh sở hữu hồ sơ & Chính trẻ đó (`child-view`, chỉ thấy tên và nhóm của mình) |
| `enroll_codes` | `id`, `code_hash` (SHA-256), `child_id`, `parent_id`, `parent_consent_confirmed`, `consent_ip`, `consent_at`, `expires_at`, `used_at`, `used_by_device_id` | Ghép đôi thiết bị một lần và lưu bằng chứng đồng ý rõ ràng của phụ huynh theo Nghị định 13/2023 | TTL cứng **10 phút (600 giây)**; mã chưa dùng hết hạn quá **24 giờ** được `MaintenanceScheduler` tự dọn | Phụ huynh sở hữu (chỉ thấy mã thô 1 lần lúc tạo) |
| `devices` | `id`, `child_id`, `parent_id`, `hostname`, `fingerprint_hash` (SHA-256), `access_token_hash` (SHA-256), `refresh_token_hash` (SHA-256), `token_expires_at`, `enrolled_at`, `last_seen_at`, `last_policy_version`, `last_used_sec_today`, `last_clock_drift_sec`, `revoked_at` | Định danh máy Windows đã ghép đôi, xoay vòng token thiết bị (TTL 15 phút), hiển thị trạng thái trực tuyến và độ lệch đồng hồ | Đến khi gỡ/xóa hồ sơ trẻ (thu hồi tức thời qua `revoked_at`) | Phụ huynh sở hữu & Chính trẻ đó (chỉ thông tin trạng thái thiết bị, không bao giờ lộ mã băm token) |
| `child_policies` | `id`, `child_id`, `policy_version`, `payload_json` (17 trường `PolicyPayload`), `hmac_sha256`, `is_active`, `updated_by`, `issued_at` | Lưu lịch sử phiên bản chính sách đã ký toàn vẹn HMAC-SHA256 để đồng bộ xuống Agent và đối chiếu thay đổi | Đến khi xóa hồ sơ trẻ | Phụ huynh sở hữu, Chính trẻ đó (`child-view`) & Agent đã ghép đôi |
| `events` (F3) | **Đúng 7 trường nghiệp vụ:** `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id` (+ **2 trường kỹ thuật nội bộ:** `idempotency_key` SHA-256 để khử trùng, `ts_epoch` float để lập chỉ mục thời gian và dọn hạn) | Thống kê thời lượng ngày/tuần, Top 10 ứng dụng / **tên miền cấp hai** (KHÔNG lưu URL đầy đủ), trạng thái chặn và đối chiếu phiên bản chính sách; API chỉ trả đúng 7 trường nghiệp vụ | Tự động xóa sau **90 ngày** (`MaintenanceScheduler` & `LocalStore.purge_expired_events`) hoặc xóa tức thời khi phụ huynh bấm xóa (`DELETE /children/{id}/data`) | Phụ huynh sở hữu hồ sơ & Chính trẻ đó (`child-view`) |
| `device_commands` | `cmd_id`, `device_id`, `child_id`, `cmd_type`, `params_json`, `issued_by`, `status` (`pending`/`delivered`/`acked`), `created_at`, `delivered_at`, `acked_at` | Xếp hàng, đẩy thời gian thực qua WebSocket/heartbeat và xác nhận lệnh khẩn (`lock_now`, `add_time_15m`, `wipe_child_data`, `sync_policy_now`...) | Đến khi xóa hồ sơ trẻ hoặc thu hồi thiết bị (`CASCADE`) | Phụ huynh sở hữu & Agent thiết bị đích |
| `child_feedbacks` (NT3) | `request_id`, `device_id`, `child_id`, `kind` (`extra_time` / `unblock_domain`), `subject`, `reason_code`, `status`, `parent_response_note`, `created_at`, `resolved_at`, `resolved_by` | Lưu luồng hai chiều khi trẻ xin thêm giờ hoặc báo chặn nhầm và ghi chú phản hồi của phụ huynh | Tối đa **90 ngày** theo chính sách, hoặc xóa tức thời cùng `DELETE /children/{id}/data` / xóa hồ sơ trẻ | Phụ huynh sở hữu, Chính trẻ đó (`child-view`) & Agent thiết bị đã gửi |
| `audit_logs` (F4) | `id`, `parent_id`, `child_id` (tùy chọn), `actor`, `action`, `ip_address`, `old_value_json`, `new_value_json`, `ts` | Minh bạch mọi thao tác nhạy cảm (đăng nhập, tạo mã ghép, sửa luật, duyệt yêu cầu, xóa dữ liệu) để chống chối bỏ (NT5) | **90 ngày** theo chính sách lưu trữ (xóa theo tài khoản phụ huynh `CASCADE`; khi xóa hồ sơ trẻ giữ bản ghi với `child_id = NULL` để bảo toàn dấu vết kiểm toán) | Phụ huynh sở hữu & **Trẻ được xem đầy đủ** bản ghi của hồ sơ mình (`child-view`) |

### Cam kết Danh mục KHÔNG thu thập (NT2 & Danh mục cấm)
Hệ thống **không có mã nguồn và không bao giờ thu thập**:
1. Đường dẫn URL đầy đủ, từ khóa tìm kiếm chi tiết hay nội dung trang web.
2. Tiêu đề cửa sổ ứng dụng (Window Title), nội dung tin nhắn, email, tài liệu học tập.
3. Thao tác bàn phím (keylogger), ảnh chụp màn hình, webcam hoặc micro.
4. Chia sẻ dữ liệu cho bất kỳ bên thứ ba hoặc máy chủ quảng cáo nào.

---

## Phần 2 — "Ứng dụng này ghi nhận gì về em?" (Phiên bản dành cho học sinh tiểu học — NT1)

Chào em! Ứng dụng **OGK** trên góc màn hình là người bạn nhắc giờ nghỉ mắt và giúp bố mẹ cùng em giữ thói quen dùng máy tính lành mạnh.

- **Em luôn nhìn thấy ứng dụng:** Biểu tượng nhỏ ở góc dưới màn hình luôn bật sáng khi ứng dụng hoạt động. Ứng dụng **không bao giờ chạy lén** sau lưng em.
- **Ứng dụng CHỈ biết 3 điều đơn giản:**
  1. Hôm nay em đã ngồi máy tính bao nhiêu phút (nếu em đứng dậy nghỉ quá 5 phút, đồng hồ sẽ tự dừng không tính giờ của em!).
  2. Tên phần mềm em mở (ví dụ: `Scratch`, `Word`) và tên trang web chính (ví dụ: `wikipedia.org`).
  3. Khi nào một trang web hoặc trò chơi tạm nghỉ theo lịch gia đình đã thống nhất.
- **Ứng dụng KHÔNG BAO GIỜ xem trộm:** Không đọc tin nhắn của em, không xem bài văn em đang viết, không chụp màn hình của em và không nhìn em gõ phím.
- **Quyền của em:**
  - Em được xem trang **"Hôm nay em đã dùng gì"** giống hệt trang bố mẹ xem, và biết rõ bố mẹ đã thay đổi quy định lúc nào.
  - Nếu em đang làm dở bài tập hoặc thấy một trang học tập bị chặn nhầm, em hãy bấm nút **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** để nhắn ngay cho bố mẹ nhé!
  - Các trang khẩn cấp và **Tổng đài bảo vệ trẻ em 111 (`tongdai111.vn`)** luôn luôn mở cho em trong mọi trường hợp.
