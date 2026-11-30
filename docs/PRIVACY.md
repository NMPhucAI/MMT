# Chính sách Quyền riêng tư & Tối thiểu Dữ liệu (`PRIVACY.md`)

> **Triết lý bắt buộc:** OGK là công cụ hỗ trợ cha mẹ đồng hành cùng con, **tuyệt đối không phải phần mềm theo dõi lén**. Thiết kế tuân thủ **Luật Trẻ em 2016 (Điều 21, 54)** và **Nghị định 13/2023/NĐ-CP về Bảo vệ dữ liệu cá nhân (Điều 20 — Dữ liệu cá nhân của trẻ em)**.

---

## Phần 1 — Bảng Ánh xạ Dữ liệu Đầy đủ (Dành cho Phụ huynh & Kiểm toán)

Nguyên tắc: *Mọi trường không giải thích được mục đích cụ thể đều đã bị loại bỏ khỏi lược đồ cơ sở dữ liệu.*

| Bảng / Lược đồ | Trường dữ liệu | Mục đích sử dụng cụ thể | Thời hạn lưu trữ | Ai được quyền xem |
|---|---|---|---|---|
| `events` (F3) | `ts` | Ghi dấu thời gian xảy ra sự kiện để tổng hợp biểu đồ ngày/tuần | Tự động xóa sau **90 ngày** (hoặc xóa tức thời khi phụ huynh yêu cầu) | Phụ huynh sở hữu hồ sơ & Chính trẻ đó (`child-view`) |
| `events` (F3) | `device_id` | Phân biệt thiết bị nào của trẻ phát sinh thời lượng | 90 ngày | Phụ huynh & Trẻ |
| `events` (F3) | `child_id` | Gắn dữ liệu sử dụng đúng với hồ sơ từng trẻ (mô hình `1:n:m`) | 90 ngày | Phụ huynh & Trẻ |
| `events` (F3) | `type` | Phân loại 9 trạng thái chuẩn (`app_start`, `blocked_domain`, `locked`...) | 90 ngày | Phụ huynh & Trẻ |
| `events` (F3) | `subject` | Chỉ lưu **tên tệp ứng dụng** hoặc **tên miền cấp hai** để thống kê Top 10 (KHÔNG lưu URL đầy đủ) | 90 ngày | Phụ huynh & Trẻ |
| `events` (F3) | `duration_sec` | Cộng tổng thời gian sử dụng thực tế trong ngày/tuần | 90 ngày | Phụ huynh & Trẻ |
| `events` (F3) | `policy_id` | Đối chiếu sự kiện diễn ra dưới phiên bản chính sách nào | 90 ngày | Phụ huynh & Trẻ |
| `devices` | `fingerprint_hash` | Băm định danh thiết bị khi ghép đôi mã 8 ký tự (ghi nhận sự đồng ý của cha mẹ theo NĐ 13/2023) | Đến khi gỡ thiết bị | Phụ huynh |
| `audit_logs` (F4) | `actor`, `ts`, `ip`, `old_val`, `new_val` | Minh bạch mọi lần phụ huynh thay đổi luật với trẻ (NT5) và chống chối bỏ | 90 ngày | Phụ huynh & **Trẻ được xem đầy đủ** |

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
