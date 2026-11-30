# 5 Kịch bản Kiểm thử Tích hợp Bắt buộc (`/tests/integration`)

Đề bài yêu cầu tối thiểu **5 kịch bản tích hợp** nộp kèm ảnh chụp kết quả chạy:

| Mã | Tên kịch bản | Luồng kiểm chứng đầu–cuối | Người chủ trì |
|---|---|---|---|
| **IT-01** | Ghép đôi & Đồng bộ chính sách ký HMAC | Phụ huynh tạo mã 8 ký tự trên Dashboard → Agent gửi `/enroll` kèm fingerprint → nhận token + tải `/policy` → xác thực HMAC thành công; sửa 1 byte HMAC thì Agent từ chối. | TV1 + TV3 |
| **IT-02** | Lệnh khẩn WebSocket độ trễ < 5 giây | Phụ huynh bấm *"Khóa ngay"* và *"+15 phút"* trên Dashboard → Server đẩy qua WebSocket → Agent Enforcer cập nhật trạng thái trong `< 5s` (đo timestamp). | TV1 + TV2 + TV3 |
| **IT-03** | Chế độ ngoại tuyến & Chống trùng `idempotency_key` | Ngắt kết nối Server → Agent vẫn lọc DNS + đếm giờ và lưu 10 sự kiện vào SQLite cục bộ → kết nối lại và gửi lô 2 lần cùng `idempotency_key` → Server chỉ ghi đúng 10 bản ghi (không nhân đôi). | TV1 + TV3 |
| **IT-04** | Trẻ gửi yêu cầu & Phụ huynh phản hồi (NT3) | Trẻ bấm *"Xin thêm giờ"* / *"Trang này bị chặn nhầm"* từ Tray UI → qua IPC lên Service → lên Server → Phụ huynh duyệt trên Dashboard → máy trẻ nhận thông báo phản hồi và mở quyền. | TV2 + TV3 |
| **IT-05** | Xóa toàn bộ dữ liệu đồng thời (F3 & Nghị định 13) | Phụ huynh bấm *"Xóa toàn bộ dữ liệu của con tôi"* → Server xóa sạch sự kiện của trẻ trong SQLite Server và phát lệnh `wipe_child_data` → Agent xóa sạch hàng đợi/lịch sử trong SQLite cục bộ. | TV1 + TV3 |
