# Kịch bản Quay Video Demo 5–7 Phút (`/demo/video.mp4`)

> Yêu cầu: Thời lượng **5–7 phút**, có thuyết minh hoặc phụ đề tiếng Việt rõ ràng, bao phủ trọn vẹn các tiêu chí nghiệm thu.

1. **Phút 0:00 – 0:45 | Minh bạch với trẻ & Ghép đôi (NT1, NĐ 13/2023):**
   - Phụ huynh mở Dashboard trên điện thoại/trình duyệt, tạo mã ghép 8 ký tự (hạn 10 phút).
   - Ghép đôi trên máy Windows của trẻ → Biểu tượng khay hệ thống xuất hiện kèm thông báo khởi động; mở màn hình *"Ứng dụng này ghi nhận gì về em"* viết cho học sinh cấp 1.
2. **Phút 0:45 – 2:15 | Lọc DNS, SafeSearch, Chặn Ứng dụng SHA-256 & Giải thích lý do (F2, NT4, NT6):**
   - Trẻ truy cập trang giáo dục (`wikipedia.org`) và `tongdai111.vn` → Vào bình thường (0 dương tính giả, miễn chặn NT6).
   - Kiểm chứng `nslookup www.google.com` trỏ về `forcesafesearch.google.com`.
   - Truy cập miền mô phỏng bị chặn (`blocked-sim-01.example`) → Bị chặn kèm thông báo rõ lý do và người đặt luật.
   - Thử đổi tên tệp thực thi bị chặn sang tên khác (`study.exe`) → Vẫn bị nhận diện qua mã băm `SHA-256`, đóng tiến trình và hiện cửa sổ giải thích.
3. **Phút 2:15 – 3:45 | Quản lý Thời gian, Cảnh báo, Chống lùi giờ & Lệnh khẩn < 5s (F1, F4, M6):**
   - Đặt quota 3 phút (demo D1): quan sát mốc cảnh báo, 60 giây ân hạn lưu bài và khóa máy đúng hạn.
   - Thử lùi đồng hồ hệ thống Windows 3 giờ → Quota không tăng, sự kiện bất thường được ghi nhận.
   - Phụ huynh bấm lệnh khẩn *"+15 phút"* và *"Khóa ngay"* qua WebSocket → Hiệu lực trên máy trẻ dưới 5 giây.
4. **Phút 3:45 – 5:00 | Tiếng nói của Trẻ & Minh bạch Hai chiều (NT3, NT5, F3):**
   - Trẻ bấm *"Xin thêm giờ"* / *"Em nghĩ trang này bị chặn nhầm"* trên Tray UI → Phụ huynh nhận và phản hồi trên Dashboard.
   - Mở màn hình *"Hôm nay em đã dùng gì"* và nhật ký kiểm toán thay đổi luật cho trẻ xem.
5. **Phút 5:00 – 6:00 | Quyền Xóa dữ liệu & Chịu lỗi Ngoại tuyến (F3, M5):**
   - Minh họa ngắt mạng vẫn giữ chính sách và tự đồng bộ khi có mạng lại; bấm nút *"Xóa toàn bộ dữ liệu của con tôi"* xóa sạch trên cả Server lẫn Agent.
