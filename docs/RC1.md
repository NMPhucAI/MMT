# OGK 0.1.0 RC1 - Rà soát trước nghiệm thu

RC1 dùng để thử trên hai máy với dữ liệu mẫu.
Xem [cài đặt và nâng cấp](../README.md#máy-phụ-huynh) để ghép đôi.
Mốc đối chiếu là đề bài quản lý sử dụng PC của trẻ em, các mục NT1 đến NT6, F1 đến F5 và M1 đến M6.
Các phép đo trên bản cũ chỉ dùng để đối chiếu.

## Thay đổi so với beta 2

- Heartbeat chuyển thời gian UTC đã kiểm tra sang TimeEnforcer ngay cả khi chính sách giữ nguyên.
- Trước đây, DNS Family có thể bắt đầu lọc khi chưa nhận được tín hiệu của Tray.
  RC1 chờ tín hiệu hiển thị và trả DNS về Windows khi watchdog phát hiện mất tín hiệu.
  Nếu Tray báo lỗi tạo biểu tượng, Agent yêu cầu dừng dịch vụ.
- Bộ cài đặt lịch để Windows khởi động lại dịch vụ sau sự cố lần lượt sau 5, 5 và 10 giây.
  Lệnh dừng chủ động do lỗi biểu tượng không thuộc nhóm sự cố cần tự khởi động lại.
- Cookie phiên của Dashboard Family có cờ Secure.
  Dashboard chỉ mở trên HTTP tại 127.0.0.1 của máy phụ huynh.
  Kênh thiết bị dùng HTTPS trên mạng riêng, cổng 8443.
  Đã kiểm tra đăng ký, tải lại trang, đăng xuất và đăng nhập lại trên trình duyệt tích hợp với dữ liệu tạm.

## Đối chiếu yêu cầu

| Mục | Căn cứ trong repo và kết quả | Cần chứng minh trên bản cài |
| --- | --- | --- |
| NT1, NT3, NT4, NT5 | Tray, IPC, phản hồi, lý do chặn, báo cáo và lịch sử được kiểm tra trong test_tv2_ipc_and_tray.py, test_tv3_dashboard.py và test_tv2_win_service.py. | Kiểm tra biểu tượng, thông báo, phản hồi hai chiều và quyền xem của trẻ ở phiên Standard User. |
| NT2, NT6 | test_tv2_privacy_audit.py kiểm tra API và dữ liệu thu thập, demo DNS xác nhận miễn chặn 111 và cổng giáo dục mẫu. | Đối chiếu sự kiện thực với danh sách trường cho phép và kiểm tra miễn chặn khi thay luật. |
| F1 | test_tv2_time_and_app.py kiểm tra lịch 7×48, quota ngày, idle, cảnh báo, ân hạn và lùi giờ. | Bấm giờ một giờ để kiểm tra sai số ±30 giây, thử quota ba phút và khóa khi ngoài lịch. |
| F2 | Có nhận dạng tệp đổi tên bằng SHA-256, kiểm tra miền con, SafeSearch và danh mục 220 miền. | Thử chặn ứng dụng mẫu, kiểm tra DNS và SafeSearch bằng trình duyệt và nslookup trên máy con. |
| F3 | test_tv3_dashboard.py, test_tv3_server_api.py và test_local_store.py kiểm tra báo cáo, quyền truy cập và xử lý dữ liệu. | So sánh hai giao diện, xác minh dọn sau 90 ngày và xóa đồng bộ bằng hồ sơ dùng một lần. |
| F4 | test_family.py và test_tv2_integration_it02_it04.py bao phủ ghép đôi, phiên bản chính sách, đồng bộ, lệnh và khởi động lại. | Đo lại lệnh khẩn và chính sách trên hai máy, kiểm tra thu hồi và thiết bị ngoại tuyến. |
| F5 | Kiểm thử xác thực, phân quyền, mã hóa, ghim chứng chỉ, cookie và ACL trong các bộ test_tv3_auth_and_security.py, test_family.py và test_tv2_win_service.py. | Kiểm tra quyền ghi ProgramData và quyền dừng dịch vụ của tài khoản thường, xác minh biểu tượng sau chuyển phiên. |

Mã kiểm thử nằm trong [tests/unit](../tests/unit) và [tests/integration](../tests/integration).
Xem thêm [bảng quyền riêng tư](PRIVACY.md) và [mô hình đe dọa](THREATMODEL.md).

## Phạm vi thực nghiệm

- M1 và M2 đã có bản ghi DNS loopback và bảng so sánh thiết kế ở bộ proof riêng.
- M3 còn thử proxy công cộng, tài khoản Windows tiêu chuẩn và thiết bị hỗ trợ boot USB.
  Khi thử Safe Mode with Networking trên bản đã cài trước RC1, Agent dừng trong ba mẫu.
  Kết quả này chưa chứng minh khả năng truy cập website bị chặn.
- M4 trên 80d56c2 có 50 mẫu mỗi phép đo, không có callback thừa.
  WSS và heartbeat đạt lần lượt 50/50 dưới 5 giây và 50/50 dưới 60 giây trong môi trường lab.
- M5 cần kiểm tra khôi phục dịch vụ do chính OGK-Setup RC1 cài đặt.
- M6 cần đối chiếu lại hạn mức, sự kiện và giờ tin cậy với một heartbeat 60 giây của EXE.
  Lần thử 80d56c2 đã mô phỏng lệch giờ trong tiến trình, dùng ba lần đồng bộ chủ động.

## Kiểm tra trước khi dùng máy Children

Chạy ở thư mục repo sau khi đã cài các phụ thuộc và pytest.

~~~powershell
.\.venv\Scripts\python.exe -m pytest tests -q
.\.venv\Scripts\python.exe -m agent.net_sync.demo_dns_f2
Import-Module Pester -RequiredVersion 3.4.0
Invoke-Pester -Script tests/unit/test_dns_firewall_scripts.Tests.ps1
~~~

Bộ DNS chạy qua socket cục bộ với máy chủ DNS mô phỏng.
Trong 60 miền, cả 23 miền cần chặn và 23 miền con tương ứng đều bị chặn, không chặn nhầm 20 miền giáo dục và 20 biến thể www.
Pester dùng card mạng và quy tắc tường lửa mô phỏng.

Khi nghiệm thu, ghi phiên bản Windows, SHA-256 của các EXE, giờ máy, loại tài khoản và trạng thái Tray trước mỗi lần đo.
Chỉ dùng dữ liệu thử và che mã ghép đôi, thông tin cá nhân, thông tin đăng nhập trong ảnh và log.
Giữ báo cáo, video và proof riêng cho đến khi kiểm tra xong dữ liệu nộp bài.
