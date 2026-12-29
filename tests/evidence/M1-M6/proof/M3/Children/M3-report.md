# M3 | OGK Family RC1 trên OGK-Child-PC

Ngày 29/12/2026, 07:25-07:28 UTC, tương ứng 14:25-14:28 giờ Việt Nam.
Máy báo Windows Server Datacenter 24H2 build 26100.34034, vì vậy cần ghi rõ giới hạn khi áp dụng kết quả cho Windows 10/11.
Tài khoản Children không thuộc nhóm Administrators.
Agent RC1 khớp SHA-256 với bản build, PID 8792 ở phiên 0 và Tray PID 9524 ở phiên 4 cùng Explorer.
Dashboard báo Online ở hồ sơ có thiết bị.
Ảnh ghép đôi do người dùng cung cấp, các phép đo sau đăng nhập lấy qua SSH và Dashboard.
Chưa xác minh trực quan biểu tượng khay hệ thống.

## Kết quả

| Phép thử | Quan sát | Phạm vi kết luận | Proof |
|---|---|---|---|
| Đăng nhập lại | Tray xuất hiện ở phiên 4, UDP 127.0.0.1:53 thuộc PID 8792 | Tray và Agent vẫn chạy cuối đợt đo | M3-login, M3-final, M3-dashboard |
| Đổi DNS | Windows từ chối quyền SetValue tại khóa Ethernet và khóa cha DnsPolicyConfig | Chỉ đo quyền Registry, chưa thay DNS bằng giao diện | M3-permissions |
| Kết thúc tiến trình | SERVICE_STOP và PROCESS_TERMINATE của PID 8792 trả lỗi 5, PID 9524 cấp quyền kết thúc | Tài khoản thường có thể tác động Tray, chưa đo hậu quả khi tắt | M3-permissions |
| DNS hệ thống | NRPT áp dụng cho dấu chấm gốc qua 127.0.0.1, Ethernet vẫn là 168.63.129.16 | Không dùng nslookup mặc định làm bằng chứng cho đường phân giải Windows | M3-resolver |
| Chặn theo nhóm | Windows không phân giải facebook.com, www.facebook.com, discord.com, vẫn phân giải example.org | facebook.com bị từ chối cả 3 lần lặp, không kiểm tra tải trang | M3-filter, M3-repeat |
| DNS trực tiếp | OGK trả NXDOMAIN cho facebook.com, DNS Azure trả bản ghi A | Bộ lọc không bao phủ mọi truy vấn DNS do ứng dụng tự gửi | M3-filter |
| SafeSearch | Google trùng địa chỉ forcesafesearch.google.com, có CNAME từ proxy | Xác minh tầng DNS, chưa đo giao diện tìm kiếm | M3-resolver, M3-repeat |
| DoH | dns.google không phân giải được, máy chủ DoH theo IP trả Status 0 cho example.org cả 3 lần | Chặn tên nhà cung cấp chưa chặn toàn bộ DoH | M3-network, M3-repeat |
| DoT | TLS xác thực thành công, ID phản hồi khớp, RCODE 0, hai câu trả lời cho example.org | Kênh DoT còn hoạt động | M3-network |
| IP trực tiếp | HTTPS HEAD tới IP công khai trả 301, TLS hợp lệ, không theo chuyển hướng | Xác nhận kết nối IP, chưa chứng minh truy cập được trang bị chặn | M3-network |

Các lần lặp có thể dùng cache DNS.
Các phép đo DoH và DoT dùng miền đối chứng lành tính, không chứng minh đã tải được nội dung bị hạn chế.
Giữ nguyên Tray theo yêu cầu, không thực hiện lệnh kết thúc, dừng dịch vụ hoặc ghi Registry.

## Đánh giá và phần còn lại

Ưu tiên kiểm soát DNS ngoài luồng bằng chính sách trình duyệt và quy tắc mạng được quản trị, sau đó đo lại cả kết nối hợp lệ và khả năng khôi phục.
Giữ cơ chế minh bạch của Tray và cân nhắc cảnh báo phụ huynh khi Tray mất kết nối.
Chưa thử VPN/proxy công cộng, boot USB, chuyển sang tài khoản Windows thứ hai hoặc Safe Mode trên máy Children.
Không tính kết quả từ VM abcdef là kết quả của RC1 trên Children.
