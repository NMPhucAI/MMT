# OGK | Tổng hợp thực nghiệm M1–M6

Bộ tài liệu dùng để viết báo cáo thực nghiệm, tổng hợp dữ liệu đã lưu trong hai ngày 28–29/12/2026 theo nhật ký máy thử.
Mỗi mục có phương pháp, kết quả, phạm vi kết luận và liên kết tới minh chứng.
Các tệp trong thư mục [proof](proof/) được chia theo mục M1–M6.

| Mục | Kết quả chính | Tư liệu ưu tiên đưa vào báo cáo |
|---|---|---|
| [M1. Luồng gói tin](M1.md) | 8 gói loopback, 4 cặp hỏi và đáp | [Ảnh Wireshark gói 4](proof/M1/wire4.png) và [PCAP](proof/M1/M1.pcapng) |
| [M2. So sánh phương án](M2.md) | 4 cơ chế, 5 tiêu chí, chọn DNS proxy | [Bảng phân tích gốc](proof/M2/comparison.md) |
| [M3. Đường vòng](M3.md) | Có dữ liệu cho 8/9 nhóm, còn thiếu boot USB | [Quyền Windows](proof/M3/Children/M3-permissions.txt), [đăng nhập đồng thời](proof/M3/Children-extra/M3-dual.txt), [Safe Mode](proof/M3/SafeMode/boot.txt) |
| [M4. Hiệu năng](M4.md) | 50 mẫu mỗi nhóm, trung vị WSS 13,970 ms và Heartbeat 30,045 giây | [Bảng số liệu tính lại](proof/M4/summary.csv) |
| [M5. Chịu lỗi](M5.md) | Dịch vụ lab phục hồi trong ba kịch bản, một lượt mỗi kịch bản | [CSV thời gian](proof/M5/M5.csv) và [hình trích log](proof/M5/M5.png) |
| [M6. Đồng bộ giờ](M6.md) | Bản sửa chuyển UTC thành công 3/3 lần, không tăng hạn mức khi mô phỏng lùi giờ | [Lần đo Windows](proof/M6/Windows/M6.png) và [log sau sửa](proof/M6/80d56c2/after.txt) |

## Phạm vi chứng cứ

- Azure abcdef cung cấp PCAP, các phép thử Agent lab, Safe Mode, hiệu năng, chịu lỗi và đồng bộ thời gian.
- OGK-Child-PC dùng Windows Server Datacenter 24H2 và RC1 cho M3 với tài khoản Children và OGKAdmin.
- M2 là so sánh thiết kế. 
- Các số liệu đến từ nhiều commit và môi trường, cần giữ nhãn phiên bản khi đưa vào báo cáo.
- Các điểm chưa xác minh gồm boot USB, VPN toàn máy, hậu quả khi đóng Tray và đo lại M5–M6 đầy đủ trên EXE RC1.

## Cách đối chiếu

1. Mở từng mục M1–M6 bằng trình đọc Markdown hỗ trợ Mermaid để xem sơ đồ và ảnh.
2. Dùng [bảng nguồn](proof/sources.csv) để tra đường dẫn gốc, tên gói và SHA-256 của 80 tệp minh chứng được chọn.
3. Dùng [danh sách SHA-256](SHA256SUMS.txt) để kiểm tra cả tài liệu và dữ liệu sau khi giải nén.

Bảng tổng hợp M4 được tính lại từ CSV gốc.
Các tệp mã trong proof dùng để tham khảo phương pháp đo.
Log có tên máy, tài khoản thử và địa chỉ mạng của lab, cần rà soát trước khi công bố công khai.
