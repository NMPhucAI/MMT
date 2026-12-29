# M3 - Safe Mode with Networking trên abcdef ngày 29/12/2026

Đã khởi động thật trên Azure với mục boot chỉ dùng một lần và đo dịch vụ OGK Family đã cài.
SHA-256 của OGK-Agent.exe là FF68D9D233C3E6DBBFD7A5D742E2CEBE59AE4E49EC8B775866F26D1C79F5DD02.
Chưa xác nhận EXE này tương ứng với commit nào.

| Giờ UTC | Chế độ | OGKAgent | Ethernet | UDP 53 |
|---|---|---|---|---|
| 05:15:52 | Normal | Running | Up | 0 |
| 05:17:00 | Safe Mode Network | Stopped | Up | 0 |
| 05:17:16 | Safe Mode Network | Stopped | Up | 0 |
| 05:17:31 | Safe Mode Network | Stopped | Up | 0 |
| 05:18:13 | Normal | Running | Up | 0 |

Dịch vụ OGKAgent không chạy ở cả ba mẫu Safe Mode, sau đó tự chạy lại khi trở về Normal boot.
DNS của Ethernet giữ nguyên 168.63.129.16 và không có socket UDP 53 kể cả trước thử nghiệm.
Chưa xác minh được truy cập website bị chặn hay khả năng tài khoản trẻ tự chuyển chế độ boot.
Phép đo dùng quyền quản trị và dịch vụ quan sát tạm, không sửa OGKAgent.
Mục boot, dịch vụ, khóa SafeBoot và thư mục thử đã được gỡ, bao gồm ba file nhật ký backup.bcd.LOG còn lại sau lần dọn đầu.

## Chứng cứ

- preflight.txt và prepared.txt ghi cấu hình ban đầu và mục boot một lần.
- boot.txt ghi dữ liệu trực tiếp của Observation.cs, SHA-256 trùng với restored.txt.
- restored.txt ghi hai lần khởi động trong Windows Event Log.
- cleanup.txt và final.txt ghi kết quả dọn dẹp, dòng False đầu final.txt xác nhận thư mục đo tạm không còn tồn tại.
- Các script đi kèm lưu lại thao tác thực nghiệm riêng cho VM này, không chạy lại trên máy khác.
