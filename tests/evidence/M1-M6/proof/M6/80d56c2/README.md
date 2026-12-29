# M6 - Nghiệm thu đồng bộ giờ qua heartbeat trên Azure

Ngày 29/12/2026, VM abcdef, mã nguồn main 80d56c251b5d8585316320bf9a567201575bf495.
GitHub đã xác nhận commit trong github.txt.
SHA-256 của git archive dạng ZIP tại máy gửi và VM trùng nhau (60D89EEAE25D38EAFC37C3BF96F1B40D3F772830A25691A3E5C795C9EC980C11).

## Kết quả

- Trước sửa ở 95edc2b, SQLite lưu giờ nhưng TimeEnforcer nhận 0/2 lần (before.py, M6_before.txt).
- Sau sửa, Agent nhận UTC 3/3 lần từ server HTTPS thử nghiệm với thiết bị đã ghép đôi (check.py, after.txt).
- Khi lùi đồng hồ của TimeEnforcer 3 giờ, độ lệch là -10799,198 giây, cờ tamper bật và server xác nhận 1 sự kiện.
- Sau khôi phục, độ lệch là +0,814 giây và cờ tamper tắt.
- Với hoạt động người dùng mô phỏng, hạn mức giảm từ 5400 xuống 5398, 5396 rồi 5394 giây.
- Lần chạy sơ bộ dùng dev-local gặp HTTP 403 khi gửi sự kiện (initial_default_id.txt).
  Lần nghiệm thu dùng device_id được cấp như service thực tế và kiểm tra cycle.error mỗi lần.
- pytest.log ghi 135 bài đạt, 6 kiểm thử con đạt và một cảnh báo Starlette về httpx.

## Phạm vi và cách chạy lại

Chạy từ thư mục mã nguồn của từng commit với môi trường Python của TV1_lab và PYTHONPATH trỏ tới thư mục gốc repo.
Chạy python before.py cho bản cũ và python check.py cho bản mới.
Chạy python -m pytest tests -q --ignore=tests/unit/test_benchmark_m4.py trên bản mới.
Các nhịp sync_once được gọi chủ động cách nhau khoảng 2 giây.
Chỉ mô phỏng độ lệch trong tiến trình thử, giữ nguyên giờ Windows và dịch vụ đã cài.
Kết quả xác nhận tích hợp ở mã nguồn, chưa xác nhận bản EXE đóng gói mới hoặc chu kỳ thực 60 giây.
