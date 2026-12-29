# M4 trên abcdef ngày 29/12/2026

Đã đo bản main 80d56c2, Windows Server 2025, 2 vCPU, Python 3.12.10.
Mỗi dòng có 50 mẫu, thời gian tính bằng ms, p95 nội suy tuyến tính.
Dữ liệu gốc ở proof/dns.csv, results/resources.csv và dashboard_records/policy.csv.

| Phép đo | p50 | p95 | Max |
|---|---:|---:|---:|
| direct | 7.050 | 51.590 | 78.930 |
| miss | 7.646 | 50.582 | 76.737 |
| hit | 0.859 | 1.203 | 2.385 |
| blocked | 0.711 | 1.888 | 13.964 |
| WSS | 13.970 | 15.281 | 35.852 |
| Heartbeat | 30045.068 | 56473.219 | 59413.353 |

Tất cả truy vấn thử trả NXDOMAIN, chỉ cache miss chuyển tiếp đúng một lần qua Agent.
Từ POST biểu mẫu Dashboard qua HTTPS đến khi DNS Proxy cập nhật, WSS đạt 50/50 dưới 5 giây và heartbeat đạt 50/50 dưới 60 giây.
Không ghi nhận callback thừa, trước đây có 50 lần lặp ở heartbeat.
Đo WSS trên một thiết bị và heartbeat trên 10 thiết bị logic trong 5 chu kỳ 60 giây, không tính thời gian bấm trên giao diện.
Agent thử riêng chạy loopback, không đo toàn bộ bản EXE đã cài hay Tray.
CPU trung bình trên 2 vCPU và RSS lần lượt là 0,25% và 42,86 MiB khi nghỉ, 48,742% và 44,18 MiB khi tải.
Giai đoạn tải có 16.198 truy vấn, tất cả trả NXDOMAIN.
Đã đạt 11 bài pytest của test_benchmark_m4.py.
SHA-256 của m4raw.tar trên VM và máy nhận trùng nhau, 1f66bcda8d0d8684e9f6aae68cd07ad529dbcac9217caedb70745dd8aa116e40.
