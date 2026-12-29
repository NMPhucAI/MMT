# Ảnh chụp Kết quả Chạy Kiểm thử Tự động (`/tests/results`)

Thư mục này lưu ảnh chụp màn hình trực tiếp từ cửa sổ PowerShell trên Windows 10/11 (x64) sau khi chạy thực tế các bộ kiểm thử tự động của hệ thống **OpenGuard Kids (OGK)**, đáp ứng yêu cầu Mục 8 của đặc tả đồ án (tối thiểu 15 unit test và 5 kịch bản tích hợp kèm ảnh chụp kết quả chạy).

- **Môi trường chạy:** Windows x64, Python `3.13.7` (`.venv`), `pytest 9.2.0`, PowerShell `Pester 3.4.0`.
- **Tổng số bài kiểm thử đạt `PASS`:** `147` bài Python (`132` unit test + `15` integration test) + `23` bài PowerShell Pester = **`170` bài kiểm thử tự động** (`0` lỗi), kèm kiểm chứng đầu–cuối bộ `60` tên miền an toàn F2 (`PASS`).

| STT | Tệp ảnh chụp | Lệnh chạy thực tế | Kết quả ghi nhận |
|---|---|---|---|
| 1 | [01_pytest_all_unit_and_integration.png](01_pytest_all_unit_and_integration.png) | `.\.venv\Scripts\python.exe -m pytest tests/unit tests/integration --tb=short --color=yes` | **147 passed**, 0 failed trong `75.24s` (14 mô-đun unit + 4 mô-đun integration của cả 3 thành viên) |
| 2 | [02_pytest_integration_verbose.png](02_pytest_integration_verbose.png) | `.\.venv\Scripts\python.exe -m pytest tests/integration -v --tb=short --color=yes` | **15 passed**, 0 failed trong `14.44s` (hiển thị đầy đủ từng kịch bản `IT-01`..`IT-06`, `IT-02b`, ghép đôi RC1 `test_family.py` và `test_demo_launcher.py`) |
| 3 | [03_pester_dns_firewall.png](03_pester_dns_firewall.png) | `Import-Module Pester -RequiredVersion 3.4.0; Invoke-Pester -Script tests/unit/test_dns_firewall_scripts.Tests.ps1` | **Passed: 23, Failed: 0** trong `14.37s` (kiểm chứng sao lưu nguyên tử v2 theo `InterfaceGuid`, khóa và khôi phục DNS/Windows Firewall) |
| 4 | [04_demo_dns_f2_60_domains.png](04_demo_dns_f2_60_domains.png) | `.\.venv\Scripts\python.exe -B -m agent.net_sync.demo_dns_f2` | **PASS** — chặn `23/23` (`100.0%`) miền gốc và miền con, `0/20` dương tính giả giáo dục, SafeSearch, DoH Canary, miễn chặn khẩn cấp NT6 và 92 sự kiện chuẩn 7 trường F3 |
