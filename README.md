# OGK — Ứng dụng Hỗ trợ Quản lý Việc Sử dụng Máy tính của Trẻ em

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** — Đồ án môn Mạng Máy Tính (Nhóm 03 sinh viên · 06 tuần · Windows 10/11 x64)

---

## 1. Cấu trúc Thư mục Dự án (Chuẩn Mục 8 Đặc tả)
- `/agent` — Mã nguồn `OGK-Agent` trên Windows 10/11 (x64):
  - `/agent/shared` — Hợp đồng dữ liệu dùng chung (`contracts.py`), cấu hình (`config.py`) và chính sách mẫu (`mock_policy.json`).
  - `/agent/net_sync` — *(TV1)* DNS Proxy `127.0.0.1:53/8000`, SafeSearch, chống DoH, đồng bộ HTTPS TLS Pinning (`sync_client.py`), kho SQLite WAL + DPAPI/AES-GCM (`local_store.py`).
  - `/agent/os_tray` — *(TV2)* Bộ thực thi thời gian & chống lùi giờ M6 (`enforcer_core.py`, `time_enforcer.py`), kiểm soát ứng dụng SHA-256 (`app_controller.py`), cầu nối IPC `127.0.0.1:17890` (`ipc_bridge.py`), giao diện minh bạch cho trẻ (`tray_app.py`), Windows Service `LocalSystem` & Watchdog chống ẩn F5 (`win_service.py`, `acl_and_recovery.py`, `INSTALL_SERVICE.md`), và bộ chạy thực nghiệm M4/M5/M6 (`run_tv2_experiments.py`).
- `/server` & `/dashboard` — *(TV3)* Máy chủ `OGK-Server` (FastAPI + SQLite WAL + Uvicorn TLS + Bảo mật F5 + `seed_demo.py`) và giao diện Web phụ huynh/trẻ em.
- `/tests` — Kiểm thử tự động tách theo 3 nhánh trong `/tests/unit` và kịch bản đầu–cuối trong `/tests/integration`.
- `/docs` — Hồ sơ báo cáo, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, đề cương `BaoCaoKyThuatMang_Outline.md` (M1–M6) và `PHAN_CONG_VA_KE_HOACH.md`.
- `/demo` — Kịch bản và video minh họa `/demo/video.mp4` (5–7 phút).

---

## 2. Hướng dẫn Cài đặt trên Máy Windows 10/11 Sạch trong Dưới 15 Phút (Nghiệm thu)

### Bước 1 — Cài đặt Python 3.11+ (x64) *(~2 phút)*
1. Tải và cài đặt **Python 3.11+ (64-bit)** từ `python.org` (bắt buộc tích **Add python.exe to PATH**).
2. Kiểm tra trong PowerShell: `python --version`

### Bước 2 — Tải mã nguồn & Cài đặt Môi trường ảo `.venv` *(~3 phút)*
```powershell
git clone https://github.com/NMPhucAI/MMT.git
cd MMT

python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r server/requirements.txt -r agent/requirements.txt
```

### Bước 3 — Xác minh Bộ Kiểm thử Tự động (Unit + Integration + Privacy Audit) *(~1 phút)*
```powershell
# Chạy toàn bộ Unit Tests của cả 3 nhánh (kèm bắt lỗi rò rỉ tài nguyên)
.\.venv\Scripts\python.exe -W error::ResourceWarning -m unittest discover -s tests/unit -v

# Chạy các kịch bản Tích hợp đầu–cuối (IT-02, IT-04)
.\.venv\Scripts\python.exe -W error::ResourceWarning -m unittest discover -s tests/integration -v
```

### Bước 4 — Chạy Chế độ Phát triển An toàn trên Laptop (`OGK_DEV_MODE=1`) *(~2 phút)*
Mặc định `OGK_DEV_MODE=1` không chiếm cổng DNS `53` thật và không khóa màn hình thật của máy phát triển:
- **Xem trực quan toàn bộ Tray UI Minh bạch (3 tab NT1–NT6 + Popup chặn + 20-20-20 + Gỡ cài đặt F4):**
  ```powershell
  .\.venv\Scripts\python.exe -m agent.os_tray.tray_app --demo
  ```
- **Hoặc chạy tách 2 tiến trình (Service Console + Tray UI kết nối qua IPC `127.0.0.1:17890`):**
  ```powershell
  # Cửa sổ PowerShell 1 (Service + DNS Proxy TV1)
  .\.venv\Scripts\python.exe -m agent.os_tray.win_service --console --with-dns

  # Cửa sổ PowerShell 2 (Tray UI minh bạch phía User)
  .\.venv\Scripts\python.exe -m agent.os_tray.tray_app --show
  ```
- **Chạy thực nghiệm tự động lấy số liệu M4 (30 mẫu), M5, M6:**
  ```powershell
  .\.venv\Scripts\python.exe -m agent.os_tray.run_tv2_experiments --samples 30
  ```

### Bước 5 — Triển khai Thật Windows Service (`LocalSystem`) trên Máy ảo Windows Sạch *(~5 phút)*
Thực hiện theo hướng dẫn chi tiết từng lệnh trong [agent/os_tray/INSTALL_SERVICE.md](agent/os_tray/INSTALL_SERVICE.md):
1. Tạo tài khoản **Standard User** cho trẻ (`BeBinh`, không thuộc `Administrators`).
2. Đặt `OGK_DEV_MODE=0`, khóa ACL `C:\ProgramData\OGK` chỉ `SYSTEM` & `Administrators` được ghi (`icacls`).
3. Cài đặt dịch vụ `OGKAgent` (`python -m agent.os_tray.win_service --startup auto install`), bật **SCM Service Recovery** (`sc.exe failure OGKAgent ... restart/5000`), đăng ký tác vụ tự chạy `OGKTrayUI` khi đăng nhập và khởi chạy dịch vụ.

### Tài khoản Demo (Mục 8)
- **Tài khoản Phụ huynh Demo:** `phuhuynh.demo@ogk.local` / `DongHanhCungCon#2026` (≥ 10 ký tự, băm Argon2id).
- **Hồ sơ Trẻ & Chế độ xem minh bạch (`child-view`):** `Bé Bình (Lớp 4)` (mật khẩu gỡ cài đặt demo trên `--demo`: `DongHanhCungCon#2026`).
