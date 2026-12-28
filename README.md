# OGK — Ứng dụng Hỗ trợ Quản lý Việc Sử dụng Máy tính của Trẻ em

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** — Đồ án môn Mạng Máy Tính (Nhóm 03 sinh viên · 06 tuần · Windows 10/11 x64)

---

## Dùng trong gia đình trên Windows 10/11 64-bit

Chỉ cần chuyển **OGK-Parent.exe** trong thư mục `dist` sang máy phụ huynh.
Bộ cài cho máy con và thư viện giao diện web đã nằm trong tệp này.
Không cài trên máy dùng chung nhiều trẻ vì một máy chỉ ghép với một hồ sơ.

### Máy phụ huynh

Nếu máy con là Azure VM, hãy làm theo [hướng dẫn kết nối Azure bằng Tailscale](#azure-vm) thay cho bước chọn Wi-Fi.

1. Kết nối cả hai máy vào cùng mạng riêng và mở **OGK-Parent.exe**.
   Chọn địa chỉ mạng của máy phụ huynh rồi bấm **Bắt đầu**.
   Nếu Windows hỏi quyền, chỉ cho phép trên mạng riêng.
2. Đăng ký tài khoản trong trình duyệt, thêm hồ sơ trẻ rồi mở hồ sơ đó.
3. Trong mục **Ghép đôi máy tính mới**, chọn **Tải bộ cài cho máy con**.
   Chuyển nguyên tệp `OGK-Con.zip` sang máy con qua USB.
4. Khi máy con yêu cầu mã, xác nhận đồng ý rồi chọn **Tạo mã ghép đôi 8 ký tự**.
   Mã dùng một lần trong 10 phút.
   Mã xem thông tin của trẻ là mã khác.

### Azure VM

1. Cài [Tailscale cho Windows](https://tailscale.com/download/windows) trên máy phụ huynh và Azure VM, rồi đăng nhập vào cùng mạng Tailscale.
2. Trên VM, nhấp chuột phải vào biểu tượng Tailscale, chọn **Preferences** rồi bật **Run unattended** để duy trì kết nối khi đổi tài khoản Windows.
3. Mở lại **OGK-Parent.exe** trên máy thật, chọn **Tailscale - 100.x.x.x** của máy thật rồi bấm **Bắt đầu**.
4. Trong PowerShell trên VM, chạy `Test-NetConnection 100.x.x.x -Port 8443`, thay địa chỉ bằng IP Tailscale của máy phụ huynh.
   Khi thấy `TcpTestSucceeded : True`, tải lại gói từ trang hồ sơ, chuyển sang VM và làm theo hướng dẫn máy con.
   Gói tải khi chọn Wi-Fi vẫn trỏ về IP Wi-Fi cũ.
5. Nếu kết nối thất bại, kiểm tra cả hai máy đang trực tuyến trong Tailscale và Windows Firewall trên máy phụ huynh cho phép TCP 8443 từ IP Tailscale của VM.
   Không mở cổng này ra Internet hoặc thêm luật inbound cho nó trên Azure VM.

### Máy con

1. Chuẩn bị tài khoản Windows tiêu chuẩn cho con và một tài khoản quản trị riêng của phụ huynh.
2. Chọn **Extract All** để giải nén `OGK-Con.zip`.
   Giữ `OGK.crt` cạnh `OGK-Setup.exe` và chỉ mở tệp EXE từ máy phụ huynh của mình.
   Không cần cài chứng chỉ vào Windows.
3. Xác nhận quyền quản trị, nhập mã ghép đôi rồi chọn **Ghép đôi và cài đặt**.
4. Đăng xuất rồi đăng nhập tài khoản tiêu chuẩn của con.
   Kiểm tra cửa sổ OGK và biểu tượng dưới khay hệ thống.
   Thử đổi hạn mức trên máy phụ huynh rồi kiểm tra máy con sau một đến hai phút.

### Vận hành và gỡ cài đặt

- Mở lại **OGK-Parent.exe** sau khi khởi động lại máy phụ huynh.
  Giữ cửa sổ này mở để máy con đồng bộ.
  Dữ liệu và khóa được lưu tại `%LOCALAPPDATA%\OGK-Parent` của tài khoản Windows hiện tại.
  Giữ riêng thư mục này và sao lưu khi đã đóng ứng dụng.
- Dùng cùng địa chỉ IP mỗi lần mở máy chủ.
  Nên đặt trước IP cho máy phụ huynh trên bộ định tuyến.
  Nếu kết nối thất bại, kiểm tra mạng riêng, cổng TCP 8443 và chế độ cách ly thiết bị Wi-Fi.
  Không chuyển tiếp cổng ra Internet.
- Dịch vụ Windows của máy con tự khởi động và giao diện tự mở khi tài khoản tiêu chuẩn đăng nhập.
  Bản gia đình áp dụng giới hạn thời gian và ứng dụng, chưa bật lọc DNS, SafeSearch hoặc chặn DoH.
  Khi mất kết nối, máy con có thể tiếp tục dùng chính sách đã lưu.
- Để gỡ, đăng xuất tài khoản con hoàn toàn, vào tài khoản quản trị và chạy lại **OGK-Setup.exe**.
  Xác nhận gỡ và thu hồi thiết bị trên bảng phụ huynh.
  Nếu cài lại, hãy tạo mã mới.
- Để đóng gói từ mã nguồn, dùng máy Windows x64 có Python 3.11, Node.js, npm và .NET Framework 4.8.
  Chạy `build-family.cmd` rồi lấy `dist\OGK-Parent.exe`.

## Dùng thử trên Windows 10/11 64-bit

Nếu bạn nhận được **OGK-Demo.exe**, hãy nhấp đúp vào tệp đó.
Bạn không cần cài Python, mở PowerShell hay cấp quyền quản trị.

1. Chọn **Mở bảng phụ huynh trong trình duyệt**.
   Dùng hai nút **Sao chép** để điền lần lượt email và mật khẩu mẫu, rồi đăng nhập.
   Giữ cửa sổ OGK mở trong khi sử dụng và kết nối Internet để tải giao diện web và biểu đồ.
2. Chọn **Mở giao diện trẻ em** để xem đồng hồ và các thông báo mẫu.
3. Bấm **X** trên từng cửa sổ để thoát và đóng thẻ trình duyệt.
   Khi đóng cửa sổ chính, dữ liệu phụ huynh của lần dùng thử sẽ bị xóa.

Hai giao diện chạy độc lập nên thay đổi trên bảng phụ huynh sẽ không áp dụng sang cửa sổ trẻ em.
Bản thử không cài dịch vụ quản lý máy, không đổi DNS và không khóa màn hình thật.
Chỉ dùng dữ liệu giả và tài khoản mẫu.

### Tạo tệp để gửi cho người khác

Trên máy Windows có Python 3.11 x64 và Internet, chạy `build-demo.cmd` tại thư mục dự án.
Khi đóng gói xong, chỉ cần gửi tệp `dist\OGK-Demo.exe`.
Nếu đã cài đủ thư viện trong môi trường ảo, có thể mở trực tiếp bằng `.\.venv\Scripts\python.exe ogk_demo.py`.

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
