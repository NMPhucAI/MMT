# OGK - Ứng dụng Hỗ trợ Quản lý Việc Sử dụng Máy tính của Trẻ em

> **"Công cụ đồng hành, không phải phần mềm theo dõi lén"** - Đồ án môn Mạng Máy Tính (Nhóm 03 sinh viên · 06 tuần · Windows 10/11 x64)

---

## Tải ứng dụng cho Windows 10/11 64-bit

**RC1 là bản dùng để nghiệm thu trên hai máy.**
Nếu bạn muốn xem thử giao diện trên một máy, chọn OGK-Demo.
Nếu bạn muốn ghép đôi máy con, tải OGK-Parent và làm theo [hướng dẫn cài đặt](#máy-phụ-huynh).
Xem [kết quả rà soát và các phép thử còn lại](docs/RC1.md).

| Bạn muốn làm gì? | Tải tệp |
| --- | --- |
| Quản lý máy con từ máy phụ huynh | [Tải OGK-Parent.exe](https://github.com/NMPhucAI/MMT/releases/download/v0.1.0-rc.1/OGK-Parent.exe) |
| Cài trên máy con | Mở hồ sơ trẻ trên máy phụ huynh và chọn **Tải bộ cài cho máy con** |
| Xem thử giao diện với dữ liệu mẫu | [Tải OGK-Demo.exe](https://github.com/NMPhucAI/MMT/releases/download/v0.1.0-rc.1/OGK-Demo.exe) |

Đăng nhập GitHub bằng tài khoản có quyền truy cập kho để tải [bản thử nghiệm](https://github.com/NMPhucAI/MMT/releases/tag/v0.1.0-rc.1).
Nhấp đúp vào tệp đã tải để chạy, không cần cài Python.
Hồ sơ mới mặc định bật lọc website qua DNS và SafeSearch.

Để đối chiếu tệp tải về, mở PowerShell ở thư mục tải xuống và chạy `Get-FileHash .\OGK-Parent.exe -Algorithm SHA256`.
So sánh với dòng tương ứng trong `SHA256SUMS.txt` trên trang phát hành trước khi chạy.

**Vì sao không có OGK-Con.zip trên GitHub?**
Máy phụ huynh tự tạo `OGK-Con.zip` gồm bộ cài `OGK-Setup.exe` và chứng chỉ `OGK.crt` riêng để máy con nhận diện đúng máy phụ huynh.
Hãy chuyển nguyên tệp ZIP sang máy con, giải nén rồi chạy `OGK-Setup.exe`.

## Cập nhật từ beta 1 hoặc beta 2

1. Đóng OGK trên máy phụ huynh rồi mở bản mới bằng cùng tài khoản Windows và địa chỉ IP.
2. Tải lại `OGK-Con.zip` từ hồ sơ trẻ.
3. Trên máy con, đăng xuất tài khoản trẻ và dùng tài khoản quản trị chạy bộ cài cũ để gỡ.
   Gỡ cài đặt xóa dữ liệu cục bộ trên máy con, nên chờ đồng bộ xong trước khi gỡ.
4. Thu hồi thiết bị cũ trên Dashboard, tạo mã ghép đôi mới và cài lại từ ZIP mới.
   Máy con cần bộ cài mới để nhận bản sửa đồng bộ giờ và kiểm tra biểu tượng khay hệ thống.

## Bảo vệ khi duyệt web

Vào **Hồ sơ trẻ > Chính sách > Bảo vệ khi duyệt web**, chọn các mục cần dùng rồi bấm **Lưu & đồng bộ xuống máy con**.
Lựa chọn SafeSearch đã lưu của hồ sơ cũ được giữ nguyên.

- **Lọc website** áp dụng danh sách tên miền, nhóm nội dung và tùy chọn chặn các máy chủ DoH đã biết.
- **SafeSearch** áp dụng riêng cho `google.com`, `www.google.com` và `www.bing.com`.
- Tắt cả hai để trở về DNS của Windows.
  Khi bật ít nhất một mục và có biểu tượng OGK trong phiên của trẻ, OGK chuyển các truy vấn DNS thông thường qua proxy cục bộ và chuyển tiếp truy vấn được phép tới Cloudflare (`1.1.1.1`).
  Ứng dụng tự dùng DNS mã hóa hoặc VPN có thể bỏ qua bộ lọc.
- Nếu cổng 53 bận, DNS thượng nguồn không phản hồi hoặc đã có quy tắc NRPT mặc định khác, OGK ưu tiên giữ kết nối mạng và thử lại.
  Khi đó lựa chọn trên Dashboard vẫn được lưu nhưng việc lọc có thể tạm ngừng.

## Dùng trong gia đình trên Windows 10/11 64-bit

Chỉ cần chuyển **OGK-Parent.exe** sang máy phụ huynh.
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
   Nếu OGK báo IP đã thay đổi, dùng lại địa chỉ ghi trên thông báo vì chứng chỉ gắn với IP ban đầu.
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
   Thử đổi hạn mức trên máy phụ huynh rồi kiểm tra máy con trong vòng 60 giây.

### Kiểm tra sau khi cài

| Hiện tượng | Cách xử lý |
| --- | --- |
| Không thấy OGK ở khay hệ thống | Kiểm tra mục biểu tượng ẩn và bảo đảm tài khoản trẻ thuộc nhóm Users, không thuộc Administrators. |
| Máy con không nhận thay đổi | Giữ cửa sổ OGK-Parent mở, kiểm tra đúng IP và kết nối cổng 8443 rồi thử lưu lại chính sách. |
| Mã ghép đôi bị từ chối | Tạo mã mới từ đúng hồ sơ và dùng trong vòng 10 phút. |
| Không thấy bộ lọc hoạt động | Kiểm tra biểu tượng OGK, hai tùy chọn bảo vệ web và thử một miền mẫu trong danh sách chặn. |

Nếu Tray báo không thể tạo biểu tượng, dịch vụ Family dừng để bảo vệ quyền riêng tư.
Sau khi khắc phục lỗi, phụ huynh có thể mở Services bằng tài khoản quản trị, khởi động lại **OGK Family** rồi cho trẻ đăng nhập lại.
Khi chờ trẻ đăng nhập hoặc khi mất tín hiệu Tray, dịch vụ có thể vẫn hiện Running nhưng tạm dừng kiểm soát thời gian, ứng dụng và DNS.
Không dùng riêng trạng thái Running để kết luận bộ lọc đang hoạt động.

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
  Khi mất kết nối, máy con có thể tiếp tục dùng chính sách đã lưu.
- Để gỡ, đăng xuất tài khoản con hoàn toàn, vào tài khoản quản trị và chạy lại **OGK-Setup.exe**.
  Xác nhận gỡ và thu hồi thiết bị trên bảng phụ huynh.
  Nếu cài lại, hãy tạo mã mới.
- Để đóng gói từ mã nguồn, dùng máy Windows x64 có Python 3.11, Node.js, npm và .NET Framework 4.8.
  Chạy `windows\build-family.cmd` rồi lấy `dist\OGK-Parent.exe`.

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

Trên máy Windows có Python 3.11 x64 và Internet, chạy `windows\build-demo.cmd` tại thư mục dự án.
Khi đóng gói xong, chỉ cần gửi tệp `dist\OGK-Demo.exe`.
Nếu đã cài đủ thư viện trong môi trường ảo, có thể mở trực tiếp bằng `.\.venv\Scripts\python.exe -m windows.ogk_demo`.

## 1. Cấu trúc Thư mục Dự án (Chuẩn Mục 8 Đặc tả)
- `/agent` - Mã nguồn `OGK-Agent` trên Windows 10/11 (x64):
  - `/agent/shared` - Hợp đồng dữ liệu dùng chung (`contracts.py`), cấu hình (`config.py`) và chính sách mẫu (`mock_policy.json`).
  - `/agent/net_sync` - *(TV1)* DNS Proxy `127.0.0.1:53/8000`, SafeSearch, chống DoH, đồng bộ HTTPS TLS Pinning (`sync_client.py`), kho SQLite WAL + DPAPI/AES-GCM (`local_store.py`).
  - `/agent/os_tray` - *(TV2)* Bộ thực thi thời gian & chống lùi giờ M6 (`enforcer_core.py`, `time_enforcer.py`), kiểm soát ứng dụng SHA-256 (`app_controller.py`), cầu nối IPC `127.0.0.1:17890` (`ipc_bridge.py`), giao diện minh bạch cho trẻ (`tray_app.py`), Windows Service `LocalSystem` & Watchdog chống ẩn F5 (`win_service.py`, `acl_and_recovery.py`, `INSTALL_SERVICE.md`), và bộ chạy thực nghiệm M4/M5/M6 (`run_tv2_experiments.py`).
- `/server` & `/dashboard` - *(TV3)* Máy chủ `OGK-Server` (FastAPI + SQLite WAL + Uvicorn TLS + Bảo mật F5 + `seed_demo.py`) và giao diện Web phụ huynh/trẻ em.
- `/tests` - Kiểm thử tự động tách theo 3 nhánh trong `/tests/unit`, kịch bản đầu–cuối trong `/tests/integration` và ảnh chụp kết quả chạy thực tế trong [`/tests/results`](tests/results/README.md).
- `/docs` - Hồ sơ báo cáo, `PRIVACY.md`, `THREATMODEL.md`, `AI_USAGE.md`, đề cương `BaoCaoKyThuatMang_Outline.md` (M1–M6) và `PHAN_CONG_VA_KE_HOACH.md`.
- `/demo` - Kịch bản và video minh họa `/demo/video.mp4` (5–7 phút).

---

## 2. Hướng dẫn Cài đặt & Chạy thử Nhanh trên 1 Máy (`OGK_DEV_MODE=1`)

> Dùng để kiểm thử đầy đủ cả 3 phân hệ (Server + Agent + Giao diện 2.5D) ngay trên máy cá nhân mà **không** chiếm cổng DNS `53` thật và **không** khóa màn hình thật.

### Bước 1 - Cài đặt công cụ nền
1. Cài **Python 3.11+ (64-bit)** từ https://www.python.org/downloads/ *(bắt buộc tích **Add python.exe to PATH**)*.
2. Cài **Git** từ https://git-scm.com/download/win.

### Bước 2 - Tải mã nguồn & Cài thư viện
```powershell
git clone https://github.com/NMPhucAI/MMT.git
cd MMT

python -m venv .venv
.\.venv\Scripts\pip.exe install -r server/requirements.txt -r agent/requirements.txt
```

### Bước 3 - Tạo tệp cấu hình `.env` & Khởi tạo dữ liệu mẫu
```powershell
# Sinh .env hợp lệ (khóa AES-256-GCM 32 byte, JWT secret và HMAC secret ngẫu nhiên)
if (!(Test-Path .env)) {
  @'
import base64, os, secrets
from pathlib import Path
text = Path(".env.example").read_text(encoding="utf-8")
repl = {
    "OGK_AES_GCM_KEY_B64": base64.b64encode(os.urandom(32)).decode(),
    "OGK_JWT_SECRET": secrets.token_urlsafe(32),
    "OGK_POLICY_HMAC_SECRET": secrets.token_urlsafe(32),
}
lines = []
for line in text.splitlines():
    key = line.split("=", 1)[0].strip()
    lines.append(f"{key}={repl[key]}" if key in repl else line)
Path(".env").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("Da tao .env thanh cong.")
'@ | .\.venv\Scripts\python.exe -
}

# Chạy Alembic migration tạo lược đồ 10 bảng (server/migrations)
.\.venv\Scripts\alembic.exe -c server/alembic.ini upgrade head

# Tạo dữ liệu mẫu (1 phụ huynh, 2 trẻ, 3 thiết bị, sự kiện mẫu)
.\.venv\Scripts\python.exe -m server.seed_demo
```

### Bước 4 - Mở hệ thống (3 cửa sổ PowerShell + 1 trình duyệt)
- **Cửa sổ 1 - OGK-Server (HTTPS/WSS cổng `8443`):**
  ```powershell
  cd MMT
  $env:OGK_DEV_MODE = "1"
  .\.venv\Scripts\python.exe -m server.app
  ```
- **Trình duyệt - Web Phụ huynh:** truy cập `https://127.0.0.1:8443` *(chấp nhận chứng chỉ tự ký)*, đăng nhập `phuhuynh.demo@ogk.local` / `DongHanhCungCon#2026`, vào hồ sơ **Bé Bình** → tích đồng ý → bấm **Tạo mã ghép đôi** (lấy mã 8 ký tự cho lần chạy đầu).
- **Cửa sổ 2 - Lõi OGK-Agent (IPC `17890` + DNS Proxy `8000` + WSS/Heartbeat):**
  ```powershell
  cd MMT
  $env:OGK_DEV_MODE = "1"
  # Lần đầu ghép đôi: thêm --enroll-code <MA_8_KY_TU> (các lần sau bỏ cờ này)
  .\.venv\Scripts\python.exe -m agent.os_tray.win_service --console --with-dns --enroll-code <MA_8_KY_TU>
  ```
- **Cửa sổ 3 - App OGK Đồng hành 2.5D của trẻ:**
  ```powershell
  cd MMT
  $env:OGK_DEV_MODE = "1"
  .\.venv\Scripts\python.exe -m agent.os_tray.tray_app --show
  ```

### Bước 5 - Chạy bộ Kiểm thử Tự động (Unit + Integration + Privacy Audit)
```powershell
# Chạy bộ kiểm thử của cả 3 thành viên
.\.venv\Scripts\python.exe -m pytest tests -q

# Kiểm toán tĩnh đảm bảo 0 API cấm (NT1–NT6) & kiểm tra rò rỉ tài nguyên
.\.venv\Scripts\python.exe -W error::ResourceWarning -m pytest tests/unit/test_tv2_privacy_audit.py tests/unit/test_tv2_win_service.py tests/integration/test_tv2_integration_it02_it04.py -v
```
*(Ảnh chụp kết quả chạy thực tế toàn bộ `147` bài `pytest`, `23` bài Pester 3.4.0 và kiểm chứng F2 60 tên miền được lưu tại [tests/results/README.md](tests/results/README.md).)*

---

## 3. Hướng dẫn Cài đặt & Chạy Thật trên Máy ảo Windows 10/11 (`OGK_DEV_MODE=0`)

> Dùng để nghiệm thu thực tế: **Máy thật (Host)** chạy `OGK-Server` + Web Phụ huynh, **Máy ảo Windows 10/11 x64 (Guest)** chạy dịch vụ `OGKAgent` (`LocalSystem`), chặn web/DNS cổng `53` thật (kể cả Tab Ẩn danh), chặn `.exe` qua SHA-256, khóa màn hình thật và phân tách tài khoản trẻ `Standard User`.
> Khuyến nghị đặt mạng máy ảo ở chế độ **Bridged Adapter** để Máy thật và Máy ảo thấy nhau trong cùng mạng LAN.

### Phần A - Chuẩn bị trên Máy thật (Host - chạy Server & Web Phụ huynh)
Mở PowerShell (**Run as Administrator**) tại thư mục repo trên Máy thật:
```powershell
# 1. Xem địa chỉ IPv4 LAN của Máy thật (ví dụ 192.168.1.15)
ipconfig

# 2. Tạo chứng chỉ TLS có gắn IP Máy thật (thay <IP_HOST> bằng IPv4 vừa xem)
.\.venv\Scripts\python.exe -m server.tls_cert --output-dir server\.certs --san-ip 127.0.0.1 --san-ip <IP_HOST> --san-dns localhost
# -> Ghi lại dòng "SHA-256 DER Pin" (64 ký tự hex) in ra màn hình.
# -> Chép file server\.certs\server.crt sang Máy ảo (qua Shared Folder / copy-paste).

# 3. Xem giá trị OGK_POLICY_HMAC_SECRET trong tệp .env của Máy thật để dùng ở Phần B
Select-String -Path .env -Pattern "^OGK_POLICY_HMAC_SECRET="

# 4. Mở cổng 8443 trên Firewall Máy thật để Máy ảo kết nối được
New-NetFirewallRule -DisplayName "OGK-Server-8443" -Direction Inbound -Protocol TCP -LocalPort 8443 -Action Allow

# 5. Khởi chạy OGK-Server ở chế độ triển khai thật trên toàn mạng LAN
$env:OGK_DEV_MODE = "0"
$env:OGK_SERVER_HOST = "0.0.0.0"
$env:OGK_SERVER_PORT = "8443"
.\.venv\Scripts\python.exe -m server.app
```
Mở trình duyệt trên Máy thật tại `https://<IP_HOST>:8443`, đăng nhập Phụ huynh (`phuhuynh.demo@ogk.local` / `DongHanhCungCon#2026`) để chuẩn bị tạo mã ghép đôi 8 ký tự.

### Phần B - Tải mã nguồn & Cài đặt trên Máy ảo Windows 10/11 (Guest - máy trẻ)

#### Bước 1 - Cài Python 3.11+ (x64), Git và tải mã nguồn nhóm
Mở PowerShell (**Run as Administrator**) trong Máy ảo:
```powershell
# Cài nhanh Python 3.12 và Git (hoặc tải trực tiếp từ python.org và git-scm.com)
winget install --id Python.Python.3.12 -e
winget install --id Git.Git -e
```
Đóng rồi **mở lại PowerShell (Run as Administrator)** để nhận lệnh `python` và `git`, sau đó chạy:
```powershell
New-Item -ItemType Directory -Force -Path "C:\OGK" | Out-Null
cd C:\OGK
git clone https://github.com/NMPhucAI/MMT.git
cd C:\OGK\MMT

python -m venv .venv
.\.venv\Scripts\pip.exe install -r agent/requirements.txt
```

#### Bước 2 - Đặt `OGK_DEV_MODE=0`, cấu hình đồng bộ, khóa ACL & tạo tài khoản trẻ
Chép file `server.crt` từ Máy thật sang Máy ảo (ví dụ đặt tạm ở `C:\OGK\server.crt`), rồi chạy trên PowerShell (**Run as Administrator**):
```powershell
cd C:\OGK\MMT

# 1. Đặt biến môi trường cấp máy (/M) cho Windows Service (LocalSystem) và tài khoản trẻ
setx OGK_DEV_MODE "0" /M
setx OGK_SERVER_BASE_URL "https://<IP_HOST>:8443" /M
setx OGK_POLICY_HMAC_SECRET "<GIA_TRI_OGK_POLICY_HMAC_SECRET_CUA_HOST>" /M
setx OGK_PINNED_CERT_SHA256 "<SHA256_DER_PIN_64_KY_TU>" /M
setx OGK_CA_CERT_PATH "C:\ProgramData\OGK\server.crt" /M
setx OGK_IPC_PORT "17890" /M
setx PYTHONPATH "C:\OGK\MMT" /M

# 2. Tạo thư mục dữ liệu, chép chứng chỉ server.crt và khóa quyền ACL (chỉ SYSTEM & Admins được ghi)
New-Item -ItemType Directory -Force -Path "C:\ProgramData\OGK" | Out-Null
Copy-Item "C:\OGK\server.crt" "C:\ProgramData\OGK\server.crt" -Force
icacls "C:\ProgramData\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# 3. Tạo tài khoản trẻ Standard User (không có quyền Admin - F5)
net user BeBinh "MatKhauHocTap#2026" /add
net localgroup Users BeBinh /add
```

> **Quan trọng:** Lệnh `setx ... /M` chỉ có hiệu lực ở cửa sổ PowerShell mới. Hãy **đóng cửa sổ PowerShell hiện tại rồi mở lại một cửa sổ PowerShell (Run as Administrator) mới**, gõ `echo $env:OGK_DEV_MODE` thấy ra `0` rồi mới chạy Bước 3!

#### Bước 3 - Ghép đôi, cài Windows Service `OGKAgent` & khóa DNS/Firewall thật
Trên cửa sổ PowerShell (**Run as Administrator**) mới mở:
```powershell
cd C:\OGK\MMT

# 1. Tạo mã ghép đôi 8 ký tự trên Web Phụ huynh (Máy thật), rồi chạy ghép đôi 1 lần với OGK_DEV_MODE=0
.\.venv\Scripts\python.exe -m agent.os_tray.win_service --console --enroll-code <MA_8_KY_TU>
# -> Đợi log báo "Ghép đôi thành công! ... dpapi=dpapi_machine" rồi bấm Ctrl + C.

# 2. Cài Windows Service chạy dưới LocalSystem + bật tự phục hồi sau 5 giây (M5) + khởi động
.\.venv\Scripts\python.exe -m agent.os_tray.win_service --startup auto install
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000
sc.exe failureflag OGKAgent 1
.\.venv\Scripts\python.exe -m agent.os_tray.win_service start
sc.exe query OGKAgent

# 3. Đăng ký tự khởi chạy Tray UI khi tài khoản trẻ đăng nhập (NT1/F5)
$pythonw = (Resolve-Path ".\.venv\Scripts\pythonw.exe").Path
schtasks.exe /Create /TN "OGKTrayUI" /SC ONLOGON /RL LIMITED /F /TR "`"$pythonw`" -m agent.os_tray.tray_app"

# 4. Khóa DNS card mạng về 127.0.0.1:53 và chặn vượt rào DNS/DoH trên Windows Firewall (M3)
.\agent\net_sync\scripts\lock_dns_firewall.ps1 -BlockKnownDoHIps
ipconfig /flushdns
```

#### Bước 4 - Đăng nhập tài khoản trẻ & Kiểm tra thực tế
1. Đăng xuất tài khoản Admin trên Máy ảo → đăng nhập tài khoản **`BeBinh`** (`MatKhauHocTap#2026`).
2. Nếu Tray UI chưa tự hiện cửa sổ, mở PowerShell (quyền thường) chạy:
   ```powershell
   cd C:\OGK\MMT
   .\.venv\Scripts\python.exe -m agent.os_tray.tray_app --show
   ```
3. Kiểm tra nhanh:
   - Góc dưới phải Taskbar luôn hiện biểu tượng **OGK** (NT1) và Web Phụ huynh trên Máy thật báo thiết bị **Online**.
   - Mở trình duyệt (thường hoặc **Tab Ẩn danh `Ctrl+Shift+N`**): vào `wikipedia.org` và `tongdai111.vn` bình thường; vào `facebook.com` hoặc `blocked-sim-01.example` bị chặn `NXDOMAIN` kèm popup giải thích lý do (NT4).

#### Bước 5 - Khôi phục mạng & Gỡ dịch vụ sau khi nghiệm thu (khi cần)
Mở PowerShell (**Run as Administrator**) trong Máy ảo:
```powershell
cd C:\OGK\MMT
.\agent\net_sync\scripts\restore_dns_firewall.ps1
ipconfig /flushdns
sc.exe stop OGKAgent
.\.venv\Scripts\python.exe -m agent.os_tray.win_service remove
schtasks.exe /Delete /TN "OGKTrayUI" /F
```
*(Xem thêm chi tiết kỹ thuật tại [agent/os_tray/INSTALL_SERVICE.md](agent/os_tray/INSTALL_SERVICE.md).)*

---

## 4. Tài khoản Demo (Mục 8)
- **Tài khoản Phụ huynh Demo:** `phuhuynh.demo@ogk.local` / `DongHanhCungCon#2026` (≥ 10 ký tự, băm Argon2id).
- **Hồ sơ Trẻ & Mã đăng nhập chế độ xem minh bạch (`child-view`):**
  - `Bé Bình (6–11 tuổi)` — mã xem **Góc của Con**: `BINH2026`
  - `Bé An (12–15 tuổi)` — mã xem **Góc của Con**: `AN2026`
  - Mật khẩu gỡ cài đặt demo (xác thực tài khoản phụ huynh): `DongHanhCungCon#2026`
