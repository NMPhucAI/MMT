# Hướng dẫn Cài đặt Windows Service `OGKAgent`, ACL `ProgramData` & Tài khoản Trẻ (TV2)

> Tài liệu triển khai thực tế trên **Máy ảo Windows 10/11 (x64)** dành cho nghiệm thu **F5 (Đặc quyền cục bộ)**, **M5 (SCM Recovery)** và **NT1/F5 (Minh bạch, không chạy ẩn)**.

---

## 0. Tải mã nguồn & Cài đặt thư viện trên Máy ảo mới
Mở PowerShell (**Run as Administrator**) trong Máy ảo Windows 10/11 (x64):
```powershell
New-Item -ItemType Directory -Force -Path "C:\OGK" | Out-Null
cd C:\OGK
git clone https://github.com/NMPhucAI/MMT.git
cd C:\OGK\MMT

python -m venv .venv
.\.venv\Scripts\pip.exe install -r agent/requirements.txt
```
*(Chép tệp chứng chỉ `server.crt` đã tạo với `--san-ip <IP_LAN_SERVER>` từ Máy thật sang Máy ảo, ví dụ đặt tại `C:\OGK\server.crt`.)*

---

## 1. Phân tách Tài khoản Windows (BẮT BUỘC — F5)
Để trẻ không thể tự ý dừng dịch vụ, sửa DNS hay chỉnh giờ hệ thống mà không cần kỹ thuật rootkit (cấm theo Danh mục cấm):
1. Tài khoản **Phụ huynh**: thuộc nhóm `Administrators`, đặt mật khẩu mạnh (≥ 10 ký tự).
2. Tài khoản **Trẻ** (ví dụ `BeBinh`): tạo dạng **Standard User** (KHÔNG thuộc nhóm `Administrators`).
   ```powershell
   # Chạy bằng PowerShell (Run as Administrator)
   net user BeBinh "MatKhauHocTap#2026" /add
   net localgroup Users BeBinh /add
   # Xác nhận tài khoản trẻ KHÔNG nằm trong Administrators
   net localgroup Administrators
   ```

---

## 2. Khởi tạo Biến môi trường & Thư mục Dữ liệu Có ACL (`C:\ProgramData\OGK`)
Mở PowerShell **Run as Administrator** tại thư mục gốc dự án (ví dụ `C:\OGK\MMT`):

```powershell
# Bật chế độ triển khai thật (tắt OGK_DEV_MODE) và cấu hình đồng bộ cho LocalSystem
setx OGK_DEV_MODE "0" /M
setx OGK_SERVER_BASE_URL "https://<IP_LAN_SERVER>:8443" /M
setx OGK_POLICY_HMAC_SECRET "<HMAC_SECRET_GIONG_SERVER>" /M
setx OGK_PINNED_CERT_SHA256 "<SHA256_DER_HEX_64_KY_TU>" /M
setx OGK_CA_CERT_PATH "C:\ProgramData\OGK\server.crt" /M
setx OGK_IPC_PORT "17890" /M
setx PYTHONPATH "C:\OGK\MMT" /M

# Tạo thư mục cấu hình, chép chứng chỉ server.crt (đã chép từ Máy thật) và khóa ACL
New-Item -ItemType Directory -Force -Path "C:\ProgramData\OGK" | Out-Null
Copy-Item "C:\OGK\server.crt" "C:\ProgramData\OGK\server.crt" -Force
icacls "C:\ProgramData\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# Kiểm chứng ACL
icacls "C:\ProgramData\OGK"
```

> **Quan trọng:** Lệnh `setx ... /M` chỉ có hiệu lực ở cửa sổ PowerShell mới. Hãy **đóng cửa sổ PowerShell này rồi mở lại một cửa sổ PowerShell (Run as Administrator) mới**, kiểm tra `echo $env:OGK_DEV_MODE` trả về `0`, sau đó chạy ghép đôi một lần:

```powershell
cd C:\OGK\MMT
# Ghép đôi thiết bị một lần dưới quyền Administrator với OGK_DEV_MODE=0
# (để token được mã hóa bằng DPAPI phạm vi máy dpapi_machine mà LocalSystem giải mã được)
.\.venv\Scripts\python.exe -m agent.os_tray.win_service --console --enroll-code <MA_8_KY_TU>
# Sau khi log báo "Ghép đôi thành công! ... dpapi=dpapi_machine" thì bấm Ctrl+C rồi chuyển sang Bước 3.
```
*(Khi dịch vụ khởi động, `win_service.py` sẽ tự động sinh tệp `C:\ProgramData\OGK\ipc.token` và đặt quyền chỉ đọc `Users:R` riêng cho tệp đó để `Tray UI` dưới tài khoản `BeBinh` xác thực được vào `127.0.0.1:17890` mà không sửa/xóa được cơ sở dữ liệu `ogk_agent.sqlite3`.)*

---

## 3. Cài đặt Windows Service (`LocalSystem`) & Bật SCM Service Recovery (M5)
```powershell
# 1. Cài đặt dịch vụ chạy dưới LocalSystem (khởi động tự động cùng Windows)
.\.venv\Scripts\python.exe -m agent.os_tray.win_service --startup auto install

# 2. Cấu hình SCM tự khởi động lại sau 5 giây nếu dịch vụ bị kết thúc bất thường (M5)
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000
sc.exe failureflag OGKAgent 1

# 3. Khởi chạy dịch vụ và kiểm tra trạng thái
.\.venv\Scripts\python.exe -m agent.os_tray.win_service start
sc.exe query OGKAgent

# 4. Khóa DNS card mạng về 127.0.0.1:53 và chặn vượt rào DNS/DoH trên Windows Firewall (M3)
.\agent\net_sync\scripts\lock_dns_firewall.ps1 -BlockKnownDoHIps
ipconfig /flushdns
```

---

## 4. Đăng ký Tự khởi chạy Tray UI Minh bạch cho Phiên Người dùng (NT1 & F5)
Vì `OGKAgent` chạy ở **Session 0 (`LocalSystem`)** không thể vẽ cửa sổ trực tiếp lên màn hình của trẻ, `Tray UI` chạy trong **Session 1+ (quyền User bình thường)** và luôn hiển thị biểu tượng ở khay hệ thống:
```powershell
$pythonw = (Resolve-Path ".\.venv\Scripts\pythonw.exe").Path
$repo = (Get-Location).Path
schtasks.exe /Create /TN "OGKTrayUI" /SC ONLOGON /RL LIMITED /F /TR "`"$pythonw`" -m agent.os_tray.tray_app"
```
> **Cơ chế chống lạm dụng Stalkerware (F5 & NT1):** Khi tài khoản trẻ đang mở khóa màn hình mà dịch vụ không nhận được `tray-heartbeat` (`tray_visible=True`) quá `45 giây`, `OGKAgent` sẽ tự ghi log cảnh báo và **tạm dừng cưỡng chế** (hoặc dừng dịch vụ ở chế độ nghiêm ngặt) — tuyệt đối không hoạt động ngầm vô hình.

---

## 5. Kiểm tra Nhanh Chế độ Console (Không cần cài Service khi phát triển)
Trên laptop cá nhân với mặc định `OGK_DEV_MODE=1`:
```powershell
# Cửa sổ 1: Chạy lõi điều phối ở chế độ console an toàn (không khóa màn hình thật)
.\.venv\Scripts\python.exe -m agent.os_tray.win_service --console

# Cửa sổ 2: Chạy giao diện khay hệ thống nối vào IPC 127.0.0.1:17890
.\.venv\Scripts\python.exe -m agent.os_tray.tray_app --show
```

---

## 6. Quy trình Gỡ cài đặt Hợp pháp (F4 — NÊN CÓ)
1. Phụ huynh bấm chuột phải vào biểu tượng **OGK** trên khay hệ thống → chọn **Gỡ cài đặt (Dành cho Ba/Mẹ)...** → nhập mật khẩu phụ huynh để hệ thống ghi nhận sự kiện gỡ cài đặt vào nhật ký kiểm toán.
2. Sau khi xác thực, chạy bằng PowerShell (Administrator):
   ```powershell
   .\agent\net_sync\scripts\restore_dns_firewall.ps1
   ipconfig /flushdns
   sc.exe stop OGKAgent
   .\.venv\Scripts\python.exe -m agent.os_tray.win_service remove
   schtasks.exe /Delete /TN "OGKTrayUI" /F
   ```
