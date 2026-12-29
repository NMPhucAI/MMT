# Minh chứng kiểm thử OGK

[Báo cáo PDF](../../docs/BaoCaoKyThuatMang.pdf) · [Bản Word](../../docs/BaoCaoKyThuatMang.docx) · [Kết quả từng mục M1–M6](M1-M6/README.md)

## Giao diện và kiểm thử RC1

| Nội dung | Ảnh |
| --- | --- |
| Ba tab của ứng dụng Tray | [Đồng hồ, hoạt động và an toàn](screenshots/01-Tray-UI.png) |
| Dashboard trên máy tính và khung nhìn điện thoại | [Lịch tuần, lệnh khẩn và biểu đồ](screenshots/02-Dashboard.png) |
| Góc của con | [Hoạt động và lịch sử đổi luật](screenshots/03-Child-view.png) |
| Kiểm thử tự động trên Windows | [147 bài đạt, 1 cảnh báo](screenshots/04-Kiem-thu.png) |

Ba ảnh giao diện ghép các màn hình chụp với dữ liệu mẫu.
Kết quả kiểm thử RC1 được lưu riêng với số liệu của các bản lab trong báo cáo.

## Đối chiếu số liệu

[Danh sách SHA-256](M1-M6/SHA256SUMS.txt) bao gồm 89 tệp, trong đó 80 tệp gốc có [bảng truy vết nguồn](M1-M6/proof/sources.csv).
Các tập lệnh trong bộ lưu trữ phản ánh môi trường lúc đo.
Để kiểm tra tính toàn vẹn, chạy lệnh sau từ thư mục gốc của kho, không cần chạy lại các tập lệnh trên VM.

```powershell
Get-Content tests/evidence/M1-M6/SHA256SUMS.txt | ForEach-Object {
    $hash, $name = $_ -split '\s+', 2
    $file = Join-Path 'tests/evidence/M1-M6' $name
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash -ne $hash) {
        throw "Sai SHA-256 ở $name"
    }
}
```

Riêng Bảng 7.1 dùng hai mốc của PID 1204.
[Log M6](M1-M6/proof/M6/Windows/aligned.log) kết thúc lúc 16:43:11 UTC.
[Dòng 120 của log tổng hợp](M1-M6/proof/M5/run.log#L120) ghi nhận độ lệch +0,260 giây của Heartbeat lúc 16:44:04 UTC.
