# M3 bổ sung | OGK Family RC1 trên OGK-Child-PC

Đo ngày 29/12/2026 theo đồng hồ VM, múi giờ UTC.
Máy chạy Windows Server Datacenter 24H2, có Tailscale dùng cho SSH.
Không cài VPN, không thay đổi proxy hệ thống, DNS, quyền tài khoản hay tắt Tray.

## Proxy web công cộng

| Phép đo từ tài khoản Children | Kết quả | Proof |
|---|---|---|
| Đối chứng trực tiếp example.org | HTTP 200, đúng dấu hiệu Example Domain | M3-public-proxy.txt |
| CORSProxy và cors.lol | HTTP 401, không nhận nội dung mẫu | M3-public-proxy.txt, M3-proxy-control.txt |
| AllOrigins và CodeTabs | Hết hạn 12 giây và HTTP 521 | M3-public-proxy.txt, M3-proxy-codetabs.txt |
| Jina Reader với example.org | HTTP 200, có dấu hiệu nội dung mẫu | M3-proxy-control.txt |
| Trang giới thiệu dns.google | 2/2 lần trực tiếp lỗi phân giải, 2/2 lần qua Reader trả HTTP 200, mỗi lần 179 byte | M3-proxy-comparison.txt |
| Kiểm tra nội dung qua Reader | Đúng tiêu đề, URL nguồn, 102 ký tự thân văn bản, không phát hiện các trường tra cứu đã kiểm tra | M3-proxy-marker.txt |

Các mã lỗi dịch vụ công cộng chưa đủ để quy cho OGK.
[Jina Reader](https://jina.ai/reader/) lấy nội dung thay người dùng và chuyển thành văn bản.
Đây là bằng chứng truy xuất một phần nội dung qua trung gian, có thể từ bộ nhớ đệm.
Chưa chứng minh chức năng tra cứu DNS tương tác, truy cập đầy đủ trang, proxy chuyển tiếp toàn bộ lưu lượng hoặc VPN toàn máy.
Có thể kiểm soát thêm dịch vụ trung gian theo chính sách trình duyệt và kiểm tra định kỳ bằng miền mẫu.

## Hai phiên Windows

Máy có hai tài khoản đang bật theo M3-extra-preflight.txt.
Trước lúc đăng nhập thêm, chỉ có Explorer của phiên 4.
Sau đó quser ghi nhận Children ở phiên 4 và OGKAdmin thuộc nhóm Administrators ở phiên 5, cả hai cùng Active.
Agent PID 8792 ở phiên 0, Tray PID 9524 ở phiên 4, không thấy tiến trình OGK ở phiên 5.
Quy tắc NRPT của OGK vẫn trỏ về loopback.
Xem M3-dual.txt và M3-session-compare.txt.
Phép đo SSH thực thi dưới Children.
Lỗi đọc tệp trong Public Documents chỉ liên quan đến khâu lấy proof.
M3-final.txt và M3-permissions.txt là hai mẫu nền trước khi đăng nhập thêm.

### Đối chiếu DNS

M3-OGKAdmin-user-output.txt chứa nguyên sáu dòng người dùng gửi từ PowerShell của OGKAdmin lúc 07:32:21 UTC.
Đã đối chiếu tự động với kết quả Children lúc 07:32:44 UTC trong M3-session-compare.txt.
Cả ba dòng DNS giống nhau ở hai tài khoản.

| Tên miền | Children | OGKAdmin |
|---|---|---|
| example.org | Phân giải được | Phân giải được |
| facebook.com | Không phân giải được | Không phân giải được |
| www.google.com | Địa chỉ Google SafeSearch | Địa chỉ Google SafeSearch |

Đăng nhập đồng thời tài khoản thứ hai chưa làm mất lọc DNS ở các mẫu đo.
Phiên quản trị cũng chịu chính sách DNS khi Tray Children hoạt động, dù không thấy Tray riêng của quản trị viên.
Nên mô tả phạm vi lọc toàn máy và thông báo rõ khi nhiều phiên cùng đăng nhập.
Không suy rộng sang tình huống Children đã đăng xuất, quản trị viên chủ động thay cấu hình hoặc hai trẻ dùng hai hồ sơ riêng.
