## M2 - So sánh phương án lọc

Đây là so sánh thiết kế, chưa đo đối chứng bốn sản phẩm trên cùng máy.

| Phương án | Độ chính xác | HTTPS | Công triển khai | Giới hạn | Tác động hiệu năng |
|---|---|---|---|---|---|
| hosts | Ánh xạ từng tên cụ thể | Can thiệp trước TLS nếu ứng dụng dùng bộ phân giải hệ thống | Thấp, cần duy trì danh sách tên | Không có chính sách theo URL hay wildcard gốc | Tra cứu cục bộ |
| DNS Proxy của OGK | Áp chính sách theo tên miền và miền con | Có thể chặn phân giải trước TLS | Trung bình, cần bộ lọc, cache, xử lý lỗi upstream | Không thấy đường dẫn URL hay kết nối không dùng proxy | Thêm một bước trên loopback, cache giảm truy vấn ra ngoài |
| HTTP(S) proxy | Đọc URL HTTP, thường chỉ thấy đích CONNECT với HTTPS | Chặn theo đích, đọc nội dung HTTPS cần giải mã TLS | Cao hơn khi quản lý chứng chỉ và ứng dụng | Chỉ bao phủ lưu lượng qua proxy | Xử lý cả luồng dữ liệu, chi phí tăng nếu giải mã |
| Windows Filtering Platform | Lọc theo ứng dụng, địa chỉ, cổng và tầng mạng | Có thể chặn kết nối trước TLS | Cao, cần quản lý bộ lọc và quyền hệ thống | IP dùng chung dễ gây chặn nhầm nếu chỉ lọc theo địa chỉ | Phụ thuộc tầng lọc và số quy tắc |

TV1 chọn DNS Proxy vì yêu cầu chính là lọc theo miền và chuyển hướng SafeSearch mà không giải mã nội dung HTTPS.
Tham khảo [Microsoft WFP](https://learn.microsoft.com/en-us/windows/win32/fwp/windows-filtering-platform-start-page) và [HTTP CONNECT](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6).