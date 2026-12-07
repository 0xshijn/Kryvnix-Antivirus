# Bộ Mẫu Demo Phân tích Tĩnh PE 7 Bước (100% Vô hại)

> **Lưu ý an toàn:** Toàn bộ tệp trong thư mục `demo/` đều là **mẫu thử học thuật vô hại** do nhóm tự biên dịch từ mã nguồn C chuẩn (lưu đầy đủ trong [`_src/`](_src/)) để minh họa quy trình phân tích tĩnh 7 bước và bảo vệ thời gian thực. **Không có mã độc thật và không có hành vi gây hại nào được thực thi.**

## Danh sách 7 mẫu thử

| Tệp mẫu | Kỹ thuật minh họa | Mở xem trên Windows | Kết luận trên Kryvnix |
| :--- | :--- | :--- | :--- |
| **`AnhDemo_Goc.jpg`** | Ảnh JPEG sạch nguyên bản (không phải tệp PE) | Mở xem ảnh bình thường | **AN TOÀN (Xanh · 0/100)** |
| **`AnhDemo_GiaMao.jpg`** | **JPEG Polyglot Overlay**: Ảnh JPEG thật + tệp PE ẩn phía sau dấu `FF D9` (offset `0x8124`) | Mở xem ảnh y hệt `AnhDemo_Goc.jpg` | **ĐÁNG NGỜ (Vàng)** — Bước 2 bóc trần PE ẩn sau ảnh |
| **`AnhDemo.jpg.exe`** | Đuôi giả kép `.jpg.exe`, gắn **icon ảnh**, nén **UPX 5.2.1** + nhúng sẵn ảnh gốc trong tài nguyên `RCDATA` | Hiện biểu tượng ảnh; **bấm đúp mở thẳng ảnh gốc y như thật** (kỹ thuật decoy) | **ĐÁNG NGỜ (Vàng)** — Bước 1, 2, 3 phát hiện đuôi kép & UPX |
| **`TaiLieu_GiaMao.pdf`** | **PDF Polyglot Overlay**: Tài liệu PDF 1.4 thật + tệp PE ẩn sau dấu `%%EOF` (offset `0x430`) | Mở xem trang hóa đơn PDF bình thường | **ĐÁNG NGỜ (Vàng)** — Bước 2 bóc trần PE ẩn sau PDF |
| **`HoaDon_Thang12.pdf.exe`** | Đuôi giả kép `.pdf.exe`, gắn **icon PDF đỏ**, nén **UPX 5.2.1** + nhúng sẵn file PDF hóa đơn trong `RCDATA` | Hiện biểu tượng PDF đỏ; **bấm đúp mở thẳng trang hóa đơn PDF y như thật** | **ĐÁNG NGỜ (Vàng)** — Khớp trực tiếp ví dụ hóa đơn giả |
| **`Demo_YARA_Signature.exe`** | Tệp PE chứa chuỗi chữ ký `DEMO_MALWARE_SIGNATURE` | In thông báo vô hại ra console | **NGUY HIỂM (Đỏ)** — Bước 6 khớp luật YARA `Demo_Malware_Signature` |
| **`Demo_Injection_YARA.exe`** | Bảng Import PE thật chứa `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `RegSetValueExA`, `IsDebuggerPresent` (nằm trong nhánh chết không bao giờ chạy) + chuỗi `powershell -enc`, `CurrentVersion\Run` | In thông báo vô hại ra console | **NGUY HIỂM (Đỏ)** — Bước 4 tô đỏ đủ bộ 3 API, Bước 5 lọc chuỗi, Bước 6 khớp cả 2 luật YARA |

## Cách chạy nhanh khi thuyết trình

1. Khởi chạy **Kryvnix Antivirus** → chọn mục **Phân tích PE (7 Bước)** trên Sidebar.
2. Sử dụng trực tiếp hàng nút **Mẫu thử 1-Click** ngay phía trên màn hình, hoặc bấm **Mở thư mục Demo** để mở thư mục này trong Windows Explorer (có thể bật/tắt *View → Show → File name extensions* trên Windows 11 để minh họa bẫy đuôi `.pdf.exe` / `.jpg.exe`).
3. Đối chiếu cùng tệp hệ thống chuẩn `C:\Windows\System32\notepad.exe` (**AN TOÀN · 0/100**).
