# Kryvnix Antivirus v2.1 — White-Box 7-Step PE Analyzer & Endpoint Security Suite

<p align="center">
  <strong>Full-Stack Windows Endpoint Protection &amp; Static PE Analysis Platform: C# / .NET 10 WPF (MVVM) + 7-Step White-Box PE Inspector (Polyglot Overlay, Per-Section Shannon Entropy, Live YARA) + C++20 Native Named Pipe Engine + ASP.NET Core 10 SignalR/JWT API + React TypeScript Admin Console + AES-256-GCM DPAPI Quarantine Vault.</strong>
</p>

<p align="center">
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10.0-512BD4?style=flat-square&logo=dotnet" />
  <img alt="C++20" src="https://img.shields.io/badge/Engine-C%2B%2B20%20Named%20Pipe-00599C?style=flat-square&logo=cplusplus" />
  <img alt="React TypeScript" src="https://img.shields.io/badge/Admin-React%2019%20%2B%20TypeScript-61DAFB?style=flat-square&logo=react" />
  <img alt="Tests" src="https://img.shields.io/badge/Tests-22%2F22%20Passed-22C55E?style=flat-square" />
  <img alt="Security" src="https://img.shields.io/badge/Security-Authenticode%20%7C%20YARA%20%7C%20DPAPI%20%7C%20AES--256--GCM%20%7C%20Ed25519-22C55E?style=flat-square" />
</p>

---

## Giao diện ứng dụng

### Tổng quan (Dashboard)
![Kryvnix Antivirus Dashboard](docs/images/dashboard_preview.png)

### Đăng ký & Quản lý tài khoản (PBKDF2-SHA256)
![Kryvnix Antivirus Register Modal](docs/images/register_modal_preview.png)

---

## Tính năng nổi bật

### 1. Phân tích tĩnh tệp thực thi PE — Quy trình 7 bước minh bạch (White-Box)
Được tích hợp ngay trên thanh điều hướng (**Phân tích PE (7 Bước)**) và liên kết trực tiếp từ kết quả quét virus (**Phân tích 7 bước**), giúp giải thích rõ bằng chứng thay vì kết luận kiểu "hộp đen":
- **Bước 1 · Thông tin chung, Hash & Chữ ký số**: Tính SHA-256 toàn tệp, phát hiện đuôi giả kép (`.pdf.exe`, `.jpg.exe`...), xác thực **Windows Authenticode** (Embedded + Security Catalog qua `WinVerifyTrust` / `CryptCATAdmin`), tra cứu trực tuyến **CIRCL NSRL** & mở **VirusTotal**.
- **Bước 2 · Cấu trúc PE Header & Phát hiện Polyglot Overlay**: Parse DOS/COFF/Optional Header (`MZ`/`PE\0\0`, PE32/PE32+ x86/x64, EXE/DLL), cảnh báo thời điểm biên dịch bất thường, `AddressOfEntryPoint` lệch `.text`, tệp PE giả đuôi ảnh/tài liệu, và đặc biệt phát hiện **tệp PE ẩn sau đuôi ảnh JPEG (`FF D8 FF`) / PNG / tài liệu PDF (`%PDF-`)** trong khi tệp vẫn mở xem bình thường.
- **Bước 3 · Bảng Section & Biểu đồ Entropy Shannon (`0–8`)**: Vẽ biểu đồ cột **LiveCharts2** tô màu riêng từng section (**Xanh `< 6.5` · Vàng `6.5–7.2` · Đỏ `≥ 7.2`**), hiển thị đủ tên mọi section, cảnh báo quyền **`W+X`**, section rỗng trên đĩa **`RawSize = 0 & VirtualSize > 0`**, và dấu hiệu packer (`UPX0`/`UPX1`).
- **Bước 4 · Bảng Import & Export API nhạy cảm**: Parse bảng Import/Export thật theo ánh xạ RVA→FileOffset, gom **6 nhóm Win32 API nhạy cảm** (tô đỏ tổ hợp đủ bộ ba Process Injection `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`, phát hiện bảng Import tối giản chỉ `LoadLibrary`/`GetProcAddress`).
- **Bước 5 · Trích xuất Strings đáng ngờ**: Tự động lọc lệnh PowerShell mã hóa (`powershell -enc`), khóa tự khởi động Registry (`CurrentVersion\Run`), URL/IP lạ và chuỗi chữ ký kèm offset.
- **Bước 6 · Bộ chạy Luật YARA động trực tiếp**: Hỗ trợ cú pháp YARA (`uint16(0) == 0x5A4D`, `all of them`, `any of them`, `nocase`) kèm vị trí offset; cài sẵn `Nghi_Ngo_Chen_Ma`, `Demo_Malware_Signature`, EICAR, Ransomware, PowerShell Loader và cho phép **soạn/nạp thêm luật mới trực tiếp trên UI**.
- **Bước 7 · Ma trận rủi ro 3 mức & Xuất bằng chứng**: Tổng hợp dấu hiệu **Mạnh / Trung bình / Yếu** → thanh đo **An toàn (Xanh) · Đáng ngờ (Vàng) · Nguy hiểm (Đỏ)**, kết hợp điểm **Offline AI PE Classifier**, hỗ trợ xuất báo cáo **Markdown (`.md`) / JSON (`.json`)** và cách ly ngay.

### 2. Bảo vệ thời gian thực & Giám sát Windows Defender Minifilter
- **Khối giám sát Windows Defender (`WdFilter.sys → MsMpEng.exe`)**: Đọc trạng thái trực tiếp từ PowerShell `Get-MpComputerStatus`, kiểm tra driver Minifilter `WdFilter.sys`, tiến trình `MsMpEng.exe`, phiên bản chữ ký / số sự kiện chặn gần nhất và nút mở nhanh **Windows Security Protection History**.
- **`FileSystemWatcher` + Bộ lọc ngoại lệ**: Giám sát tệp mới/chỉnh sửa trong thời gian thực, tự động quét và cách ly mã hóa AES-256-GCM.
- **Process Monitor (Authenticode)** & **Registry Startup Guard**: Theo dõi tiến trình đang chạy kèm xác thực chữ ký số, kiểm tra và gỡ khóa khởi động đáng ngờ trong `HKCU/HKLM\...\Run`.

### 3. Hệ sinh thái bảo mật đa tầng & Quản trị tập trung
- **Desktop Endpoint Agent (`desktop/KryvnixAntivirus.Desktop` — C# / .NET 10 / WPF)**: Fluent Dark Windows 11 UI (`WindowChrome`, Sidebar `240px ↔ 72px`, System Tray, Menu chuột phải Windows Explorer), Deep Archive Scanner chống Zip Bomb, Khu cách ly **AES-256-GCM + Windows DPAPI (`KDP1`)**, tài khoản **PBKDF2-SHA256 (120.000 vòng)**, cập nhật chữ ký **Ed25519**.
- **Native C++20 Engine (`engine/`)**: Win32 Named Pipe Server `\\.\pipe\KryvnixAntivirusPipe` + CLI (`kryvnix_engine.exe`).
- **Central Management Backend (`backend/KryvnixAntivirus.Api` — ASP.NET Core 10)**: REST API + SignalR Hub (`/hubs/security`) + JWT Bearer RBAC + Ed25519 Signed Update Feed.
- **Enterprise Admin Web Console (`admin-web/` — React 19 + TypeScript + Vite)**: Quản trị máy trạm, Quét từ xa, CRUD chữ ký SHA-256 / luật YARA và Nhật ký kiểm toán.
- **Bộ cài đặt Windows & CI/CD**: Inno Setup 6 ([installer/KryvnixAntivirus.iss](installer/KryvnixAntivirus.iss)) & GitHub Actions Release workflow.

---

## Bộ mẫu Demo học thuật (`demo/`)

Thư mục [`demo/`](demo/README.md) chứa **7 mẫu thử 100% vô hại** (kèm toàn bộ mã nguồn C trong [`demo/_src/`](demo/_src/)) và được gắn sẵn thành hàng nút **Mẫu thử 1-Click** ngay trong trang **Phân tích PE (7 Bước)**:

| Mẫu thử | Vai trò trong Demo | Kết luận kỳ vọng |
| :--- | :--- | :--- |
| `notepad.exe` *(hệ thống)* | Đối chứng tệp sạch có chữ ký số Microsoft Windows | **AN TOÀN (0/100)** |
| `demo/AnhDemo_Goc.jpg` | Ảnh JPEG thật (không phải tệp PE) | **AN TOÀN (0/100)** |
| `demo/AnhDemo_GiaMao.jpg` | Ảnh JPEG mở xem bình thường nhưng giấu tệp PE sau `FF D9` (Polyglot) | **ĐÁNG NGỜ (Vàng)** |
| `demo/AnhDemo.jpg.exe` | Đuôi giả `.jpg.exe` + icon ảnh + nén **UPX 5.2.1** | **ĐÁNG NGỜ (Vàng)** |
| `demo/TaiLieu_GiaMao.pdf` | Tài liệu PDF mở xem bình thường nhưng giấu tệp PE sau `%%EOF` (Polyglot) | **ĐÁNG NGỜ (Vàng)** |
| `demo/HoaDon_Thang12.pdf.exe` | Đuôi giả `.pdf.exe` + icon PDF đỏ + nén **UPX 5.2.1** | **ĐÁNG NGỜ (Vàng)** |
| `demo/Demo_YARA_Signature.exe` | Chứa chuỗi chữ ký kiểm thử `DEMO_MALWARE_SIGNATURE` | **NGUY HIỂM (Đỏ)** |
| `demo/Demo_Injection_YARA.exe` | Bảng Import thật đủ bộ 3 API chèn mã + chuỗi PowerShell/Registry + khớp YARA | **NGUY HIỂM (Đỏ)** |

---

## Tải và chạy nhanh (Windows x64)

1. Mở mục **[Releases](https://github.com/0xshijn/Kryvnix-Antivirus/releases)** trên GitHub để tải bản đóng gói sẵn, hoặc chạy trực tiếp từ mã nguồn theo hướng dẫn bên dưới.
2. Nhấp đúp **`KryvnixAntivirus.exe`** để sử dụng trên Windows 10/11 x64.

---

## Chạy toàn bộ hệ sinh thái từ mã nguồn

```powershell
# 1. Build & chạy toàn bộ 22 unit test (.NET 10)
dotnet restore KryvnixAntivirus.slnx
dotnet build KryvnixAntivirus.slnx -c Release
dotnet test desktop/KryvnixAntivirus.Tests/KryvnixAntivirus.Tests.csproj -c Release

# 2. Chạy ứng dụng Desktop WPF (tự nhận diện thư mục demo/ cho nút 1-Click)
dotnet run --project desktop/KryvnixAntivirus.Desktop/KryvnixAntivirus.Desktop.csproj -c Release

# 3. Chạy Native C++20 Named Pipe Engine (tùy chọn)
.\engine\bin\kryvnix_engine.exe --serve

# 4. Chạy Backend API (ASP.NET Core 10 - http://localhost:8080)
dotnet run --project backend/KryvnixAntivirus.Api/KryvnixAntivirus.Api.csproj

# 5. Chạy React Admin Dashboard (http://localhost:5173)
cd admin-web && npm install && npm run dev

# 6. Hoặc khởi chạy trọn bộ Server Stack bằng Docker Compose
docker compose up -d --build
```

---

## Cấu trúc dự án

```text
├── demo/                           # Bộ 7 mẫu demo học thuật vô hại (Polyglot JPEG/PDF, UPX, YARA, IAT) + _src/
├── desktop/
│   ├── KryvnixAntivirus.Desktop/   # Ứng dụng WPF .NET 10 (Phân tích PE 7 Bước, Defender Telemetry, AI PE, DPAPI)
│   └── KryvnixAntivirus.Tests/     # Bộ kiểm thử đơn vị xUnit (22 tests)
├── engine/                         # Native C++20 Engine + Win32 Named Pipe Server (kryvnix_engine.exe)
├── backend/
│   └── KryvnixAntivirus.Api/       # ASP.NET Core 10 REST API + SignalR + JWT RBAC + Ed25519 Feed
├── admin-web/                      # React 19 + TypeScript Enterprise Admin Dashboard
├── database/                       # Migration SQL PostgreSQL 16 & SQLite 3
├── installer/                      # Inno Setup 6 Windows Installer script
├── docs/                           # Kiến trúc hệ thống, ERD & ảnh giao diện
├── docker-compose.yml              # PostgreSQL 16 + Backend API + React Admin + Adminer
└── KryvnixAntivirus.slnx           # Solution .NET 10
```
