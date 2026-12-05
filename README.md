# Kryvnix Antivirus v3.0 — Bản demo Endpoint Security cho Windows

<p align="center">
  <strong>Ứng dụng demo bảo vệ máy trạm Windows (WPF / .NET 10) kèm Native Engine C++20, Backend ASP.NET Core 10 (REST + SignalR + JWT) và Admin Console React + TypeScript.</strong>
</p>

<p align="center">
  <img alt=".NET 10" src="https://img.shields.io/badge/.NET-10.0-512BD4?style=flat-square&logo=dotnet" />
  <img alt="C++20" src="https://img.shields.io/badge/Engine-C%2B%2B20%20Named%20Pipe-00599C?style=flat-square&logo=cplusplus" />
  <img alt="React TypeScript" src="https://img.shields.io/badge/Admin-React%2019%20%2B%20TypeScript-61DAFB?style=flat-square&logo=react" />
  <img alt="Tests" src="https://img.shields.io/badge/tests-54%20xUnit-22C55E?style=flat-square" />
  <a href="https://github.com/0xshijn/Kryvnix-Antivirus/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/0xshijn/Kryvnix-Antivirus?style=flat-square&label=release" /></a>
</p>

> [!IMPORTANT]
> **Đây là bản demo, không thay thế phần mềm diệt virus thật** (hãy giữ Windows Defender bật).
> Ứng dụng chạy ở **Chế độ Demo Sandbox**: chỉ quét, theo dõi và thao tác trên dữ liệu mẫu trong
> `%LOCALAPPDATA%\KryvnixAntivirus\DemoSamples`, **không ghi Registry, không dừng tiến trình, không đụng tới tệp khác trên máy**.
> Lịch sử quét, biểu đồ và khu cách ly ban đầu là **dữ liệu mẫu** để trình diễn giao diện.

## Tải về

Vào trang **[Releases](https://github.com/0xshijn/Kryvnix-Antivirus/releases/latest)** và chọn một tệp (Windows 10/11 x64, không cần cài .NET):

| Tệp | Dùng khi |
|---|---|
| `KryvnixAntivirus-Setup-v*-win-x64.exe` | Muốn cài đặt (có shortcut và gỡ cài đặt) |
| `KryvnixAntivirus.exe` | Muốn chạy ngay, không cài |
| `KryvnixAntivirus-v*-win-x64.zip` | Bản đầy đủ: app + Native Engine + dữ liệu mẫu |

---

## Có gì mới trong v3.0

Chi tiết đầy đủ: **[Release v3.0.0](https://github.com/0xshijn/Kryvnix-Antivirus/releases/tag/v3.0.0)**.

1. **Demo Sandbox (an toàn cho máy)**: chỉ quét, theo dõi và cách ly trong thư mục `DemoSamples`; không ghi Registry, không dừng tiến trình.
2. **Bộ 9 tệp mẫu vô hại** và nút **"Tạo bộ mẫu & quét thử"** để thử từng lớp phát hiện.
3. **Cập nhật chữ ký thật**: tải từ Backend, xác minh chữ ký số Ed25519, tự cập nhật theo lịch.
4. **Process Monitor, Behavior Detection (chống ransomware), Network Shield** hoạt động thật (chỉ cảnh báo); **Tamper Protection** hỏi xác nhận trước khi tắt bảo vệ.
5. **Đồng bộ Backend**: heartbeat 60 giây, quét từ xa từ Admin Console, gửi báo cáo phát hiện.
6. **Native Engine C++ đa luồng** với lệnh `scan_file`.
7. **Backend bắt buộc đăng nhập JWT** (Admin / Standard); **Admin Console** có màn hình đăng nhập.
8. **Phát hành tự động**: đẩy tag là có bộ cài, exe, zip và SHA256SUMS.

> [!WARNING]
> **Thay đổi không tương thích với v2.0:** API cần đăng nhập (endpoint sửa dữ liệu cần quyền Admin), định dạng `/updates/latest` thay đổi, và app chỉ quét thư mục `DemoSamples`.

### Lịch sử phiên bản

| Phiên bản | Ngày | Nội dung chính |
|---|---|---|
| [v3.0.0](https://github.com/0xshijn/Kryvnix-Antivirus/releases/tag/v3.0.0) | 01/12/2026 | Demo Sandbox, dữ liệu mẫu, cập nhật chữ ký thật, các module bảo vệ chạy thật, CI phát hành tự động |
| [v2.0.0](https://github.com/0xshijn/Kryvnix-Antivirus/releases/tag/v2.0.0) | 25/11/2026 | Full Enterprise Suite: Authenticode, DPAPI Vault, AI PE Classifier, C++ Engine, Backend API, Admin Console |
| [v1.0.0](https://github.com/0xshijn/Kryvnix-Antivirus/releases/tag/v1.0.0) | 25/11/2026 | Bản đầu tiên: app desktop Fluent Dark, quét đa luồng, bảo vệ thời gian thực, khu cách ly AES-256-GCM, tài khoản cục bộ |

---

## Mục lục

- [Tải về](#tải-về)
- [Có gì mới trong v3.0](#có-gì-mới-trong-v30)
- [Giao diện](#giao-diện)
- [Chế độ Demo Sandbox](#chế-độ-demo-sandbox)
- [Dữ liệu mẫu để quét](#dữ-liệu-mẫu-để-quét)
- [Tính năng](#tính-năng)
- [Kiến trúc](#kiến-trúc)
- [Chạy từ mã nguồn](#chạy-từ-mã-nguồn)
- [Cấu hình](#cấu-hình)
- [API Backend](#api-backend)
- [Đóng gói & phát hành](#đóng-gói--phát-hành)
- [Cấu trúc dự án](#cấu-trúc-dự-án)
- [Lưu ý bảo mật](#lưu-ý-bảo-mật)

---

## Giao diện

### Tổng quan (Dashboard)
![Kryvnix Antivirus Dashboard](docs/images/dashboard_preview.png)

### Đăng ký & quản lý tài khoản
![Kryvnix Antivirus Register Modal](docs/images/register_modal_preview.png)

---

## Chế độ Demo Sandbox

Chính sách nằm ở [DemoSandbox.cs](desktop/KryvnixAntivirus.Desktop/Services/DemoSandbox.cs) và luôn bật.

| Hành động | Trong bản demo |
|---|---|
| Quét nhanh / toàn bộ / từ xa / `--scan` | Chỉ quét thư mục `DemoSamples` |
| Quét tùy chọn | Chỉ nhận đường dẫn nằm trong `DemoSamples`, đường dẫn khác bị từ chối |
| Bảo vệ thời gian thực | Chỉ theo dõi `DemoSamples` (kể cả thư mục con) |
| Cách ly / khôi phục / xóa tệp | Chỉ với tệp trong `DemoSamples`; tắt "Lưu nơi khác" |
| Dừng tiến trình, gỡ mục khởi động | **Tắt** — danh sách chỉ để xem |
| Khởi động cùng Windows, menu chuột phải Explorer | **Tắt** — không ghi Registry |

App chỉ ghi vào thư mục riêng `%LOCALAPPDATA%\KryvnixAntivirus\` (CSDL SQLite, kho cách ly, `DemoSamples`).
Khi khởi động, nếu bộ mẫu bị thiếu (ví dụ đã cách ly), app tự tạo lại.

---

## Dữ liệu mẫu để quét

Bộ mẫu gồm 9 tệp **vô hại** (không chứa EICAR hay mã độc thật), có sẵn trong thư mục [samples/](samples/) và được app tự tạo trong `DemoSamples`:

| Tệp | Kết quả mong đợi | Lớp phát hiện |
|---|---|---|
| `01_clean_notes.txt`, `02_clean_config.json`, `03_clean_script.ps1` | Sạch | — |
| `04_yara_marker_test.txt` | `YARA.Kryvnix.TestTrojan` | Luật YARA-style |
| `05_ransom_note_pattern.txt` | `YARA.Ransomware.NotePattern` | Luật YARA-style |
| `06_signature_match.dat` | `Kryvnix.Demo.SignatureMatch` | Chữ ký SHA-256 |
| `07_archive_with_marker.zip` | `YARA.Kryvnix.TestTrojan` | Quét sâu tệp nén |
| `08_zip_bomb_ratio.zip` | `Archive.ZipBomb.Suspicious` | Chống zip bomb |
| `09_pe_stub_suspicious.exe` | `Heuristic.PE.Trojan.Gen (Score:91)` | Heuristic PE + AI (tệp không chạy được) |

**Cách dùng nhanh:** trang **Quét** → bấm **"Tạo bộ mẫu & quét thử"**. Hoặc trang **Bảo vệ thời gian thực** → **"Mở thư mục mẫu"**, rồi chép một tệp mẫu vào đó để xem bảo vệ thời gian thực phát hiện.
Chi tiết: [samples/README.md](samples/README.md).

---

## Tính năng

### Desktop Agent — `desktop/KryvnixAntivirus.Desktop` (WPF, MVVM)
- **Giao diện Fluent Dark kiểu Windows 11**, sidebar thu gọn, chạy nền ở **System Tray**, chỉ một cửa sổ (mở lần hai sẽ chuyển lệnh sang cửa sổ đang chạy). Tham số `--minimized` để khởi động ẩn xuống khay.
- **Dashboard**: 5 trạng thái bảo vệ, thao tác nhanh, thống kê và biểu đồ **LiveCharts2**. Số chữ ký hiển thị là số thật trong CSDL.
- **Phát hiện đa tầng** (dừng ở lớp đầu tiên báo độc):
  1. Tra **SHA-256** trong CSDL chữ ký SQLite.
  2. **Quét sâu tệp nén** (`.zip`, `.docm`, `.xlsm`, `.jar`, `.nupkg`…) trong RAM, có chống zip bomb.
  3. Chữ ký số **Authenticode** (`WinVerifyTrust`) để giảm cảnh báo giả.
  4. Chuỗi **EICAR** và 5 **luật YARA-style** dựng sẵn (so khớp chuỗi — không dùng libyara).
  5. **Heuristic PE + bộ phân loại "AI"**: công thức logistic 8 đặc trưng PE với trọng số đặt tay (không huấn luyện).
  6. **Native Engine C++** (nếu đang chạy): quét thêm các tệp mà engine C# kết luận sạch.
- **Threat Intelligence** (khi bấm nút): tra SHA-256 trên **VirusTotal v3** (nếu nhập API key) và **CIRCL hashlookup**.
- **Bảo vệ thời gian thực** (trong `DemoSamples`):
  - *File Monitor*: quét tệp mới/sửa, tự cách ly nếu bật.
  - *Behavior Detection*: cảnh báo kiểu ransomware khi ≥ 30 tệp bị sửa/đổi tên trong 10 giây hoặc ≥ 5 tệp bị đổi sang đuôi `.locked/.encrypted/.crypt/.enc/.crypted`.
  - *Process Monitor*: phân tích tiến trình mới có tệp chạy nằm trong `DemoSamples` (không dừng tiến trình).
  - *Network Shield*: đọc bảng kết nối TCP, **cảnh báo** (không chặn) khi có kết nối tới IP trong danh sách chặn (mặc định gồm địa chỉ thử nghiệm `203.0.113.66`).
  - *Chống can thiệp*: khi bật, tắt bảo vệ phải xác nhận.
- **Khu cách ly**: AES-256-GCM, khóa bảo vệ bằng Windows DPAPI; tệp `.kqv`, khôi phục / xóa vĩnh viễn. Mục mẫu (demo) không có tệp để khôi phục.
- **Cập nhật chữ ký thật** từ Backend (`/updates/latest`): xác minh chữ ký **Ed25519**, ghim khóa công khai ở lần đầu (TOFU), áp dụng trong một SQLite transaction; có lịch cập nhật tự động theo chu kỳ trong Cài đặt. Backend tắt → báo lỗi rõ ràng, không giả thành công.
- **Đồng bộ với Backend**: heartbeat mỗi 60 giây, nhận lệnh **quét từ xa** từ Admin Console, gửi báo cáo phát hiện (xếp hàng khi offline).
- **Tài khoản cục bộ**: mật khẩu PBKDF2-SHA256 (120.000 vòng). Không bắt buộc đăng nhập.

### Native Engine — `engine/` (C++20, tùy chọn)
`kryvnix_engine.exe`: SHA-256, entropy, nhận diện EICAR + chuỗi mẫu, và Named Pipe server `\\.\pipe\KryvnixAntivirusPipe` (đa luồng, mỗi client một luồng). Lệnh: `ping`, `get_status`, `scan_file`. Khi engine không chạy, app desktop vẫn hoạt động đầy đủ.

### Backend — `backend/KryvnixAntivirus.Api` (ASP.NET Core 10)
REST API + JWT (phân quyền Admin / Standard) + SignalR hub `/hubs/security`, quản lý thiết bị (heartbeat, quét từ xa), CRUD chữ ký và luật YARA, báo cáo phát hiện, feed cập nhật ký Ed25519 (khóa ký lưu cố định), nhật ký kiểm toán. Lưu dữ liệu bằng SQLite.

### Admin Console — `admin-web/` (React 19 + TypeScript + Vite)
Đăng nhập JWT, tổng quan thiết bị, quét từ xa, quản lý chữ ký & luật YARA (thêm/bật-tắt/xóa), nhật ký kiểm toán, xuất báo cáo JSON, tự làm mới mỗi 15 giây. Khi backend tắt có nút **"Xem bản demo ngoại tuyến"** (dữ liệu giả, chỉ xem).

---

## Kiến trúc

```text
┌──────────────────────────┐   Named Pipe (JSON, length-prefixed)   ┌─────────────────────┐
│  Desktop WPF Agent       │ ─────────────────────────────────────▶ │ kryvnix_engine.exe  │
│  SQLite: %LOCALAPPDATA%  │   ping / get_status / scan_file        │ (C++20, tùy chọn)   │
└────────────┬─────────────┘                                        └─────────────────────┘
             │ HTTP REST: heartbeat, detections, updates/latest
             ▼
┌──────────────────────────┐        REST + JWT          ┌──────────────────────────────┐
│  Backend API (.NET 10)   │ ◀────────────────────────▶ │ Admin Console (React + Vite) │
│  SQLite + khóa Ed25519   │                            │                              │
└──────────────────────────┘                            └──────────────────────────────┘
```

### Sơ đồ dữ liệu (ERD)

Dự án có 3 nơi lưu dữ liệu. Nét liền là khóa ngoại thật; nét đứt là quan hệ logic (chỉ khớp theo giá trị, không có ràng buộc FK). Bấm vào từng mục để xem sơ đồ.

<details open>
<summary><b>CSDL cục bộ của Desktop Agent</b> — SQLite, đang chạy (<a href="database/sqlite/001_local_schema.sql">001_local_schema.sql</a>)</summary>

```mermaid
erDiagram
    SCAN_SESSIONS |o..o{ DETECTIONS : "discovers (scan_session_id)"
    MALWARE_SIGNATURES |o..o{ DETECTIONS : "matches by sha256"

    MALWARE_SIGNATURES {
        integer id PK
        text sha256 UK
        text threat_name
        text category
        text severity
        text package_version
        text added_at
    }

    SCAN_SESSIONS {
        text id PK
        text scan_mode
        text target_path
        integer files_scanned
        integer threats_found
        integer duration_ms
        text status
        text started_at
        text completed_at "nullable"
    }

    DETECTIONS {
        text id PK
        text scan_session_id "nullable, logical ref to SCAN_SESSIONS"
        text file_name
        text file_path
        text sha256
        text threat_name
        text category
        text severity
        text detection_method
        integer heuristic_score
        integer file_size
        text action_taken
        text detected_at
    }

    QUARANTINE_ITEMS {
        text id PK
        text original_name
        text original_path
        text vault_file_path
        text threat_name
        text category
        text severity
        text sha256
        integer file_size
        text nonce_base64 "AES-256-GCM nonce"
        text tag_base64 "AES-256-GCM auth tag"
        text status
        text quarantined_at
    }

    ACTIVITY_EVENTS {
        text id PK
        text event_type
        text title
        text description
        text severity
        integer is_read
        text created_at
    }

    EXCLUSIONS {
        text id PK
        text exclusion_type
        text value UK
        text reason
        text added_at
    }

    UPDATE_HISTORY {
        text id PK
        text version
        integer signatures_added
        integer total_signatures
        integer verified_ed25519
        text changelog
        text installed_at
    }

    APP_SETTINGS {
        text key PK
        text value
    }

    SYNC_QUEUE {
        integer id PK
        text endpoint
        text payload_json
        integer retry_count
        text created_at
    }

    LOCAL_USERS {
        text id PK
        text full_name
        text username UK "COLLATE NOCASE"
        text email UK "COLLATE NOCASE"
        text password_hash
        text role
        text created_at
        text last_login_at "nullable"
    }
```

</details>

<details>
<summary><b>CSDL của Backend API</b> — SQLite, đang chạy (tạo trong <code>CentralStore.InitializeAsync</code>, <a href="backend/KryvnixAntivirus.Api/Program.cs">Program.cs</a>)</summary>

```mermaid
erDiagram
    DEVICES |o..o{ DETECTIONS : "reports (device_id)"
    DEVICES |o..o{ REMOTE_COMMANDS : "receives (device_id)"
    SIGNATURES |o..o{ DETECTIONS : "matches by sha256"
    YARA_RULES |o..o{ DETECTIONS : "triggers by rule_name"
    USERS |o..o{ AUDIT_LOGS : "actor (username)"

    USERS {
        text id PK
        text username UK
        text email UK
        text full_name
        text role
        text password_hash
        text created_at
    }

    DEVICES {
        text device_id PK
        text hostname
        text os_version
        text agent_version
        text db_version
        integer realtime_enabled
        text status
        text last_heartbeat
    }

    SIGNATURES {
        integer id PK
        text sha256 UK
        text threat_name
        text category
        text severity
        text added_at
    }

    YARA_RULES {
        integer id PK
        text rule_name UK
        text category
        text severity
        text rule_source
        integer enabled
        text updated_at
    }

    DETECTIONS {
        text id PK
        text device_id "logical ref to DEVICES"
        text file_name
        text file_path
        text sha256
        text threat_name
        text category
        text severity
        text detection_method
        integer heuristic_score
        text action_taken
        text detected_at
    }

    AUDIT_LOGS {
        integer id PK
        text actor "free-text actor name"
        text action
        text details
        text created_at
    }

    REMOTE_COMMANDS {
        integer id PK
        text device_id "logical ref to DEVICES"
        text command
        integer consumed
        text created_at
    }
```

</details>

<details>
<summary><b>CSDL trung tâm</b> — PostgreSQL 16, thiết kế mục tiêu, chưa nối vào backend (<a href="database/postgres/001_initial_schema.sql">001_initial_schema.sql</a>)</summary>

```mermaid
erDiagram
    USERS |o--o{ AUDIT_LOGS : performs
    DEVICES |o--o{ AUDIT_LOGS : "is subject of"
    DEVICES ||--o{ SCAN_SESSIONS : runs
    DEVICES ||--o{ DETECTIONS : reports
    DEVICES ||--o{ QUARANTINE_RECORDS : isolates
    SCAN_SESSIONS |o--o{ DETECTIONS : discovers
    UPDATE_PACKAGES |o--o{ MALWARE_SIGNATURES : bundles
    MALWARE_SIGNATURES |o..o{ DETECTIONS : "matches by sha256"
    YARA_RULES |o..o{ DETECTIONS : "triggers by rule_name"

    USERS {
        uuid id PK
        varchar username UK
        varchar email UK
        text password_hash
        varchar role "Admin | Analyst | Viewer | Standard"
        boolean is_active
        timestamptz created_at
        timestamptz updated_at
    }

    DEVICES {
        uuid id PK
        varchar device_code UK
        varchar hostname
        varchar os_version
        varchar agent_version
        varchar db_version
        boolean realtime_enabled
        varchar status
        timestamptz last_heartbeat_at
        timestamptz registered_at
    }

    UPDATE_PACKAGES {
        varchar version PK
        int signature_count
        int yara_count
        char sha256_digest
        text ed25519_signature
        text changelog
        timestamptz published_at
    }

    MALWARE_SIGNATURES {
        bigserial id PK
        char sha256 UK
        varchar threat_name
        varchar category "Trojan | Ransomware | Spyware | Worm | Backdoor | Adware | Other"
        varchar severity "Critical | High | Medium | Low"
        varchar package_version FK "nullable, ON DELETE SET NULL"
        timestamptz added_at
    }

    YARA_RULES {
        bigserial id PK
        varchar rule_name UK
        varchar category
        varchar severity
        text rule_source
        boolean enabled
        timestamptz updated_at
    }

    SCAN_SESSIONS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        varchar scan_mode "Quick | Full | Custom | Realtime"
        text target_path
        int files_scanned
        int threats_found
        bigint duration_ms
        varchar status
        timestamptz started_at
        timestamptz completed_at "nullable"
    }

    DETECTIONS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        uuid scan_session_id FK "nullable, ON DELETE SET NULL"
        text file_path
        char sha256
        varchar threat_name
        varchar category
        varchar severity
        varchar detection_method
        int heuristic_score
        varchar action_taken
        timestamptz detected_at
    }

    QUARANTINE_RECORDS {
        uuid id PK
        uuid device_id FK "ON DELETE CASCADE"
        varchar original_name
        text original_path
        varchar vault_file_name
        varchar threat_name
        varchar category
        varchar severity
        char sha256
        bigint file_size
        varchar encryption_alg "default AES-256-GCM"
        varchar status
        timestamptz quarantined_at
    }

    AUDIT_LOGS {
        bigserial id PK
        uuid user_id FK "nullable, ON DELETE SET NULL"
        uuid device_id FK "nullable, ON DELETE SET NULL"
        varchar action
        jsonb details
        timestamptz created_at
    }
```

</details>

Ghi chú chi tiết về ERD và giao thức IPC: [docs/Architecture-and-Roadmap.md](docs/Architecture-and-Roadmap.md).

---

## Chạy từ mã nguồn

### Yêu cầu

| Thành phần | Cần có |
|---|---|
| Desktop, Backend, Tests | Windows 10/11 x64, [.NET 10 SDK](https://dotnet.microsoft.com/download) |
| Admin Console | Node.js 22+ |
| Native Engine (tùy chọn) | CMake ≥ 3.24, Visual Studio 2022 (workload *Desktop development with C++*) |
| Server bằng container (tùy chọn) | Docker Desktop |
| Bộ cài đặt (tùy chọn) | Inno Setup 6 |

### 1. Ứng dụng desktop (chỉ cần bước này để xem demo)

```powershell
dotnet build KryvnixAntivirus.slnx -c Release
dotnet run --project desktop/KryvnixAntivirus.Desktop/KryvnixAntivirus.Desktop.csproj
```

Chạy test (54 bài):

```powershell
dotnet test desktop/KryvnixAntivirus.Tests/KryvnixAntivirus.Tests.csproj -c Release
```

### 2. Backend API — `http://localhost:8080` (để thử cập nhật chữ ký và quét từ xa)

```powershell
dotnet run --project backend/KryvnixAntivirus.Api/KryvnixAntivirus.Api.csproj
```

Lần chạy đầu tạo `kryvnix_central.db` và `kryvnix_update_signing.key` cạnh tệp thực thi, kèm tài khoản `admin` / `KryvnixAdmin@2026`. Kiểm tra: `GET http://localhost:8080/api/v1/health`.

### 3. Admin Console — `http://localhost:5173`

```powershell
cd admin-web
npm install
npm run dev
```

### 4. Native Engine (tùy chọn)

```powershell
cmake -S engine -B engine/build
cmake --build engine/build --config Release
New-Item -ItemType Directory -Force engine/bin | Out-Null
Copy-Item engine/build/Release/kryvnix_engine.exe engine/bin/

.\engine\bin\kryvnix_engine.exe --status          # Trạng thái engine (JSON)
.\engine\bin\kryvnix_engine.exe --scan <file>     # Quét 1 tệp, in JSON
.\engine\bin\kryvnix_engine.exe --serve           # Chạy Named Pipe server
```

> Engine chỉ dùng Win32 API + thư viện chuẩn C++20, build bằng CMake thuần (`vcpkg.json` dành cho lộ trình sau).

### 5. Server bằng Docker Compose

```powershell
docker compose up -d --build
```

| Dịch vụ | Địa chỉ |
|---|---|
| Backend API | http://localhost:8080 (dữ liệu trong volume `kryvnix_api_data`) |
| Admin Console (nginx) | http://localhost:3000 |
| Adminer | http://localhost:8081 |
| PostgreSQL 16 | `localhost:5432` — chuẩn bị cho giai đoạn sau, **backend chưa dùng** |

---

## Cấu hình

| Thiết lập | Nơi đặt | Mặc định |
|---|---|---|
| URL lắng nghe Backend | `Urls` trong [appsettings.json](backend/KryvnixAntivirus.Api/appsettings.json) | `http://localhost:8080` |
| Khóa ký JWT | `Jwt:Secret` (biến môi trường `Jwt__Secret`) | Chuỗi hard-code + cảnh báo khi khởi động |
| Mật khẩu admin tạo sẵn | `Seed:AdminPassword` | `KryvnixAdmin@2026` |
| Đường dẫn DB Backend | `DatabasePath` | `<thư mục app>/kryvnix_central.db` |
| Khóa ký cập nhật Ed25519 | `Updates:SigningKeyPath` | `kryvnix_update_signing.key` cạnh DB |
| Nguồn được phép gọi API (CORS) | `Cors:AllowedOrigins` | `http://localhost:5173`, `http://localhost:3000` |
| API mà Admin Console gọi | `VITE_API_URL` (lúc build) | `http://localhost:8080/api/v1` |
| API Backend, VirusTotal key, chu kỳ tự cập nhật | Màn hình **Cài đặt** / **Cập nhật** trong app | `http://localhost:8080/api/v1` |
| Khóa cập nhật đã ghim | Màn hình **Cập nhật** (có nút đặt lại) | Ghim ở lần cập nhật đầu |

---

## API Backend

Tất cả dưới `/api/v1` ([Program.cs](backend/KryvnixAntivirus.Api/Program.cs)).

| Method | Đường dẫn | Quyền |
|---|---|---|
| GET | `/health` | Công khai |
| POST | `/auth/register`, `/auth/login` | Công khai (trả JWT) |
| POST | `/devices/heartbeat` | Công khai (agent) — trả `pendingCommands` |
| POST | `/detections` | Công khai (agent) |
| GET | `/updates/latest`, `/updates/public-key` | Công khai — gói chữ ký ký Ed25519 |
| GET | `/dashboard/summary`, `/devices`, `/signatures`, `/yara`, `/detections`, `/audit` | Đã đăng nhập |
| POST/DELETE | `/signatures`, `/signatures/{id}` | Admin |
| POST/PATCH/DELETE | `/yara`, `/yara/{id}/toggle`, `/yara/{id}` | Admin |
| POST | `/devices/{deviceId}/remote-scan` | Admin |

SignalR hub `/hubs/security` (yêu cầu JWT, truyền qua `?access_token=`).

---

## Đóng gói & phát hành

### Phát hành tự động (GitHub Actions)

Workflow [.github/workflows/release.yml](.github/workflows/release.yml) chạy trên mỗi push/PR:

1. Build solution và chạy 54 test.
2. Build Admin Console.
3. Biên dịch Native Engine C++ (CMake + MSVC).
4. Publish `KryvnixAntivirus.exe` single-file.
5. Build bộ cài Inno Setup.
6. Đóng gói zip và `SHA256SUMS.txt`. Kết quả tải được ở mục **Artifacts** của lần chạy.

**Tạo một bản phát hành:** đẩy tag phiên bản. Workflow sẽ tạo trang **GitHub Release** kèm các tệp trên. Nội dung trang lấy từ [.github/release-body.md](.github/release-body.md), cộng ghi chú tự sinh từ các commit.

```powershell
git tag -a v3.0.0 -m "Kryvnix Antivirus v3.0.0"
git push origin v3.0.0
```

- Phiên bản lấy từ tag (`v3.0.0` → `3.0.0`) và được ghi vào exe lẫn bộ cài.
- Tag có hậu tố như `v3.0.0-beta.1` tạo bản **pre-release**.
- Lần chạy thất bại (test lỗi, engine không biên dịch được…) sẽ **không** tạo Release.

### Build thủ công

- **Publish**:
  ```powershell
  dotnet publish desktop/KryvnixAntivirus.Desktop/KryvnixAntivirus.Desktop.csproj -c Release -r win-x64 `
    --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o publish/win-x64
  ```
- **Bộ cài đặt** — [installer/KryvnixAntivirus.iss](installer/KryvnixAntivirus.iss): publish như trên rồi chạy `iscc "/DMyAppVersion=3.0.0" installer\KryvnixAntivirus.iss`. Kết quả nằm trong `installer\output\`. Bộ cài kèm thư mục `samples\` và không ghi Registry.

---

## Cấu trúc dự án

```text
├── desktop/
│   ├── KryvnixAntivirus.Desktop/   # Ứng dụng WPF (.NET 10, MVVM)
│   │   ├── Services/               # Quét, real-time, cách ly, cập nhật, sandbox, mẫu demo, đồng bộ…
│   │   ├── ViewModels/ Views/      # MVVM (CommunityToolkit.Mvvm)
│   │   └── Data/                   # LocalDatabaseService (SQLite)
│   └── KryvnixAntivirus.Tests/     # 54 unit test xUnit
├── engine/                         # Native Engine C++20 + Named Pipe server
├── backend/KryvnixAntivirus.Api/   # ASP.NET Core 10 Minimal API + SignalR + JWT
├── admin-web/                      # React 19 + TypeScript + Vite
├── samples/                        # 9 tệp mẫu vô hại để quét thử
├── database/                       # Schema PostgreSQL 16 & SQLite
├── installer/                      # Script Inno Setup 6
├── docs/                           # Kiến trúc, ERD, ảnh giao diện
├── docker-compose.yml              # API + Admin Console + PostgreSQL + Adminer
└── KryvnixAntivirus.slnx           # Solution .NET
```

---

## Lưu ý bảo mật

Các giá trị mặc định **chỉ dành cho môi trường demo/dev**:

- Đổi `Seed:AdminPassword` và đặt `Jwt:Secret` riêng trước khi cho người khác truy cập backend.
- `POST /devices/heartbeat` và `POST /detections` không cần đăng nhập (để agent gửi được) — không mở cổng 8080 ra Internet.
- Mật khẩu PostgreSQL trong `docker-compose.yml` là mật khẩu dev.
- Bộ mẫu chỉ dùng chuỗi đánh dấu riêng của Kryvnix (không có EICAR hay mã độc thật) nên Windows Defender không xóa chúng.
