> [!IMPORTANT]
> **Đây là bản demo**, không thay thế phần mềm diệt virus thật — hãy giữ Windows Defender bật.
> App chạy ở chế độ **Demo Sandbox**: chỉ quét và thao tác trên dữ liệu mẫu trong
> `%LOCALAPPDATA%\KryvnixAntivirus\DemoSamples`, không ghi Registry, không dừng tiến trình.

## Tải về (Windows 10/11 x64)

| Tệp | Dùng khi |
|---|---|
| `KryvnixAntivirus-Setup-v*-win-x64.exe` | **Khuyên dùng — Bộ cài đặt Windows:** gọn nhẹ, **tự động kiểm tra, tải về và cài đặt các thư viện còn thiếu** (`.NET 10 Desktop Runtime x64` và `Visual C++ 2015–2022 Redistributable x64`), kèm Native Engine C++, bộ mẫu `demo/` & `samples/`, tài liệu `help/`, shortcut và gỡ cài đặt trong Settings |
| `KryvnixAntivirus.exe` | Muốn chạy ngay, không cần cài (đã đóng gói sẵn `.NET 10`) |
| `KryvnixAntivirus-v*-win-x64.zip` | Bản portable đầy đủ: app + Native Engine C++ + `demo/` + `samples/` + `help/` + README |
| `SHA256SUMS.txt` | Mã băm SHA-256 để kiểm tra tệp tải về |

**Thử nhanh:** mở app → trang **Quét** → bấm **"Tạo bộ mẫu & quét thử"**.

**Kiểm tra tệp tải về** (PowerShell), so kết quả với `SHA256SUMS.txt`:

```powershell
Get-FileHash .\KryvnixAntivirus.exe -Algorithm SHA256
```

> Tệp chưa được ký số, nên Windows SmartScreen có thể cảnh báo khi chạy lần đầu: chọn **More info → Run anyway**.

---
