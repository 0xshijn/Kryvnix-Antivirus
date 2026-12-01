> [!IMPORTANT]
> **Đây là bản demo**, không thay thế phần mềm diệt virus thật — hãy giữ Windows Defender bật.
> App chạy ở chế độ **Demo Sandbox**: chỉ quét và thao tác trên dữ liệu mẫu trong
> `%LOCALAPPDATA%\KryvnixAntivirus\DemoSamples`, không ghi Registry, không dừng tiến trình.

## Tải về (Windows 10/11 x64)

| Tệp | Dùng khi |
|---|---|
| `KryvnixAntivirus-Setup-v*-win-x64.exe` | Muốn cài đặt: có shortcut, gỡ cài đặt trong Settings |
| `KryvnixAntivirus.exe` | Muốn chạy ngay, không cần cài (không cần cài .NET) |
| `KryvnixAntivirus-v*-win-x64.zip` | Bản đầy đủ: app + Native Engine C++ + dữ liệu mẫu + README |
| `SHA256SUMS.txt` | Mã băm SHA-256 để kiểm tra tệp tải về |

**Thử nhanh:** mở app → trang **Quét** → bấm **"Tạo bộ mẫu & quét thử"**.

**Kiểm tra tệp tải về** (PowerShell), so kết quả với `SHA256SUMS.txt`:

```powershell
Get-FileHash .\KryvnixAntivirus.exe -Algorithm SHA256
```

> Tệp chưa được ký số, nên Windows SmartScreen có thể cảnh báo khi chạy lần đầu: chọn **More info → Run anyway**.

---
