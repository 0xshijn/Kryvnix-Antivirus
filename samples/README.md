# Bộ mẫu thử Kryvnix Antivirus

Bộ tệp **vô hại** dùng để trình diễn các lớp phát hiện của Kryvnix Antivirus. Không tệp nào chứa mã độc thật,
chuỗi EICAR hay công cụ tấn công thật (mimikatz, reverse shell, `powershell -enc`...) nên Windows Defender
sẽ không xóa chúng. Tất cả chỉ dùng các chuỗi đánh dấu riêng của Kryvnix.

## Cách quét

- **Trong ứng dụng (nhanh nhất):** vào **Quét virus** và nhấn **"Tạo bộ mẫu & quét thử"**. Ứng dụng sinh lại bộ mẫu vào
  `%LOCALAPPDATA%\KryvnixAntivirus\DemoSamples` rồi chạy ngay Quét tùy chỉnh thư mục đó.
- **Quét thư mục này:** Quét virus -> *Quét tùy chỉnh* -> *+ Thêm thư mục* -> chọn thư mục `samples` -> *Bắt đầu quét*.
- **Chuột phải:** bật *Tích hợp menu ngữ cảnh* trong Cài đặt rồi chuột phải tệp/thư mục -> quét bằng Kryvnix.

> Chữ ký của tệp `06_signature_match.dat` được nạp vào CSDL mỗi lần ứng dụng khởi tạo
> (kể cả CSDL cũ), nên không cần cập nhật thủ công.

## Kết quả mong đợi

| Tệp | Kết quả | Tên mối đe dọa | Lớp phát hiện |
|---|---|---|---|
| `01_clean_notes.txt` | Sạch | - | - |
| `02_clean_config.json` | Sạch | - | - |
| `03_clean_script.ps1` | Sạch (chỉ `Write-Host`) | - | - |
| `04_yara_marker_test.txt` | Phát hiện | `YARA.Kryvnix.TestTrojan` | YARA Rule |
| `05_ransom_note_pattern.txt` | Phát hiện | `YARA.Ransomware.NotePattern` | YARA Rule |
| `06_signature_match.dat` | Phát hiện | `Kryvnix.Demo.SignatureMatch` | SHA-256 Signature |
| `07_archive_with_marker.zip` | Phát hiện (tệp bên trong) | `YARA.Kryvnix.TestTrojan` | Archive (YARA Rule) |
| `08_zip_bomb_ratio.zip` | Phát hiện | `Archive.ZipBomb.Suspicious (Ratio ~1000:1)` | Archive Deep Scan |
| `09_pe_stub_suspicious.exe` | Phát hiện | `Heuristic.PE.Trojan.Gen (Score:91)` | PE Heuristic + AI |

Ghi chú:

- `08_zip_bomb_ratio.zip` chỉ nặng vài KB nhưng chứa một mục 6 MB toàn số 0 (tỷ lệ nén >= 100:1, ngưỡng của bộ quét là 5 MB).
- `09_pe_stub_suspicious.exe` là khung PE tổng hợp **không thể chạy** (không có header tùy chọn hợp lệ), chỉ có tên section `UPX0`,
  section RWX và các chuỗi API tiêm mã để kích hoạt heuristic PE + bộ phân loại ML ngoại tuyến.
- Tệp `.exe` và `.zip` được commit có chủ đích (`.gitignore` có ngoại lệ cho `samples/`). `.gitattributes` trong thư mục này tắt
  chuyển đổi dòng mới để SHA-256 của tệp khớp chữ ký trong CSDL.
- Bộ mẫu được sinh bởi `Services/DemoSampleService.cs`; unit test `CommittedSamplesFolder_MatchesGeneratorAndGetsExpectedVerdicts`
  kiểm tra thư mục này khớp với bộ sinh và cho đúng kết quả ở bảng trên.
