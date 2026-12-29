using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

public interface IStaticPeInspectorService
{
    IReadOnlyList<YaraRuleDefinition> GetDefaultYaraRules();
    Task<PeAnalysisReport> InspectFileAsync(string filePath, IEnumerable<YaraRuleDefinition>? yaraRules = null, bool queryOnlineIntel = false, CancellationToken ct = default);
    Task<PeAnalysisReport> InspectBytesAsync(string fileName, string filePath, byte[] bytes, IEnumerable<YaraRuleDefinition>? yaraRules = null, bool isSigned = false, string signerName = "", string signatureStatus = "Chưa xác thực", CancellationToken ct = default);
    List<YaraMatchResult> EvaluateYaraRules(ReadOnlySpan<byte> data, IEnumerable<YaraRuleDefinition> rules);
    void RecomputeRiskVerdict(PeAnalysisReport report);
}

/// <summary>
/// Bộ phân tích tĩnh tệp PE 7 bước minh bạch (White-Box) khớp Chương 2 &amp; Chương 3:
/// 1. Thông tin chung (SHA-256, Chữ ký số Authenticode, Đuôi giả kép, Threat Intel)
/// 2. PE Header (Chữ ký MZ/PE, Kiến trúc x86/x64, Ngày biên dịch, Entry Point, Polyglot ẩn sau ảnh/PDF)
/// 3. Bảng Section &amp; Entropy Shannon (Quyền W+X, RawSize=0, Packer UPX, Entropy từng section)
/// 4. Bảng Import &amp; Export (Đọc thật qua ánh xạ RVA -> FileOffset + 6 nhóm Windows API nhạy cảm)
/// 5. Trích xuất Strings đáng ngờ (URL/IP, khóa Registry Run, lệnh PowerShell mã hóa)
/// 6. Bộ chạy Luật YARA động (hỗ trợ uint16(0) == 0x5A4D, all/any of them, nocase &amp; vị trí offset)
/// 7. Tổng hợp rủi ro 3 mức (Mạnh / Trung bình / Yếu -> An toàn / Đáng ngờ / Nguy hiểm)
/// </summary>
public sealed partial class StaticPeInspectorService : IStaticPeInspectorService
{
    private readonly ILocalDatabaseService _db;
    private readonly IAuthenticodeVerifier _authenticode;
    private readonly IPeMlClassifierService _mlClassifier;
    private readonly IThreatIntelligenceService? _threatIntel;

    // Danh sách tên section hợp lệ chuẩn của MSVC / Windows / MinGW / .NET (tránh báo nhầm tệp hệ thống)
    private static readonly string[] StandardSectionNames =
    [
        ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".xdata", ".idata", ".edata",
        ".bss", ".tls", ".didat", ".gfids", ".00cfg", ".crt", ".mrdata", "_RDATA",
        "fothk", ".imrsiv", ".retplne", ".eh_fram", ".sdata", ".srdata", ".sxdata",
        ".textmn", ".text$mn", ".rsrc$01", "PAGE", "INIT", "GFIDS", ".giats", ".gljmp",
        ".cormeta", ".minatl", ".orpc", ".voltbl", "CODE", "DATA", "BSS"
    ];

    // Các phần mở rộng văn bản / ảnh / tài liệu hay bị kẻ tấn công dùng để ngụy trang đuôi kép (.pdf.exe, .jpg.exe...)
    private static readonly string[] DisguisedNonPeExtensions =
        [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".mp3", ".mp4"];

    // 6 nhóm Windows API nhạy cảm dùng ở Bước 4 để nhận diện hành vi tiềm ẩn mà không cần chạy tệp
    private static readonly (string GroupName, string Description, ThreatSeverity Severity, string[] Apis)[] SensitiveApiGroupsSpec =
    [
        ("Chèn mã vào tiến trình khác (Process Injection)",
         "Xin cấp phát bộ nhớ, ghi mã độc và tạo luồng thực thi từ xa trong tiến trình hợp pháp.",
         ThreatSeverity.Critical,
         ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection"]),

        ("Ghi phím & Theo dõi (Keylogger / Spyware)",
         "Cài hook bàn phím hoặc đọc trạng thái phím bấm người dùng liên tục.",
         ThreatSeverity.High,
         ["SetWindowsHookExA", "SetWindowsHookExW", "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState"]),

        ("Duy trì sự tồn tại (Persistence)",
         "Ghi khóa tự khởi động Registry hoặc tạo dịch vụ nền Windows.",
         ThreatSeverity.High,
         ["RegSetValueExA", "RegSetValueExW", "RegSetValueEx", "CreateServiceA", "CreateServiceW", "CreateService"]),

        ("Tải và chạy mã từ mạng (Downloader)",
         "Kết nối máy chủ từ xa tải payload và kích hoạt thực thi.",
         ThreatSeverity.High,
         ["URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToFile", "InternetOpenUrlA", "InternetOpenUrlW", "InternetOpenUrl", "WinExec"]),

        ("Né tránh phân tích (Anti-Debug / Anti-Analysis)",
         "Kiểm tra xem tiến trình có đang bị theo dõi bởi debugger hay môi trường phân tích.",
         ThreatSeverity.Medium,
         ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"]),

        ("Nạp API động (Dynamic Resolution)",
         "Tự phân giải hàm API lúc chạy để che giấu danh sách thật trong bảng Import.",
         ThreatSeverity.Medium,
         ["LoadLibraryA", "LoadLibraryW", "LoadLibrary", "GetProcAddress"])
    ];

    [GeneratedRegex(@"https?://[a-zA-Z0-9\-\._~:/\?#\[\]@!\$&'\(\)\*\+,;=%]{6,140}", RegexOptions.IgnoreCase)]
    private static partial Regex UrlRegex();

    [GeneratedRegex(@"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{(.*)\}", RegexOptions.Singleline | RegexOptions.IgnoreCase)]
    private static partial Regex YaraRuleBlockRegex();

    [GeneratedRegex(@"\$([A-Za-z0-9_]+)\s*=\s*""((?:[^""\\]|\\.)*)""(\s+nocase)?", RegexOptions.IgnoreCase)]
    private static partial Regex YaraStringDefRegex();

    public StaticPeInspectorService(
        ILocalDatabaseService db,
        IAuthenticodeVerifier? authenticode = null,
        IPeMlClassifierService? mlClassifier = null,
        IThreatIntelligenceService? threatIntel = null)
    {
        _db = db;
        _authenticode = authenticode ?? new AuthenticodeVerifier();
        _mlClassifier = mlClassifier ?? new PeMlClassifierService();
        _threatIntel = threatIntel;
    }

    /// <summary>
    /// Danh sách 5 luật YARA cài sẵn cho Bước 6 (gồm luật Slide 8 Nghi_Ngo_Chen_Ma và Mục 5.2 Demo_Malware_Signature).
    /// </summary>
    public IReadOnlyList<YaraRuleDefinition> GetDefaultYaraRules() =>
    [
        new YaraRuleDefinition
        {
            Name = "Nghi_Ngo_Chen_Ma",
            Category = "Process Injection (Slide 8)",
            Description = "Phát hiện tệp PE (MZ) chứa đồng thời cả 3 API chèn mã vào tiến trình khác.",
            RuleSource = """
                rule Nghi_Ngo_Chen_Ma {
                    strings:
                        $a = "VirtualAllocEx"
                        $b = "WriteProcessMemory"
                        $c = "CreateRemoteThread"
                    condition:
                        uint16(0) == 0x5A4D and all of them
                }
                """
        },
        new YaraRuleDefinition
        {
            Name = "Demo_Malware_Signature",
            Category = "Signature Test (Mục 5.2)",
            Description = "Khớp chuỗi kiểm thử đặc trưng DEMO_MALWARE_SIGNATURE trong phần thực nghiệm.",
            RuleSource = """
                rule Demo_Malware_Signature {
                    strings:
                        $sig = "DEMO_MALWARE_SIGNATURE" nocase
                    condition:
                        any of them
                }
                """
        },
        new YaraRuleDefinition
        {
            Name = "EICAR_Standard_Test",
            Category = "Antivirus Test",
            Description = "Phát hiện chuỗi kiểm thử chuẩn quốc tế EICAR vô hại.",
            RuleSource = """
                rule EICAR_Standard_Test {
                    strings:
                        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
                    condition:
                        any of them
                }
                """
        },
        new YaraRuleDefinition
        {
            Name = "Ransomware_Note_Pattern",
            Category = "Ransomware",
            Description = "Phát hiện thông điệp đòi tiền chuộc thường gặp ở Ransomware.",
            RuleSource = """
                rule Ransomware_Note_Pattern {
                    strings:
                        $n1 = "YOUR FILES HAVE BEEN ENCRYPTED" nocase
                        $n2 = "vssadmin delete shadows" nocase
                    condition:
                        any of them
                }
                """
        },
        new YaraRuleDefinition
        {
            Name = "Encoded_PowerShell_Loader",
            Category = "Trojan / Script",
            Description = "Phát hiện tệp chứa lệnh PowerShell mã hóa kèm gọi tải về hoặc ẩn cửa sổ.",
            RuleSource = """
                rule Encoded_PowerShell_Loader {
                    strings:
                        $p1 = "powershell -enc" nocase
                        $p2 = "powershell.exe -w hidden" nocase
                    condition:
                        any of them
                }
                """
        }
    ];

    /// <summary>
    /// Đọc tệp từ đĩa ở chế độ chỉ đọc (read-only, tuyệt đối không chạy tệp) rồi thực hiện đủ 7 bước phân tích tĩnh.
    /// </summary>
    public async Task<PeAnalysisReport> InspectFileAsync(
        string filePath,
        IEnumerable<YaraRuleDefinition>? yaraRules = null,
        bool queryOnlineIntel = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            throw new FileNotFoundException("Không tìm thấy tệp cần phân tích.", filePath);
        }

        var fi = new FileInfo(filePath);
        // Đọc tối đa 32 MB đầu tệp để phân tích chính xác Entropy từng section, bảng Import, Strings và YARA
        var maxRead = (int)Math.Min(fi.Length, 32L * 1024 * 1024);
        var bytes = new byte[maxRead];
        await using (var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536, useAsync: true))
        {
            int offset = 0;
            while (offset < maxRead)
            {
                int r = await fs.ReadAsync(bytes.AsMemory(offset, maxRead - offset), ct);
                if (r == 0) break;
                offset += r;
            }
            if (offset < maxRead) Array.Resize(ref bytes, offset);
        }

        // Tính mã băm SHA-256 trên TOÀN BỘ tệp (kể cả tệp > 32 MB) để đối chiếu chính xác với CSDL & VirusTotal
        string fullSha256;
        if (fi.Length == bytes.Length)
        {
            fullSha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        }
        else
        {
            await using var hashStream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 65536, useAsync: true);
            fullSha256 = Convert.ToHexString(await SHA256.HashDataAsync(hashStream, ct)).ToLowerInvariant();
        }

        var auth = _authenticode.VerifyFile(filePath);
        var report = await InspectBytesAsync(
            fi.Name,
            filePath,
            bytes,
            yaraRules,
            isSigned: auth.IsValidSignature,
            signerName: auth.IsValidSignature ? auth.SignerName : "Không có chữ ký số",
            signatureStatus: auth.Status,
            ct);

        report.General.FileSizeBytes = fi.Length;
        report.General.Sha256 = fullSha256;

        // Đối chiếu lại SHA-256 toàn tệp với CSDL chữ ký cục bộ và Threat Intelligence trực tuyến (nếu người dùng yêu cầu)
        var sig = await _db.FindSignatureBySha256Async(fullSha256, ct);
        if (sig is not null)
        {
            report.General.IsKnownMaliciousHash = true;
            report.General.ThreatIntelSource = "Kryvnix Local CSDL";
            report.General.ThreatIntelSummary = $"Khớp mã băm SHA-256 độc hại: {sig.ThreatName} ({sig.Category})";
        }
        else if (queryOnlineIntel && _threatIntel is not null)
        {
            var intel = await _threatIntel.LookupSha256Async(fullSha256, ct);
            report.General.ThreatIntelSource = intel.Source;
            report.General.ThreatIntelSummary = intel.Summary;
            report.General.IsKnownMaliciousHash = intel.Found;
        }

        RecomputeRiskVerdict(report);
        return report;
    }

    /// <summary>
    /// Điều phối toàn bộ quy trình phân tích tĩnh 7 bước trên mảng byte của tệp (dùng cho cả tệp trên đĩa lẫn kiểm thử RAM).
    /// </summary>
    public async Task<PeAnalysisReport> InspectBytesAsync(
        string fileName,
        string filePath,
        byte[] bytes,
        IEnumerable<YaraRuleDefinition>? yaraRules = null,
        bool isSigned = false,
        string signerName = "",
        string signatureStatus = "Unsigned",
        CancellationToken ct = default)
    {
        var report = new PeAnalysisReport { AnalyzedAt = DateTime.Now };
        var sha256 = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();

        // ==================== BƯỚC 1: THÔNG TIN CHUNG, HASH & ĐUÔI GIẢ ====================
        report.General.FileName = fileName;
        report.General.FilePath = filePath;
        report.General.FileSizeBytes = bytes.Length;
        report.General.Sha256 = sha256;
        report.General.IsSigned = isSigned;
        report.General.SignerName = string.IsNullOrWhiteSpace(signerName) ? "Không có chữ ký số" : signerName;
        report.General.SignatureStatus = signatureStatus;

        CheckDoubleExtension(fileName, report.General);

        var localSig = await _db.FindSignatureBySha256Async(sha256, ct);
        if (localSig is not null)
        {
            report.General.IsKnownMaliciousHash = true;
            report.General.ThreatIntelSource = "Kryvnix Local CSDL";
            report.General.ThreatIntelSummary = $"Khớp SHA-256 trong CSDL mã độc: {localSig.ThreatName} ({localSig.Category})";
        }

        // ==================== BƯỚC 2 & 3: PE HEADER, POLYGLOT OVERLAY & BẢNG SECTION ====================
        report.OverallEntropy = CalculateShannonEntropy(bytes);
        byte[] peBytes = bytes;
        // Kiểm tra xem tệp ảnh (JPEG/PNG) hay PDF có đang giấu tệp PE (MZ/PE\0\0) phía sau đuôi hay không
        if (TryFindEmbeddedPeOffset(bytes, out int embeddedOffset, out string hostFormat) && embeddedOffset > 0)
        {
            peBytes = bytes.AsSpan(embeddedOffset).ToArray();
            report.Header.IsEmbeddedPolyglotPe = true;
            report.Header.EmbeddedHostFormat = hostFormat;
            report.Header.EmbeddedPeOffsetHex = $"0x{embeddedOffset:X}";
            report.Header.EmbeddedPeSizeBytes = peBytes.Length;
        }

        var sectionRawLayout = ParsePeHeaderAndSections(peBytes, fileName, report);
        if (report.Header.IsEmbeddedPolyglotPe && report.Header.IsValidPe)
        {
            report.Header.IsDisguisedNonPeExtension = true;
            report.Header.FileKind = $"{report.Header.FileKind} — Ẩn trong {report.Header.EmbeddedHostFormat} @ {report.Header.EmbeddedPeOffsetHex}";
        }

        // ==================== BƯỚC 4: BẢNG IMPORT & EXPORT API ====================
        ParseImportsAndExports(peBytes, sectionRawLayout, report);

        // ==================== BƯỚC 5: TRÍCH XUẤT CHUỖI KÝ TỰ ĐÁNG NGỜ (STRINGS) ====================
        ExtractSuspiciousStrings(bytes, report);

        // ==================== BƯỚC 6: QUÉT LUẬT YARA ĐỘNG ====================
        var activeRules = (yaraRules ?? GetDefaultYaraRules()).Where(r => r.IsEnabled).ToList();
        report.YaraMatches = EvaluateYaraRules(report.Header.IsEmbeddedPolyglotPe ? peBytes : bytes, activeRules);

        // Điểm xác suất tham khảo từ mô hình phân loại PE ngoại tuyến (Offline AI)
        if (report.Header.IsValidPe)
        {
            var ai = _mlClassifier.ClassifyPe(peBytes, report.General.IsSigned);
            report.AiMalwareProbabilityPercent = ai.ConfidencePercent;
        }

        // ==================== BƯỚC 7: TỔNG HỢP DẤU HIỆU & KẾT LUẬN 3 MỨC ====================
        RecomputeRiskVerdict(report);
        return report;
    }

    /// <summary>
    /// Bước 7: Gom toàn bộ dấu hiệu từ Bước 1–6 theo 3 mức (Mạnh / Trung bình / Yếu),
    /// đưa ra kết luận cuối (AN TOÀN · ĐÁNG NGỜ · NGUY HIỂM) và quy đổi điểm 0–100 cho thanh đo 3 màu.
    /// </summary>
    public void RecomputeRiskVerdict(PeAnalysisReport report)
    {
        var indicators = new List<RiskIndicator>();

        // Dấu hiệu từ Bước 1: Hash mã độc, đuôi giả kép, thiếu chữ ký số Authenticode
        if (report.General.IsKnownMaliciousHash)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Strong,
                StepNumber = 1,
                Title = "Hash SHA-256 khớp mẫu mã độc đã biết",
                Evidence = $"{report.General.ThreatIntelSource}: {report.General.ThreatIntelSummary}"
            });
        }

        if (report.General.HasFakeDoubleExtension)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 1,
                Title = "Phát hiện đuôi tệp giả mạo kép",
                Evidence = report.General.DoubleExtensionNote
            });
        }

        if (report.Header.IsValidPe && !report.General.IsSigned)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Weak,
                StepNumber = 1,
                Title = "Tệp không có chữ ký số hợp lệ (Authenticode)",
                Evidence = $"Trạng thái: {report.General.SignatureStatus} — nhiều phần mềm nhỏ cũng không ký, cần kết hợp bước sau."
            });
        }

        // Dấu hiệu từ Bước 2: Polyglot PE ẩn sau ảnh/PDF, đổi đuôi giả, ngày biên dịch lạ, Entry Point lệch .text
        if (report.Header.IsEmbeddedPolyglotPe)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 2,
                Title = "Phát hiện tệp PE ẩn giấu sau ảnh/tài liệu thật (Polyglot Overlay)",
                Evidence = $"Tệp vẫn mở xem bình thường như {report.Header.EmbeddedHostFormat}, nhưng chứa tệp thực thi PE (MZ/PE\\0\\0) giấu sau đuôi tại offset {report.Header.EmbeddedPeOffsetHex} ({report.Header.EmbeddedPeSizeBytes:N0} B)."
            });
        }
        else if (report.Header.IsDisguisedNonPeExtension)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 2,
                Title = "Tệp giả mạo định dạng (Đuôi không phải EXE/DLL nhưng mang chữ ký MZ/PE)",
                Evidence = $"Tên tệp '{report.General.FileName}' nhưng header nhị phân bắt đầu bằng MZ (0x5A4D) + PE\\0\\0."
            });
        }

        if (report.Header.HasAbnormalCompileTime)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Weak,
                StepNumber = 2,
                Title = "Thời điểm biên dịch PE bất thường",
                Evidence = report.Header.CompileTimestampDisplay
            });
        }

        if (report.Header.IsEntryPointAbnormal)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 2,
                Title = "Entry Point nằm ngoài section .text chuẩn",
                Evidence = $"Entry Point {report.Header.EntryPointRvaHex} nằm tại section '{report.Header.EntryPointSection}' (dấu hiệu bị nén/chỉnh sửa)."
            });
        }

        // Dấu hiệu từ Bước 3: Entropy cao (>7.2), quyền vừa Ghi vừa Chạy (W+X), RawSize=0, tên Packer UPX
        var highEntropySections = report.Sections.Where(s => s.Entropy >= 7.2).ToList();
        if (highEntropySections.Count > 0)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 3,
                Title = "Entropy section cao (> 7,2 bit/byte)",
                Evidence = string.Join(", ", highEntropySections.Select(s => $"{s.Name}={s.Entropy:0.00}")) + " — dấu hiệu nén hoặc mã hóa."
            });
        }

        var rwxSections = report.Sections.Where(s => s.IsRwx).ToList();
        if (rwxSections.Count > 0)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 3,
                Title = "Section có đồng thời quyền Ghi và Thực thi (W+X)",
                Evidence = string.Join(", ", rwxSections.Select(s => $"{s.Name} ({s.Permissions})")) + " — cho phép tự giải nén/sửa mã khi chạy."
            });
        }

        var emptyOnDisk = report.Sections.Where(s => s.IsEmptyOnDisk).ToList();
        if (emptyOnDisk.Count > 0)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 3,
                Title = "Section rỗng trên đĩa (RawSize = 0, VirtualSize > 0)",
                Evidence = string.Join(", ", emptyOnDisk.Select(s => $"{s.Name} (Virt {s.VirtualSize:N0} B)")) + " — vùng trống để giải nén mã lúc chạy."
            });
        }

        var packerSecs = report.Sections.Where(s => s.IsPackerOrUnusualName).ToList();
        if (packerSecs.Count > 0)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 3,
                Title = "Tên section của trình đóng gói / không theo chuẩn",
                Evidence = string.Join(", ", packerSecs.Select(s => s.Name))
            });
        }

        // Dấu hiệu từ Bước 4: Đủ bộ ba API chèn mã (Mạnh), nhóm API nhạy cảm, bảng Import tối giản (packing)
        foreach (var grp in report.SensitiveApiGroups)
        {
            if (grp.IsStrongIndicator)
            {
                indicators.Add(new RiskIndicator
                {
                    Strength = RiskStrength.Strong,
                    StepNumber = 4,
                    Title = "Đủ bộ ba API chèn mã vào tiến trình khác",
                    Evidence = grp.MatchedApisText
                });
            }
            else if (grp.Severity >= ThreatSeverity.High && !report.General.IsSigned)
            {
                indicators.Add(new RiskIndicator
                {
                    Strength = RiskStrength.Medium,
                    StepNumber = 4,
                    Title = $"Sử dụng nhóm API nhạy cảm: {grp.GroupName}",
                    Evidence = grp.MatchedApisText
                });
            }
        }

        if (report.HasMinimalDynamicImportsOnly)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 4,
                Title = "Bảng Import tối giản (chỉ LoadLibrary / GetProcAddress)",
                Evidence = $"Chỉ có {report.TotalImportedFunctions} hàm import — dấu hiệu giấu danh sách API thật (packing)."
            });
        }

        // Dấu hiệu từ Bước 5: Lệnh PowerShell / khóa Registry tự khởi động / URL-IP nhúng trong tệp
        var cmdOrRegStrings = report.SuspiciousStrings.Where(s => s.Category is "Suspicious Command" or "Registry Run" or "Ransomware / Marker").ToList();
        if (cmdOrRegStrings.Count > 0)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Medium,
                StepNumber = 5,
                Title = "Chuỗi lệnh / Registry tự khởi động đáng ngờ",
                Evidence = string.Join(" | ", cmdOrRegStrings.Take(3).Select(s => $"{s.Category}: {s.Value}"))
            });
        }

        var urlStrings = report.SuspiciousStrings.Where(s => s.Category == "URL / IP").ToList();
        if (urlStrings.Count > 0 && !report.General.IsSigned)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Weak,
                StepNumber = 5,
                Title = "Phát hiện chuỗi địa chỉ URL / IP nhúng trong tệp",
                Evidence = string.Join(", ", urlStrings.Take(3).Select(s => s.Value))
            });
        }

        // Dấu hiệu từ Bước 6: Khớp luật YARA (được tính là dấu hiệu Mạnh)
        foreach (var ym in report.YaraMatches)
        {
            indicators.Add(new RiskIndicator
            {
                Strength = RiskStrength.Strong,
                StepNumber = 6,
                Title = $"Khớp luật YARA: {ym.RuleName}",
                Evidence = $"{ym.MatchedSummary} (offset đầu tiên: {ym.FirstOffsetHex})"
            });
        }

        report.RiskIndicators = indicators
            .OrderByDescending(i => i.Strength)
            .ThenBy(i => i.StepNumber)
            .ToList();

        int strong = report.StrongCount;
        int medium = report.MediumCount;
        int weak = report.WeakCount;
        int distinctMediumSteps = report.RiskIndicators
            .Where(r => r.Strength == RiskStrength.Medium)
            .Select(r => r.StepNumber)
            .Distinct()
            .Count();
        bool hasBehavioralMedium = report.RiskIndicators.Any(r =>
            r.Strength == RiskStrength.Medium &&
            (r.StepNumber == 5 || (r.StepNumber == 4 && !r.Title.Contains("tối giản", StringComparison.OrdinalIgnoreCase))));

        // Quy tắc kết luận 3 mức theo Chương 3.4:
        // - >= 1 dấu hiệu MẠNH hoặc >= 4 bước có dấu hiệu Trung bình kèm hành vi API/chuỗi -> NGUY HIỂM (Đỏ)
        // - >= 1 dấu hiệu TRUNG BÌNH (chưa có Mạnh, ví dụ chỉ nén UPX / đuôi giả) -> ĐÁNG NGỜ (Vàng)
        // - Không có dấu hiệu hoặc chỉ có dấu hiệu Yếu (hoặc tệp đã ký số hợp lệ) -> AN TOÀN (Xanh)
        if (strong >= 1)
        {
            report.FinalVerdict = RiskVerdict.Dangerous;
        }
        else if (distinctMediumSteps >= 4 && hasBehavioralMedium && !report.General.IsSigned)
        {
            report.FinalVerdict = RiskVerdict.Dangerous;
        }
        else if (medium >= 1 && !report.General.IsSigned)
        {
            report.FinalVerdict = RiskVerdict.Suspicious;
        }
        else
        {
            report.FinalVerdict = RiskVerdict.Safe;
        }

        // Quy đổi thang điểm 0–100 cho thanh đo 3 màu Xanh (0-28) · Vàng (40-66) · Đỏ (74-100); tệp sạch chuẩn = 0 điểm
        int score = strong * 45 + medium * 16 + weak * 5;
        if (report.General.IsSigned && strong == 0)
        {
            score = Math.Min(score, 22);
        }
        if (report.FinalVerdict == RiskVerdict.Dangerous)
        {
            score = Math.Max(score, 74);
        }
        else if (report.FinalVerdict == RiskVerdict.Suspicious)
        {
            score = Math.Clamp(score, 40, 66);
        }
        else
        {
            score = (strong == 0 && medium == 0 && weak == 0) ? 0 : Math.Clamp(score, 5, 28);
        }

        report.RiskScore = Math.Min(100, score);
    }

    /// <summary>
    /// Bước 6: Thực thi bộ luật YARA động trên dữ liệu nhị phân của tệp (hỗ trợ uint16(0)==0x5A4D, all/any of them, nocase).
    /// </summary>
    public List<YaraMatchResult> EvaluateYaraRules(ReadOnlySpan<byte> data, IEnumerable<YaraRuleDefinition> rules)
    {
        var matches = new List<YaraMatchResult>();
        if (data.IsEmpty) return matches;

        // Chuyển tối đa 8 MB đầu sang chuỗi ASCII để dò chuỗi và trả về vị trí offset khớp chính xác
        int scanLen = Math.Min(data.Length, 8 * 1024 * 1024);
        var ascii = Encoding.ASCII.GetString(data[..scanLen]);
        bool isMz = data.Length >= 2 && data[0] == (byte)'M' && data[1] == (byte)'Z';

        foreach (var rule in rules)
        {
            if (!rule.IsEnabled || string.IsNullOrWhiteSpace(rule.RuleSource)) continue;

            var block = YaraRuleBlockRegex().Match(rule.RuleSource);
            if (!block.Success) continue;

            string parsedName = block.Groups[1].Value.Trim();
            string body = block.Groups[2].Value;

            int condIdx = body.IndexOf("condition:", StringComparison.OrdinalIgnoreCase);
            if (condIdx < 0) continue;

            string stringsPart = body[..condIdx];
            string conditionPart = body[(condIdx + "condition:".Length)..].Trim();

            bool requiresMz = conditionPart.Contains("uint16(0) == 0x5A4D", StringComparison.OrdinalIgnoreCase)
                           || conditionPart.Contains("uint16(0)==0x5A4D", StringComparison.OrdinalIgnoreCase);
            if (requiresMz && !isMz) continue;

            var defs = YaraStringDefRegex().Matches(stringsPart);
            if (defs.Count == 0) continue;

            bool requireAll = conditionPart.Contains("all of them", StringComparison.OrdinalIgnoreCase);
            var matchedDetails = new List<string>();
            int firstOffset = int.MaxValue;

            foreach (Match m in defs)
            {
                string varName = "$" + m.Groups[1].Value;
                string literal = m.Groups[2].Value.Replace("\\\"", "\"").Replace("\\\\", "\\");
                bool nocase = !string.IsNullOrWhiteSpace(m.Groups[3].Value);
                var cmp = nocase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

                int idx = ascii.IndexOf(literal, cmp);
                if (idx >= 0)
                {
                    if (idx < firstOffset) firstOffset = idx;
                    matchedDetails.Add($"{varName}=\"{literal}\" @ 0x{idx:X}");
                }
            }

            bool isHit = requireAll ? matchedDetails.Count == defs.Count : matchedDetails.Count > 0;
            if (isHit)
            {
                matches.Add(new YaraMatchResult
                {
                    RuleName = string.IsNullOrWhiteSpace(parsedName) ? rule.Name : parsedName,
                    Category = rule.Category,
                    MatchedDetails = matchedDetails,
                    FirstOffsetHex = firstOffset == int.MaxValue ? "0x0" : $"0x{firstOffset:X}"
                });
            }
        }

        return matches;
    }

    private sealed record SectionRawSpan(string Name, uint VirtualAddress, uint VirtualSize, uint RawPtr, uint RawSize);

    /// <summary>
    /// Phát hiện kỹ thuật Polyglot / Overlay: tệp mở xem như ảnh JPEG/PNG hoặc PDF thật nhưng giấu tệp PE (MZ + PE\0\0) phía sau.
    /// </summary>
    private static bool TryFindEmbeddedPeOffset(byte[] data, out int peStartOffset, out string hostFormat)
    {
        peStartOffset = 0;
        hostFormat = string.Empty;
        if (data.Length < 128) return false;

        // Nếu đã bắt đầu bằng MZ ngay tại byte 0 thì là tệp PE bình thường hoặc tệp PE đổi đuôi trực tiếp
        if (data[0] == (byte)'M' && data[1] == (byte)'Z')
        {
            return false;
        }

        // Nhận diện định dạng vỏ bọc bên ngoài dựa vào Magic Bytes đầu tệp (JPEG / PNG / PDF / GIF)
        if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) hostFormat = "Ảnh JPEG (FF D8 FF)";
        else if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47) hostFormat = "Ảnh PNG (89 50 4E 47)";
        else if (data[0] == (byte)'%' && data[1] == (byte)'P' && data[2] == (byte)'D' && data[3] == (byte)'F' && data[4] == (byte)'-') hostFormat = "Tài liệu PDF (%PDF-)";
        else if (data[0] == (byte)'G' && data[1] == (byte)'I' && data[2] == (byte)'F' && data[3] == (byte)'8') hostFormat = "Ảnh GIF";
        else return false;

        // Quét phần thân & phần nối đuôi để tìm tệp PE ẩn hợp lệ (phải đủ MZ + e_lfanew hợp lý + PE\0\0 + mã CPU chuẩn)
        int limit = Math.Min(data.Length - 64, 16 * 1024 * 1024);
        for (int i = 16; i < limit; i++)
        {
            if (data[i] != (byte)'M' || data[i + 1] != (byte)'Z') continue;

            int lfanew = BitConverter.ToInt32(data, i + 0x3C);
            if (lfanew < 0x40 || lfanew > 0x1000) continue;

            int pePos = i + lfanew;
            if (pePos + 24 >= data.Length) continue;

            if (data[pePos] == (byte)'P' && data[pePos + 1] == (byte)'E' && data[pePos + 2] == 0 && data[pePos + 3] == 0)
            {
                ushort machine = BitConverter.ToUInt16(data, pePos + 4);
                if (machine is 0x014C or 0x8664 or 0xAA64 or 0x01C4)
                {
                    peStartOffset = i;
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Bước 2 &amp; 3: Đọc cấu trúc DOS Header (MZ), COFF Header, Optional Header và toàn bộ bảng Section (tính Entropy từng ngăn).
    /// </summary>
    private List<SectionRawSpan> ParsePeHeaderAndSections(byte[] data, string fileName, PeAnalysisReport report)
    {
        var rawSpans = new List<SectionRawSpan>();
        var hdr = report.Header;

        if (data.Length < 64 || data[0] != (byte)'M' || data[1] != (byte)'Z')
        {
            return rawSpans;
        }
        hdr.HasMzSignature = true;

        int peOffset = BitConverter.ToInt32(data, 0x3C);
        if (peOffset <= 0 || peOffset + 24 >= data.Length) return rawSpans;

        if (data[peOffset] != (byte)'P' || data[peOffset + 1] != (byte)'E' || data[peOffset + 2] != 0 || data[peOffset + 3] != 0)
        {
            return rawSpans;
        }

        hdr.HasPeSignature = true;
        hdr.IsValidPe = true;

        var ext = Path.GetExtension(fileName).ToLowerInvariant();
        if (DisguisedNonPeExtensions.Contains(ext))
        {
            hdr.IsDisguisedNonPeExtension = true;
        }

        // Đọc COFF Header (20 byte ngay sau chữ ký PE\0\0): kiến trúc CPU, số section, thời điểm biên dịch, loại EXE/DLL
        ushort machine = BitConverter.ToUInt16(data, peOffset + 4);
        ushort numSections = BitConverter.ToUInt16(data, peOffset + 6);
        uint timestamp = BitConverter.ToUInt32(data, peOffset + 8);
        ushort optHeaderSize = BitConverter.ToUInt16(data, peOffset + 20);
        ushort characteristics = BitConverter.ToUInt16(data, peOffset + 22);

        hdr.SectionCount = numSections;
        hdr.FileKind = (characteristics & 0x2000) != 0 ? "DLL (Dynamic Link Library)" : "EXE (Windows Executable)";

        var compiled = DateTimeOffset.FromUnixTimeSeconds(timestamp).UtcDateTime;
        hdr.CompileTimestampUtc = compiled;
        if (timestamp == 0 || compiled.Year < 1995 || compiled > DateTime.UtcNow.AddDays(2))
        {
            hdr.HasAbnormalCompileTime = true;
            hdr.CompileTimestampDisplay = $"{compiled:yyyy-MM-dd HH:mm} UTC (Bất thường)";
        }
        else
        {
            hdr.CompileTimestampDisplay = $"{compiled:yyyy-MM-dd HH:mm} UTC";
        }

        // Đọc Optional Header: phân biệt PE32 (32-bit) / PE32+ (64-bit), địa chỉ Entry Point và ImageBase
        int optOffset = peOffset + 24;
        uint entryPointRva = 0;
        if (optHeaderSize >= 24 && optOffset + 24 <= data.Length)
        {
            ushort optMagic = BitConverter.ToUInt16(data, optOffset);
            bool is64 = optMagic == 0x20B;
            hdr.Architecture = is64 ? "PE32+ (x64 · 64-bit)" : (optMagic == 0x10B ? "PE32 (x86 · 32-bit)" : $"Machine 0x{machine:X4}");
            entryPointRva = BitConverter.ToUInt32(data, optOffset + 16);
            hdr.EntryPointRvaHex = $"0x{entryPointRva:X8}";

            if (is64 && optOffset + 32 <= data.Length)
            {
                hdr.ImageBaseHex = $"0x{BitConverter.ToUInt64(data, optOffset + 24):X}";
            }
            else if (!is64 && optOffset + 32 <= data.Length)
            {
                hdr.ImageBaseHex = $"0x{BitConverter.ToUInt32(data, optOffset + 28):X}";
            }
        }

        // Đọc bảng Section (mỗi section dài 40 byte): kiểm tra quyền R/W/X, RawSize=0, tên Packer UPX và tính Entropy riêng từng ngăn
        int secTableOffset = optOffset + optHeaderSize;
        double maxEntropy = 0.0;
        string epSection = "Ngoài mọi section";

        for (int i = 0; i < Math.Min((int)numSections, 32); i++)
        {
            int off = secTableOffset + i * 40;
            if (off + 40 > data.Length) break;

            var name = Encoding.ASCII.GetString(data, off, 8).TrimEnd('\0');
            if (string.IsNullOrWhiteSpace(name)) name = $"<unnamed_{i}>";

            uint virtSize = BitConverter.ToUInt32(data, off + 8);
            uint virtAddr = BitConverter.ToUInt32(data, off + 12);
            uint rawSize = BitConverter.ToUInt32(data, off + 16);
            uint rawPtr = BitConverter.ToUInt32(data, off + 20);
            uint secChars = BitConverter.ToUInt32(data, off + 36);

            bool canRead = (secChars & 0x40000000) != 0;
            bool canWrite = (secChars & 0x80000000) != 0;
            bool canExec = (secChars & 0x20000000) != 0;
            string perms = $"{(canRead ? 'R' : '-')}{(canWrite ? 'W' : '-')}{(canExec ? 'X' : '-')}";
            bool isRwx = canWrite && canExec;
            bool isEmptyOnDisk = rawSize == 0 && virtSize > 0 && !name.Equals(".bss", StringComparison.OrdinalIgnoreCase);
            bool isPackerName = name.StartsWith("UPX", StringComparison.OrdinalIgnoreCase)
                             || name.Contains("aspack", StringComparison.OrdinalIgnoreCase)
                             || name.Contains("vmp", StringComparison.OrdinalIgnoreCase)
                             || !StandardSectionNames.Contains(name, StringComparer.OrdinalIgnoreCase);

            double secEntropy = 0.0;
            if (rawPtr > 0 && rawSize > 0 && rawPtr < data.Length)
            {
                int sliceLen = (int)Math.Min(rawSize, (uint)(data.Length - rawPtr));
                secEntropy = CalculateShannonEntropy(data.AsSpan((int)rawPtr, sliceLen));
                if (secEntropy > maxEntropy) maxEntropy = secEntropy;
            }

            uint effectiveSpan = Math.Max(virtSize, rawSize);
            if (entryPointRva >= virtAddr && entryPointRva < virtAddr + effectiveSpan)
            {
                epSection = name;
            }

            var notes = new List<string>();
            if (secEntropy >= 7.2) notes.Add("Entropy cao (>7.2)");
            if (isRwx) notes.Add("Quyền W+X");
            if (isEmptyOnDisk) notes.Add("RawSize=0");
            if (name.StartsWith("UPX", StringComparison.OrdinalIgnoreCase)) notes.Add("Packer UPX");
            else if (isPackerName) notes.Add("Tên không chuẩn");

            report.Sections.Add(new PeSectionInfo
            {
                Name = name,
                VirtualAddressHex = $"0x{virtAddr:X8}",
                VirtualSize = virtSize,
                RawSize = rawSize,
                Permissions = perms,
                IsRwx = isRwx,
                IsEmptyOnDisk = isEmptyOnDisk,
                IsPackerOrUnusualName = isPackerName,
                Entropy = secEntropy,
                WarningNote = notes.Count == 0 ? "Bình thường" : string.Join(" · ", notes)
            });

            rawSpans.Add(new SectionRawSpan(name, virtAddr, Math.Max(virtSize, rawSize), rawPtr, rawSize));
        }

        report.MaxSectionEntropy = maxEntropy > 0 ? maxEntropy : report.OverallEntropy;
        hdr.EntryPointSection = epSection;
        if (entryPointRva > 0 && !epSection.Equals(".text", StringComparison.OrdinalIgnoreCase) && !epSection.Equals("CODE", StringComparison.OrdinalIgnoreCase))
        {
            hdr.IsEntryPointAbnormal = true;
        }

        // Tệp build tái lập (vd: tệp hệ thống Windows, .NET deterministic) ghi mã băm vào TimeDateStamp thay cho ngày thật nên không được coi là bất thường
        if (timestamp != 0 && HasReproDebugEntry(data, optOffset, optHeaderSize, rawSpans))
        {
            hdr.CompileTimestampUtc = null;
            hdr.HasAbnormalCompileTime = false;
            hdr.CompileTimestampDisplay = "Không có (reproducible build)";
        }

        return rawSpans;
    }

    /// <summary>
    /// Kiểm tra Debug Directory (DataDirectory[6]) có mục IMAGE_DEBUG_TYPE_REPRO — dấu hiệu TimeDateStamp là mã băm nội dung, không phải ngày biên dịch.
    /// </summary>
    private static bool HasReproDebugEntry(byte[] data, int optOffset, ushort optHeaderSize, List<SectionRawSpan> sections)
    {
        const int DebugDirectoryIndex = 6;
        const int DebugEntrySize = 28;
        const uint ImageDebugTypeRepro = 16;

        if (optOffset + 2 > data.Length) return false;
        bool is64 = BitConverter.ToUInt16(data, optOffset) == 0x20B;
        int dirRelative = (is64 ? 112 : 96) + DebugDirectoryIndex * 8;
        int dirOffset = optOffset + dirRelative;
        if (dirRelative + 8 > optHeaderSize || dirOffset + 8 > data.Length) return false;

        uint debugRva = BitConverter.ToUInt32(data, dirOffset);
        uint debugSize = BitConverter.ToUInt32(data, dirOffset + 4);
        if (debugRva == 0 || !TryRvaToOffset(debugRva, sections, out int debugOffset) || debugOffset < 0) return false;

        uint entryCount = Math.Min(debugSize / DebugEntrySize, 32);
        for (int i = 0; i < entryCount; i++)
        {
            long entry = (long)debugOffset + i * DebugEntrySize;
            if (entry + DebugEntrySize > data.Length) break;
            if (BitConverter.ToUInt32(data, (int)entry + 12) == ImageDebugTypeRepro) return true;
        }

        return false;
    }

    /// <summary>
    /// Bước 4: Đọc bảng Export &amp; Import của tệp PE bằng ánh xạ RVA -> FileOffset và phân loại 6 nhóm API nhạy cảm.
    /// </summary>
    private void ParseImportsAndExports(byte[] data, List<SectionRawSpan> sections, PeAnalysisReport report)
    {
        var discoveredApis = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var discoveredDlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (report.Header.IsValidPe)
        {
            int peOffset = BitConverter.ToInt32(data, 0x3C);
            int optOffset = peOffset + 24;
            ushort optMagic = BitConverter.ToUInt16(data, optOffset);
            bool is64 = optMagic == 0x20B;
            int dataDirOffset = optOffset + (is64 ? 112 : 96);

            // 1. Đọc bảng Export Directory (DataDirectory[0]) — danh sách hàm mà DLL xuất ra
            if (dataDirOffset + 16 <= data.Length)
            {
                uint exportRva = BitConverter.ToUInt32(data, dataDirOffset);
                if (exportRva > 0 && TryRvaToOffset(exportRva, sections, out int expOff) && expOff + 40 <= data.Length)
                {
                    uint numNames = Math.Min(BitConverter.ToUInt32(data, expOff + 24), 100u);
                    uint namesRva = BitConverter.ToUInt32(data, expOff + 32);
                    if (TryRvaToOffset(namesRva, sections, out int namesOff))
                    {
                        for (uint i = 0; i < numNames; i++)
                        {
                            int ptrOff = namesOff + (int)(i * 4);
                            if (ptrOff + 4 > data.Length) break;
                            uint fnNameRva = BitConverter.ToUInt32(data, ptrOff);
                            if (TryRvaToOffset(fnNameRva, sections, out int fnOff))
                            {
                                var fn = ReadNullTerminatedAscii(data, fnOff, 128);
                                if (!string.IsNullOrWhiteSpace(fn)) report.ExportedFunctions.Add(fn);
                            }
                        }
                    }
                }

                // 2. Đọc bảng Import Directory (DataDirectory[1]) — danh sách DLL & hàm Windows API mà tệp gọi tới
                uint importRva = BitConverter.ToUInt32(data, dataDirOffset + 8);
                if (importRva > 0 && TryRvaToOffset(importRva, sections, out int impOff))
                {
                    for (int idx = 0; idx < 64; idx++)
                    {
                        int descOff = impOff + idx * 20;
                        if (descOff + 20 > data.Length) break;

                        uint origFirstThunk = BitConverter.ToUInt32(data, descOff);
                        uint nameRva = BitConverter.ToUInt32(data, descOff + 12);
                        uint firstThunk = BitConverter.ToUInt32(data, descOff + 16);
                        if (origFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;

                        if (TryRvaToOffset(nameRva, sections, out int dllNameOff))
                        {
                            var dllName = ReadNullTerminatedAscii(data, dllNameOff, 128);
                            if (!string.IsNullOrWhiteSpace(dllName)) discoveredDlls.Add(dllName);
                        }

                        uint thunkRva = origFirstThunk != 0 ? origFirstThunk : firstThunk;
                        if (thunkRva > 0 && TryRvaToOffset(thunkRva, sections, out int thunkOff))
                        {
                            int step = is64 ? 8 : 4;
                            for (int t = 0; t < 256; t++)
                            {
                                int entryOff = thunkOff + t * step;
                                if (entryOff + step > data.Length) break;

                                ulong entryVal = is64 ? BitConverter.ToUInt64(data, entryOff) : BitConverter.ToUInt32(data, entryOff);
                                if (entryVal == 0) break;

                                // Bỏ qua hàm import theo số thứ tự Ordinal (bit cao nhất = 1)
                                bool isOrdinal = is64 ? (entryVal & 0x8000000000000000UL) != 0 : (entryVal & 0x80000000UL) != 0;
                                if (isOrdinal) continue;

                                uint hintNameRva = (uint)(entryVal & 0x7FFFFFFFUL);
                                if (TryRvaToOffset(hintNameRva, sections, out int hnOff) && hnOff + 2 < data.Length)
                                {
                                    var fnName = ReadNullTerminatedAscii(data, hnOff + 2, 128);
                                    if (!string.IsNullOrWhiteSpace(fnName)) discoveredApis.Add(fnName);
                                }
                            }
                        }
                    }
                }
            }
        }

        report.ImportedDlls = discoveredDlls.OrderBy(d => d).ToList();
        report.TotalImportedFunctions = discoveredApis.Count;

        // Quét thêm chuỗi ASCII dự phòng để vẫn phát hiện được tên API nhạy cảm ở các mẫu nén / mẫu tổng hợp
        var asciiText = Encoding.ASCII.GetString(data, 0, Math.Min(data.Length, 2 * 1024 * 1024));
        var combinedSensitivePool = new HashSet<string>(discoveredApis, StringComparer.OrdinalIgnoreCase);
        foreach (var spec in SensitiveApiGroupsSpec)
        {
            foreach (var api in spec.Apis)
            {
                if (asciiText.Contains(api, StringComparison.Ordinal))
                {
                    combinedSensitivePool.Add(api);
                }
            }
        }

        foreach (var (groupName, desc, sev, apis) in SensitiveApiGroupsSpec)
        {
            var matched = apis.Where(a => combinedSensitivePool.Contains(a)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            // Tránh hiển thị trùng tên gốc khi đã có biến thể A/W (ví dụ đã có RegSetValueExW thì bỏ RegSetValueEx)
            matched = matched.Where(a => !matched.Any(other =>
                !other.Equals(a, StringComparison.OrdinalIgnoreCase) &&
                (other.Equals(a + "A", StringComparison.OrdinalIgnoreCase) || other.Equals(a + "W", StringComparison.OrdinalIgnoreCase)))).ToList();
            if (matched.Count == 0) continue;

            bool hasInjectionTriple = groupName.Contains("Chèn mã", StringComparison.OrdinalIgnoreCase)
                && matched.Any(m => m.Equals("VirtualAllocEx", StringComparison.OrdinalIgnoreCase))
                && matched.Any(m => m.Equals("WriteProcessMemory", StringComparison.OrdinalIgnoreCase))
                && matched.Any(m => m.Equals("CreateRemoteThread", StringComparison.OrdinalIgnoreCase));

            report.SensitiveApiGroups.Add(new ImportApiGroup
            {
                GroupName = groupName,
                Description = desc,
                MatchedApis = matched,
                IsStrongIndicator = hasInjectionTriple,
                Severity = hasInjectionTriple ? ThreatSeverity.Critical : sev
            });
        }

        // Kiểm tra bảng Import tối giản (<= 12 hàm, chỉ nạp động LoadLibrary + GetProcAddress — dấu hiệu điển hình của Packer UPX)
        if (report.Header.IsValidPe && report.TotalImportedFunctions > 0 && report.TotalImportedFunctions <= 12)
        {
            bool hasLoadLib = discoveredApis.Any(a => a.StartsWith("LoadLibrary", StringComparison.OrdinalIgnoreCase));
            bool hasGetProc = discoveredApis.Any(a => a.Equals("GetProcAddress", StringComparison.OrdinalIgnoreCase));
            if (hasLoadLib && hasGetProc)
            {
                report.HasMinimalDynamicImportsOnly = true;
            }
        }
    }

    /// <summary>
    /// Bước 5: Trích xuất chuỗi ký tự đáng ngờ (lệnh PowerShell mã hóa, khóa Registry tự khởi động, URL/IP lạ) kèm offset.
    /// </summary>
    private static void ExtractSuspiciousStrings(byte[] data, PeAnalysisReport report)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<ExtractedStringItem>();

        int scanLen = Math.Min(data.Length, 2 * 1024 * 1024);
        var ascii = Encoding.ASCII.GetString(data, 0, scanLen);

        // 1. Lọc các mẫu lệnh hệ thống đáng ngờ, khóa Registry Run và chuỗi chữ ký Ransomware / kiểm thử
        var patterns = new (string Category, string Marker)[]
        {
            ("Suspicious Command", "powershell -enc"),
            ("Suspicious Command", "powershell.exe -w hidden"),
            ("Suspicious Command", "cmd.exe /c"),
            ("Suspicious Command", "cmd /c"),
            ("Suspicious Command", "mshta "),
            ("Suspicious Command", "vssadmin delete shadows"),
            ("Registry Run", @"CurrentVersion\Run"),
            ("Registry Run", @"CurrentVersion\RunOnce"),
            ("Ransomware / Marker", "YOUR FILES HAVE BEEN ENCRYPTED"),
            ("Ransomware / Marker", "DEMO_MALWARE_SIGNATURE"),
            ("Ransomware / Marker", "KRYVNIX-SIMULATED-THREAT-MARKER"),
            ("Ransomware / Marker", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE")
        };

        foreach (var (cat, marker) in patterns)
        {
            int idx = ascii.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
            if (idx >= 0)
            {
                var snippet = ExtractPrintableLine(ascii, idx, 100);
                if (seen.Add(snippet))
                {
                    items.Add(new ExtractedStringItem
                    {
                        Category = cat,
                        Value = snippet,
                        OffsetHex = $"0x{idx:X}"
                    });
                }
            }
        }

        // 2. Trích xuất URL (bỏ qua các URL chuẩn của Microsoft/W3C thường nằm trong XML Manifest của phần mềm sạch)
        foreach (Match m in UrlRegex().Matches(ascii))
        {
            if (items.Count >= 35) break;
            var url = m.Value.TrimEnd('.', ',', ';', ')', '"', '\'');
            if (url.Contains("schemas.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
                url.Contains("www.w3.org", StringComparison.OrdinalIgnoreCase) ||
                url.Contains("crl.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
                url.Contains("www.microsoft.com/pki", StringComparison.OrdinalIgnoreCase) ||
                url.Contains("ocsp.digicert.com", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            if (seen.Add(url))
            {
                items.Add(new ExtractedStringItem
                {
                    Category = "URL / IP",
                    Value = url,
                    OffsetHex = $"0x{m.Index:X}"
                });
            }
        }

        // 3. Trích xuất địa chỉ IPv4 (loại bỏ số phiên bản phần mềm như 5.1.0.0, 6.0.0.0, 10.0.x.x và địa chỉ loopback)
        foreach (Match m in Ipv4Regex().Matches(ascii))
        {
            if (items.Count >= 40) break;
            var ip = m.Value;
            if (ip.StartsWith("0.") || ip.StartsWith("1.") || ip.StartsWith("2.") ||
                ip.StartsWith("3.") || ip.StartsWith("4.") || ip.StartsWith("5.") || ip.StartsWith("6.") ||
                ip.StartsWith("10.0.") || ip.StartsWith("127.") || ip.StartsWith("255.") ||
                ip.EndsWith(".0.0"))
            {
                continue;
            }
            if (seen.Add(ip))
            {
                items.Add(new ExtractedStringItem
                {
                    Category = "URL / IP",
                    Value = ip,
                    OffsetHex = $"0x{m.Index:X}"
                });
            }
        }

        report.SuspiciousStrings = items;
    }

    /// <summary>
    /// Bước 1: Kiểm tra kỹ thuật giả mạo đuôi tệp kép (ví dụ HoaDon.pdf.exe, AnhDemo.jpg.exe).
    /// </summary>
    private static void CheckDoubleExtension(string fileName, PeGeneralInfo info)
    {
        var lower = fileName.ToLowerInvariant();
        if (!(lower.EndsWith(".exe") || lower.EndsWith(".scr") || lower.EndsWith(".com") || lower.EndsWith(".bat") || lower.EndsWith(".pif")))
        {
            return;
        }

        var withoutLast = Path.GetFileNameWithoutExtension(lower);
        var innerExt = Path.GetExtension(withoutLast);
        if (!string.IsNullOrEmpty(innerExt) && DisguisedNonPeExtensions.Contains(innerExt))
        {
            info.HasFakeDoubleExtension = true;
            info.DoubleExtensionNote = $"Tên tệp '{fileName}' giả dạng '{innerExt}' nhưng thực chất là tệp thực thi '{Path.GetExtension(lower)}'.";
        }
    }

    /// <summary>
    /// Quy đổi địa chỉ ảo tương đối (RVA) sang vị trí byte thật trên đĩa (File Offset) dựa vào bảng Section.
    /// </summary>
    private static bool TryRvaToOffset(uint rva, List<SectionRawSpan> sections, out int fileOffset)
    {
        foreach (var s in sections)
        {
            if (rva >= s.VirtualAddress && rva < s.VirtualAddress + s.VirtualSize && s.RawSize > 0)
            {
                uint delta = rva - s.VirtualAddress;
                if (delta < s.RawSize)
                {
                    fileOffset = (int)(s.RawPtr + delta);
                    return true;
                }
            }
        }
        fileOffset = 0;
        return false;
    }

    private static string ReadNullTerminatedAscii(byte[] data, int offset, int maxLen)
    {
        if (offset < 0 || offset >= data.Length) return string.Empty;
        int end = offset;
        int limit = Math.Min(data.Length, offset + maxLen);
        while (end < limit && data[end] >= 0x20 && data[end] <= 0x7E) end++;
        return end > offset ? Encoding.ASCII.GetString(data, offset, end - offset) : string.Empty;
    }

    private static string ExtractPrintableLine(string text, int index, int maxChars)
    {
        int start = index;
        while (start > Math.Max(0, index - 30) && text[start - 1] >= 0x20 && text[start - 1] <= 0x7E) start--;
        int end = index;
        while (end < Math.Min(text.Length, start + maxChars) && text[end] >= 0x20 && text[end] <= 0x7E) end++;
        return text[start..end].Trim();
    }

    /// <summary>
    /// Bước 3: Tính chỉ số Shannon Entropy (thang 0 – 8 bit/byte) theo công thức H = -Σ p(i) * log2(p(i)).
    /// Giá trị > 7.2 thường cho thấy dữ liệu đã bị nén (UPX) hoặc mã hóa.
    /// </summary>
    private static double CalculateShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0.0;
        Span<int> counts = stackalloc int[256];
        foreach (var b in data) counts[b]++;
        double entropy = 0.0;
        double len = data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / len;
            entropy -= p * Math.Log2(p);
        }
        return Math.Round(entropy, 2);
    }
}
