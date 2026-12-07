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
/// Transparent White-Box 7-Step Static PE Inspector matching Chapters 2 &amp; 3:
/// 1. General Info (SHA-256, Authenticode, Fake Double Ext, Threat Intel)
/// 2. PE Header (MZ/PE, Arch, Compile Timestamp, Entry Point Section)
/// 3. Sections &amp; Shannon Entropy (W+X, RawSize=0, Packer names, per-section entropy)
/// 4. Import &amp; Export Tables (Real PE Import/Export parsing + 6 sensitive API groups)
/// 5. Suspicious Strings (ASCII/UTF-16 URLs, IPs, Registry Run, encoded PowerShell)
/// 6. Dynamic YARA Rule Evaluator (supports uint16(0) == 0x5A4D, all/any of them, nocase)
/// 7. 3-Level Risk Aggregation (Strong / Medium / Weak -> Safe / Suspicious / Dangerous)
/// </summary>
public sealed partial class StaticPeInspectorService : IStaticPeInspectorService
{
    private readonly ILocalDatabaseService _db;
    private readonly IAuthenticodeVerifier _authenticode;
    private readonly IPeMlClassifierService _mlClassifier;
    private readonly IThreatIntelligenceService? _threatIntel;

    private static readonly string[] StandardSectionNames =
    [
        ".text", ".rdata", ".data", ".rsrc", ".reloc", ".pdata", ".xdata", ".idata", ".edata",
        ".bss", ".tls", ".didat", ".gfids", ".00cfg", ".crt", ".mrdata", "_RDATA",
        "fothk", ".imrsiv", ".retplne", ".eh_fram", ".sdata", ".srdata", ".sxdata",
        ".textmn", ".text$mn", ".rsrc$01", "PAGE", "INIT", "GFIDS", ".giats", ".gljmp",
        ".cormeta", ".minatl", ".orpc", ".voltbl", "CODE", "DATA", "BSS"
    ];

    private static readonly string[] DisguisedNonPeExtensions =
        [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".mp3", ".mp4"];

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
        // Read full file up to 32 MB for accurate per-section entropy, import table, strings & YARA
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

        // Compute true SHA-256 across the ENTIRE file even if > 32 MB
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

        // Re-check local DB with full-file SHA-256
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

        // ==================== STEP 1: GENERAL INFO ====================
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

        // ==================== STEP 2 & 3: PE HEADER & SECTIONS ====================
        report.OverallEntropy = CalculateShannonEntropy(bytes);
        byte[] peBytes = bytes;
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

        // ==================== STEP 4: IMPORT & EXPORT TABLES ====================
        ParseImportsAndExports(peBytes, sectionRawLayout, report);

        // ==================== STEP 5: SUSPICIOUS STRINGS ====================
        ExtractSuspiciousStrings(bytes, report);

        // ==================== STEP 6: DYNAMIC YARA EVALUATION ====================
        var activeRules = (yaraRules ?? GetDefaultYaraRules()).Where(r => r.IsEnabled).ToList();
        report.YaraMatches = EvaluateYaraRules(report.Header.IsEmbeddedPolyglotPe ? peBytes : bytes, activeRules);

        // Supporting offline AI PE classifier probability
        if (report.Header.IsValidPe)
        {
            var ai = _mlClassifier.ClassifyPe(peBytes, report.General.IsSigned);
            report.AiMalwareProbabilityPercent = ai.ConfidencePercent;
        }

        // ==================== STEP 7: RISK AGGREGATION ====================
        RecomputeRiskVerdict(report);
        return report;
    }

    public void RecomputeRiskVerdict(PeAnalysisReport report)
    {
        var indicators = new List<RiskIndicator>();

        // Step 1 indicators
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

        // Step 2 indicators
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

        // Step 3 indicators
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

        // Step 4 indicators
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

        // Step 5 indicators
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

        // Step 6 indicators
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

        // Exact Chapter 3.4 Verdict Rules:
        // - >= 1 Strong OR Medium across >= 4 distinct steps WITH behavioral API/string evidence -> Dangerous (Red)
        // - >= 1 Medium (e.g. UPX packing / fake double ext without malicious APIs/YARA) -> Suspicious (Yellow)
        // - Only Weak or none (or validly signed binary with no Strong signs) -> Safe (Green)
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

        // Calibrated 0-100 risk score for the 3-color Green-Yellow-Red risk bar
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

    public List<YaraMatchResult> EvaluateYaraRules(ReadOnlySpan<byte> data, IEnumerable<YaraRuleDefinition> rules)
    {
        var matches = new List<YaraMatchResult>();
        if (data.IsEmpty) return matches;

        // Build searchable ASCII text (capped to first 8 MB for responsiveness)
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

    private static bool TryFindEmbeddedPeOffset(byte[] data, out int peStartOffset, out string hostFormat)
    {
        peStartOffset = 0;
        hostFormat = string.Empty;
        if (data.Length < 128) return false;

        // Already starts with MZ at offset 0 -> standard or renamed PE
        if (data[0] == (byte)'M' && data[1] == (byte)'Z')
        {
            return false;
        }

        // Identify host image/document magic header
        if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) hostFormat = "Ảnh JPEG (FF D8 FF)";
        else if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47) hostFormat = "Ảnh PNG (89 50 4E 47)";
        else if (data[0] == (byte)'%' && data[1] == (byte)'P' && data[2] == (byte)'D' && data[3] == (byte)'F' && data[4] == (byte)'-') hostFormat = "Tài liệu PDF (%PDF-)";
        else if (data[0] == (byte)'G' && data[1] == (byte)'I' && data[2] == (byte)'F' && data[3] == (byte)'8') hostFormat = "Ảnh GIF";
        else return false;

        // Scan for a genuinely valid embedded PE header (MZ + sane e_lfanew + PE\0\0 + valid Machine)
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

        // COFF Header (20 bytes after PE\0\0)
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

        // Optional Header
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

        // Section Table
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

        return rawSpans;
    }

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

            // 1. Export Directory (DataDirectory[0])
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

                // 2. Import Directory (DataDirectory[1])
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

                                // Skip ordinal imports (MSB set)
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

        // Also scan raw ASCII text so packed / synthetic PE samples exposing API strings are still highlighted clearly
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
            // Avoid redundant base name when A/W variant is already present (e.g. RegSetValueEx + RegSetValueExW)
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

        // Check for minimal dynamic-loading-only import table (common sign of UPX / packed PE)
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

    private static void ExtractSuspiciousStrings(byte[] data, PeAnalysisReport report)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var items = new List<ExtractedStringItem>();

        int scanLen = Math.Min(data.Length, 2 * 1024 * 1024);
        var ascii = Encoding.ASCII.GetString(data, 0, scanLen);

        // 1. Suspicious Commands / Registry Run / Ransomware & Demo Markers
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

        // 2. URLs (ignore common Microsoft/W3C schema XML URLs found in every legitimate Windows manifest)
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

        // 3. Public-looking IPv4 strings (skip version numbers like 5.1.0.0 / 6.0.0.0 / 10.0.x.x / loopback)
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
