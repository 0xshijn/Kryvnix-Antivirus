using System.Text;
using System.Text.Json;

namespace KryvnixAntivirus.Desktop.Models;

public enum RiskStrength
{
    Weak,
    Medium,
    Strong
}

public enum RiskVerdict
{
    Safe,
    Suspicious,
    Dangerous
}

public sealed class PeGeneralInfo
{
    public string FileName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public string Sha256 { get; set; } = string.Empty;
    public bool HasFakeDoubleExtension { get; set; }
    public string DoubleExtensionNote { get; set; } = string.Empty;
    public bool IsSigned { get; set; }
    public string SignerName { get; set; } = "Không có chữ ký số";
    public string SignatureStatus { get; set; } = string.Empty;
    public string ThreatIntelSource { get; set; } = "Chưa tra cứu trực tuyến";
    public string ThreatIntelSummary { get; set; } = "Nhấn 'Tra cứu Intel' để đối chiếu SHA-256 trên CIRCL NSRL / VirusTotal.";
    public bool IsKnownMaliciousHash { get; set; }
}

public sealed class PeHeaderInfo
{
    public bool IsValidPe { get; set; }
    public bool HasMzSignature { get; set; }
    public bool HasPeSignature { get; set; }
    public string Architecture { get; set; } = "Không phải tệp PE";
    public string FileKind { get; set; } = "Unknown";
    public DateTime? CompileTimestampUtc { get; set; }
    public string CompileTimestampDisplay { get; set; } = "N/A";
    public bool HasAbnormalCompileTime { get; set; }
    public string EntryPointRvaHex { get; set; } = "0x00000000";
    public string EntryPointSection { get; set; } = "N/A";
    public bool IsEntryPointAbnormal { get; set; }
    public int SectionCount { get; set; }
    public string ImageBaseHex { get; set; } = "0x0";
    public bool IsDisguisedNonPeExtension { get; set; }
    public bool IsEmbeddedPolyglotPe { get; set; }
    public string EmbeddedHostFormat { get; set; } = string.Empty;
    public string EmbeddedPeOffsetHex { get; set; } = "0x0";
    public int EmbeddedPeSizeBytes { get; set; }
}

public sealed class PeSectionInfo
{
    public string Name { get; set; } = string.Empty;
    public string VirtualAddressHex { get; set; } = string.Empty;
    public uint VirtualSize { get; set; }
    public uint RawSize { get; set; }
    public string Permissions { get; set; } = "---";
    public bool IsRwx { get; set; }
    public bool IsEmptyOnDisk { get; set; }
    public bool IsPackerOrUnusualName { get; set; }
    public double Entropy { get; set; }
    public string WarningNote { get; set; } = "Bình thường";
    public string ColorHex => Entropy >= 7.2 || IsRwx ? "#EF4444" : (Entropy >= 6.5 || IsEmptyOnDisk || IsPackerOrUnusualName ? "#F59E0B" : "#22C55E");
}

public sealed class ImportApiGroup
{
    public string GroupName { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public List<string> MatchedApis { get; set; } = [];
    public string MatchedApisText => string.Join(", ", MatchedApis);
    public bool IsStrongIndicator { get; set; }
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Medium;
}

public sealed class ExtractedStringItem
{
    public string Category { get; set; } = string.Empty;
    public string Value { get; set; } = string.Empty;
    public string OffsetHex { get; set; } = string.Empty;
    public string BadgeColorHex => Category switch
    {
        "Suspicious Command" => "#EF4444",
        "Ransomware / Marker" => "#EF4444",
        "Registry Run" => "#F59E0B",
        _ => "#38BDF8"
    };
}

public sealed class YaraRuleDefinition
{
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "Custom";
    public string Description { get; set; } = string.Empty;
    public string RuleSource { get; set; } = string.Empty;
    public bool IsEnabled { get; set; } = true;
}

public sealed class YaraMatchResult
{
    public string RuleName { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public List<string> MatchedDetails { get; set; } = [];
    public string MatchedSummary => string.Join(" | ", MatchedDetails);
    public string FirstOffsetHex { get; set; } = "0x0";
}

public sealed class RiskIndicator
{
    public RiskStrength Strength { get; set; }
    public int StepNumber { get; set; }
    public string StepLabel => $"Bước {StepNumber}";
    public string StrengthLabel => Strength switch
    {
        RiskStrength.Strong => "MẠNH",
        RiskStrength.Medium => "TRUNG BÌNH",
        _ => "YẾU"
    };
    public string Title { get; set; } = string.Empty;
    public string Evidence { get; set; } = string.Empty;
    public string BadgeColorHex => Strength switch
    {
        RiskStrength.Strong => "#F87171",
        RiskStrength.Medium => "#FBBF24",
        _ => "#38BDF8"
    };
    public string BadgeBgHex => Strength switch
    {
        RiskStrength.Strong => "#36161D",
        RiskStrength.Medium => "#332510",
        _ => "#14293F"
    };
}

public sealed class PeAnalysisReport
{
    public PeGeneralInfo General { get; set; } = new();
    public PeHeaderInfo Header { get; set; } = new();
    public List<PeSectionInfo> Sections { get; set; } = [];
    public double OverallEntropy { get; set; }
    public double MaxSectionEntropy { get; set; }
    public List<string> ImportedDlls { get; set; } = [];
    public int TotalImportedFunctions { get; set; }
    public bool HasMinimalDynamicImportsOnly { get; set; }
    public List<ImportApiGroup> SensitiveApiGroups { get; set; } = [];
    public List<string> ExportedFunctions { get; set; } = [];
    public List<ExtractedStringItem> SuspiciousStrings { get; set; } = [];
    public List<YaraMatchResult> YaraMatches { get; set; } = [];
    public List<RiskIndicator> RiskIndicators { get; set; } = [];
    public RiskVerdict FinalVerdict { get; set; } = RiskVerdict.Safe;
    public int RiskScore { get; set; }
    public double AiMalwareProbabilityPercent { get; set; }
    public string VerdictLabel => FinalVerdict switch
    {
        RiskVerdict.Dangerous => "NGUY HIỂM",
        RiskVerdict.Suspicious => "ĐÁNG NGỜ",
        _ => "AN TOÀN"
    };
    public string VerdictRecommendation => FinalVerdict switch
    {
        RiskVerdict.Dangerous => "Phát hiện dấu hiệu MẠNH hoặc nhiều dấu hiệu trung bình — Không chạy, nên xóa hoặc cách ly ngay.",
        RiskVerdict.Suspicious => "Phát hiện dấu hiệu Trung bình — Không chạy, cần phân tích thêm hoặc kiểm tra trên VirusTotal / Sandbox.",
        _ => "Không phát hiện dấu hiệu nguy hiểm (hoặc chỉ có dấu hiệu yếu) — Có thể sử dụng."
    };
    public string VerdictColorHex => FinalVerdict switch
    {
        RiskVerdict.Dangerous => "#EF4444",
        RiskVerdict.Suspicious => "#F59E0B",
        _ => "#22C55E"
    };
    public string VerdictBgHex => FinalVerdict switch
    {
        RiskVerdict.Dangerous => "#36161D",
        RiskVerdict.Suspicious => "#312411",
        _ => "#103224"
    };
    public int StrongCount => RiskIndicators.Count(r => r.Strength == RiskStrength.Strong);
    public int MediumCount => RiskIndicators.Count(r => r.Strength == RiskStrength.Medium);
    public int WeakCount => RiskIndicators.Count(r => r.Strength == RiskStrength.Weak);
    public DateTime AnalyzedAt { get; set; } = DateTime.Now;

    public string ToMarkdownReport()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# Báo cáo Phân tích Tĩnh PE 7 Bước — {General.FileName}");
        sb.AppendLine($"- **Thời điểm phân tích**: {AnalyzedAt:yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"- **Kết luận**: **{VerdictLabel}** (Điểm rủi ro: {RiskScore}/100 | AI PE: {AiMalwareProbabilityPercent:0.0}%)");
        sb.AppendLine($"- **Khuyến nghị**: {VerdictRecommendation}");
        sb.AppendLine();
        sb.AppendLine("## Bước 1 · Thông tin chung");
        sb.AppendLine($"- Đường dẫn: `{General.FilePath}`");
        sb.AppendLine($"- SHA-256: `{General.Sha256}`");
        sb.AppendLine($"- Chữ ký số (Authenticode): {General.SignerName} ({General.SignatureStatus})");
        sb.AppendLine($"- Threat Intelligence: [{General.ThreatIntelSource}] {General.ThreatIntelSummary}");
        sb.AppendLine();
        sb.AppendLine("## Bước 2 · PE Header");
        sb.AppendLine($"- Hợp lệ PE (MZ/PE): {(Header.IsValidPe ? "Có" : "Không")} | Kiến trúc: {Header.Architecture} | Loại: {Header.FileKind}");
        sb.AppendLine($"- Ngày biên dịch: {Header.CompileTimestampDisplay}");
        sb.AppendLine($"- Entry Point: `{Header.EntryPointRvaHex}` (Section: `{Header.EntryPointSection}`)");
        sb.AppendLine();
        sb.AppendLine("## Bước 3 · Section & Entropy");
        sb.AppendLine("| Section | RawSize | VirtualSize | Quyền | Entropy | Ghi chú |");
        sb.AppendLine("|---|---|---|---|---|---|");
        foreach (var sec in Sections)
        {
            sb.AppendLine($"| `{sec.Name}` | {sec.RawSize:N0} B | {sec.VirtualSize:N0} B | `{sec.Permissions}` | {sec.Entropy:0.00} | {sec.WarningNote} |");
        }
        sb.AppendLine();
        sb.AppendLine("## Bước 4–5 · Import API & Chuỗi nghi vấn");
        if (SensitiveApiGroups.Count == 0) sb.AppendLine("- Không phát hiện nhóm API nhạy cảm.");
        foreach (var g in SensitiveApiGroups)
        {
            sb.AppendLine($"- **{g.GroupName}**: `{g.MatchedApisText}`");
        }
        foreach (var st in SuspiciousStrings.Take(20))
        {
            sb.AppendLine($"- [{st.Category}] `{st.Value}` (offset `{st.OffsetHex}`)");
        }
        sb.AppendLine();
        sb.AppendLine("## Bước 6 · Kết quả Luật YARA");
        if (YaraMatches.Count == 0) sb.AppendLine("- Không khớp luật YARA nào.");
        foreach (var ym in YaraMatches)
        {
            sb.AppendLine($"- **{ym.RuleName}** ({ym.Category}): {ym.MatchedSummary}");
        }
        sb.AppendLine();
        sb.AppendLine("## Bước 7 · Bảng tổng hợp dấu hiệu rủi ro");
        sb.AppendLine("| Mức độ | Bước | Dấu hiệu | Bằng chứng |");
        sb.AppendLine("|---|---|---|---|");
        foreach (var ri in RiskIndicators)
        {
            sb.AppendLine($"| **{ri.StrengthLabel}** | {ri.StepLabel} | {ri.Title} | {ri.Evidence} |");
        }
        return sb.ToString();
    }

    public string ToJsonReport() => JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
}

public sealed class WindowsDefenderStatusInfo
{
    public bool RealTimeProtectionEnabled { get; set; }
    public bool AntivirusEnabled { get; set; }
    public bool AmServiceEnabled { get; set; }
    public bool WdFilterLoaded { get; set; }
    public bool MsMpEngRunning { get; set; }
    public string SignatureVersion { get; set; } = "Không xác định";
    public string EngineVersion { get; set; } = "Không xác định";
    public int RecentThreatDetections { get; set; }
    public string SummaryNote { get; set; } = string.Empty;
    public DateTime CheckedAt { get; set; } = DateTime.Now;
}
