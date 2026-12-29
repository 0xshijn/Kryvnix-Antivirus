using System.IO;
using System.Net;
using System.Text;
using System.Windows;
using System.Windows.Documents;
using System.Windows.Media;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

public enum SecurityReportKind
{
    ExecutiveSummary,
    QuarantineAudit,
    PeStaticAnalysis,
    ScanHistory,
    ThreatStatistics,
    ActivityLog,
    ProtectionConfig
}

/// <summary>
/// Builds structured printable A4 FlowDocument reports (Preview + PrintDialog) and HTML exports
/// using live data queried through EF Core and local SQLite repositories (Chương 7 Report / Lab 09).
/// </summary>
public sealed partial class SecurityReportBuilder
{
    private readonly ILocalDatabaseService _db;

    public SecurityReportBuilder(ILocalDatabaseService db)
    {
        _db = db;
    }

    public async Task<(FlowDocument Document, string HtmlContent, string SuggestedFileName)> BuildReportAsync(
        SecurityReportKind kind,
        TimeRangeFilter range,
        PeAnalysisReport? currentPeReport = null,
        CancellationToken ct = default)
    {
        return kind switch
        {
            SecurityReportKind.QuarantineAudit => await BuildQuarantineReportAsync(ct),
            SecurityReportKind.PeStaticAnalysis when currentPeReport is not null => BuildPeReport(currentPeReport),
            SecurityReportKind.ScanHistory => await BuildScanHistoryReportAsync(range, ct),
            SecurityReportKind.ThreatStatistics => await BuildThreatStatisticsReportAsync(range, ct),
            SecurityReportKind.ActivityLog => await BuildActivityLogReportAsync(range, ct),
            SecurityReportKind.ProtectionConfig => await BuildProtectionConfigReportAsync(ct),
            _ => await BuildExecutiveSummaryReportAsync(range, ct)
        };
    }

    private async Task<(FlowDocument, string, string)> BuildExecutiveSummaryReportAsync(TimeRangeFilter range, CancellationToken ct)
    {
        var stats = await _db.GetDashboardStatsAsync(range, ct);
        var sessions = await _db.GetRecentScanSessionsAsync(20, ct);
        var detections = await _db.GetDetectionsAsync(50, ct);
        var quarantine = await _db.GetQuarantineItemsAsync(ct);
        var settings = await _db.LoadSettingsAsync(ct);

        var rangeLabel = range switch
        {
            TimeRangeFilter.Today => "Hôm nay",
            TimeRangeFilter.Last7Days => "7 ngày qua",
            TimeRangeFilter.Last30Days => "30 ngày qua",
            _ => "Toàn thời gian"
        };

        var doc = CreateBaseDocument();
        AddReportHeader(doc,
            "BÁO CÁO TỔNG HỢP AN NINH HỆ THỐNG",
            $"Thiết bị: {settings.DeviceId}  |  CSDL chữ ký: {stats.DatabaseVersion} ({stats.DatabaseSignaturesCount:N0} mẫu)  |  Kỳ báo cáo: {rangeLabel}");

        // Section 1: Running Totals / KPI Summary
        AddSectionHeading(doc, "1. TỔNG HỢP CHỈ SỐ AN NINH (RUNNING TOTALS)");
        var summaryRows = new List<string[]>
        {
            new[] { "Tổng tệp đã quét", $"{stats.TotalFilesScanned:N0} tệp" },
            new[] { "Tổng mối đe dọa phát hiện", $"{stats.ThreatsDetected:N0} mối đe dọa" },
            new[] { "Mối đe dọa chưa xử lý", $"{stats.ActiveThreatsCount:N0}" },
            new[] { "Tệp đang cô lập trong Khu cách ly", $"{quarantine.Count:N0} tệp ({FormatSize(quarantine.Sum(q => q.FileSize))})" },
            new[] { "Phiên quét gần nhất", stats.LastScanTime?.ToString("dd/MM/yyyy HH:mm:ss") ?? "Chưa có" }
        };
        AddTable(doc, ["Chỉ tiêu thống kê", "Giá trị"], summaryRows, [3.2, 2.8]);

        // Section 2: Recent Scan Sessions (via EF Core Eager Loading)
        AddSectionHeading(doc, $"2. LỊCH SỬ PHIÊN QUÉT GẦN ĐÂY ({sessions.Count} phiên)");
        var scanRows = sessions.Take(12).Select(s => new[]
        {
            s.StartedAt.ToString("dd/MM/yyyy HH:mm"),
            s.Mode.ToString(),
            s.TargetPath,
            s.FilesScanned.ToString("N0"),
            s.ThreatsFound.ToString("N0"),
            s.Status
        }).ToList();
        if (scanRows.Count == 0) scanRows.Add(["—", "—", "Chưa có phiên quét nào", "0", "0", "—"]);
        AddTable(doc, ["Thời điểm", "Chế độ", "Mục tiêu", "Đã quét", "Đe dọa", "Trạng thái"], scanRows, [1.3, 0.8, 2.2, 0.8, 0.7, 0.9]);

        // Section 3: Threat Detections Detail
        AddSectionHeading(doc, $"3. CHI TIẾT PHÁT HIỆN MÃ ĐỘC ({Math.Min(25, detections.Count)}/{detections.Count} bản ghi mới nhất)");
        var detRows = detections.Take(25).Select(d => new[]
        {
            d.DetectedAt.ToString("dd/MM/yyyy HH:mm"),
            d.FileName,
            d.ThreatName,
            d.Category.ToString(),
            d.Severity.ToString(),
            d.ActionTaken
        }).ToList();
        if (detRows.Count == 0) detRows.Add(["—", "Không có phát hiện", "—", "—", "—", "An toàn"]);
        AddTable(doc, ["Thời gian", "Tên tệp", "Tên mối đe dọa", "Nhóm", "Mức độ", "Hành động"], detRows, [1.2, 1.3, 1.8, 0.9, 0.7, 0.9]);

        AddReportFooter(doc, $"Kryvnix Antivirus v3.0.0 — Báo cáo tự động xuất lúc {DateTime.Now:dd/MM/yyyy HH:mm:ss}");

        var html = BuildHtmlDocument("Báo cáo Tổng hợp An ninh — Kryvnix Antivirus",
            $"Thiết bị: {settings.DeviceId} | Kỳ báo cáo: {rangeLabel} | CSDL: {stats.DatabaseVersion}",
            [
                ("1. Tổng hợp chỉ số an ninh", ["Chỉ tiêu", "Giá trị"], summaryRows),
                ("2. Lịch sử phiên quét gần đây", ["Thời điểm", "Chế độ", "Mục tiêu", "Đã quét", "Đe dọa", "Trạng thái"], scanRows),
                ("3. Chi tiết phát hiện mã độc", ["Thời gian", "Tên tệp", "Tên mối đe dọa", "Nhóm", "Mức độ", "Hành động"], detRows)
            ]);

        return (doc, html, $"Kryvnix_SecurityReport_{DateTime.Now:yyyyMMdd_HHmm}.html");
    }

    private async Task<(FlowDocument, string, string)> BuildQuarantineReportAsync(CancellationToken ct)
    {
        var items = await _db.GetQuarantineItemsAsync(ct);
        items.Sort(new QuarantineItemComparer(QuarantineSortCriterion.SeverityHighToLow));

        var doc = CreateBaseDocument();
        AddReportHeader(doc,
            "BÁO CÁO KIỂM TOÁN KHU CÁCH LY (AES-256-GCM)",
            $"Tổng số tệp đang cô lập: {items.Count:N0}  |  Tổng dung lượng: {FormatSize(items.Sum(i => i.FileSize))}  |  Ngày in: {DateTime.Now:dd/MM/yyyy HH:mm:ss}");

        var rows = items.Select((q, idx) => new[]
        {
            (idx + 1).ToString(),
            q.OriginalName,
            q.ThreatName,
            q.Category.ToString(),
            q.Severity.ToString(),
            FormatSize(q.FileSize),
            q.QuarantinedAt.ToString("dd/MM/yyyy HH:mm")
        }).ToList();
        if (rows.Count == 0) rows.Add(["—", "Khu cách ly hiện đang trống", "—", "—", "—", "0 B", "—"]);

        AddSectionHeading(doc, "DANH SÁCH TỆP BỊ CÔ LẬP (SẮP XẾP THEO MỨC ĐỘ NGUY HIỂM)");
        AddTable(doc, ["STT", "Tên tệp", "Tên mối đe dọa", "Nhóm", "Mức độ", "Kích thước", "Thời điểm cách ly"], rows, [0.45, 1.3, 1.7, 0.85, 0.75, 0.8, 1.15]);

        AddReportFooter(doc, $"Tổng kết: {items.Count} tệp cách ly | Tổng dung lượng mã hóa: {FormatSize(items.Sum(i => i.FileSize))}");

        var html = BuildHtmlDocument("Báo cáo Kiểm toán Khu Cách ly — Kryvnix Antivirus",
            $"Tổng số tệp: {items.Count} | Tổng dung lượng: {FormatSize(items.Sum(i => i.FileSize))}",
            [("Danh sách tệp bị cô lập (AES-256-GCM)", ["STT", "Tên tệp", "Tên mối đe dọa", "Nhóm", "Mức độ", "Kích thước", "Thời điểm"], rows)]);

        return (doc, html, $"Kryvnix_QuarantineAudit_{DateTime.Now:yyyyMMdd_HHmm}.html");
    }

    private static (FlowDocument, string, string) BuildPeReport(PeAnalysisReport report)
    {
        var doc = CreateBaseDocument();
        AddReportHeader(doc,
            "BÁO CÁO PHÂN TÍCH TĨNH PE 7 BƯỚC (WHITE-BOX)",
            $"Tệp: {report.General.FileName}  |  Kết luận: {report.VerdictLabel} ({report.RiskScore}/100)  |  Chế độ đọc tĩnh an toàn");

        AddSectionHeading(doc, "1. THÔNG TIN ĐỊNH DANH & HEADER PE");
        var infoRows = new List<string[]>
        {
            new[] { "Đường dẫn tệp", report.General.FilePath },
            new[] { "Kích thước", FormatSize(report.General.FileSizeBytes) },
            new[] { "SHA-256", report.General.Sha256 },
            new[] { "Chữ ký số Authenticode", report.General.IsSigned ? $"Hợp lệ ({report.General.SignerName})" : "Không có / Không hợp lệ" },
            new[] { "Kiến trúc PE", $"{report.Header.Architecture} ({report.Header.FileKind}) — {report.Header.SectionCount} sections" },
            new[] { "EntryPoint", $"{report.Header.EntryPointRvaHex} tại {report.Header.EntryPointSection}" },
            new[] { "Kết luận tổng hợp", $"{report.VerdictLabel} — Điểm rủi ro: {report.RiskScore}/100 ({report.StrongCount} Mạnh · {report.MediumCount} TB · {report.WeakCount} Yếu)" }
        };
        AddTable(doc, ["Thuộc tính", "Giá trị"], infoRows, [2.0, 5.0]);

        AddSectionHeading(doc, $"2. CẤU TRÚC SECTION & SHANNON ENTROPY ({report.Sections.Count} sections)");
        var secRows = report.Sections.Select(s => new[]
        {
            s.Name,
            s.VirtualAddressHex,
            FormatSize(s.RawSize),
            s.Permissions,
            s.Entropy.ToString("0.00"),
            s.WarningNote
        }).ToList();
        if (secRows.Count == 0) secRows.Add(["—", "—", "0 B", "—", "0.00", "Không phải tệp PE"]);
        AddTable(doc, ["Section", "VA", "RawSize", "Quyền", "Entropy", "Đánh giá"], secRows, [1.0, 1.0, 0.9, 0.7, 0.7, 2.7]);

        AddSectionHeading(doc, $"3. BẢNG BẰNG CHỨNG RỦI RO ({report.RiskIndicators.Count} dấu hiệu)");
        var indRows = report.RiskIndicators.Select(i => new[]
        {
            i.StepLabel,
            i.StrengthLabel,
            i.Title,
            i.Evidence
        }).ToList();
        if (indRows.Count == 0) indRows.Add(["—", "An toàn", "Không có dấu hiệu đáng ngờ", "Tệp vượt qua toàn bộ 7 bước kiểm tra tĩnh."]);
        AddTable(doc, ["Bước", "Mức", "Tiêu đề", "Chi tiết bằng chứng"], indRows, [0.7, 0.8, 1.8, 3.7]);

        AddReportFooter(doc, $"Kryvnix Antivirus v3.0.0 — Báo cáo Phân tích Tĩnh PE 7 Bước ({DateTime.Now:dd/MM/yyyy HH:mm:ss})");

        var html = BuildHtmlDocument($"Báo cáo PE 7 Bước — {report.General.FileName}",
            $"Kết luận: {report.VerdictLabel} ({report.RiskScore}/100) | SHA-256: {report.General.Sha256}",
            [
                ("1. Thông tin định danh & Header PE", ["Thuộc tính", "Giá trị"], infoRows),
                ("2. Cấu trúc Section & Entropy", ["Section", "VA", "RawSize", "Quyền", "Entropy", "Đánh giá"], secRows),
                ("3. Bảng bằng chứng rủi ro", ["Bước", "Mức", "Tiêu đề", "Chi tiết"], indRows)
            ]);

        return (doc, html, $"Kryvnix_PE_Report_{Path.GetFileNameWithoutExtension(report.General.FileName)}_{DateTime.Now:yyyyMMdd_HHmm}.html");
    }

    private static FlowDocument CreateBaseDocument() => new()
    {
        PageWidth = 793.7,   // A4 portrait at 96 DPI
        PageHeight = 1122.5,
        PagePadding = new Thickness(48),
        ColumnWidth = double.PositiveInfinity,
        FontFamily = new FontFamily("Segoe UI"),
        FontSize = 11.5,
        Background = Brushes.White,
        Foreground = new SolidColorBrush(Color.FromRgb(15, 23, 42))
    };

    private static void AddReportHeader(FlowDocument doc, string title, string subtitle)
    {
        var brand = new Paragraph(new Run("KRYVNIX ANTIVIRUS v3.0 — ENDPOINT SECURITY REPORT"))
        {
            FontSize = 9.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(Color.FromRgb(22, 163, 74)),
            Margin = new Thickness(0, 0, 0, 2)
        };
        var h1 = new Paragraph(new Run(title))
        {
            FontSize = 18,
            FontWeight = FontWeights.Bold,
            Foreground = new SolidColorBrush(Color.FromRgb(15, 23, 42)),
            Margin = new Thickness(0, 0, 0, 4)
        };
        var sub = new Paragraph(new Run(subtitle))
        {
            FontSize = 10,
            Foreground = new SolidColorBrush(Color.FromRgb(71, 85, 105)),
            Margin = new Thickness(0, 0, 0, 14),
            BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225)),
            BorderThickness = new Thickness(0, 0, 0, 1.5),
            Padding = new Thickness(0, 0, 0, 10)
        };
        doc.Blocks.Add(brand);
        doc.Blocks.Add(h1);
        doc.Blocks.Add(sub);
    }

    private static void AddSectionHeading(FlowDocument doc, string heading)
    {
        doc.Blocks.Add(new Paragraph(new Run(heading))
        {
            FontSize = 12.5,
            FontWeight = FontWeights.Bold,
            Foreground = new SolidColorBrush(Color.FromRgb(15, 23, 42)),
            Margin = new Thickness(0, 14, 0, 6)
        });
    }

    private static void AddTable(FlowDocument doc, string[] headers, List<string[]> rows, double[] weights)
    {
        var table = new Table
        {
            CellSpacing = 0,
            BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225)),
            BorderThickness = new Thickness(0.75),
            Margin = new Thickness(0, 0, 0, 10)
        };

        double totalWeight = weights.Sum();
        double usableWidth = 690;
        for (int i = 0; i < headers.Length; i++)
        {
            double w = i < weights.Length ? usableWidth * (weights[i] / totalWeight) : usableWidth / headers.Length;
            table.Columns.Add(new TableColumn { Width = new GridLength(w) });
        }

        var headerGroup = new TableRowGroup();
        var headerRow = new TableRow { Background = new SolidColorBrush(Color.FromRgb(241, 245, 249)) };
        foreach (var h in headers)
        {
            headerRow.Cells.Add(new TableCell(new Paragraph(new Run(h)) { FontWeight = FontWeights.SemiBold, FontSize = 10, Margin = new Thickness(0) })
            {
                Padding = new Thickness(6, 5, 6, 5),
                BorderBrush = new SolidColorBrush(Color.FromRgb(203, 213, 225)),
                BorderThickness = new Thickness(0, 0, 0.5, 1)
            });
        }
        headerGroup.Rows.Add(headerRow);
        table.RowGroups.Add(headerGroup);

        var bodyGroup = new TableRowGroup();
        for (int r = 0; r < rows.Count; r++)
        {
            var tr = new TableRow
            {
                Background = r % 2 == 1 ? new SolidColorBrush(Color.FromRgb(248, 250, 252)) : Brushes.White
            };
            foreach (var cellText in rows[r])
            {
                tr.Cells.Add(new TableCell(new Paragraph(new Run(cellText ?? string.Empty)) { FontSize = 9.5, Margin = new Thickness(0) })
                {
                    Padding = new Thickness(6, 4, 6, 4),
                    BorderBrush = new SolidColorBrush(Color.FromRgb(226, 232, 240)),
                    BorderThickness = new Thickness(0, 0, 0.5, 0.5)
                });
            }
            bodyGroup.Rows.Add(tr);
        }
        table.RowGroups.Add(bodyGroup);
        doc.Blocks.Add(table);
    }

    private static void AddReportFooter(FlowDocument doc, string footerText)
    {
        doc.Blocks.Add(new Paragraph(new Run(footerText))
        {
            FontSize = 9,
            FontStyle = FontStyles.Italic,
            Foreground = new SolidColorBrush(Color.FromRgb(100, 116, 139)),
            Margin = new Thickness(0, 18, 0, 0),
            BorderBrush = new SolidColorBrush(Color.FromRgb(226, 232, 240)),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(0, 8, 0, 0)
        });
    }

    private static string BuildHtmlDocument(string title, string subtitle, List<(string Heading, string[] Headers, List<string[]> Rows)> sections)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"vi\"><head><meta charset=\"utf-8\" />");
        sb.AppendLine($"<title>{WebUtility.HtmlEncode(title)}</title>");
        sb.AppendLine("<style>body{font-family:'Segoe UI',sans-serif;max-width:960px;margin:28px auto;color:#0f172a;padding:0 20px}h1{margin:4px 0;font-size:22px}.brand{color:#16a34a;font-weight:700;font-size:12px;letter-spacing:.08em}.sub{color:#475569;font-size:13px;border-bottom:2px solid #e2e8f0;padding-bottom:10px;margin-bottom:20px}h2{font-size:15px;margin-top:22px}table{width:100%;border-collapse:collapse;font-size:12.5px;margin-top:8px}th,td{border:1px solid #cbd5e1;padding:6px 8px;text-align:left}th{background:#f1f5f9}tr:nth-child(even){background:#f8fafc}.foot{margin-top:26px;font-size:11.5px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:10px}</style>");
        sb.AppendLine("</head><body>");
        sb.AppendLine("<div class=\"brand\">KRYVNIX ANTIVIRUS v3.0 — ENDPOINT SECURITY REPORT</div>");
        sb.AppendLine($"<h1>{WebUtility.HtmlEncode(title)}</h1>");
        sb.AppendLine($"<div class=\"sub\">{WebUtility.HtmlEncode(subtitle)}</div>");

        foreach (var (heading, headers, rows) in sections)
        {
            sb.AppendLine($"<h2>{WebUtility.HtmlEncode(heading)}</h2><table><thead><tr>");
            foreach (var h in headers) sb.Append($"<th>{WebUtility.HtmlEncode(h)}</th>");
            sb.AppendLine("</tr></thead><tbody>");
            foreach (var row in rows)
            {
                sb.Append("<tr>");
                foreach (var c in row) sb.Append($"<td>{WebUtility.HtmlEncode(c ?? string.Empty)}</td>");
                sb.AppendLine("</tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine($"<div class=\"foot\">Xuất từ Kryvnix Antivirus v3.0 lúc {DateTime.Now:dd/MM/yyyy HH:mm:ss} — Hỗ trợ in trực tiếp (Ctrl+P → Save as PDF).</div>");
        sb.AppendLine("</body></html>");
        return sb.ToString();
    }

    private static string FormatSize(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:0.0} KB";
        if (bytes < 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024):0.00} MB";
        return $"{bytes / (1024.0 * 1024 * 1024):0.00} GB";
    }
}
