using System.Windows.Documents;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>
/// Four basic reports: scan history, threat statistics, activity log, protection configuration.
/// </summary>
public sealed partial class SecurityReportBuilder
{
    private const int MaxDetailRows = 40;

    /// <summary>One table shared by the FlowDocument preview and the HTML export.</summary>
    private sealed record ReportSection(string Heading, string[] Headers, double[] Weights, List<string[]> Rows, string EmptyText);

    private async Task<(FlowDocument, string, string)> BuildScanHistoryReportAsync(TimeRangeFilter range, CancellationToken ct)
    {
        var start = LocalDatabaseService.GetRangeStart(range);
        var sessions = (await _db.GetRecentScanSessionsAsync(int.MaxValue, ct))
            .Where(s => start is null || s.StartedAt >= start)
            .ToList();

        var totals = new List<string[]>
        {
            new[] { "Số phiên quét", $"{sessions.Count:N0}" },
            new[] { "Tổng tệp đã quét", $"{sessions.Sum(s => (long)s.FilesScanned):N0}" },
            new[] { "Tổng mối đe dọa phát hiện", $"{sessions.Sum(s => (long)s.ThreatsFound):N0}" },
            new[] { "Phiên có phát hiện mối đe dọa", $"{sessions.Count(s => s.ThreatsFound > 0):N0}" },
            new[] { "Tổng thời gian quét", FormatDuration(TimeSpan.FromTicks(sessions.Sum(s => s.Duration.Ticks))) }
        };

        var byMode = sessions
            .GroupBy(s => s.Mode)
            .OrderBy(g => g.Key)
            .Select(g => new[]
            {
                ModeLabel(g.Key),
                g.Count().ToString("N0"),
                g.Sum(s => (long)s.FilesScanned).ToString("N0"),
                g.Sum(s => (long)s.ThreatsFound).ToString("N0"),
                FormatDuration(TimeSpan.FromTicks((long)g.Average(s => s.Duration.Ticks)))
            })
            .ToList();

        var details = sessions.Take(MaxDetailRows).Select((s, i) => new[]
        {
            (i + 1).ToString(),
            s.StartedAt.ToString("dd/MM/yyyy HH:mm"),
            ModeLabel(s.Mode),
            s.TargetPath,
            s.FilesScanned.ToString("N0"),
            s.ThreatsFound.ToString("N0"),
            FormatDuration(s.Duration),
            StatusLabel(s.Status)
        }).ToList();

        return ComposeReport("Báo cáo Lịch sử Quét", $"Kỳ báo cáo: {RangeLabel(range)}  |  Số phiên: {sessions.Count:N0}", "ScanHistory",
        [
            new("1. Tổng hợp", ["Chỉ tiêu", "Giá trị"], [3.2, 2.8], totals, ""),
            new("2. Thống kê theo chế độ quét", ["Chế độ", "Số phiên", "Tệp đã quét", "Mối đe dọa", "Thời gian TB"], [1.6, 1, 1.2, 1.2, 1.2], byMode, "Chưa có phiên quét nào trong kỳ"),
            new($"3. Chi tiết phiên quét ({details.Count}/{sessions.Count} phiên mới nhất)", ["STT", "Bắt đầu", "Chế độ", "Mục tiêu", "Đã quét", "Đe dọa", "Thời gian", "Trạng thái"], [0.45, 1.3, 1, 1.85, 0.75, 0.7, 1.2, 0.9], details, "Chưa có phiên quét nào trong kỳ")
        ]);
    }

    private async Task<(FlowDocument, string, string)> BuildThreatStatisticsReportAsync(TimeRangeFilter range, CancellationToken ct)
    {
        var start = LocalDatabaseService.GetRangeStart(range);
        var detections = (await _db.GetDetectionsAsync(int.MaxValue, ct))
            .Where(d => start is null || d.DetectedAt >= start)
            .ToList();

        List<string[]> CountBy<TKey>(Func<DetectionItem, TKey> key, Func<TKey, string> label) where TKey : notnull => detections
            .GroupBy(key)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => label(g.Key), StringComparer.CurrentCulture)
            .Select(g => new[] { label(g.Key), g.Count().ToString("N0"), $"{g.Count() * 100.0 / detections.Count:0.0}%" })
            .ToList();

        var topThreats = detections
            .GroupBy(d => d.ThreatName)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Take(10)
            .Select((g, i) => new[]
            {
                (i + 1).ToString(),
                g.Key,
                ThreatCategoryMetadata.GetDisplayName(g.First().Category),
                SeverityLabel(g.Max(d => d.Severity)),
                g.Count().ToString("N0"),
                g.Max(d => d.DetectedAt).ToString("dd/MM/yyyy HH:mm")
            })
            .ToList();

        const string empty = "Không có mối đe dọa nào trong kỳ";
        double[] countWeights = [3, 1.5, 1.5];
        return ComposeReport("Báo cáo Thống kê Mối đe dọa", $"Kỳ báo cáo: {RangeLabel(range)}  |  Tổng phát hiện: {detections.Count:N0}  |  Chưa xử lý: {detections.Count(d => d.ActionTaken == "Detected"):N0}", "ThreatStatistics",
        [
            new("1. Theo nhóm mã độc", ["Nhóm", "Số lượng", "Tỷ lệ"], countWeights, CountBy(d => d.Category, ThreatCategoryMetadata.GetDisplayName), empty),
            new("2. Theo mức độ nguy hiểm", ["Mức độ", "Số lượng", "Tỷ lệ"], countWeights, CountBy(d => d.Severity, SeverityLabel), empty),
            new("3. Theo phương pháp phát hiện", ["Phương pháp", "Số lượng", "Tỷ lệ"], countWeights, CountBy(d => d.DetectionMethod, m => m), empty),
            new("4. Theo tình trạng xử lý", ["Tình trạng", "Số lượng", "Tỷ lệ"], countWeights, CountBy(d => d.ActionTaken, ActionLabel), empty),
            new("5. Mối đe dọa gặp nhiều nhất (tối đa 10)", ["STT", "Tên mối đe dọa", "Nhóm", "Mức độ", "Số lần", "Lần gần nhất"], [0.45, 2.6, 1.1, 1.1, 0.7, 1.4], topThreats, empty)
        ]);
    }

    private async Task<(FlowDocument, string, string)> BuildActivityLogReportAsync(TimeRangeFilter range, CancellationToken ct)
    {
        const int limit = 1000; // upper bound enforced by GetActivityEventsAsync
        var events = await _db.GetActivityEventsAsync(limit, range: range, ct: ct);

        var byType = events
            .GroupBy(e => e.EventType)
            .OrderByDescending(g => g.Count())
            .ThenBy(g => g.Key)
            .Select(g => new[] { EventLabel(g.Key), g.Count().ToString("N0"), g.Max(e => e.CreatedAt).ToString("dd/MM/yyyy HH:mm") })
            .ToList();

        var details = events.Take(MaxDetailRows).Select((e, i) => new[]
        {
            (i + 1).ToString(),
            e.CreatedAt.ToString("dd/MM/yyyy HH:mm"),
            EventLabel(e.EventType),
            SeverityLabel(e.Severity),
            e.Title,
            e.Description
        }).ToList();

        var countText = events.Count == limit ? $"{limit:N0} sự kiện mới nhất" : $"{events.Count:N0}";
        return ComposeReport("Báo cáo Nhật ký Hoạt động", $"Kỳ báo cáo: {RangeLabel(range)}  |  Số sự kiện: {countText}", "ActivityLog",
        [
            new("1. Thống kê theo loại sự kiện", ["Loại sự kiện", "Số lượng", "Lần gần nhất"], [3, 1.2, 1.8], byType, "Không có sự kiện nào trong kỳ"),
            new($"2. Chi tiết sự kiện ({details.Count}/{events.Count} sự kiện mới nhất)", ["STT", "Thời gian", "Loại", "Mức độ", "Tiêu đề", "Mô tả"], [0.45, 1.25, 1.2, 0.9, 1.6, 2.6], details, "Không có sự kiện nào trong kỳ")
        ]);
    }

    private async Task<(FlowDocument, string, string)> BuildProtectionConfigReportAsync(CancellationToken ct)
    {
        var realtime = await _db.LoadRealtimeStateAsync(ct);
        var settings = await _db.LoadSettingsAsync(ct);
        var signatureCount = await _db.GetTotalSignatureCountAsync(ct);
        var exclusions = await _db.GetExclusionsAsync(ct);
        var updates = await _db.GetUpdateHistoryAsync(ct);

        // A sensor only runs while the master switch is on.
        string Sensor(bool enabled) => !enabled ? "Tắt" : realtime.IsMasterEnabled ? "Bật" : "Tạm dừng (công tắc chính đang tắt)";

        var protection = new List<string[]>
        {
            new[] { "Bảo vệ thời gian thực (công tắc chính)", OnOff(realtime.IsMasterEnabled) },
            new[] { "Giám sát tệp tin", Sensor(realtime.FileMonitorEnabled) },
            new[] { "Giám sát tiến trình", Sensor(realtime.ProcessMonitorEnabled) },
            new[] { "Chặn truy cập nguy hiểm", Sensor(realtime.NetworkShieldEnabled) },
            new[] { "Phát hiện hành vi bất thường", Sensor(realtime.BehaviorMonitorEnabled) },
            new[] { "Tự động cách ly khi phát hiện", OnOff(realtime.AutoQuarantineRealtime) },
            new[] { "Độ nhạy Heuristic", realtime.HeuristicSensitivity switch { 1 => "Thấp", 3 => "Cao", _ => "Cân bằng" } }
        };

        // Secrets (e.g. the VirusTotal API key) are deliberately left out: this report is meant to be printed and shared.
        var config = new List<string[]>
        {
            new[] { "Số luồng quét song song", settings.ScanThreadCount.ToString() },
            new[] { "Kích thước tệp tối đa", $"{settings.MaxFileSizeMb} MB" },
            new[] { "Ngưỡng điểm Heuristic", $"{settings.HeuristicThreshold}/100" },
            new[] { "Quét tệp nén", OnOff(settings.ScanArchives) },
            new[] { "Phân loại PE bằng AI", OnOff(settings.EnableAiPeClassifier) },
            new[] { "Bảo vệ chống giả mạo", OnOff(settings.EnableTamperProtection) },
            new[] { "Chu kỳ kiểm tra cập nhật", $"{settings.AutoUpdateIntervalHours} giờ" },
            new[] { "Phiên bản CSDL chữ ký", $"{settings.DatabaseVersion} ({signatureCount:N0} chữ ký)" }
        };

        var exclusionRows = exclusions.Select(e => new[]
        {
            e.ExclusionType, e.Value, e.Reason, e.AddedAt.ToString("dd/MM/yyyy HH:mm")
        }).ToList();

        var updateRows = updates.Take(MaxDetailRows).Select(u => new[]
        {
            u.InstalledAt.ToString("dd/MM/yyyy HH:mm"),
            u.Version,
            $"+{u.SignaturesAdded:N0}",
            u.VerifiedEd25519 ? "Hợp lệ" : "Chưa xác thực",
            u.Changelog
        }).ToList();

        return ComposeReport("Báo cáo Cấu hình Bảo vệ & Cập nhật", $"Thiết bị: {settings.DeviceId}  |  Trạng thái tại thời điểm xuất báo cáo", "ProtectionConfig",
        [
            new("1. Trạng thái bảo vệ thời gian thực", ["Thành phần", "Trạng thái"], [3.2, 2.8], protection, ""),
            new("2. Cấu hình quét", ["Thiết lập", "Giá trị"], [3.2, 2.8], config, ""),
            new($"3. Danh sách loại trừ ({exclusions.Count})", ["Loại", "Giá trị", "Lý do", "Ngày thêm"], [0.9, 2.8, 2, 1.3], exclusionRows, "Chưa có mục loại trừ nào"),
            new($"4. Lịch sử cập nhật CSDL ({updateRows.Count}/{updates.Count} bản mới nhất)", ["Thời điểm", "Phiên bản", "Chữ ký mới", "Ed25519", "Nội dung"], [1.3, 1.3, 0.9, 1, 2.7], updateRows, "Chưa có bản cập nhật nào")
        ]);
    }

    private static (FlowDocument, string, string) ComposeReport(string title, string subtitle, string filePrefix, List<ReportSection> sections)
    {
        var doc = CreateBaseDocument();
        AddReportHeader(doc, title.ToUpper(), subtitle);

        var htmlSections = new List<(string, string[], List<string[]>)>();
        foreach (var s in sections)
        {
            var rows = s.Rows;
            if (rows.Count == 0)
            {
                // The note goes into the widest column so that it stays on one line.
                var row = Enumerable.Repeat("—", s.Headers.Length).ToArray();
                row[Array.IndexOf(s.Weights, s.Weights.Max())] = s.EmptyText;
                rows = [row];
            }
            AddSectionHeading(doc, s.Heading.ToUpper());
            AddTable(doc, s.Headers, rows, s.Weights);
            htmlSections.Add((s.Heading, s.Headers, rows));
        }

        AddReportFooter(doc, $"Kryvnix Antivirus v3.0.0 — Xuất lúc {DateTime.Now:dd/MM/yyyy HH:mm:ss}");
        var html = BuildHtmlDocument($"{title} — Kryvnix Antivirus", subtitle, htmlSections);
        return (doc, html, $"Kryvnix_{filePrefix}_{DateTime.Now:yyyyMMdd_HHmm}.html");
    }

    private static string RangeLabel(TimeRangeFilter range) => range switch
    {
        TimeRangeFilter.Today => "Hôm nay",
        TimeRangeFilter.Last7Days => "7 ngày qua",
        TimeRangeFilter.Last30Days => "30 ngày qua",
        _ => "Toàn thời gian"
    };

    private static string OnOff(bool value) => value ? "Bật" : "Tắt";

    private static string FormatDuration(TimeSpan t) =>
        t.TotalMinutes < 1 ? $"{t.TotalSeconds:0.0} giây"
        : t.TotalHours < 1 ? $"{t.Minutes} phút {t.Seconds} giây"
        : $"{(int)t.TotalHours} giờ {t.Minutes} phút";

    private static string ModeLabel(ScanMode mode) => mode switch
    {
        ScanMode.Quick => "Quét nhanh",
        ScanMode.Full => "Quét toàn bộ",
        ScanMode.Custom => "Tùy chỉnh",
        _ => "Thời gian thực"
    };

    private static string SeverityLabel(ThreatSeverity severity) => severity switch
    {
        ThreatSeverity.Critical => "Nghiêm trọng",
        ThreatSeverity.High => "Cao",
        ThreatSeverity.Medium => "Trung bình",
        _ => "Thấp"
    };

    private static string StatusLabel(string status) => status switch
    {
        "Completed" => "Hoàn tất",
        "Cancelled" or "Canceled" => "Đã hủy",
        _ => status
    };

    private static string ActionLabel(string action) => action switch
    {
        "Detected" => "Chưa xử lý",
        "Quarantined" => "Đã cách ly",
        "Deleted" => "Đã xóa",
        "Alerted" => "Đã cảnh báo",
        _ => action
    };

    private static string EventLabel(ActivityEventType type) => type switch
    {
        ActivityEventType.ScanCompleted => "Quét virus",
        ActivityEventType.MalwareDetected => "Phát hiện mã độc",
        ActivityEventType.FileQuarantined => "Cách ly tệp",
        ActivityEventType.FileRestored => "Khôi phục tệp",
        ActivityEventType.FileDeleted => "Xóa tệp",
        ActivityEventType.DatabaseUpdated => "Cập nhật CSDL",
        ActivityEventType.ProtectionChanged => "Thay đổi bảo vệ",
        _ => "Hệ thống"
    };
}
