using System.IO;
using System.Net;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Xunit;

namespace KryvnixAntivirus.Tests;

public sealed class BasicReportTests : IDisposable
{
    private readonly string _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixReports_" + Guid.NewGuid().ToString("N"));
    private readonly LocalDatabaseService _db;

    public BasicReportTests()
    {
        Directory.CreateDirectory(_tempRoot);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "test.db"));
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempRoot, recursive: true); }
        catch { /* locked temp cleanup */ }
    }

    [Theory]
    [InlineData(SecurityReportKind.ScanHistory, "Báo cáo Lịch sử Quét", "Kryvnix_ScanHistory_")]
    [InlineData(SecurityReportKind.ThreatStatistics, "Báo cáo Thống kê Mối đe dọa", "Kryvnix_ThreatStatistics_")]
    [InlineData(SecurityReportKind.ActivityLog, "Báo cáo Nhật ký Hoạt động", "Kryvnix_ActivityLog_")]
    [InlineData(SecurityReportKind.ProtectionConfig, "Báo cáo Cấu hình Bảo vệ", "Kryvnix_ProtectionConfig_")]
    public async Task EachKind_BuildsItsOwnReport(SecurityReportKind kind, string title, string filePrefix)
    {
        var (html, file) = await BuildAsync(kind, TimeRangeFilter.AllTime);

        Assert.Contains($"<h1>{title}", html);
        Assert.StartsWith(filePrefix, file);
    }

    [Fact]
    public async Task ScanHistory_OnlyCountsSessionsInsideRange()
    {
        await AddScanAsync(@"C:\InRange", DateTime.Now);
        await AddScanAsync(@"C:\TooOld", DateTime.Now.AddDays(-20));

        var week = (await BuildAsync(SecurityReportKind.ScanHistory, TimeRangeFilter.Last7Days)).Html;
        Assert.Contains(@"C:\InRange", week);
        Assert.DoesNotContain(@"C:\TooOld", week);

        var all = (await BuildAsync(SecurityReportKind.ScanHistory, TimeRangeFilter.AllTime)).Html;
        Assert.Contains(@"C:\TooOld", all);
    }

    [Fact]
    public async Task ThreatStatistics_GroupsAndFiltersDetections()
    {
        await AddDetectionAsync("Unit.Repeated", DateTime.Now);
        await AddDetectionAsync("Unit.Repeated", DateTime.Now);
        await AddDetectionAsync("Unit.TooOld", DateTime.Now.AddDays(-20));

        var html = (await BuildAsync(SecurityReportKind.ThreatStatistics, TimeRangeFilter.Last7Days)).Html;

        // Table 3 lists every detection method, so seeded sample data cannot push this row out.
        Assert.Contains("<td>Unit.Repeated method</td><td>2</td>", html);
        Assert.DoesNotContain("Unit.TooOld", html);
    }

    [Fact]
    public async Task ProtectionConfig_ShowsPausedSensorsAndNeverLeaksApiKey()
    {
        await _db.InitializeAsync();
        await _db.SaveRealtimeStateAsync(new RealtimeProtectionState { IsMasterEnabled = false });
        var settings = await _db.LoadSettingsAsync();
        settings.VirusTotalApiKey = "unit-test-api-key";
        await _db.SaveSettingsAsync(settings);

        var html = (await BuildAsync(SecurityReportKind.ProtectionConfig, TimeRangeFilter.AllTime)).Html;

        Assert.Contains("Tạm dừng", html);
        Assert.DoesNotContain("unit-test-api-key", html);
    }

    [Fact]
    public async Task QuarantineAudit_FormatsFileSizesCorrectly()
    {
        await _db.InitializeAsync();
        await _db.AddQuarantineItemAsync(new QuarantineItem
        {
            OriginalName = "size.bin", OriginalPath = @"C:\size.bin", VaultFilePath = @"C:\size.kqv",
            Sha256 = new string('c', 64), ThreatName = "Unit.Size", FileSize = 1587 // 1.55 KB -> 1.5 or 1.6, never 2.1
        });

        var html = (await BuildAsync(SecurityReportKind.QuarantineAudit, TimeRangeFilter.AllTime)).Html;
        var row = html.Split('\n').Single(l => l.Contains("Unit.Size"));

        Assert.Contains($"{1587 / 1024.0:0.0} KB", row);
    }

    private async Task AddScanAsync(string target, DateTime startedAt)
    {
        await _db.InitializeAsync();
        await _db.RecordScanSessionAsync(new ScanSummary
        {
            TargetPath = target, FilesScanned = 10, Duration = TimeSpan.FromSeconds(2), StartedAt = startedAt, CompletedAt = startedAt
        });
    }

    private async Task AddDetectionAsync(string threat, DateTime at)
    {
        await _db.InitializeAsync();
        await _db.RecordDetectionAsync(new DetectionItem
        {
            FileName = "x.exe", FilePath = @"C:\x.exe", Sha256 = new string('d', 64), ThreatName = threat, DetectionMethod = threat + " method",
            Category = ThreatCategory.Worm, Severity = ThreatSeverity.Critical, DetectedAt = at
        });
    }

    private async Task<(string Html, string File)> BuildAsync(SecurityReportKind kind, TimeRangeFilter range)
    {
        var (_, html, file) = await new SecurityReportBuilder(_db).BuildReportAsync(kind, range);
        return (WebUtility.HtmlDecode(html), file); // the export encodes accented characters
    }
}
