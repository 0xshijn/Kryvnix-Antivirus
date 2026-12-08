using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using LiveChartsCore;
using LiveChartsCore.SkiaSharpView;
using LiveChartsCore.SkiaSharpView.Painting;
using Microsoft.Win32;
using SkiaSharp;

namespace KryvnixAntivirus.Desktop.ViewModels;

public partial class PeAnalyzerViewModel : ObservableObject
{
    private readonly IStaticPeInspectorService _inspector;
    private readonly IThreatIntelligenceService _threatIntel;
    private readonly IQuarantineService _quarantine;
    private readonly IAppStateService _appState;

    [ObservableProperty] private bool _isAnalyzing;
    [ObservableProperty] private bool _hasReport;
    [ObservableProperty] private PeAnalysisReport? _report;
    [ObservableProperty] private string _selectedFilePath = string.Empty;
    [ObservableProperty] private string _statusBanner = "Chọn hoặc kéo thả bất kỳ tệp .exe / .dll nào để chạy phân tích tĩnh 7 bước (không thực thi tệp).";

    [ObservableProperty] private ISeries[] _entropyChartSeries = [];
    [ObservableProperty] private Axis[] _entropyXAxes = [];
    [ObservableProperty] private Axis[] _entropyYAxes =
    [
        new Axis
        {
            MinLimit = 0,
            MaxLimit = 8.2,
            LabelsPaint = new SolidColorPaint(SKColor.Parse("#94A3B8")),
            SeparatorsPaint = new SolidColorPaint(SKColor.Parse("#1F2D3E")) { StrokeThickness = 1 }
        }
    ];

    [ObservableProperty] private string _customYaraRuleText = """
        rule Custom_Check_Rule {
            strings:
                $s1 = "DEMO_MALWARE_SIGNATURE" nocase
            condition:
                uint16(0) == 0x5A4D and any of them
        }
        """;

    public ObservableCollection<YaraRuleDefinition> YaraRules { get; } = [];
    public ObservableCollection<PeSectionInfo> Sections { get; } = [];
    public ObservableCollection<ImportApiGroup> SensitiveApiGroups { get; } = [];
    public ObservableCollection<string> ImportedDlls { get; } = [];
    public ObservableCollection<string> ExportedFunctions { get; } = [];
    public ObservableCollection<ExtractedStringItem> SuspiciousStrings { get; } = [];
    public ObservableCollection<YaraMatchResult> YaraMatches { get; } = [];
    public ObservableCollection<RiskIndicator> RiskIndicators { get; } = [];

    public string ImportedDllsSummary => ImportedDlls.Count == 0
        ? "Không đọc được DLL nào trong bảng Import"
        : string.Join(", ", ImportedDlls.Take(16)) + (ImportedDlls.Count > 16 ? $" (+{ImportedDlls.Count - 16} DLL)" : string.Empty);

    public string ExportedFunctionsSummary => ExportedFunctions.Count == 0
        ? "Không có Export Table (tệp EXE hoặc không xuất hàm)"
        : string.Join(", ", ExportedFunctions.Take(18)) + (ExportedFunctions.Count > 18 ? $" (+{ExportedFunctions.Count - 18} hàm)" : string.Empty);

    public PeAnalyzerViewModel(
        IStaticPeInspectorService inspector,
        IThreatIntelligenceService threatIntel,
        IQuarantineService quarantine,
        IAppStateService appState)
    {
        _inspector = inspector;
        _threatIntel = threatIntel;
        _quarantine = quarantine;
        _appState = appState;

        foreach (var rule in _inspector.GetDefaultYaraRules())
        {
            YaraRules.Add(rule);
        }
    }

    [RelayCommand]
    private async Task BrowseAndAnalyzeAsync()
    {
        var dlg = new OpenFileDialog
        {
            Title = "Chọn tệp thực thi PE (.exe, .dll) hoặc tệp nghi ngờ để phân tích tĩnh 7 bước",
            Filter = "Tệp thực thi & Thư viện (*.exe;*.dll;*.scr;*.sys)|*.exe;*.dll;*.scr;*.sys|Tất cả tệp (*.*)|*.*"
        };

        if (dlg.ShowDialog() == true)
        {
            await AnalyzeFilePathAsync(dlg.FileName);
        }
    }

    [RelayCommand]
    private async Task AnalyzeNotepadBaselineAsync()
    {
        var notepad = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");
        if (File.Exists(notepad))
        {
            await AnalyzeFilePathAsync(notepad);
        }
        else
        {
            StatusBanner = "Không tìm thấy C:\\Windows\\System32\\notepad.exe trên hệ thống.";
        }
    }

    [RelayCommand]
    private async Task AnalyzeDemoSampleAsync(string? sampleFileName)
    {
        if (string.IsNullOrWhiteSpace(sampleFileName)) return;
        var dir = ResolveDemoSamplesDirectory();
        if (dir is null)
        {
            StatusBanner = "Không tìm thấy thư mục DemoSamples (LT-Win\\Demo\\DemoSamples).";
            return;
        }

        var path = Path.Combine(dir, sampleFileName);
        if (!File.Exists(path))
        {
            StatusBanner = $"Không tìm thấy mẫu thử '{sampleFileName}' trong {dir}.";
            return;
        }

        await AnalyzeFilePathAsync(path);
    }

    [RelayCommand]
    private void OpenDemoSamplesFolder()
    {
        var dir = ResolveDemoSamplesDirectory();
        if (dir is null)
        {
            StatusBanner = "Chưa tìm thấy thư mục DemoSamples trên máy.";
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"\"{dir}\"") { UseShellExecute = true });
            StatusBanner = $"Đã mở thư mục mẫu Demo: {dir}";
        }
        catch (Exception ex)
        {
            StatusBanner = $"Không thể mở Windows Explorer: {ex.Message}";
        }
    }

    private static string? ResolveDemoSamplesDirectory()
    {
        var candidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "demo"),
            Path.Combine(AppContext.BaseDirectory, "DemoSamples")
        };

        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && cur is not null; i++, cur = cur.Parent)
        {
            candidates.Add(Path.Combine(cur.FullName, "demo"));
            candidates.Add(Path.Combine(cur.FullName, "Demo", "DemoSamples"));
            candidates.Add(Path.Combine(cur.FullName, "DemoSamples"));
        }

        candidates.Add(@"C:\Users\Shiin\Downloads\LT-Win\Demo\DemoSamples");
        return candidates.FirstOrDefault(d => Directory.Exists(d) && File.Exists(Path.Combine(d, "Demo_Injection_YARA.exe")));
    }

    public async Task AnalyzeFilePathAsync(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            StatusBanner = $"Không tìm thấy tệp: {filePath}";
            return;
        }

        IsAnalyzing = true;
        SelectedFilePath = filePath;
        StatusBanner = $"Đang chạy quy trình phân tích tĩnh 7 bước cho {Path.GetFileName(filePath)}...";

        try
        {
            var result = await _inspector.InspectFileAsync(filePath, YaraRules.ToList(), queryOnlineIntel: false);
            ApplyReport(result);
            StatusBanner = $"Hoàn tất 7 bước phân tích cho {result.General.FileName} — Kết luận: {result.VerdictLabel} ({result.StrongCount} Mạnh · {result.MediumCount} Trung bình · {result.WeakCount} Yếu).";
        }
        catch (Exception ex)
        {
            StatusBanner = $"Lỗi khi phân tích tệp: {ex.Message}";
        }
        finally
        {
            IsAnalyzing = false;
        }
    }

    [RelayCommand]
    private async Task LookupThreatIntelAsync()
    {
        if (Report is null) return;
        StatusBanner = "Đang tra cứu SHA-256 trực tuyến qua CIRCL NSRL / VirusTotal API (không tải tệp lên)...";
        var res = await _threatIntel.LookupSha256Async(Report.General.Sha256);
        Report.General.ThreatIntelSource = res.Source;
        Report.General.ThreatIntelSummary = (!res.Found && Report.General.IsSigned && res.Summary.Contains("không nằm trong danh sách", StringComparison.OrdinalIgnoreCase))
            ? $"Chưa có bản ghi trên CIRCL NSRL (bản cập nhật Windows/phần mềm mới), nhưng chữ ký số Authenticode hợp lệ từ {Report.General.SignerName}."
            : res.Summary;
        Report.General.IsKnownMaliciousHash = res.Found;
        _inspector.RecomputeRiskVerdict(Report);
        ApplyReport(Report);
        StatusBanner = $"[{res.Source}] {res.Summary}";
    }

    [RelayCommand]
    private void CopySha256()
    {
        if (Report is null || string.IsNullOrWhiteSpace(Report.General.Sha256)) return;
        try
        {
            Clipboard.SetText(Report.General.Sha256);
            StatusBanner = "Đã sao chép mã SHA-256 vào Clipboard.";
        }
        catch
        {
            // Ignore clipboard contention
        }
    }

    [RelayCommand]
    private void OpenVirusTotalWeb()
    {
        if (Report is null || string.IsNullOrWhiteSpace(Report.General.Sha256)) return;
        try
        {
            var url = $"https://www.virustotal.com/gui/file/{Report.General.Sha256}";
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
            StatusBanner = $"Đã mở báo cáo VirusTotal cho SHA-256 của {Report.General.FileName}.";
        }
        catch (Exception ex)
        {
            StatusBanner = $"Không thể mở trình duyệt: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task AddAndRunCustomYaraAsync()
    {
        if (string.IsNullOrWhiteSpace(CustomYaraRuleText)) return;

        var trimmed = CustomYaraRuleText.Trim();
        string ruleName = "Custom_Rule";
        var firstLine = trimmed.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault()?.Trim() ?? string.Empty;
        if (firstLine.StartsWith("rule ", StringComparison.OrdinalIgnoreCase))
        {
            var tokens = firstLine.Split([' ', '{', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length >= 2) ruleName = tokens[1];
        }

        var existing = YaraRules.FirstOrDefault(r => r.Name.Equals(ruleName, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            existing.RuleSource = trimmed;
            existing.IsEnabled = true;
        }
        else
        {
            YaraRules.Insert(0, new YaraRuleDefinition
            {
                Name = ruleName,
                Category = "Custom Runtime",
                Description = "Luật YARA thêm trực tiếp trên giao diện (không cần sửa mã nguồn).",
                RuleSource = trimmed,
                IsEnabled = true
            });
        }

        if (!string.IsNullOrWhiteSpace(SelectedFilePath) && File.Exists(SelectedFilePath))
        {
            await AnalyzeFilePathAsync(SelectedFilePath);
            StatusBanner = $"Đã nạp luật '{ruleName}' và chạy lại Bước 6–7 ({YaraMatches.Count} luật khớp).";
        }
        else
        {
            StatusBanner = $"Đã thêm luật YARA '{ruleName}'. Chọn tệp để kiểm tra ngay.";
        }
    }

    [RelayCommand]
    private async Task QuarantineAnalyzedFileAsync()
    {
        if (Report is null || !File.Exists(Report.General.FilePath)) return;

        var confirm = MessageBox.Show(
            $"Mã hóa AES-256-GCM và chuyển '{Report.General.FileName}' vào Khu cách ly?",
            "Xác nhận cách ly tệp",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes) return;

        var det = new DetectionItem
        {
            FileName = Report.General.FileName,
            FilePath = Report.General.FilePath,
            Sha256 = Report.General.Sha256,
            ThreatName = Report.YaraMatches.FirstOrDefault()?.RuleName ?? $"PE.Analysis.{Report.VerdictLabel}",
            Category = ThreatCategory.Trojan,
            Severity = Report.FinalVerdict == RiskVerdict.Dangerous ? ThreatSeverity.Critical : ThreatSeverity.High,
            DetectionMethod = "7-Step PE Inspector",
            HeuristicScore = Report.RiskScore,
            AiConfidence = Report.AiMalwareProbabilityPercent,
            Entropy = Report.MaxSectionEntropy,
            FileSize = Report.General.FileSizeBytes
        };

        try
        {
            await _quarantine.QuarantineFileAsync(det);
            await _appState.RefreshGlobalStateAsync();
            StatusBanner = $"Đã cách ly an toàn {Report.General.FileName} bằng AES-256-GCM (DPAPI).";
        }
        catch (Exception ex)
        {
            StatusBanner = $"Không thể cách ly: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ExportMarkdownReportAsync()
    {
        if (Report is null) return;
        var dlg = new SaveFileDialog
        {
            Title = "Xuất báo cáo bằng chứng phân tích 7 bước (Markdown)",
            FileName = $"PE_Report_{Path.GetFileNameWithoutExtension(Report.General.FileName)}.md",
            Filter = "Markdown Report (*.md)|*.md"
        };
        if (dlg.ShowDialog() != true) return;

        await File.WriteAllTextAsync(dlg.FileName, Report.ToMarkdownReport(), Encoding.UTF8);
        StatusBanner = $"Đã xuất báo cáo bằng chứng Markdown tại {dlg.FileName}";
    }

    [RelayCommand]
    private async Task ExportJsonReportAsync()
    {
        if (Report is null) return;
        var dlg = new SaveFileDialog
        {
            Title = "Xuất báo cáo phân tích 7 bước (JSON)",
            FileName = $"PE_Report_{Path.GetFileNameWithoutExtension(Report.General.FileName)}.json",
            Filter = "JSON File (*.json)|*.json"
        };
        if (dlg.ShowDialog() != true) return;

        await File.WriteAllTextAsync(dlg.FileName, Report.ToJsonReport(), Encoding.UTF8);
        StatusBanner = $"Đã xuất báo cáo JSON tại {dlg.FileName}";
    }

    private void ApplyReport(PeAnalysisReport result)
    {
        Report = null;
        Report = result;
        HasReport = true;

        Sections.Clear();
        foreach (var s in result.Sections) Sections.Add(s);

        SensitiveApiGroups.Clear();
        foreach (var g in result.SensitiveApiGroups) SensitiveApiGroups.Add(g);

        ImportedDlls.Clear();
        foreach (var d in result.ImportedDlls) ImportedDlls.Add(d);

        ExportedFunctions.Clear();
        foreach (var e in result.ExportedFunctions) ExportedFunctions.Add(e);

        SuspiciousStrings.Clear();
        foreach (var st in result.SuspiciousStrings) SuspiciousStrings.Add(st);

        YaraMatches.Clear();
        foreach (var ym in result.YaraMatches) YaraMatches.Add(ym);

        RiskIndicators.Clear();
        foreach (var ri in result.RiskIndicators) RiskIndicators.Add(ri);

        OnPropertyChanged(nameof(ImportedDllsSummary));
        OnPropertyChanged(nameof(ExportedFunctionsSummary));

        // Vẽ biểu đồ cột Shannon Entropy (thang 0–8) bằng LiveCharts2, tô màu riêng từng cột: Xanh (<6.5), Vàng (6.5–7.2), Đỏ (>=7.2)
        if (result.Sections.Count > 0)
        {
            var labels = result.Sections.Select(s => s.Name).ToArray();
            var safeValues = result.Sections.Select(s => s.Entropy < 6.5 ? (double?)s.Entropy : null).ToArray();
            var warnValues = result.Sections.Select(s => s.Entropy >= 6.5 && s.Entropy < 7.2 ? (double?)s.Entropy : null).ToArray();
            var highValues = result.Sections.Select(s => s.Entropy >= 7.2 ? (double?)s.Entropy : null).ToArray();

            EntropyChartSeries =
            [
                new StackedColumnSeries<double?>
                {
                    Name = "An toàn (< 6.5)",
                    Values = safeValues,
                    Fill = new SolidColorPaint(SKColor.Parse("#22C55E")),
                    Rx = 5,
                    Ry = 5,
                    MaxBarWidth = 34
                },
                new StackedColumnSeries<double?>
                {
                    Name = "Cao (6.5 – 7.2)",
                    Values = warnValues,
                    Fill = new SolidColorPaint(SKColor.Parse("#F59E0B")),
                    Rx = 5,
                    Ry = 5,
                    MaxBarWidth = 34
                },
                new StackedColumnSeries<double?>
                {
                    Name = "Nén / Mã hóa (≥ 7.2)",
                    Values = highValues,
                    Fill = new SolidColorPaint(SKColor.Parse("#EF4444")),
                    Rx = 5,
                    Ry = 5,
                    MaxBarWidth = 34
                }
            ];
            EntropyXAxes =
            [
                new Axis
                {
                    Labels = labels,
                    MinStep = 1,
                    ForceStepToMin = true,
                    TextSize = 11,
                    LabelsRotation = labels.Length > 6 ? -26 : 0,
                    LabelsPaint = new SolidColorPaint(SKColor.Parse("#CBD5E1")),
                    SeparatorsPaint = null
                }
            ];
        }
        else
        {
            var singleColor = result.OverallEntropy >= 7.2 ? "#EF4444" : (result.OverallEntropy >= 6.5 ? "#F59E0B" : "#38BDF8");
            EntropyChartSeries =
            [
                new ColumnSeries<double>
                {
                    Name = "Entropy toàn tệp",
                    Values = [result.OverallEntropy],
                    Fill = new SolidColorPaint(SKColor.Parse(singleColor)),
                    Rx = 6,
                    Ry = 6,
                    MaxBarWidth = 48
                }
            ];
            EntropyXAxes =
            [
                new Axis
                {
                    Labels = ["Toàn tệp"],
                    MinStep = 1,
                    ForceStepToMin = true,
                    TextSize = 11,
                    LabelsPaint = new SolidColorPaint(SKColor.Parse("#CBD5E1")),
                    SeparatorsPaint = null
                }
            ];
        }
    }
}
