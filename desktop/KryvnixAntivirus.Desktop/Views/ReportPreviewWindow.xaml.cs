using System.IO;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Microsoft.Win32;

namespace KryvnixAntivirus.Desktop.Views;

public partial class ReportPreviewWindow : Window
{
    private readonly SecurityReportBuilder _builder;
    private readonly PeAnalysisReport? _peReport;
    private FlowDocument? _currentDoc;
    private string _currentHtml = string.Empty;
    private string _suggestedFileName = "Kryvnix_Report.html";
    private bool _isLoaded;

    public ReportPreviewWindow(
        SecurityReportBuilder builder,
        SecurityReportKind initialKind = SecurityReportKind.ExecutiveSummary,
        PeAnalysisReport? peReport = null)
    {
        InitializeComponent();
        _builder = builder;
        _peReport = peReport;

        // ComboBox items are listed in the same order as SecurityReportKind.
        ReportKindCombo.SelectedIndex = (int)initialKind;

        Loaded += async (_, _) =>
        {
            _isLoaded = true;
            await GenerateCurrentReportAsync();
        };
    }

    private async void Filter_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isLoaded) return;
        await GenerateCurrentReportAsync();
    }

    private async void RefreshButton_Click(object sender, RoutedEventArgs e) => await GenerateCurrentReportAsync();

    private async Task GenerateCurrentReportAsync()
    {
        var kind = (SecurityReportKind)ReportKindCombo.SelectedIndex;
        // These reports describe a current state or a single file, so the time range does not apply.
        RangeCombo.IsEnabled = kind is not (SecurityReportKind.QuarantineAudit or SecurityReportKind.PeStaticAnalysis or SecurityReportKind.ProtectionConfig);
        RangeCombo.Opacity = RangeCombo.IsEnabled ? 1 : 0.45;

        var range = RangeCombo.SelectedIndex switch
        {
            0 => TimeRangeFilter.Today,
            1 => TimeRangeFilter.Last7Days,
            2 => TimeRangeFilter.Last30Days,
            _ => TimeRangeFilter.AllTime
        };

        if (kind == SecurityReportKind.PeStaticAnalysis && _peReport is null)
        {
            StatusText.Text = "Chưa có tệp nào được phân tích ở trang Phân tích PE (7 Bước). Vui lòng phân tích 1 tệp trước.";
            return;
        }

        StatusText.Text = "Đang truy vấn dữ liệu (EF Core) và dựng báo cáo A4...";
        var (doc, html, fileName) = await _builder.BuildReportAsync(kind, range, _peReport);
        _currentDoc = doc;
        _currentHtml = html;
        _suggestedFileName = fileName;
        ReportReader.Document = doc;
        StatusText.Text = $"Đã tạo báo cáo hoàn tất lúc {DateTime.Now:HH:mm:ss} — Sẵn sàng xem trước, xuất HTML hoặc In/Lưu PDF.";
    }

    private void PrintButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentDoc is null) return;
        var dlg = new PrintDialog();
        if (dlg.ShowDialog() == true)
        {
            IDocumentPaginatorSource idpSource = _currentDoc;
            dlg.PrintDocument(idpSource.DocumentPaginator, "Kryvnix Antivirus — Security Report");
            StatusText.Text = "Đã gửi lệnh in báo cáo tới máy in / Microsoft Print to PDF.";
        }
    }

    private async void ExportHtmlButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_currentHtml)) return;
        var dlg = new SaveFileDialog
        {
            Title = "Xuất báo cáo thống kê ra HTML",
            FileName = _suggestedFileName,
            Filter = "HTML Report (*.html)|*.html"
        };
        if (dlg.ShowDialog() != true) return;

        await File.WriteAllTextAsync(dlg.FileName, _currentHtml, Encoding.UTF8);
        StatusText.Text = $"Đã xuất báo cáo HTML thành công tại {dlg.FileName}";
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
