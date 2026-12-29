using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace KryvnixAntivirus.Desktop.Views;

public partial class HelpWindow : Window
{
    private readonly List<(string Title, string Body)> _topics =
    [
        ("1. Tổng quan & Chế độ Demo Sandbox",
            "Kryvnix Antivirus v3.0 là ứng dụng bảo vệ máy trạm & phân tích tĩnh PE 7 bước dành cho Windows (WPF / .NET 10).\n\n" +
            "• Chế độ Demo Sandbox: Mọi thao tác quét, theo dõi thời gian thực và cách ly chỉ tác động an toàn trong thư mục %LOCALAPPDATA%\\KryvnixAntivirus\\DemoSamples. Ứng dụng không ghi Registry và không dừng tiến trình hệ thống.\n" +
            "• Kiến trúc 3 lớp + EF Core: Tách biệt rõ Tầng Giao diện (WPF MVVM), Tầng Nghiệp vụ (Services) và Tầng Dữ liệu (EF Core DbContext + SQLite có khóa ngoại FK)."),

        ("2. Quét virus đa tầng",
            "Trang Quét virus hỗ trợ 3 chế độ: Quét nhanh, Quét toàn bộ và Quét tùy chọn (trong DemoSamples).\n\n" +
            "Quy trình phát hiện 6 lớp:\n" +
            "1) Tra cứu chữ ký SHA-256 trong CSDL SQLite.\n" +
            "2) Quét sâu tệp nén (.zip, .docm, .xlsm, .jar) và chống Zip Bomb.\n" +
            "3) Kiểm tra chữ ký số Windows Authenticode giảm cảnh báo giả.\n" +
            "4) Quét chuỗi EICAR và các luật YARA (kết hợp luật nội bộ + luật đồng bộ từ Backend).\n" +
            "5) Phân tích Heuristic PE & Bộ phân loại AI 8 đặc trưng.\n" +
            "6) Kết nối Native Engine C++20 qua Windows Named Pipe IPC."),

        ("3. Phân tích tĩnh PE 7 Bước & So sánh song song",
            "Phân tích nhị phân tệp thực thi PE32/PE32+ ở chế độ chỉ đọc (không thực thi tệp):\n" +
            "• Bước 1: Định danh SHA-256, phát hiện đuôi giả kép (.jpg.exe, .pdf.exe) & Authenticode.\n" +
            "• Bước 2: Đọc PE Header và phát hiện Polyglot Overlay PE ẩn sau ảnh JPEG hoặc PDF.\n" +
            "• Bước 3: Tính Shannon Entropy (0–8) cho từng Section, cảnh báo Packer UPX & quyền RWX.\n" +
            "• Bước 4: Parse bảng Import/Export API, nhận diện tổ hợp 3 API Process Injection.\n" +
            "• Bước 5: Trích xuất Strings đáng ngờ (PowerShell -enc, Registry Run, URL/IP).\n" +
            "• Bước 6: Soạn và chạy luật YARA trực tiếp.\n" +
            "• Bước 7: Tổng hợp bằng chứng 3 mức (Mạnh / Trung bình / Yếu), xuất Markdown/JSON hoặc mở xem trước & in A4.\n\n" +
            "Mẹo: Dùng nút 'Mở cửa sổ đối chiếu' để mở song song 2 cửa sổ phân tích PE (ví dụ đối chiếu ảnh gốc và ảnh Polyglot)."),

        ("4. Khu cách ly AES-256-GCM & Sắp xếp đa tiêu chí",
            "• Tệp nguy hiểm được mã hóa bằng thuật toán AES-256-GCM (.kqv), khóa bảo vệ bằng Windows DPAPI.\n" +
            "• Hỗ trợ lọc theo danh mục mã độc và sắp xếp đa tiêu chí bằng IComparer (Mới nhất, Mức độ nguy hiểm, Kích thước lớn nhất, Tên tệp A–Z).\n" +
            "• Nhấp chuột phải lên từng mục để mở ContextMenu thao tác nhanh: Khôi phục, Sao chép SHA-256 hoặc Xóa vĩnh viễn."),

        ("5. Lịch sử, Báo cáo Thống kê & In ấn",
            "• Trang Lịch sử hỗ trợ lọc khoảng ngày tùy chọn bằng DatePicker (truy vấn EF Core LINQ to Entities), chuyển đổi giữa Timeline và Bảng lưới DataGrid có sắp xếp cột.\n" +
            "• Nhấn Ctrl+P hoặc nút 'Báo cáo & In' trên thanh tiêu đề để mở ReportPreviewWindow (FlowDocument): hỗ trợ xem trước trang A4, xuất HTML và in trực tiếp qua PrintDialog / Microsoft Print to PDF.\n" +
            "• Có 7 mẫu báo cáo: Tổng hợp An ninh, Kiểm toán Khu Cách ly, Phân tích PE, Lịch sử Quét, Thống kê Mối đe dọa, Nhật ký Hoạt động, Cấu hình Bảo vệ & Cập nhật."),

        ("6. Cập nhật chữ ký Ed25519 & Cấu hình XML",
            "• Trang Cập nhật tải gói chữ ký SHA-256 và luật YARA từ Backend API, xác thực chữ ký số Ed25519 (ghim khóa TOFU) và lưu trong giao dịch SQLite.\n" +
            "• Trang Cài đặt kiểm tra lỗi nhập liệu trực tiếp (ObservableValidator / ErrorTemplate) và hỗ trợ Xuất / Nhập cấu hình + danh sách loại trừ dưới dạng tệp XML."),

        ("7. Bảng Phím tắt (Keyboard Shortcuts)",
            "• Ctrl + 1 → Tổng quan (Dashboard)\n" +
            "• Ctrl + 2 → Quét virus\n" +
            "• Ctrl + 3 → Phân tích PE (7 Bước)\n" +
            "• Ctrl + 4 → Bảo vệ thời gian thực\n" +
            "• Ctrl + 5 → Khu cách ly\n" +
            "• Ctrl + 6 → Lịch sử hoạt động\n" +
            "• Ctrl + 7 → Cập nhật chữ ký\n" +
            "• Ctrl + 8 → Cài đặt\n" +
            "• Ctrl + Q → Quét nhanh ngay\n" +
            "• Ctrl + P → Xem trước & In Báo cáo thống kê\n" +
            "• F5 → Làm mới dữ liệu toàn hệ thống\n" +
            "• F1 → Mở cửa sổ Hướng dẫn sử dụng (Help)\n" +
            "• Esc → Đóng hộp thoại đăng nhập / modal")
    ];

    public HelpWindow()
    {
        InitializeComponent();
        foreach (var t in _topics)
        {
            TopicListBox.Items.Add(t.Title);
        }
        TopicListBox.SelectedIndex = 0;
    }

    private void TopicListBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (TopicListBox.SelectedIndex < 0 || TopicListBox.SelectedIndex >= _topics.Count) return;
        var (title, body) = _topics[TopicListBox.SelectedIndex];
        TopicHeading.Text = title;
        TopicBody.Text = body;
    }

    private void OpenHtmlHelp_Click(object sender, RoutedEventArgs e)
    {
        var helpPath = ResolveHelpHtmlPath();
        if (helpPath is null)
        {
            MessageBox.Show("Không tìm thấy tệp help/KryvnixHelp.html trong thư mục cài đặt.", "Thông báo", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(helpPath) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show($"Không thể mở tài liệu HTML: {ex.Message}", "Lỗi", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private static string? ResolveHelpHtmlPath()
    {
        var candidates = new List<string>
        {
            Path.Combine(AppContext.BaseDirectory, "help", "KryvnixHelp.html"),
            Path.Combine(AppContext.BaseDirectory, "KryvnixHelp.html")
        };

        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 6 && cur is not null; i++, cur = cur.Parent)
        {
            candidates.Add(Path.Combine(cur.FullName, "help", "KryvnixHelp.html"));
        }

        return candidates.FirstOrDefault(File.Exists);
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
