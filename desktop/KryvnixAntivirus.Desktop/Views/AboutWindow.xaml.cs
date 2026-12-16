using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows;

namespace KryvnixAntivirus.Desktop.Views;

public partial class AboutWindow : Window
{
    public AboutWindow(string databasePath)
    {
        InitializeComponent();

        var asm = Assembly.GetExecutingAssembly();
        var product = asm.GetCustomAttribute<AssemblyProductAttribute>()?.Product ?? "Kryvnix Antivirus";
        var version = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                      ?? asm.GetName().Version?.ToString(3) ?? "3.0.0";
        var plusIdx = version.IndexOf('+');
        if (plusIdx > 0) version = version[..plusIdx];

        var desc = asm.GetCustomAttribute<AssemblyDescriptionAttribute>()?.Description
                   ?? "Ứng dụng bảo vệ máy trạm và phân tích tĩnh PE 7 bước cho Windows.";
        var copyright = asm.GetCustomAttribute<AssemblyCopyrightAttribute>()?.Copyright
                        ?? "Copyright © 2026 Kryvnix Security";

        ProductTitleText.Text = product;
        VersionText.Text = $"Phiên bản {version} (Build .NET 10 Windows x64)";
        DescriptionText.Text = desc;
        RuntimeText.Text = $"• Nền tảng thực thi: {RuntimeInformation.FrameworkDescription} ({RuntimeInformation.OSDescription})";
        DbPathText.Text = $"CSDL cục bộ: {databasePath}";
        CopyrightText.Text = copyright;
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();
}
