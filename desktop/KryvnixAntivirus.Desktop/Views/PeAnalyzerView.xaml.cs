using System.Windows;
using System.Windows.Controls;
using KryvnixAntivirus.Desktop.ViewModels;

namespace KryvnixAntivirus.Desktop.Views;

public partial class PeAnalyzerView : UserControl
{
    public PeAnalyzerView()
    {
        InitializeComponent();
    }

    private void DropZone_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private async void DropZone_Drop(object sender, DragEventArgs e)
    {
        if (DataContext is PeAnalyzerViewModel vm && e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
            {
                await vm.AnalyzeFilePathAsync(paths[0]);
            }
        }
    }

    private void PopOutCompare_Click(object sender, RoutedEventArgs e)
    {
        if (Application.Current is App app)
        {
            app.OpenPeComparisonWindow();
        }
    }

    private void PrintPeReport_Click(object sender, RoutedEventArgs e)
    {
        if (Application.Current is App app && DataContext is PeAnalyzerViewModel vm)
        {
            app.OpenPeReportPreview(vm.Report);
        }
    }
}
