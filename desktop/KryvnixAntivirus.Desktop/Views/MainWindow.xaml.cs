using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Threading;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Services;
using KryvnixAntivirus.Desktop.ViewModels;

namespace KryvnixAntivirus.Desktop.Views;

public partial class MainWindow : Window
{
    private readonly IAppStateService _appState;
    private readonly ISystemTrayService _tray;
    private readonly ILocalDatabaseService _db;
    private readonly SecurityReportBuilder _reportBuilder;
    private readonly DispatcherTimer _clockTimer;
    private bool _notifiedTrayHint;
    private bool _allowExitWithoutPrompt;

    private const int WmGetMinMaxInfo = 0x0024;
    private const uint MonitorDefaultToNearest = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT { public int X; public int Y; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MINMAXINFO
    {
        public POINT ptReserved;
        public POINT ptMaxSize;
        public POINT ptMaxPosition;
        public POINT ptMinTrackSize;
        public POINT ptMaxTrackSize;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left; public int Top; public int Right; public int Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr hwnd, uint dwFlags);

    [DllImport("user32.dll")]
    private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO lpmi);

    public MainWindow(
        IAppStateService appState,
        ISystemTrayService tray,
        ILocalDatabaseService db,
        SecurityReportBuilder reportBuilder)
    {
        InitializeComponent();
        _appState = appState;
        _tray = tray;
        _db = db;
        _reportBuilder = reportBuilder;

        StateChanged += OnWindowStateChanged;
        DataContextChanged += OnDataContextChanged;
        Loaded += OnWindowLoaded;
        Closing += OnWindowClosing;
        SourceInitialized += OnSourceInitialized;

        // Live system clock in StatusBar via DispatcherTimer (Chương 3.21 / Lab 06)
        _clockTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _clockTimer.Tick += (_, _) => UpdateStatusClock();
        _clockTimer.Start();
        UpdateStatusClock();
    }

    private void UpdateStatusClock()
    {
        StatusClockText.Text = DateTime.Now.ToString("dd/MM/yyyy  •  HH:mm:ss");
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_allowExitWithoutPrompt) return;

        if (DataContext is MainViewModel vm && vm.ScanVm.IsScanning)
        {
            var confirm = MessageBox.Show(
                "Quá trình quét virus đang chạy. Bạn có chắc muốn dừng và đóng Kryvnix Antivirus không?",
                "Xác nhận thoát ứng dụng",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes)
            {
                e.Cancel = true;
                return;
            }
        }
        else if (!_appState.CurrentSettings.MinimizeToTrayOnClose)
        {
            var confirm = MessageBox.Show(
                "Bạn có chắc muốn thoát hoàn toàn Kryvnix Antivirus không?",
                "Xác nhận thoát",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes)
            {
                e.Cancel = true;
                return;
            }
        }
    }

    private void OnSourceInitialized(object? sender, EventArgs e)
    {
        var handle = new WindowInteropHelper(this).Handle;
        HwndSource.FromHwnd(handle)?.AddHook(WindowProc);
    }

    private IntPtr WindowProc(IntPtr hwnd, int msg, IntPtr wParam, IntPtr lParam, ref bool handled)
    {
        if (msg == WmGetMinMaxInfo)
        {
            WmGetMinMaxInfoHandler(hwnd, lParam);
            handled = true;
        }
        return IntPtr.Zero;
    }

    private static void WmGetMinMaxInfoHandler(IntPtr hwnd, IntPtr lParam)
    {
        var mmi = Marshal.PtrToStructure<MINMAXINFO>(lParam);
        var monitor = MonitorFromWindow(hwnd, MonitorDefaultToNearest);
        if (monitor != IntPtr.Zero)
        {
            var monitorInfo = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
            if (GetMonitorInfo(monitor, ref monitorInfo))
            {
                var rcWork = monitorInfo.rcWork;
                var rcMonitor = monitorInfo.rcMonitor;
                mmi.ptMaxPosition.X = Math.Abs(rcWork.Left - rcMonitor.Left);
                mmi.ptMaxPosition.Y = Math.Abs(rcWork.Top - rcMonitor.Top);
                mmi.ptMaxSize.X = Math.Abs(rcWork.Right - rcWork.Left);
                mmi.ptMaxSize.Y = Math.Abs(rcWork.Bottom - rcWork.Top);
            }
        }
        Marshal.StructureToPtr(mmi, lParam, true);
    }

    private void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        var workArea = SystemParameters.WorkArea;
        if (Width > workArea.Width - 24)
        {
            Width = Math.Max(MinWidth, workArea.Width - 24);
        }
        if (Height > workArea.Height - 24)
        {
            Height = Math.Max(MinHeight, workArea.Height - 24);
        }

        Left = workArea.Left + (workArea.Width - Width) / 2;
        Top = workArea.Top + (workArea.Height - Height) / 2;
    }

    private void OnDataContextChanged(object sender, DependencyPropertyChangedEventArgs e)
    {
        if (e.OldValue is MainViewModel oldVm)
        {
            oldVm.PropertyChanged -= OnViewModelPropertyChanged;
            oldVm.OpenReportPreviewRequested -= OnOpenReportPreviewRequested;
            oldVm.OpenHelpRequested -= OnOpenHelpRequested;
            oldVm.OpenAboutRequested -= OnOpenAboutRequested;
        }
        if (e.NewValue is MainViewModel newVm)
        {
            newVm.PropertyChanged += OnViewModelPropertyChanged;
            newVm.OpenReportPreviewRequested += OnOpenReportPreviewRequested;
            newVm.OpenHelpRequested += OnOpenHelpRequested;
            newVm.OpenAboutRequested += OnOpenAboutRequested;
            UpdateHeaderIcon();
        }
    }

    private void OnOpenReportPreviewRequested(object? sender, EventArgs e)
    {
        var peReport = (DataContext as MainViewModel)?.PeAnalyzerVm.Report;
        var win = new ReportPreviewWindow(_reportBuilder, SecurityReportKind.ExecutiveSummary, peReport)
        {
            Owner = this
        };
        win.ShowDialog();
    }

    private void OnOpenHelpRequested(object? sender, EventArgs e)
    {
        var win = new HelpWindow { Owner = this };
        win.ShowDialog();
    }

    private void OnOpenAboutRequested(object? sender, EventArgs e)
    {
        var win = new AboutWindow(_db.DatabasePath) { Owner = this };
        win.ShowDialog();
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.PageIconKey))
        {
            UpdateHeaderIcon();
        }
    }

    private void UpdateHeaderIcon()
    {
        if (DataContext is MainViewModel vm && TryFindResource(vm.PageIconKey) is Geometry geo)
        {
            HeaderPageIcon.Data = geo;
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Maximized)
        {
            WindowOuterBorder.Margin = new Thickness(0);
            WindowOuterBorder.BorderThickness = new Thickness(0);
            if (TryFindResource("IconWinRestore") is Geometry g) MaxRestoreIcon.Data = g;
        }
        else
        {
            WindowOuterBorder.Margin = new Thickness(0);
            WindowOuterBorder.BorderThickness = new Thickness(1);
            if (TryFindResource("IconWinMaximize") is Geometry g) MaxRestoreIcon.Data = g;
        }
    }

    private void MinimizeButton_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void MaxRestoreButton_Click(object sender, RoutedEventArgs e)
    {
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }

    private void CloseButton_Click(object sender, RoutedEventArgs e)
    {
        if (_appState.CurrentSettings.MinimizeToTrayOnClose)
        {
            HideToTray();
        }
        else
        {
            var confirm = MessageBox.Show(
                "Bạn có chắc muốn thoát hoàn toàn Kryvnix Antivirus không?",
                "Xác nhận thoát",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirm != MessageBoxResult.Yes) return;
            _allowExitWithoutPrompt = true;
            _clockTimer.Stop();
            ((App)Application.Current).ExitApplication();
        }
    }

    private void HideToTrayMenu_Click(object sender, RoutedEventArgs e)
    {
        if (DataContext is MainViewModel vm) vm.IsAccountMenuOpen = false;
        HideToTray();
    }

    private void ExitAppMenu_Click(object sender, RoutedEventArgs e)
    {
        var confirm = MessageBox.Show(
            "Bạn có chắc muốn thoát hoàn toàn Kryvnix Antivirus không?",
            "Xác nhận thoát",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;
        _allowExitWithoutPrompt = true;
        _clockTimer.Stop();
        ((App)Application.Current).ExitApplication();
    }

    private void HideToTray()
    {
        Hide();
        if (!_notifiedTrayHint)
        {
            _notifiedTrayHint = true;
            _tray.ShowBalloon(
                "Kryvnix Antivirus vẫn đang bảo vệ",
                "Ứng dụng đã thu nhỏ xuống khay hệ thống. Nhấp đúp biểu tượng khiên để mở lại.");
        }
    }
}
