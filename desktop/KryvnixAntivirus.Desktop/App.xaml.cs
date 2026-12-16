using System.Windows;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using KryvnixAntivirus.Desktop.ViewModels;
using KryvnixAntivirus.Desktop.Views;
using Microsoft.Extensions.DependencyInjection;

namespace KryvnixAntivirus.Desktop;

public partial class App : Application
{
    private ServiceProvider? _serviceProvider;
    private MainWindow? _mainWindow;
    private MainViewModel? _mainVm;
    private SingleInstanceService? _singleInstance;
    private readonly TaskCompletionSource _uiReady = new(TaskCreationOptions.RunContinuationsAsynchronously);

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        // Single instance: forward arguments (e.g. --scan <path>) to the running instance and exit.
        _singleInstance = new SingleInstanceService();
        if (!_singleInstance.TryAcquire())
        {
            await _singleInstance.SendToPrimaryAsync(e.Args);
            _singleInstance.Dispose();
            _singleInstance = null;
            Shutdown();
            return;
        }
        _singleInstance.StartListening(async args =>
        {
            await _uiReady.Task;
            await Dispatcher.InvokeAsync(() => HandleCommandLine(args, isActivation: true)).Task;
        });

        var services = new ServiceCollection();
        ConfigureServices(services);
        _serviceProvider = services.BuildServiceProvider();

        // Initialize core backend services asynchronously before displaying main window
        var db = _serviceProvider.GetRequiredService<ILocalDatabaseService>();
        await db.InitializeAsync();

        var auth = _serviceProvider.GetRequiredService<IAuthService>();
        await auth.InitializeAsync();

        var realtime = _serviceProvider.GetRequiredService<IRealtimeProtectionService>();
        await realtime.InitializeAsync();

        var tray = _serviceProvider.GetRequiredService<ISystemTrayService>();
        tray.Initialize();

        var appState = _serviceProvider.GetRequiredService<IAppStateService>();
        await appState.RefreshGlobalStateAsync();

        // Demo Sandbox: make sure the DemoSamples folder exists and is complete before anything watches/scans it.
        await DemoSandbox.EnsureSamplesAsync(_serviceProvider.GetRequiredService<IDemoSampleService>());

        var mainVm = _serviceProvider.GetRequiredService<MainViewModel>();
        _mainVm = mainVm;
        await mainVm.InitializeAsync();

        _mainWindow = _serviceProvider.GetRequiredService<MainWindow>();
        _mainWindow.DataContext = mainVm;
        MainWindow = _mainWindow;

        tray.OpenRequested += (_, _) => Dispatcher.Invoke(ShowMainWindow);
        tray.QuickScanRequested += (_, _) => Dispatcher.Invoke(() =>
        {
            ShowMainWindow();
            appState.RequestScanLaunch(ScanMode.Quick);
        });
        var masterGuard = _serviceProvider.GetRequiredService<IMasterSwitchGuard>();
        tray.ToggleRealtimeRequested += (_, _) => Dispatcher.Invoke(async () =>
        {
            var cur = realtime.CurrentState;
            bool newValue = !cur.IsMasterEnabled;
            if (!newValue && !await masterGuard.ConfirmDisableAsync())
            {
                return; // Tamper Protection: user declined
            }
            cur.IsMasterEnabled = newValue;
            await realtime.UpdateStateAsync(cur);
            await appState.RefreshGlobalStateAsync();
        });
        tray.ExitRequested += (_, _) => Dispatcher.Invoke(ExitApplication);

        realtime.ThreatIntercepted += (_, detection) => Dispatcher.Invoke(async () =>
        {
            if (appState.CurrentSettings.ShowDesktopNotifications)
            {
                tray.ShowBalloon(
                    "Kryvnix Antivirus — Phát hiện mối đe dọa",
                    $"{detection.FileName} ({detection.ThreatName}) — {detection.ActionTaken}",
                    isWarning: true);
            }
            await appState.RefreshGlobalStateAsync();
        });

        realtime.AlertRaised += (_, alert) => Dispatcher.Invoke(() =>
        {
            if (appState.CurrentSettings.ShowDesktopNotifications)
            {
                tray.ShowBalloon(alert.Title, alert.Message, alert.IsWarning);
            }
        });

        // --minimized: start hidden in the tray (fully running, no window shown).
        bool startMinimized = e.Args.Contains("--minimized", StringComparer.OrdinalIgnoreCase);
        if (!startMinimized)
        {
            _mainWindow.Show();
        }

        HandleCommandLine(e.Args, isActivation: false);

        // Silent background workers: 60 s heartbeat + remote commands + detection reporting, scheduled signature updates,
        // and the realtime sensors (all read-only / sandbox-only).
        _serviceProvider.GetRequiredService<IBackendSyncService>().Start();
        _serviceProvider.GetRequiredService<IUpdateSchedulerService>().Start();
        _serviceProvider.GetRequiredService<IProcessMonitorService>().Start();
        _serviceProvider.GetRequiredService<INetworkShieldService>().Start();

        _uiReady.TrySetResult();
    }

    /// <summary>Handles startup / forwarded arguments on the UI thread: --open-register, --scan "&lt;path&gt;" (Demo Sandbox rules apply).</summary>
    private void HandleCommandLine(string[] args, bool isActivation)
    {
        if (_mainVm is null) return;

        if (isActivation) ShowMainWindow();

        if (args.Contains("--open-register", StringComparer.OrdinalIgnoreCase))
        {
            _mainVm.AuthVm.Open(AuthDialogMode.Register);
        }

        int scanArgIdx = Array.FindIndex(args, a => a.Equals("--scan", StringComparison.OrdinalIgnoreCase));
        if (scanArgIdx >= 0 && scanArgIdx + 1 < args.Length)
        {
            var scanPath = args[scanArgIdx + 1];
            ShowMainWindow();
            _mainVm.Navigate(NavigationPage.VirusScan);
            // Demo Sandbox: AddTargetPath refuses paths outside DemoSamples and tells the user why.
            if (_mainVm.ScanVm.AddTargetPath(scanPath))
            {
                _mainVm.ScanVm.SelectedMode = ScanMode.Custom;
                _ = _mainVm.ScanVm.StartSelectedScanCommand.ExecuteAsync(null);
            }
        }
    }
    private static void ConfigureServices(IServiceCollection services)
    {
        // Persistence & Core Services
        services.AddSingleton<ILocalDatabaseService, LocalDatabaseService>();
        services.AddSingleton<IAuthenticodeVerifier, AuthenticodeVerifier>();
        services.AddSingleton<IPeMlClassifierService, PeMlClassifierService>();
        services.AddSingleton<ISystemSecurityGuardService, SystemSecurityGuardService>();
        services.AddSingleton<IShellIntegrationService, ShellIntegrationService>();
        services.AddSingleton<IMasterSwitchGuard, TamperProtectionService>();
        services.AddSingleton<IProcessMonitorService, ProcessMonitorService>();
        services.AddSingleton<INetworkShieldService, NetworkShieldService>();
        services.AddHttpClient<IThreatIntelligenceService, ThreatIntelligenceService>();
        services.AddSingleton<IStaticPeInspectorService, StaticPeInspectorService>();
        services.AddSingleton<ILocalThreatAnalyzer, LocalThreatAnalyzer>();
        services.AddSingleton<IEngineIpcClient, NamedPipeEngineClient>();
        services.AddSingleton<IScanEngineService, HybridScanEngineService>();
        services.AddSingleton<IQuarantineService, EncryptedQuarantineService>();
        services.AddSingleton<IRealtimeProtectionService, RealtimeProtectionService>();
        services.AddHttpClient<ISignatureUpdateService, SignatureUpdateService>();
        services.AddSingleton<IDemoSampleService, DemoSampleService>();
        services.AddSingleton<IUpdateSchedulerService, UpdateSchedulerService>();
        services.AddSingleton<IBackendSyncService, BackendSyncService>();
        services.AddSingleton<ISystemTrayService, SystemTrayService>();
        services.AddSingleton<IAuthService, AuthService>();
        services.AddSingleton<IAppStateService, AppStateService>();
        services.AddSingleton<SecurityReportBuilder>();
        services.AddHttpClient<IBackendApiClient, BackendApiClient>();

        // ViewModels
        services.AddSingleton<AuthViewModel>();
        services.AddSingleton<DashboardViewModel>();
        services.AddSingleton<ScanViewModel>();
        services.AddSingleton<PeAnalyzerViewModel>();
        services.AddSingleton<RealtimeProtectionViewModel>();
        services.AddSingleton<QuarantineViewModel>();
        services.AddSingleton<HistoryViewModel>();
        services.AddSingleton<UpdatesViewModel>();
        services.AddSingleton<SettingsViewModel>();
        services.AddSingleton<MainViewModel>();

        // Main Window
        services.AddSingleton<MainWindow>();
    }

    public void OpenPeComparisonWindow()
    {
        if (_serviceProvider is null) return;
        var vm = new PeAnalyzerViewModel(
            _serviceProvider.GetRequiredService<IStaticPeInspectorService>(),
            _serviceProvider.GetRequiredService<IThreatIntelligenceService>(),
            _serviceProvider.GetRequiredService<IQuarantineService>(),
            _serviceProvider.GetRequiredService<IAppStateService>());

        var win = new Window
        {
            Title = "Phân tích PE (7 Bước) — Cửa sổ đối chiếu song song",
            Width = 1140,
            Height = 780,
            MinWidth = 900,
            MinHeight = 620,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Owner = _mainWindow,
            Background = new System.Windows.Media.SolidColorBrush(System.Windows.Media.Color.FromRgb(11, 17, 27)),
            Content = new System.Windows.Controls.Border
            {
                Padding = new Thickness(16),
                Child = new PeAnalyzerView { DataContext = vm }
            }
        };
        win.Show();
    }

    public void OpenPeReportPreview(PeAnalysisReport? peReport)
    {
        if (_serviceProvider is null) return;
        var builder = _serviceProvider.GetRequiredService<SecurityReportBuilder>();
        var win = new ReportPreviewWindow(
            builder,
            peReport is not null ? SecurityReportKind.PeStaticAnalysis : SecurityReportKind.ExecutiveSummary,
            peReport)
        {
            Owner = _mainWindow
        };
        win.ShowDialog();
    }

    public void ShowMainWindow()
    {
        if (_mainWindow is null) return;
        if (!_mainWindow.IsVisible) _mainWindow.Show();
        if (_mainWindow.WindowState == WindowState.Minimized) _mainWindow.WindowState = WindowState.Normal;
        _mainWindow.Activate();
    }

    public void ExitApplication()
    {
        if (_serviceProvider is not null)
        {
            _serviceProvider.GetService<IBackendSyncService>()?.Dispose();
            _serviceProvider.GetService<IProcessMonitorService>()?.Dispose();
            _serviceProvider.GetService<INetworkShieldService>()?.Dispose();
            _serviceProvider.GetService<IUpdateSchedulerService>()?.Dispose();
            _serviceProvider.GetService<IRealtimeProtectionService>()?.Dispose();
            _serviceProvider.GetService<ISystemTrayService>()?.Dispose();
            _serviceProvider.Dispose();
        }
        _singleInstance?.Dispose();
        Shutdown();
    }
}
