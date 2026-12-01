using System.Windows;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>Common start/stop plumbing for the app's silent background workers. Never throws to the caller.</summary>
public abstract class BackgroundWorkerBase : IDisposable
{
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public bool IsRunning => _loop is not null;

    public virtual void Start()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _loop = Task.Run(async () =>
        {
            try { await RunLoopAsync(token); }
            catch (OperationCanceledException) { }
            catch { /* background worker must never crash the app */ }
        });
    }

    protected abstract Task RunLoopAsync(CancellationToken ct);

    public virtual void Dispose()
    {
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        _loop = null;
    }
}

public interface IUpdateSchedulerService : IDisposable
{
    void Start();
    /// <summary>Runs a check+apply if the configured interval has elapsed. Returns true when a check was attempted.</summary>
    Task<bool> RunIfDueAsync(DateTime utcNow, CancellationToken ct = default);
}

/// <summary>
/// Periodically runs check+apply according to <see cref="AppSettings.AutoUpdateIntervalHours"/>.
/// Polls once per minute; the time of the last attempt is persisted in <see cref="AppSettings.LastUpdateCheckUtc"/>.
/// </summary>
public sealed class UpdateSchedulerService : BackgroundWorkerBase, IUpdateSchedulerService
{
    private readonly ILocalDatabaseService _db;
    private readonly ISignatureUpdateService _updater;
    private readonly IAppStateService? _appState;
    private readonly TimeSpan _initialDelay;
    private readonly TimeSpan _pollInterval;

    public UpdateSchedulerService(
        ILocalDatabaseService db,
        ISignatureUpdateService updater,
        IAppStateService? appState = null,
        TimeSpan? initialDelay = null,
        TimeSpan? pollInterval = null)
    {
        _db = db;
        _updater = updater;
        _appState = appState;
        _initialDelay = initialDelay ?? TimeSpan.FromSeconds(30);
        _pollInterval = pollInterval ?? TimeSpan.FromSeconds(60);
    }

    protected override async Task RunLoopAsync(CancellationToken ct)
    {
        await Task.Delay(_initialDelay, ct);
        while (!ct.IsCancellationRequested)
        {
            await RunIfDueAsync(DateTime.UtcNow, ct);
            await Task.Delay(_pollInterval, ct);
        }
    }

    public async Task<bool> RunIfDueAsync(DateTime utcNow, CancellationToken ct = default)
    {
        try
        {
            var settings = await _db.LoadSettingsAsync(ct);
            var interval = TimeSpan.FromHours(Math.Max(1, settings.AutoUpdateIntervalHours));
            if (settings.LastUpdateCheckUtc is { } last && utcNow - last < interval)
            {
                return false;
            }

            // Record the attempt first so a failing/offline backend is retried only once per interval.
            settings.LastUpdateCheckUtc = utcNow;
            await _db.SaveSettingsAsync(settings, ct);

            var result = await _updater.CheckAndApplyUpdatesAsync(progress: null, ct, automatic: true);

            if (!result.Success)
            {
                await _db.AddActivityEventAsync(new ActivityEvent
                {
                    EventType = ActivityEventType.DatabaseUpdated,
                    Title = "Cập nhật tự động thất bại",
                    Description = result.Message,
                    Severity = ThreatSeverity.Medium,
                    CreatedAt = DateTime.Now
                }, ct);
            }
            else if (!result.AlreadyUpToDate && _appState is not null)
            {
                // The service already logged the success event; just refresh the global UI state.
                await _appState.RefreshGlobalStateAsync(ct);
            }
            return true;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return true; // never throw out of the scheduler
        }
    }
}

public interface IBackendSyncService : IDisposable
{
    void Start();
    /// <summary>Sends one heartbeat and processes remote commands. Returns true if the backend answered.</summary>
    Task<bool> HeartbeatOnceAsync(CancellationToken ct = default);
    Task HandleCommandsAsync(IReadOnlyList<RemoteCommand> commands);
}

/// <summary>
/// Heartbeat every 60 s, executes remote scan commands queued by the admin console and
/// forwards every new detection (manual scan + realtime) to the backend. Silent when offline.
/// </summary>
public sealed class BackendSyncService : BackgroundWorkerBase, IBackendSyncService
{
    private readonly IBackendApiClient _api;
    private readonly ILocalDatabaseService _db;
    private readonly IAppStateService _appState;
    private readonly IScanEngineService _scanner;
    private readonly IRealtimeProtectionService _realtime;
    private readonly Action<Action> _uiInvoke;
    private readonly TimeSpan _initialDelay;
    private readonly TimeSpan _interval;
    private readonly Queue<string> _handledIds = new();
    private bool _subscribed;

    public BackendSyncService(
        IBackendApiClient api,
        ILocalDatabaseService db,
        IAppStateService appState,
        IScanEngineService scanner,
        IRealtimeProtectionService realtime,
        Action<Action>? uiInvoke = null,
        TimeSpan? initialDelay = null,
        TimeSpan? interval = null)
    {
        _api = api;
        _db = db;
        _appState = appState;
        _scanner = scanner;
        _realtime = realtime;
        _uiInvoke = uiInvoke ?? DefaultUiInvoke;
        _initialDelay = initialDelay ?? TimeSpan.FromSeconds(2);
        _interval = interval ?? TimeSpan.FromSeconds(60);
    }

    private static void DefaultUiInvoke(Action action)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher is null) action();
        else dispatcher.BeginInvoke(action);
    }

    public override void Start()
    {
        if (!_subscribed)
        {
            _scanner.ThreatDetected += OnDetection;
            _realtime.ThreatIntercepted += OnDetection;
            _subscribed = true;
        }
        base.Start();
    }

    public override void Dispose()
    {
        if (_subscribed)
        {
            _scanner.ThreatDetected -= OnDetection;
            _realtime.ThreatIntercepted -= OnDetection;
            _subscribed = false;
        }
        base.Dispose();
    }

    private void OnDetection(object? sender, DetectionItem detection)
    {
        // ReportDetectionAsync already enqueues into the offline queue on failure.
        _ = Task.Run(async () =>
        {
            try { await _api.ReportDetectionAsync(detection); }
            catch { /* silent */ }
        });
    }

    protected override async Task RunLoopAsync(CancellationToken ct)
    {
        await Task.Delay(_initialDelay, ct);
        while (!ct.IsCancellationRequested)
        {
            await HeartbeatOnceAsync(ct);
            await Task.Delay(_interval, ct);
        }
    }

    public async Task<bool> HeartbeatOnceAsync(CancellationToken ct = default)
    {
        try
        {
            var result = await _api.SendHeartbeatWithCommandsAsync(ct);
            if (result.Ok && result.Commands.Count > 0)
            {
                await HandleCommandsAsync(result.Commands);
            }
            return result.Ok;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    public async Task HandleCommandsAsync(IReadOnlyList<RemoteCommand> commands)
    {
        foreach (var cmd in commands)
        {
            try
            {
                if (cmd.Id is not null)
                {
                    if (_handledIds.Contains(cmd.Id)) continue;
                    _handledIds.Enqueue(cmd.Id);
                    while (_handledIds.Count > 200) _handledIds.Dequeue();
                }

                var parts = cmd.Command.Split(':', 2, StringSplitOptions.TrimEntries);
                if (parts.Length != 2 || !parts[0].Equals("SCAN", StringComparison.OrdinalIgnoreCase)) continue;

                ScanMode? mode = parts[1].ToUpperInvariant() switch
                {
                    "QUICK" => ScanMode.Quick,
                    "FULL" => ScanMode.Full,
                    _ => null
                };

                if (mode is null)
                {
                    await LogAsync($"Bỏ qua lệnh quét từ xa '{cmd.Command}' (chỉ hỗ trợ SCAN:Quick và SCAN:Full).");
                    continue;
                }

                await LogAsync($"Máy chủ quản trị yêu cầu {(mode == ScanMode.Quick ? "Quét nhanh" : "Quét toàn bộ")} ({cmd.Command}).");
                var m = mode.Value;
                _uiInvoke(() => _appState.RequestScanLaunch(m));
            }
            catch
            {
                // one bad command must not block the others
            }
        }
    }

    private Task LogAsync(string description) => _db.AddActivityEventAsync(new ActivityEvent
    {
        EventType = ActivityEventType.SystemInfo,
        Title = "Quét từ xa từ máy chủ quản trị",
        Description = description,
        Severity = ThreatSeverity.Low,
        CreatedAt = DateTime.Now
    });
}
