using System.Collections.Concurrent;
using System.IO;
using System.Threading.Channels;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

public interface IRealtimeProtectionService : IDisposable
{
    RealtimeProtectionState CurrentState { get; }
    IReadOnlyList<string> MonitoredPaths { get; }
    event EventHandler<RealtimeProtectionState>? StateChanged;
    event EventHandler<DetectionItem>? ThreatIntercepted;
    event EventHandler<string>? MonitorActivityLogged;
    /// <summary>Non-detection notifications (e.g. Network Shield) to be shown as a tray balloon.</summary>
    event EventHandler<SecurityAlert>? AlertRaised;

    /// <summary>Lets sibling sensors (process monitor, ...) publish a detection through the same channel as file detections.</summary>
    void RaiseThreat(DetectionItem detection);
    void RaiseAlert(SecurityAlert alert);

    Task InitializeAsync(CancellationToken ct = default);
    Task UpdateStateAsync(RealtimeProtectionState newState, CancellationToken ct = default);
    Task TriggerManualFileCheckAsync(string filePath, CancellationToken ct = default);
}

public sealed class RealtimeProtectionService : IRealtimeProtectionService
{
    private readonly ILocalDatabaseService _db;
    private readonly ILocalThreatAnalyzer _analyzer;
    private readonly IQuarantineService _quarantine;
    private readonly IScanEngineService _scanner;
    private readonly string _sandboxRoot;
    private readonly BehaviorDetector _behavior = new();

    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Channel<string> _eventQueue = Channel.CreateBounded<string>(new BoundedChannelOptions(512)
    {
        FullMode = BoundedChannelFullMode.DropOldest
    });
    private readonly ConcurrentDictionary<string, DateTime> _recentFiles = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _workerCts;
    private Task? _workerTask;

    public RealtimeProtectionState CurrentState { get; private set; } = new();
    public IReadOnlyList<string> MonitoredPaths { get; private set; } = [];

    public event EventHandler<RealtimeProtectionState>? StateChanged;
    public event EventHandler<DetectionItem>? ThreatIntercepted;
    public event EventHandler<string>? MonitorActivityLogged;
    public event EventHandler<SecurityAlert>? AlertRaised;

    public void RaiseThreat(DetectionItem detection) => ThreatIntercepted?.Invoke(this, detection);
    public void RaiseAlert(SecurityAlert alert) => AlertRaised?.Invoke(this, alert);

    public RealtimeProtectionService(
        ILocalDatabaseService db,
        ILocalThreatAnalyzer analyzer,
        IQuarantineService quarantine,
        IScanEngineService scanner,
        string? sandboxRoot = null)
    {
        _sandboxRoot = string.IsNullOrWhiteSpace(sandboxRoot) ? DemoSandbox.Root : sandboxRoot;
        _db = db;
        _analyzer = analyzer;
        _quarantine = quarantine;
        _scanner = scanner;
    }

    /// <summary>
    /// Khởi tạo bộ giám sát thời gian thực: chỉ theo dõi thư mục DemoSamples (an toàn Sandbox) và chạy luồng xử lý hàng đợi bất đồng bộ.
    /// </summary>
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        CurrentState = await _db.LoadRealtimeStateAsync(ct);

        // Chế độ Demo Sandbox: chỉ theo dõi duy nhất thư mục DemoSamples (bao gồm thư mục con)
        try { Directory.CreateDirectory(_sandboxRoot); } catch { /* báo chưa theo dõi ở dưới */ }
        MonitoredPaths = Directory.Exists(_sandboxRoot) ? [_sandboxRoot] : [];

        _workerCts = new CancellationTokenSource();
        _workerTask = Task.Run(() => ProcessQueueAsync(_workerCts.Token));

        ApplyWatchers();
        StateChanged?.Invoke(this, CurrentState);
    }

    public async Task UpdateStateAsync(RealtimeProtectionState newState, CancellationToken ct = default)
    {
        bool masterChanged = CurrentState.IsMasterEnabled != newState.IsMasterEnabled;
        CurrentState = new RealtimeProtectionState
        {
            IsMasterEnabled = newState.IsMasterEnabled,
            FileMonitorEnabled = newState.FileMonitorEnabled,
            ProcessMonitorEnabled = newState.ProcessMonitorEnabled,
            NetworkShieldEnabled = newState.NetworkShieldEnabled,
            BehaviorMonitorEnabled = newState.BehaviorMonitorEnabled,
            HeuristicSensitivity = newState.HeuristicSensitivity,
            AutoQuarantineRealtime = newState.AutoQuarantineRealtime
        };

        await _db.SaveRealtimeStateAsync(CurrentState, ct);
        ApplyWatchers();

        if (masterChanged)
        {
            await _db.AddActivityEventAsync(new ActivityEvent
            {
                EventType = ActivityEventType.ProtectionChanged,
                Title = CurrentState.IsMasterEnabled ? "Đã bật Bảo vệ thời gian thực" : "Đã tắt Bảo vệ thời gian thực",
                Description = CurrentState.IsMasterEnabled
                    ? "Tất cả cảm biến giám sát tệp tin, tiến trình và hành vi đang bảo vệ hệ thống"
                    : "Cảnh báo: Thiết bị không được bảo vệ chủ động trước mối đe dọa mới",
                Severity = CurrentState.IsMasterEnabled ? ThreatSeverity.Low : ThreatSeverity.High,
                IsRead = false,
                CreatedAt = DateTime.Now
            }, ct);
        }

        StateChanged?.Invoke(this, CurrentState);
    }

    public Task TriggerManualFileCheckAsync(string filePath, CancellationToken ct = default)
    {
        _eventQueue.Writer.TryWrite(filePath);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Bật/tắt cảm biến FileSystemWatcher (bọc Win32 ReadDirectoryChangesW) bắt sự kiện tệp mới tạo, chỉnh sửa hoặc đổi tên.
    /// </summary>
    private void ApplyWatchers()
    {
        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
        _watchers.Clear();

        // Cảm biến vừa cấp sự kiện cho bộ quét tệp thời gian thực, vừa cấp cho bộ phát hiện hành vi ransomware
        if (!CurrentState.IsMasterEnabled || !(CurrentState.FileMonitorEnabled || CurrentState.BehaviorMonitorEnabled))
        {
            MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] Giám sát tệp tin thời gian thực đã tạm dừng.");
            return;
        }

        foreach (var dir in MonitoredPaths)
        {
            try
            {
                var watcher = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                    EnableRaisingEvents = true
                };
                watcher.Created += OnFileEvent;
                watcher.Changed += (_, e) =>
                {
                    HandleBehaviorEvent(e.FullPath, isRename: false);
                    EnqueuePath(e.FullPath);
                };
                watcher.Renamed += (_, e) =>
                {
                    HandleBehaviorEvent(e.FullPath, isRename: true);
                    EnqueuePath(e.FullPath);
                };
                _watchers.Add(watcher);
            }
            catch
            {
                // Skip unwatcheable folders cleanly
            }
        }

        MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] Đang giám sát thư mục mẫu demo (gồm thư mục con): {string.Join(", ", MonitoredPaths)}");
    }

    private void HandleBehaviorEvent(string path, bool isRename)
    {
        if (!CurrentState.IsMasterEnabled || !CurrentState.BehaviorMonitorEnabled) return;
        if (DemoSandbox.IsQuiet) return;
        if (path.EndsWith(".kqv", StringComparison.OrdinalIgnoreCase)) return;

        var alert = _behavior.Record(path, isRename, DateTime.UtcNow);
        if (alert is not null)
        {
            _ = Task.Run(async () =>
            {
                try { await RaiseBehaviorAlertAsync(alert); }
                catch { /* sensors must never crash the app */ }
            });
        }
    }

    /// <summary>
    /// Ghi nhận &amp; phát cảnh báo hành vi giống Ransomware (sửa/đổi tên hàng loạt tệp trong 10 giây); chỉ cảnh báo, không dừng tiến trình.
    /// </summary>
    public async Task RaiseBehaviorAlertAsync(BehaviorAlert alert, CancellationToken ct = default)
    {
        var detection = new DetectionItem
        {
            FileName = "Hành vi giống ransomware",
            FilePath = Path.GetDirectoryName(alert.SamplePath) ?? _sandboxRoot,
            ThreatName = "Behavior.Ransomware.MassFileModification",
            Category = ThreatCategory.Ransomware,
            Severity = ThreatSeverity.Critical,
            DetectionMethod = "Behavior",
            HeuristicScore = 95,
            ActionTaken = "Alerted",
            DetectedAt = DateTime.Now
        };

        await _db.RecordDetectionAsync(detection, ct);
        await _db.AddActivityEventAsync(new ActivityEvent
        {
            EventType = ActivityEventType.MalwareDetected,
            Title = "Phát hiện hành vi giống ransomware",
            Description = $"{alert.Reason}. Chỉ cảnh báo trong thư mục mẫu demo, không can thiệp tiến trình.",
            Severity = ThreatSeverity.Critical,
            IsRead = false,
            CreatedAt = DateTime.Now
        }, ct);
        MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] CẢNH BÁO HÀNH VI: {alert.Reason}");
        ThreatIntercepted?.Invoke(this, detection);
    }

    /// <summary>Same sensitivity-adjusted heuristic threshold for every realtime sensor.</summary>
    public static int EffectiveThreshold(RealtimeProtectionState state, AppSettings settings) => state.HeuristicSensitivity switch
    {
        3 => Math.Max(45, settings.HeuristicThreshold - 15),
        1 => Math.Min(90, settings.HeuristicThreshold + 15),
        _ => settings.HeuristicThreshold
    };

    private void OnFileEvent(object sender, FileSystemEventArgs e) => EnqueuePath(e.FullPath);

    private void EnqueuePath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return;
        if (!CurrentState.IsMasterEnabled || !CurrentState.FileMonitorEnabled) return;
        if (DemoSandbox.IsQuiet) return;
        if (path.EndsWith(".kqv", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)) return;

        var now = DateTime.UtcNow;
        if (_recentFiles.TryGetValue(path, out var prev) && (now - prev).TotalSeconds < 2)
        {
            return;
        }
        _recentFiles[path] = now;
        _eventQueue.Writer.TryWrite(path);
    }

    /// <summary>
    /// Luồng nền đọc hàng đợi tệp mới từ FileSystemWatcher -> kiểm tra ngoại lệ -> quét đa tầng -> tự động cách ly AES-256-GCM nếu phát hiện độc hại.
    /// </summary>
    private async Task ProcessQueueAsync(CancellationToken ct)
    {
        await foreach (var path in _eventQueue.Reader.ReadAllAsync(ct))
        {
            if (!CurrentState.IsMasterEnabled || !CurrentState.FileMonitorEnabled) continue;

            try
            {
                await Task.Delay(180, ct); // Chờ tiến trình ghi hoàn tất đóng file handle trước khi đọc quét
                if (!File.Exists(path)) continue;

                var exclusions = await _db.GetExclusionsAsync(ct);
                if (_scanner.IsExcluded(path, exclusions)) continue;

                var settings = await _db.LoadSettingsAsync(ct);
                int threshold = EffectiveThreshold(CurrentState, settings);

                MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] Đã kiểm tra tệp mới: {Path.GetFileName(path)}");

                var detection = await _analyzer.AnalyzeFileAsync(path, threshold, settings.MaxFileSizeMb * 1024L * 1024L, ct);
                if (detection is not null)
                {
                    await _db.RecordDetectionAsync(detection, ct);

                    bool quarantined = false;
                    if (CurrentState.AutoQuarantineRealtime)
                    {
                        try
                        {
                            await _quarantine.QuarantineFileAsync(detection, ct);
                            detection.ActionTaken = "Quarantined";
                            quarantined = true;
                        }
                        catch (Exception qex) when (qex is not OperationCanceledException)
                        {
                            MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] Không thể cách ly {detection.FileName}: {qex.Message}");
                        }
                    }

                    if (!quarantined)
                    {
                        await _db.AddActivityEventAsync(new ActivityEvent
                        {
                            EventType = ActivityEventType.MalwareDetected,
                            Title = "Bảo vệ thời gian thực phát hiện mã độc",
                            Description = $"{detection.FileName} ({detection.ThreatName}) - Chờ xử lý",
                            Severity = detection.Severity,
                            IsRead = false,
                            CreatedAt = DateTime.Now
                        }, ct);
                    }

                    MonitorActivityLogged?.Invoke(this, $"[{DateTime.Now:HH:mm:ss}] CHẶN MỐI ĐE DỌA: {detection.FileName} -> {detection.ThreatName}");
                    ThreatIntercepted?.Invoke(this, detection);
                }
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch
            {
                // Continue monitoring smoothly
            }
        }
    }

    public void Dispose()
    {
        _workerCts?.Cancel();
        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
        _watchers.Clear();
        _workerCts?.Dispose();
    }
}
