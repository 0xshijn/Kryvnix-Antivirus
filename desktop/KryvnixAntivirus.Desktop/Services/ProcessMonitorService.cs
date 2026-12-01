using System.Diagnostics;
using System.IO;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

public interface IProcessMonitorService : IDisposable
{
    void Start();
    /// <summary>Runs one pass: diffs running process ids and analyses new executables located in the demo sandbox. Returns the number of detections raised.</summary>
    Task<int> ScanOnceAsync(CancellationToken ct = default);
}

/// <summary>
/// Process Monitor (Demo Sandbox): every ~3 s it diffs the set of running process IDs. Only NEW processes whose executable
/// lives inside the sandbox folder are analysed (read-only: hash + heuristics + Authenticode, cached by path+lastWrite).
/// It never terminates a process and never inspects executables outside the sandbox.
/// </summary>
public sealed class ProcessMonitorService : BackgroundWorkerBase, IProcessMonitorService
{
    private readonly ILocalDatabaseService _db;
    private readonly ILocalThreatAnalyzer _analyzer;
    private readonly IRealtimeProtectionService _realtime;
    private readonly IScanEngineService _scanner;
    private readonly string _sandboxRoot;
    private readonly TimeSpan _interval;

    private readonly HashSet<int> _knownPids = [];
    private readonly Dictionary<string, DateTime> _analyzed = new(StringComparer.OrdinalIgnoreCase);
    private bool _baselined;

    public ProcessMonitorService(
        ILocalDatabaseService db,
        ILocalThreatAnalyzer analyzer,
        IRealtimeProtectionService realtime,
        IScanEngineService scanner,
        string? sandboxRoot = null,
        TimeSpan? interval = null)
    {
        _db = db;
        _analyzer = analyzer;
        _realtime = realtime;
        _scanner = scanner;
        _sandboxRoot = string.IsNullOrWhiteSpace(sandboxRoot) ? DemoSandbox.Root : sandboxRoot;
        _interval = interval ?? TimeSpan.FromSeconds(3);
    }

    protected override async Task RunLoopAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(3), ct);
        while (!ct.IsCancellationRequested)
        {
            try { await ScanOnceAsync(ct); }
            catch (OperationCanceledException) { throw; }
            catch { /* never crash the loop */ }
            await Task.Delay(_interval, ct);
        }
    }

    public async Task<int> ScanOnceAsync(CancellationToken ct = default)
    {
        var state = _realtime.CurrentState;
        if (!state.IsMasterEnabled || !state.ProcessMonitorEnabled)
        {
            _baselined = false; // after re-enabling, already running processes are not "new"
            return 0;
        }

        var current = new Dictionary<int, Process>();
        foreach (var p in Process.GetProcesses())
        {
            current[p.Id] = p;
        }

        int raised = 0;
        try
        {
            if (!_baselined)
            {
                _knownPids.Clear();
                foreach (var id in current.Keys) _knownPids.Add(id);
                _baselined = true;
                return 0;
            }

            _knownPids.IntersectWith(current.Keys);
            foreach (var (pid, proc) in current)
            {
                if (!_knownPids.Add(pid)) continue;
                ct.ThrowIfCancellationRequested();
                if (await AnalyzeNewProcessAsync(proc, state, ct)) raised++;
            }
        }
        finally
        {
            foreach (var p in current.Values) p.Dispose();
        }
        return raised;
    }

    private async Task<bool> AnalyzeNewProcessAsync(Process proc, RealtimeProtectionState state, CancellationToken ct)
    {
        string? path;
        try { path = proc.MainModule?.FileName; }
        catch { return false; } // protected/elevated or exited

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return false;
        if (!DemoSandbox.IsInside(path, _sandboxRoot)) return false;

        DateTime lastWrite;
        try { lastWrite = File.GetLastWriteTimeUtc(path); }
        catch { return false; }
        if (_analyzed.TryGetValue(path, out var cached) && cached == lastWrite) return false;
        _analyzed[path] = lastWrite;

        var exclusions = await _db.GetExclusionsAsync(ct);
        if (_scanner.IsExcluded(path, exclusions)) return false;

        var settings = await _db.LoadSettingsAsync(ct);
        var threshold = RealtimeProtectionService.EffectiveThreshold(state, settings);
        var detection = await _analyzer.AnalyzeFileAsync(path, threshold, Math.Max(1, settings.MaxFileSizeMb) * 1024L * 1024L, ct);
        if (detection is null) return false;

        detection.DetectionMethod = $"Process Monitor ({detection.DetectionMethod})";
        detection.ActionTaken = "Detected"; // running process is NOT killed; user decides
        await _db.RecordDetectionAsync(detection, ct);
        await _db.AddActivityEventAsync(new Models.ActivityEvent
        {
            EventType = ActivityEventType.MalwareDetected,
            Title = "Process Monitor phát hiện tiến trình đáng ngờ",
            Description = $"{detection.FileName} (PID {proc.Id}) - {detection.ThreatName}. Chỉ cảnh báo, không tự động dừng tiến trình.",
            Severity = detection.Severity,
            IsRead = false,
            CreatedAt = DateTime.Now
        }, ct);
        _realtime.RaiseThreat(detection);
        return true;
    }
}
