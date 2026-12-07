namespace KryvnixAntivirus.Desktop.Services;

/// <summary>Result of a positive ransomware-like behaviour evaluation.</summary>
public sealed record BehaviorAlert(string Reason, int FileCount, int SuspiciousRenameCount, string SamplePath);

/// <summary>
/// Pure sliding-window logic for ransomware-like behaviour detection (no I/O, no clock access: the caller passes the time).
/// Flags when many distinct files are modified/renamed in a short window, or several files are renamed to
/// typical "encrypted" extensions. After an alert a cooldown suppresses further alerts.
/// </summary>
public sealed class BehaviorDetector
{
    public const int WindowSeconds = 10;
    public const int MassModificationThreshold = 30;
    public const int SuspiciousRenameThreshold = 5;
    public const int CooldownSeconds = 60;
    private const int MaxTrackedEvents = 5000;

    public static readonly string[] SuspiciousExtensions = [".locked", ".encrypted", ".crypt", ".enc", ".crypted"];

    private readonly record struct Entry(DateTime Time, string Path, bool IsRename, bool IsSuspiciousRename);

    private readonly Queue<Entry> _events = new();
    private DateTime _cooldownUntil = DateTime.MinValue;
    private readonly object _gate = new();

    public static bool IsSuspiciousExtension(string path)
    {
        var ext = System.IO.Path.GetExtension(path);
        if (string.IsNullOrEmpty(ext)) return false;
        foreach (var s in SuspiciousExtensions)
        {
            if (ext.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    /// <summary>Registers one Changed (isRename=false) or Renamed (isRename=true, path = new name) event. Returns an alert when thresholds are crossed.</summary>
    public BehaviorAlert? Record(string path, bool isRename, DateTime utcNow)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;

        lock (_gate)
        {
            var cutoff = utcNow - TimeSpan.FromSeconds(WindowSeconds);
            while (_events.Count > 0 && _events.Peek().Time < cutoff) _events.Dequeue();

            if (utcNow < _cooldownUntil) return null;

            _events.Enqueue(new Entry(utcNow, path, isRename, isRename && IsSuspiciousExtension(path)));
            while (_events.Count > MaxTrackedEvents) _events.Dequeue();

            var distinct = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var suspicious = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var e in _events)
            {
                distinct.Add(e.Path);
                if (e.IsSuspiciousRename) suspicious.Add(e.Path);
            }

            string? reason = null;
            if (suspicious.Count >= SuspiciousRenameThreshold)
            {
                reason = $"{suspicious.Count} tệp bị đổi tên sang đuôi nghi mã hóa ({string.Join(", ", SuspiciousExtensions)}) trong {WindowSeconds} giây";
            }
            else if (distinct.Count >= MassModificationThreshold)
            {
                reason = $"{distinct.Count} tệp bị sửa/đổi tên trong {WindowSeconds} giây";
            }

            if (reason is null) return null;

            _cooldownUntil = utcNow + TimeSpan.FromSeconds(CooldownSeconds);
            _events.Clear();
            return new BehaviorAlert(reason, distinct.Count, suspicious.Count, path);
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            _events.Clear();
            _cooldownUntil = DateTime.MinValue;
        }
    }
}
