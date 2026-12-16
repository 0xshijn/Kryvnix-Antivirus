namespace KryvnixAntivirus.Desktop.Models;

public enum ProtectionState
{
    Protected,
    AttentionRequired,
    ThreatDetected,
    ProtectionDisabled,
    ServiceUnavailable
}

public enum NavigationPage
{
    Dashboard,
    VirusScan,
    PeAnalyzer,
    RealtimeProtection,
    Quarantine,
    ActivityHistory,
    Updates,
    Settings
}

public enum ScanMode
{
    Quick,
    Full,
    Custom,
    Realtime
}

public enum TimeRangeFilter
{
    Today,
    Last7Days,
    Last30Days,
    AllTime
}

public enum ThreatCategory
{
    Trojan,
    Ransomware,
    Spyware,
    Worm,
    Backdoor,
    Adware,
    Other
}

public enum ThreatSeverity
{
    Low,
    Medium,
    High,
    Critical
}

public enum ActivityEventType
{
    ScanCompleted,
    MalwareDetected,
    FileQuarantined,
    FileRestored,
    FileDeleted,
    DatabaseUpdated,
    ProtectionChanged,
    SystemInfo
}

public sealed class ThreatCategoryStat
{
    public ThreatCategory Category { get; set; }
    public string DisplayName { get; set; } = string.Empty;
    public int Count { get; set; }
    public double Percentage { get; set; }
    public string ColorHex { get; set; } = "#22C55E";
    public string FormattedStat => $"{Percentage:0.0}% ({Count})";
}

public sealed class DashboardStats
{
    public long TotalFilesScanned { get; set; }
    public int ThreatsDetected { get; set; }
    public int ActiveThreatsCount { get; set; }
    public int QuarantinedFilesCount { get; set; }
    public long DatabaseSignaturesCount { get; set; }
    public string DatabaseVersion { get; set; } = "v2025.01.15";
    public DateTime? LastScanTime { get; set; }
    public List<ThreatCategoryStat> ThreatBreakdown { get; set; } = [];
}

public abstract class EntityBase
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTime CreatedAt { get; set; } = DateTime.Now;
}

public abstract class ThreatRecordBase : EntityBase, IComparable<ThreatRecordBase>
{
    public string Sha256 { get; set; } = string.Empty;
    public string ThreatName { get; set; } = string.Empty;
    public ThreatCategory Category { get; set; } = ThreatCategory.Other;
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.High;

    public int CompareTo(ThreatRecordBase? other)
    {
        if (other is null) return -1;
        int sevCmp = other.Severity.CompareTo(Severity); // Critical -> Low
        if (sevCmp != 0) return sevCmp;
        return string.Compare(ThreatName, other.ThreatName, StringComparison.OrdinalIgnoreCase);
    }
}

public enum QuarantineSortCriterion
{
    NewestFirst,
    SeverityHighToLow,
    SizeLargestFirst,
    FileNameAsc
}

public sealed class QuarantineItemComparer : IComparer<QuarantineItem>
{
    private readonly QuarantineSortCriterion _criterion;

    public QuarantineItemComparer(QuarantineSortCriterion criterion)
    {
        _criterion = criterion;
    }

    public int Compare(QuarantineItem? x, QuarantineItem? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is null) return 1;
        if (y is null) return -1;

        return _criterion switch
        {
            QuarantineSortCriterion.SeverityHighToLow => x.CompareTo(y),
            QuarantineSortCriterion.SizeLargestFirst => y.FileSize.CompareTo(x.FileSize),
            QuarantineSortCriterion.FileNameAsc => string.Compare(x.OriginalName, y.OriginalName, StringComparison.OrdinalIgnoreCase),
            _ => y.QuarantinedAt.CompareTo(x.QuarantinedAt)
        };
    }
}

public sealed class LocalYaraRuleRecord : EntityBase
{
    public string RuleName { get; set; } = string.Empty;
    public string Category { get; set; } = "Custom";
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.High;
    public string RuleSource { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public DateTime UpdatedAt { get; set; } = DateTime.Now;
}

public sealed class ActivityEvent : EntityBase
{
    public ActivityEventType EventType { get; set; }
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public ThreatSeverity Severity { get; set; } = ThreatSeverity.Low;
    public bool IsRead { get; set; }
}

public sealed class DetectionItem : ThreatRecordBase
{
    public string? ScanSessionId { get; set; }
    public string FileName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string DetectionMethod { get; set; } = "Signature";
    public int HeuristicScore { get; set; }
    public double AiConfidence { get; set; }
    public double Entropy { get; set; }
    public long FileSize { get; set; }
    public bool IsDigitallySigned { get; set; }
    public string SignerName { get; set; } = string.Empty;
    public string ThreatIntelSummary { get; set; } = string.Empty;
    public string ActionTaken { get; set; } = "Detected";
    public DateTime DetectedAt { get; set; } = DateTime.Now;
}

public sealed class ScanProgressInfo
{
    public ScanMode Mode { get; set; }
    public string CurrentFilePath { get; set; } = string.Empty;
    public int FilesScanned { get; set; }
    public int TotalEstimatedFiles { get; set; }
    public double ProgressPercent { get; set; }
    public int ThreatsFound { get; set; }
    public double FilesPerSecond { get; set; }
    public TimeSpan Elapsed { get; set; }
    public bool IsPaused { get; set; }
    public bool IsRunning { get; set; }
    public bool IsIndeterminate { get; set; }
}

public sealed class ScanSummary
{
    public string SessionId { get; set; } = Guid.NewGuid().ToString("N");
    public ScanMode Mode { get; set; }
    public string TargetPath { get; set; } = string.Empty;
    public int FilesScanned { get; set; }
    public int ThreatsFound { get; set; }
    public TimeSpan Duration { get; set; }
    public string Status { get; set; } = "Completed";
    public DateTime StartedAt { get; set; } = DateTime.Now;
    public DateTime CompletedAt { get; set; } = DateTime.Now;
    public List<DetectionItem> Detections { get; set; } = [];
}

public sealed class QuarantineItem : ThreatRecordBase
{
    public string OriginalName { get; set; } = string.Empty;
    public string OriginalPath { get; set; } = string.Empty;
    public string VaultFilePath { get; set; } = string.Empty;
    public long FileSize { get; set; }
    public string NonceBase64 { get; set; } = string.Empty;
    public string TagBase64 { get; set; } = string.Empty;
    public string Status { get; set; } = "Quarantined";
    public DateTime QuarantinedAt { get; set; } = DateTime.Now;
}

public sealed class ExclusionItem : EntityBase
{
    public string ExclusionType { get; set; } = "Folder";
    public string Value { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
    public DateTime AddedAt { get; set; } = DateTime.Now;
}

public sealed class UpdateHistoryItem : EntityBase
{
    public string Version { get; set; } = "v2025.01.15";
    public int SignaturesAdded { get; set; }
    public long TotalSignatures { get; set; }
    public bool VerifiedEd25519 { get; set; } = true;
    public string Changelog { get; set; } = string.Empty;
    public DateTime InstalledAt { get; set; } = DateTime.Now;
}

public sealed class RealtimeProtectionState
{
    public bool IsMasterEnabled { get; set; } = true;
    public bool FileMonitorEnabled { get; set; } = true;
    public bool ProcessMonitorEnabled { get; set; } = true;
    public bool NetworkShieldEnabled { get; set; } = true;
    public bool BehaviorMonitorEnabled { get; set; } = true;
    public int HeuristicSensitivity { get; set; } = 2; // 1 = Low, 2 = Balanced, 3 = High
    public bool AutoQuarantineRealtime { get; set; } = true;
}

public sealed class AppSettings
{
    public bool StartWithWindows { get; set; }
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool ShowDesktopNotifications { get; set; } = true;
    public int ScanThreadCount { get; set; } = Math.Max(2, Environment.ProcessorCount / 2);
    public int MaxFileSizeMb { get; set; } = 100;
    public bool ScanArchives { get; set; } = true;
    public int HeuristicThreshold { get; set; } = 65;
    public string DefaultThreatAction { get; set; } = "Ask";
    public bool UseNativeServiceWhenAvailable { get; set; } = true;
    public string NamedPipeName { get; set; } = "KryvnixAntivirusPipe";
    public string BackendApiBaseUrl { get; set; } = "http://localhost:8080/api/v1";
    public int AutoUpdateIntervalHours { get; set; } = 4;
    public string DatabaseVersion { get; set; } = "v2025.01.15";
    /// <summary>Base64 raw Ed25519 public key of the update server, pinned on first use (empty = not pinned yet).</summary>
    public string UpdateServerPublicKey { get; set; } = string.Empty;
    /// <summary>UTC time of the last automatic/background update check (null = never).</summary>
    public DateTime? LastUpdateCheckUtc { get; set; }
    public string DeviceId { get; set; } = $"KRV-{Environment.MachineName.ToUpperInvariant()}";
    public bool HasPendingUpdate { get; set; } = true;
    public bool SimulateServiceUnavailable { get; set; }
    public bool EnableAiPeClassifier { get; set; } = true;
    public bool EnableTamperProtection { get; set; }
    public bool EnableContextMenuIntegration { get; set; }
    public string VirusTotalApiKey { get; set; } = string.Empty;
    /// <summary>Extra user-defined IPv4 entries for the Network Shield blocklist ("a.b.c.d" or "a.b.c.d label").</summary>
    public List<string> NetworkBlocklistEntries { get; set; } = [];
}

/// <summary>Non-detection notification raised by a realtime sensor (e.g. Network Shield) to be shown as a tray balloon.</summary>
public sealed class SecurityAlert
{
    public string Title { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
    public bool IsWarning { get; set; } = true;
}

public sealed class EngineStatusSnapshot
{
    public bool IsNativeServiceConnected { get; set; }
    public bool IsEngineOperational { get; set; } = true;
    public string EngineVersion { get; set; } = "1.0.0";
    public string DatabaseVersion { get; set; } = "v2025.01.15";
    public string EngineModeLabel => IsNativeServiceConnected
        ? "C++ Native Service (Named Pipe)"
        : (IsEngineOperational ? "Local Hybrid Engine (.NET)" : "Service Unavailable");
    public DateTime CheckedAt { get; set; } = DateTime.Now;
}

public sealed class MalwareSignatureRecord
{
    public string Sha256 { get; set; } = string.Empty;
    public string ThreatName { get; set; } = string.Empty;
    public ThreatCategory Category { get; set; }
    public ThreatSeverity Severity { get; set; }
    public string PackageVersion { get; set; } = "v2025.01.15";
}

public sealed class SignatureUpdateResult
{
    public bool Success { get; set; }
    public bool AlreadyUpToDate { get; set; }
    public string NewVersion { get; set; } = string.Empty;
    public int SignaturesAdded { get; set; }
    public int YaraRulesUpdated { get; set; }
    public long TotalSignatures { get; set; }
    public bool Ed25519Verified { get; set; }
    public string Message { get; set; } = string.Empty;
    /// <summary>Fingerprint (first 16 hex chars of SHA-256) of the pinned update-server key, if any.</summary>
    public string PinnedKeyFingerprint { get; set; } = string.Empty;
}

public sealed class UserAccount : EntityBase
{
    public string FullName { get; set; } = string.Empty;
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string Role { get; set; } = "Standard";
    public DateTime? LastLoginAt { get; set; }

    public string Initials
    {
        get
        {
            var parts = FullName.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                return $"{char.ToUpperInvariant(parts[0][0])}{char.ToUpperInvariant(parts[^1][0])}";
            }
            if (!string.IsNullOrWhiteSpace(FullName))
            {
                return FullName[..Math.Min(2, FullName.Length)].ToUpperInvariant();
            }
            return string.IsNullOrWhiteSpace(Username) ? "ND" : Username[..Math.Min(2, Username.Length)].ToUpperInvariant();
        }
    }
}

public sealed class AuthResult
{
    public bool Success { get; set; }
    public string Message { get; set; } = string.Empty;
    public UserAccount? User { get; set; }

    public static AuthResult Ok(UserAccount user, string message) => new() { Success = true, User = user, Message = message };
    public static AuthResult Fail(string message) => new() { Success = false, Message = message };
}

public sealed class ProcessMonitorItem
{
    public int Pid { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ExecutablePath { get; set; } = string.Empty;
    public double MemoryMb { get; set; }
    public bool IsSigned { get; set; }
    public string SignerName { get; set; } = "Không có chữ ký số";
    public bool IsSuspicious { get; set; }
    public string RiskReason { get; set; } = "Bình thường";
}

public sealed class StartupGuardItem
{
    public string Name { get; set; } = string.Empty;
    public string Command { get; set; } = string.Empty;
    public string Hive { get; set; } = "HKCU";
    public string RegistryPath { get; set; } = string.Empty;
    public bool IsSuspicious { get; set; }
    public string RiskReason { get; set; } = "Hợp lệ";
    public bool CanRemove { get; set; }
}

public sealed class ThreatIntelResult
{
    public bool Found { get; set; }
    public string Source { get; set; } = "Local / Offline";
    public string MalwareFamily { get; set; } = string.Empty;
    public string Summary { get; set; } = string.Empty;
    public DateTime CheckedAt { get; set; } = DateTime.Now;
}

public sealed class PeAiClassificationResult
{
    public bool IsPe { get; set; }
    public double MalwareProbability { get; set; } // 0.0 - 1.0
    public double ConfidencePercent => Math.Round(MalwareProbability * 100.0, 1);
    public bool IsMalicious => MalwareProbability >= 0.68;
    public List<string> TopFeatures { get; set; } = [];
}

public static class ThreatCategoryMetadata
{
    public static string GetDisplayName(ThreatCategory category) => category switch
    {
        ThreatCategory.Trojan => "Trojan",
        ThreatCategory.Ransomware => "Ransomware",
        ThreatCategory.Spyware => "Spyware",
        ThreatCategory.Worm => "Worm",
        ThreatCategory.Backdoor => "Backdoor",
        ThreatCategory.Adware => "Adware",
        _ => "Khác"
    };

    public static string GetColorHex(ThreatCategory category) => category switch
    {
        ThreatCategory.Trojan => "#EF4444",
        ThreatCategory.Ransomware => "#F97316",
        ThreatCategory.Spyware => "#FACC15",
        ThreatCategory.Worm => "#22C55E",
        ThreatCategory.Backdoor => "#3B82F6",
        ThreatCategory.Adware => "#06B6D4",
        _ => "#8B5CF6"
    };
}
