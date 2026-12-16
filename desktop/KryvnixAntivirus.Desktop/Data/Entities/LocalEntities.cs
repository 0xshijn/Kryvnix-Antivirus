using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace KryvnixAntivirus.Desktop.Data.Entities;

[Table("malware_signatures")]
public sealed class MalwareSignatureEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [Column("threat_name")]
    public string ThreatName { get; set; } = string.Empty;

    [Column("category")]
    public string Category { get; set; } = string.Empty;

    [Column("severity")]
    public string Severity { get; set; } = string.Empty;

    [Column("package_version")]
    public string PackageVersion { get; set; } = "v2025.01.15";

    [Column("added_at")]
    public string AddedAt { get; set; } = string.Empty;
}

[Table("yara_rules")]
public sealed class YaraRuleEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("rule_name")]
    public string RuleName { get; set; } = string.Empty;

    [Column("category")]
    public string Category { get; set; } = "Custom";

    [Column("severity")]
    public string Severity { get; set; } = "High";

    [Column("rule_source")]
    public string RuleSource { get; set; } = string.Empty;

    [Column("enabled")]
    public int Enabled { get; set; } = 1;

    [Column("updated_at")]
    public string UpdatedAt { get; set; } = string.Empty;
}

[Table("scan_sessions")]
public sealed class ScanSessionEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("scan_mode")]
    public string ScanMode { get; set; } = string.Empty;

    [Column("target_path")]
    public string TargetPath { get; set; } = string.Empty;

    [Column("files_scanned")]
    public int FilesScanned { get; set; }

    [Column("threats_found")]
    public int ThreatsFound { get; set; }

    [Column("duration_ms")]
    public long DurationMs { get; set; }

    [Column("status")]
    public string Status { get; set; } = string.Empty;

    [Column("started_at")]
    public string StartedAt { get; set; } = string.Empty;

    [Column("completed_at")]
    public string? CompletedAt { get; set; }

    // Navigation property (1-N with detections)
    public List<DetectionEntity> Detections { get; set; } = [];
}

[Table("detections")]
public sealed class DetectionEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("scan_session_id")]
    public string? ScanSessionId { get; set; }

    [ForeignKey(nameof(ScanSessionId))]
    public ScanSessionEntity? ScanSession { get; set; }

    [Column("file_name")]
    public string FileName { get; set; } = string.Empty;

    [Column("file_path")]
    public string FilePath { get; set; } = string.Empty;

    [Column("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [Column("threat_name")]
    public string ThreatName { get; set; } = string.Empty;

    [Column("category")]
    public string Category { get; set; } = string.Empty;

    [Column("severity")]
    public string Severity { get; set; } = string.Empty;

    [Column("detection_method")]
    public string DetectionMethod { get; set; } = string.Empty;

    [Column("heuristic_score")]
    public int HeuristicScore { get; set; }

    [Column("file_size")]
    public long FileSize { get; set; }

    [Column("action_taken")]
    public string ActionTaken { get; set; } = string.Empty;

    [Column("detected_at")]
    public string DetectedAt { get; set; } = string.Empty;
}

[Table("quarantine_items")]
public sealed class QuarantineItemEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("original_name")]
    public string OriginalName { get; set; } = string.Empty;

    [Column("original_path")]
    public string OriginalPath { get; set; } = string.Empty;

    [Column("vault_file_path")]
    public string VaultFilePath { get; set; } = string.Empty;

    [Column("threat_name")]
    public string ThreatName { get; set; } = string.Empty;

    [Column("category")]
    public string Category { get; set; } = string.Empty;

    [Column("severity")]
    public string Severity { get; set; } = string.Empty;

    [Column("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [Column("file_size")]
    public long FileSize { get; set; }

    [Column("nonce_base64")]
    public string NonceBase64 { get; set; } = string.Empty;

    [Column("tag_base64")]
    public string TagBase64 { get; set; } = string.Empty;

    [Column("status")]
    public string Status { get; set; } = "Quarantined";

    [Column("quarantined_at")]
    public string QuarantinedAt { get; set; } = string.Empty;
}

[Table("activity_events")]
public sealed class ActivityEventEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("event_type")]
    public string EventType { get; set; } = string.Empty;

    [Column("title")]
    public string Title { get; set; } = string.Empty;

    [Column("description")]
    public string Description { get; set; } = string.Empty;

    [Column("severity")]
    public string Severity { get; set; } = "Low";

    [Column("is_read")]
    public int IsRead { get; set; }

    [Column("created_at")]
    public string CreatedAt { get; set; } = string.Empty;
}

[Table("exclusions")]
public sealed class ExclusionEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("exclusion_type")]
    public string ExclusionType { get; set; } = string.Empty;

    [Column("value")]
    public string Value { get; set; } = string.Empty;

    [Column("reason")]
    public string Reason { get; set; } = string.Empty;

    [Column("added_at")]
    public string AddedAt { get; set; } = string.Empty;
}

[Table("update_history")]
public sealed class UpdateHistoryEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("version")]
    public string Version { get; set; } = string.Empty;

    [Column("signatures_added")]
    public int SignaturesAdded { get; set; }

    [Column("total_signatures")]
    public long TotalSignatures { get; set; }

    [Column("verified_ed25519")]
    public int VerifiedEd25519 { get; set; }

    [Column("changelog")]
    public string Changelog { get; set; } = string.Empty;

    [Column("installed_at")]
    public string InstalledAt { get; set; } = string.Empty;
}

[Table("app_settings")]
public sealed class AppSettingEntity
{
    [Key]
    [Column("key")]
    public string Key { get; set; } = string.Empty;

    [Column("value")]
    public string Value { get; set; } = string.Empty;
}

[Table("sync_queue")]
public sealed class SyncQueueEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("endpoint")]
    public string Endpoint { get; set; } = string.Empty;

    [Column("payload_json")]
    public string PayloadJson { get; set; } = string.Empty;

    [Column("retry_count")]
    public int RetryCount { get; set; }

    [Column("created_at")]
    public string CreatedAt { get; set; } = string.Empty;
}

[Table("local_users")]
public sealed class LocalUserEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("full_name")]
    public string FullName { get; set; } = string.Empty;

    [Column("username")]
    public string Username { get; set; } = string.Empty;

    [Column("email")]
    public string Email { get; set; } = string.Empty;

    [Column("password_hash")]
    public string PasswordHash { get; set; } = string.Empty;

    [Column("role")]
    public string Role { get; set; } = "Standard";

    [Column("created_at")]
    public string CreatedAt { get; set; } = string.Empty;

    [Column("last_login_at")]
    public string? LastLoginAt { get; set; }
}
