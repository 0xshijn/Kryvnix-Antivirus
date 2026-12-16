using System.ComponentModel.DataAnnotations;
using System.ComponentModel.DataAnnotations.Schema;

namespace KryvnixAntivirus.Api.Entities;

[Table("users")]
public sealed class ApiUserEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("username")]
    public string Username { get; set; } = string.Empty;

    [Column("email")]
    public string Email { get; set; } = string.Empty;

    [Column("full_name")]
    public string FullName { get; set; } = string.Empty;

    [Column("role")]
    public string Role { get; set; } = "Standard";

    [Column("password_hash")]
    public string PasswordHash { get; set; } = string.Empty;

    [Column("created_at")]
    public string CreatedAt { get; set; } = DateTime.UtcNow.ToString("O");
}

[Table("devices")]
public sealed class DeviceEntity
{
    [Key]
    [Column("device_id")]
    public string DeviceId { get; set; } = string.Empty;

    [Column("hostname")]
    public string Hostname { get; set; } = string.Empty;

    [Column("os_version")]
    public string OsVersion { get; set; } = string.Empty;

    [Column("agent_version")]
    public string AgentVersion { get; set; } = "3.0.0";

    [Column("db_version")]
    public string DbVersion { get; set; } = "v2025.01.15";

    [Column("realtime_enabled")]
    public int RealtimeEnabled { get; set; } = 1;

    [Column("status")]
    public string Status { get; set; } = "Protected";

    [Column("last_heartbeat")]
    public string LastHeartbeat { get; set; } = DateTime.UtcNow.ToString("O");

    // 1-N Navigation properties
    public List<DetectionEntity> Detections { get; set; } = [];
    public List<RemoteCommandEntity> RemoteCommands { get; set; } = [];
}

[Table("signatures")]
public sealed class SignatureEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("sha256")]
    public string Sha256 { get; set; } = string.Empty;

    [Column("threat_name")]
    public string ThreatName { get; set; } = string.Empty;

    [Column("category")]
    public string Category { get; set; } = "Trojan";

    [Column("severity")]
    public string Severity { get; set; } = "High";

    [Column("added_at")]
    public string AddedAt { get; set; } = DateTime.UtcNow.ToString("O");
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
    public string Category { get; set; } = "Trojan";

    [Column("severity")]
    public string Severity { get; set; } = "High";

    [Column("rule_source")]
    public string RuleSource { get; set; } = string.Empty;

    [Column("enabled")]
    public int Enabled { get; set; } = 1;

    [Column("updated_at")]
    public string UpdatedAt { get; set; } = DateTime.UtcNow.ToString("O");
}

[Table("detections")]
public sealed class DetectionEntity
{
    [Key]
    [Column("id")]
    public string Id { get; set; } = string.Empty;

    [Column("device_id")]
    public string DeviceId { get; set; } = string.Empty;

    [ForeignKey(nameof(DeviceId))]
    public DeviceEntity? Device { get; set; }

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

    [Column("action_taken")]
    public string ActionTaken { get; set; } = string.Empty;

    [Column("detected_at")]
    public string DetectedAt { get; set; } = DateTime.UtcNow.ToString("O");
}

[Table("audit_logs")]
public sealed class AuditLogEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("actor")]
    public string Actor { get; set; } = string.Empty;

    [Column("action")]
    public string Action { get; set; } = string.Empty;

    [Column("details")]
    public string Details { get; set; } = string.Empty;

    [Column("created_at")]
    public string CreatedAt { get; set; } = DateTime.UtcNow.ToString("O");
}

[Table("remote_commands")]
public sealed class RemoteCommandEntity
{
    [Key]
    [Column("id")]
    public long Id { get; set; }

    [Column("device_id")]
    public string DeviceId { get; set; } = string.Empty;

    [ForeignKey(nameof(DeviceId))]
    public DeviceEntity? Device { get; set; }

    [Column("command")]
    public string Command { get; set; } = string.Empty;

    [Column("consumed")]
    public int Consumed { get; set; }

    [Column("created_at")]
    public string CreatedAt { get; set; } = DateTime.UtcNow.ToString("O");
}

// Request / Feed DTOs
public sealed record SignatureFeedItem(string Sha256, string ThreatName, string Category, string Severity, DateTime AddedAt);
public sealed record YaraFeedItem(string RuleName, string Category, string Severity, string RuleSource, bool Enabled, DateTime UpdatedAt);
public sealed record RegisterRequest(string Username, string Email, string Password, string? FullName);
public sealed record LoginRequest(string UsernameOrEmail, string Password);
public sealed record HeartbeatRequest(string DeviceId, string Hostname, string OsVersion, string AgentVersion, string DbVersion, bool RealtimeEnabled);
public sealed record RemoteScanRequest(string Mode);
public sealed record CreateSignatureRequest(string Sha256, string ThreatName, string Category, string Severity);
public sealed record CreateYaraRequest(string RuleName, string Category, string Severity, string RuleSource);
public sealed record DetectionReportRequest(string DeviceId, string FileName, string FilePath, string Sha256, string ThreatName, string Category, string Severity, string DetectionMethod, int HeuristicScore, string ActionTaken);
