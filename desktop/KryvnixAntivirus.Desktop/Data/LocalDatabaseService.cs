using System.Globalization;
using System.IO;
using System.Text.Json;
using KryvnixAntivirus.Desktop.Data.Entities;
using KryvnixAntivirus.Desktop.Models;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace KryvnixAntivirus.Desktop.Data;

public interface ILocalDatabaseService
{
    string DatabasePath { get; }
    KryvnixLocalDbContext CreateEfContext();
    Task InitializeAsync(CancellationToken ct = default);
    Task<DashboardStats> GetDashboardStatsAsync(TimeRangeFilter range, CancellationToken ct = default);
    Task<MalwareSignatureRecord?> FindSignatureBySha256Async(string sha256, CancellationToken ct = default);
    Task<long> GetTotalSignatureCountAsync(CancellationToken ct = default);
    Task<List<LocalYaraRuleRecord>> GetYaraRulesAsync(CancellationToken ct = default);
    Task UpsertYaraRulesAsync(IEnumerable<LocalYaraRuleRecord> rules, CancellationToken ct = default);
    Task RecordScanSessionAsync(ScanSummary summary, CancellationToken ct = default);
    Task<List<ScanSummary>> GetRecentScanSessionsAsync(int limit = 50, CancellationToken ct = default);
    Task<List<DetectionItem>> GetDetectionsAsync(int limit = 200, CancellationToken ct = default);
    Task RecordDetectionAsync(DetectionItem item, CancellationToken ct = default);
    Task UpdateDetectionActionAsync(string detectionId, string actionTaken, CancellationToken ct = default);
    Task<int> GetActiveUnresolvedThreatCountAsync(CancellationToken ct = default);
    Task<List<QuarantineItem>> GetQuarantineItemsAsync(CancellationToken ct = default);
    Task AddQuarantineItemAsync(QuarantineItem item, CancellationToken ct = default);
    Task RemoveQuarantineItemAsync(string quarantineId, CancellationToken ct = default);
    Task<List<ActivityEvent>> GetActivityEventsAsync(int limit = 100, ActivityEventType? typeFilter = null, TimeRangeFilter range = TimeRangeFilter.AllTime, string? searchText = null, CancellationToken ct = default);
    Task<List<ActivityEvent>> GetActivityEventsByDateRangeAsync(DateTime? fromDate, DateTime? toDate, ActivityEventType? typeFilter = null, string? searchText = null, int limit = 300, CancellationToken ct = default);
    Task AddActivityEventAsync(ActivityEvent ev, CancellationToken ct = default);
    Task MarkAllEventsReadAsync(CancellationToken ct = default);
    Task ClearActivityEventsAsync(CancellationToken ct = default);
    Task<List<ExclusionItem>> GetExclusionsAsync(CancellationToken ct = default);
    Task AddExclusionAsync(ExclusionItem exclusion, CancellationToken ct = default);
    Task RemoveExclusionAsync(string exclusionId, CancellationToken ct = default);
    Task<List<UpdateHistoryItem>> GetUpdateHistoryAsync(CancellationToken ct = default);
    Task<(int Inserted, long Total)> ApplySignatureUpdateTransactionAsync(string newVersion, List<MalwareSignatureRecord> newSignatures, string changelog, bool verifiedEd25519, CancellationToken ct = default);
    Task<AppSettings> LoadSettingsAsync(CancellationToken ct = default);
    Task SaveSettingsAsync(AppSettings settings, CancellationToken ct = default);
    Task<RealtimeProtectionState> LoadRealtimeStateAsync(CancellationToken ct = default);
    Task SaveRealtimeStateAsync(RealtimeProtectionState state, CancellationToken ct = default);
    Task EnqueueSyncPayloadAsync(string endpoint, string payloadJson, CancellationToken ct = default);
    Task<List<(long Id, string Endpoint, string PayloadJson)>> GetPendingSyncPayloadsAsync(int limit = 50, CancellationToken ct = default);
    Task DeleteSyncPayloadAsync(long id, CancellationToken ct = default);
    Task<int> GetPendingSyncCountAsync(CancellationToken ct = default);
    Task<UserAccount?> GetUserByUsernameOrEmailAsync(string identifier, CancellationToken ct = default);
    Task<UserAccount?> GetUserByIdAsync(string userId, CancellationToken ct = default);
    Task<bool> UsernameOrEmailExistsAsync(string username, string email, CancellationToken ct = default);
    Task CreateUserAsync(UserAccount user, CancellationToken ct = default);
    Task UpdateUserLastLoginAsync(string userId, DateTime loginTime, CancellationToken ct = default);
    Task UpdateUserPasswordHashAsync(string userId, string newPasswordHash, CancellationToken ct = default);
    Task<string?> GetActiveSessionUserIdAsync(CancellationToken ct = default);
    Task SetActiveSessionUserIdAsync(string? userId, CancellationToken ct = default);
    Task ResetSampleDataAsync(CancellationToken ct = default);
}

public sealed class LocalDatabaseService : ILocalDatabaseService
{
    private readonly string _connectionString;
    private readonly SemaphoreSlim _initLock = new(1, 1);
    private bool _initialized;

    public string DatabasePath { get; }

    public KryvnixLocalDbContext CreateEfContext() => new(_connectionString);

    public LocalDatabaseService()
        : this(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KryvnixAntivirus",
            "kryvnix.db"))
    {
    }

    public LocalDatabaseService(string databasePath)
    {
        DatabasePath = databasePath;
        var dir = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared
        }.ToString();
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_connectionString);
        await conn.OpenAsync(ct);
        await using var fk = conn.CreateCommand();
        fk.CommandText = "PRAGMA foreign_keys = ON;";
        await fk.ExecuteNonQueryAsync(ct);
        return conn;
    }

    public async Task InitializeAsync(CancellationToken ct = default)
    {
        if (_initialized) return;

        await _initLock.WaitAsync(ct);
        try
        {
            if (_initialized) return;

            await using var conn = await OpenConnectionAsync(ct);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                PRAGMA journal_mode = WAL;
                PRAGMA foreign_keys = ON;

                CREATE TABLE IF NOT EXISTS malware_signatures (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sha256 TEXT NOT NULL UNIQUE,
                    threat_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    package_version TEXT NOT NULL DEFAULT 'v2025.01.15',
                    added_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_sessions (
                    id TEXT PRIMARY KEY,
                    scan_mode TEXT NOT NULL,
                    target_path TEXT NOT NULL,
                    files_scanned INTEGER NOT NULL DEFAULT 0,
                    threats_found INTEGER NOT NULL DEFAULT 0,
                    duration_ms INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS detections (
                    id TEXT PRIMARY KEY,
                    scan_session_id TEXT REFERENCES scan_sessions(id) ON DELETE SET NULL,
                    file_name TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    threat_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    detection_method TEXT NOT NULL,
                    heuristic_score INTEGER NOT NULL DEFAULT 0,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    action_taken TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS yara_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_name TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL DEFAULT 'Custom',
                    severity TEXT NOT NULL DEFAULT 'High',
                    rule_source TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quarantine_items (
                    id TEXT PRIMARY KEY,
                    original_name TEXT NOT NULL,
                    original_path TEXT NOT NULL,
                    vault_file_path TEXT NOT NULL,
                    threat_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    file_size INTEGER NOT NULL DEFAULT 0,
                    nonce_base64 TEXT NOT NULL DEFAULT '',
                    tag_base64 TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'Quarantined',
                    quarantined_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS activity_events (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'Low',
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS exclusions (
                    id TEXT PRIMARY KEY,
                    exclusion_type TEXT NOT NULL,
                    value TEXT NOT NULL UNIQUE,
                    reason TEXT NOT NULL DEFAULT '',
                    added_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS update_history (
                    id TEXT PRIMARY KEY,
                    version TEXT NOT NULL,
                    signatures_added INTEGER NOT NULL DEFAULT 0,
                    total_signatures INTEGER NOT NULL DEFAULT 0,
                    verified_ed25519 INTEGER NOT NULL DEFAULT 1,
                    changelog TEXT NOT NULL DEFAULT '',
                    installed_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sync_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS local_users (
                    id TEXT PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'Standard',
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_local_detections_time ON detections(detected_at DESC);
                CREATE INDEX IF NOT EXISTS idx_local_detections_cat ON detections(category);
                CREATE INDEX IF NOT EXISTS idx_local_activity_time ON activity_events(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_local_scans_time ON scan_sessions(started_at DESC);
                """;
            await cmd.ExecuteNonQueryAsync(ct);

            var seeded = await GetSettingValueAsync(conn, "seeded_v1", ct);
            if (string.IsNullOrEmpty(seeded))
            {
                await SeedInitialDataInternalAsync(conn, ct);
            }

            // Always (also for pre-existing databases): make sure demo signatures, YARA rules, and baseline accounts exist.
            await EnsureDemoSignaturesAsync(conn, ct);
            await EnsureBaselineYaraAndUsersAsync(conn, ct);

            _initialized = true;
        }
        finally
        {
            _initLock.Release();
        }
    }

    public async Task ResetSampleDataAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            DELETE FROM malware_signatures;
            DELETE FROM scan_sessions;
            DELETE FROM detections;
            DELETE FROM quarantine_items;
            DELETE FROM activity_events;
            DELETE FROM exclusions;
            DELETE FROM update_history;
            DELETE FROM app_settings;
            DELETE FROM sync_queue;
            """;
        await cmd.ExecuteNonQueryAsync(ct);
        await SeedInitialDataInternalAsync(conn, ct);
        await EnsureDemoSignaturesAsync(conn, ct);
        await EnsureBaselineYaraAndUsersAsync(conn, ct);
    }

    /// <summary>Idempotently ensures YARA rules and sample local user accounts exist (even on pre-existing DBs).</summary>
    private static async Task EnsureBaselineYaraAndUsersAsync(SqliteConnection conn, CancellationToken ct)
    {
        var now = DateTime.Now;
        var yaraSeed = new (string Name, string Cat, string Sev, string Source, int Enabled)[]
        {
            ("Kryvnix_Ransomware_Note", "Ransomware", "Critical", "rule Kryvnix_Ransomware_Note { strings: $a = \"YOUR FILES HAVE BEEN ENCRYPTED\" nocase condition: $a }", 1),
            ("Kryvnix_Encoded_PowerShell", "Trojan", "High", "rule Kryvnix_Encoded_PowerShell { strings: $a = \"powershell -enc \" nocase condition: $a }", 1),
            ("Kryvnix_Process_Injection_API", "Trojan", "Critical", "rule Kryvnix_Process_Injection_API { strings: $a = \"VirtualAllocEx\" $b = \"WriteProcessMemory\" $c = \"CreateRemoteThread\" condition: all of them }", 1),
            ("Kryvnix_Credential_Dumper", "Spyware", "Critical", "rule Kryvnix_Credential_Dumper { strings: $a = \"sekurlsa::logonpasswords\" nocase condition: $a }", 1),
            ("Kryvnix_Reverse_Shell", "Backdoor", "Critical", "rule Kryvnix_Reverse_Shell { strings: $a = \"/bin/sh -i >& /dev/tcp/\" condition: $a }", 1),
            ("Kryvnix_Demo_Signature", "Trojan", "High", "rule Kryvnix_Demo_Signature { strings: $a = \"DEMO_MALWARE_SIGNATURE\" nocase condition: $a }", 1)
        };

        foreach (var y in yaraSeed)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                INSERT OR IGNORE INTO yara_rules (rule_name, category, severity, rule_source, enabled, updated_at)
                VALUES ($name, $cat, $sev, $src, $en, $dt);
                """;
            cmd.Parameters.AddWithValue("$name", y.Name);
            cmd.Parameters.AddWithValue("$cat", y.Cat);
            cmd.Parameters.AddWithValue("$sev", y.Sev);
            cmd.Parameters.AddWithValue("$src", y.Source);
            cmd.Parameters.AddWithValue("$en", y.Enabled);
            cmd.Parameters.AddWithValue("$dt", now.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // Seed default local demo accounts if table is empty (does not auto-login)
        await using var userCheck = conn.CreateCommand();
        userCheck.CommandText = "SELECT COUNT(*) FROM local_users;";
        if (Convert.ToInt32(await userCheck.ExecuteScalarAsync(ct)) == 0)
        {
            var users = new (string FullName, string Username, string Email, string Password, string Role)[]
            {
                ("Quản trị An ninh Kryvnix", "admin", "admin@kryvnix.io", "KryvnixAdmin@2026", "Admin"),
                ("Sinh viên Demo LT-Win", "sinhvien", "sinhvien@kryvnix.io", "Kryvnix@2026", "Standard")
            };
            foreach (var u in users)
            {
                await using var uCmd = conn.CreateCommand();
                uCmd.CommandText = """
                    INSERT OR IGNORE INTO local_users (id, full_name, username, email, password_hash, role, created_at, last_login_at)
                    VALUES ($id, $fn, $un, $em, $ph, $rl, $cr, NULL);
                    """;
                uCmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
                uCmd.Parameters.AddWithValue("$fn", u.FullName);
                uCmd.Parameters.AddWithValue("$un", u.Username);
                uCmd.Parameters.AddWithValue("$em", u.Email);
                uCmd.Parameters.AddWithValue("$ph", Services.AuthService.HashPassword(u.Password));
                uCmd.Parameters.AddWithValue("$rl", u.Role);
                uCmd.Parameters.AddWithValue("$cr", now.AddDays(-10).ToString("O"));
                await uCmd.ExecuteNonQueryAsync(ct);
            }
        }
    }

    /// <summary>Idempotently inserts the demo signatures (INSERT OR IGNORE) used by the sample set in /samples.</summary>
    private static async Task EnsureDemoSignaturesAsync(SqliteConnection conn, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR IGNORE INTO malware_signatures (sha256, threat_name, category, severity, package_version, added_at)
            VALUES ($sha, $name, 'Trojan', 'High', 'demo', $added);
            """;
        cmd.Parameters.AddWithValue("$sha", Services.DemoSampleCatalog.SignatureMatchSha256);
        cmd.Parameters.AddWithValue("$name", Services.DemoSampleCatalog.SignatureMatchThreatName);
        cmd.Parameters.AddWithValue("$added", DateTime.Now.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private async Task SeedInitialDataInternalAsync(SqliteConnection conn, CancellationToken ct)
    {
        var now = DateTime.Now;
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);

        // 1. Seed 20 realistic known malware signatures across all 7 categories (including EICAR SHA-256)
        var baseSignatures = new (string Sha256, string Name, ThreatCategory Cat, ThreatSeverity Sev)[]
        {
            ("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File", ThreatCategory.Trojan, ThreatSeverity.High),
            ("131f95c51cc819465fa1797f6ccacf9d494aaaff46fa3eac73ae63ffbdfd8267", "EICAR-Test-File.CRLF", ThreatCategory.Trojan, ThreatSeverity.High),
            ("44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f", "Trojan.Win32.KryvnixSample.A", ThreatCategory.Trojan, ThreatSeverity.Critical),
            ("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa", "Ransom.Win32.WannaCry.Gen", ThreatCategory.Ransomware, ThreatSeverity.Critical),
            ("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", "Ransom.Win32.LockBit.B", ThreatCategory.Ransomware, ThreatSeverity.Critical),
            ("8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12", "Spyware.Win32.AgentTesla.K", ThreatCategory.Spyware, ThreatSeverity.High),
            ("9f2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b", "Worm.Win32.Conficker.C", ThreatCategory.Worm, ThreatSeverity.High),
            ("a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0", "Backdoor.Win64.CobaltBeacon.A", ThreatCategory.Backdoor, ThreatSeverity.Critical),
            ("b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012", "Adware.Win32.BrowseFox.Gen", ThreatCategory.Adware, ThreatSeverity.Medium),
            ("c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234", "PUA.Win32.CoinMiner.XMR", ThreatCategory.Other, ThreatSeverity.Medium),
            ("d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456", "Trojan.Downloader.VBA.Gen", ThreatCategory.Trojan, ThreatSeverity.High),
            ("e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345678", "Trojan.Win32.Emotet.Loader", ThreatCategory.Trojan, ThreatSeverity.Critical),
            ("f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789a", "Ransom.Win64.BlackCat.ALPHV", ThreatCategory.Ransomware, ThreatSeverity.Critical),
            ("0718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab1", "Spyware.Win32.RedLineStealer.C", ThreatCategory.Spyware, ThreatSeverity.Critical),
            ("18293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12c", "Spyware.Win64.LummaC2.Gen", ThreatCategory.Spyware, ThreatSeverity.High),
            ("293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd3", "Worm.Win32.AutoRun.USB.B", ThreatCategory.Worm, ThreatSeverity.Medium),
            ("3a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd34e", "Backdoor.Win32.AsyncRAT.D", ThreatCategory.Backdoor, ThreatSeverity.Critical),
            ("4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd34ef5", "Backdoor.Win64.NjRAT.Bladabindi", ThreatCategory.Backdoor, ThreatSeverity.High),
            ("5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd34ef56a", "Adware.Win32.OpenCandy.Bundle", ThreatCategory.Adware, ThreatSeverity.Low),
            ("6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd34ef56ab7", "PUA.Win32.FakeOptimizer.Pro", ThreatCategory.Other, ThreatSeverity.Low)
        };

        foreach (var sig in baseSignatures)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO malware_signatures (sha256, threat_name, category, severity, package_version, added_at)
                VALUES ($sha, $name, $cat, $sev, 'v2025.01.15', $added);
                """;
            cmd.Parameters.AddWithValue("$sha", sig.Sha256);
            cmd.Parameters.AddWithValue("$name", sig.Name);
            cmd.Parameters.AddWithValue("$cat", sig.Cat.ToString());
            cmd.Parameters.AddWithValue("$sev", sig.Sev.ToString());
            cmd.Parameters.AddWithValue("$added", now.AddDays(-2).ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 2. Seed baseline scan sessions across Today, Last 7 days, Last 30 days & keep IDs for real FK links
        var scans = new (string Id, ScanMode Mode, string Target, int Files, int Threats, long DurationMs, DateTime Started)[]
        {
            (Guid.NewGuid().ToString("N"), ScanMode.Quick, "System Critical Locations", 12480, 0, 42800, now.AddMinutes(-33)),
            (Guid.NewGuid().ToString("N"), ScanMode.Custom, @"C:\Users\Public\Downloads", 1842, 3, 18500, now.AddHours(-2)),
            (Guid.NewGuid().ToString("N"), ScanMode.Full, @"C:\", 614280, 48, 845000, now.AddDays(-2)),
            (Guid.NewGuid().ToString("N"), ScanMode.Full, @"C:\", 655989, 195, 912000, now.AddDays(-5)),
            (Guid.NewGuid().ToString("N"), ScanMode.Realtime, "DemoSamples Watch Folder", 320, 2, 1250, now.AddDays(-1)),
            (Guid.NewGuid().ToString("N"), ScanMode.Full, @"C:\", 542110, 34, 780000, now.AddDays(-18)),
            (Guid.NewGuid().ToString("N"), ScanMode.Custom, @"D:\Projects\Binaries", 8940, 1, 29400, now.AddDays(-24)),
            (Guid.NewGuid().ToString("N"), ScanMode.Quick, "System Critical Locations", 14120, 4, 49200, now.AddDays(-45))
        };

        foreach (var s in scans)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO scan_sessions (id, scan_mode, target_path, files_scanned, threats_found, duration_ms, status, started_at, completed_at)
                VALUES ($id, $mode, $target, $files, $threats, $dur, 'Completed', $start, $end);
                """;
            cmd.Parameters.AddWithValue("$id", s.Id);
            cmd.Parameters.AddWithValue("$mode", s.Mode.ToString());
            cmd.Parameters.AddWithValue("$target", s.Target);
            cmd.Parameters.AddWithValue("$files", s.Files);
            cmd.Parameters.AddWithValue("$threats", s.Threats);
            cmd.Parameters.AddWithValue("$dur", s.DurationMs);
            cmd.Parameters.AddWithValue("$start", s.Started.ToString("O"));
            cmd.Parameters.AddWithValue("$end", s.Started.AddMilliseconds(s.DurationMs).ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        var todayCustomSessionId = scans[1].Id;
        var fullScan2dSessionId = scans[2].Id;
        var fullScan5dSessionId = scans[3].Id;

        // 3. Seed realistic historical detections (246 within last 7 days matching reference doughnut chart proportions!)
        // Distribution in 7-day window: Trojan 90, Ransomware 46, Spyware 38, Worm 30, Backdoor 25, Adware 10, Other 7 => Total 246
        var distribution7d = new (ThreatCategory Cat, int Count, string ThreatPrefix, string Method, ThreatSeverity Sev)[]
        {
            (ThreatCategory.Trojan, 90, "Trojan.Win32.Generic", "Signature", ThreatSeverity.High),
            (ThreatCategory.Ransomware, 46, "Ransom.Win32.Crypter", "YARA", ThreatSeverity.Critical),
            (ThreatCategory.Spyware, 38, "Spyware.Win32.Stealer", "Heuristic", ThreatSeverity.High),
            (ThreatCategory.Worm, 30, "Worm.Win32.AutoRun", "Signature", ThreatSeverity.High),
            (ThreatCategory.Backdoor, 25, "Backdoor.Win64.RAT", "YARA", ThreatSeverity.Critical),
            (ThreatCategory.Adware, 10, "Adware.Win32.Injector", "Heuristic", ThreatSeverity.Medium),
            (ThreatCategory.Other, 7, "PUA.Win32.Miner", "Heuristic", ThreatSeverity.Low)
        };

        int sampleIndex = 0;
        foreach (var entry in distribution7d)
        {
            for (int i = 0; i < entry.Count; i++)
            {
                sampleIndex++;
                // Put 3 detections today, rest spread over last 6 days
                var detectedAt = i == 0 && entry.Cat is ThreatCategory.Trojan or ThreatCategory.Spyware or ThreatCategory.Adware
                    ? now.AddHours(-1).AddMinutes(-i * 7)
                    : now.AddDays(-1 - (sampleIndex % 5)).AddMinutes(-(sampleIndex * 11 % 600));

                var fileName = i == 0 && entry.Cat == ThreatCategory.Trojan
                    ? "eicar.com"
                    : $"sample_{entry.Cat.ToString().ToLowerInvariant()}_{i + 1:D3}.bin";

                var linkedSessionId = (i == 0 && entry.Cat is ThreatCategory.Trojan or ThreatCategory.Spyware or ThreatCategory.Adware)
                    ? todayCustomSessionId
                    : (sampleIndex % 2 == 0 ? fullScan2dSessionId : fullScan5dSessionId);

                await using var cmd = conn.CreateCommand();
                cmd.Transaction = tx;
                cmd.CommandText = """
                    INSERT INTO detections (id, scan_session_id, file_name, file_path, sha256, threat_name, category, severity, detection_method, heuristic_score, file_size, action_taken, detected_at)
                    VALUES ($id, $sid, $fname, $fpath, $sha, $tname, $cat, $sev, $method, $hscore, $fsize, 'Quarantined', $dt);
                    """;
                cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
                cmd.Parameters.AddWithValue("$sid", linkedSessionId);
                cmd.Parameters.AddWithValue("$fname", fileName);
                cmd.Parameters.AddWithValue("$fpath", $@"C:\Users\Public\Downloads\{fileName}");
                cmd.Parameters.AddWithValue("$sha", $"{sampleIndex:x8}275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aab");
                cmd.Parameters.AddWithValue("$tname", fileName == "eicar.com" ? "EICAR-Test-File" : $"{entry.ThreatPrefix}.{(char)('A' + (i % 6))}");
                cmd.Parameters.AddWithValue("$cat", entry.Cat.ToString());
                cmd.Parameters.AddWithValue("$sev", entry.Sev.ToString());
                cmd.Parameters.AddWithValue("$method", entry.Method);
                cmd.Parameters.AddWithValue("$hscore", entry.Method == "Heuristic" ? 78 : 95);
                cmd.Parameters.AddWithValue("$fsize", 4096 + (sampleIndex * 137 % 524288));
                cmd.Parameters.AddWithValue("$dt", detectedAt.ToString("O"));
                await cmd.ExecuteNonQueryAsync(ct);
            }
        }

        // 4. Seed 8 realistic quarantined items with distinct SHA-256 hashes matching malware_signatures
        var quarantineSeed = new (string Name, string OrigPath, string Threat, ThreatCategory Cat, ThreatSeverity Sev, string Sha, long Size, DateTime When)[]
        {
            ("eicar.com", @"C:\Users\Public\Downloads\eicar.com", "EICAR-Test-File", ThreatCategory.Trojan, ThreatSeverity.High, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", 68, now.AddHours(-1)),
            ("invoice_macro_2025.docm", @"C:\Users\Public\Downloads\invoice_macro_2025.docm", "Trojan.Downloader.VBA.Gen", ThreatCategory.Trojan, ThreatSeverity.High, "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456", 184320, now.AddHours(-8)),
            ("crack_activator_x64.exe", @"C:\Temp\crack_activator_x64.exe", "Ransom.Win32.LockBit.B", ThreatCategory.Ransomware, ThreatSeverity.Critical, "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", 2457600, now.AddDays(-1)),
            ("keylog_helper.dll", @"C:\ProgramData\Temp\keylog_helper.dll", "Spyware.Win32.AgentTesla.K", ThreatCategory.Spyware, ThreatSeverity.High, "8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12", 96256, now.AddDays(-2)),
            ("svchost_updater.exe", @"C:\ProgramData\Cache\svchost_updater.exe", "Backdoor.Win64.CobaltBeacon.A", ThreatCategory.Backdoor, ThreatSeverity.Critical, "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0", 548864, now.AddDays(-4)),
            ("browser_toolbar_setup.exe", @"C:\Users\Public\Downloads\browser_toolbar_setup.exe", "Adware.Win32.BrowseFox.Gen", ThreatCategory.Adware, ThreatSeverity.Medium, "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012", 1286144, now.AddDays(-5)),
            ("usb_autorun_dropper.exe", @"E:\autorun_dropper.exe", "Worm.Win32.Conficker.C", ThreatCategory.Worm, ThreatSeverity.High, "9f2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b", 312320, now.AddDays(-6)),
            ("xmrig_silent_worker.exe", @"C:\ProgramData\Temp\xmrig_silent_worker.exe", "PUA.Win32.CoinMiner.XMR", ThreatCategory.Other, ThreatSeverity.Medium, "c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234", 1942528, now.AddDays(-9))
        };

        foreach (var q in quarantineSeed)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO quarantine_items (id, original_name, original_path, vault_file_path, threat_name, category, severity, sha256, file_size, nonce_base64, tag_base64, status, quarantined_at)
                VALUES ($id, $name, $path, '', $threat, $cat, $sev, $sha, $size, '', '', 'Quarantined', $dt);
                """;
            cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$name", q.Name);
            cmd.Parameters.AddWithValue("$path", q.OrigPath);
            cmd.Parameters.AddWithValue("$threat", q.Threat);
            cmd.Parameters.AddWithValue("$cat", q.Cat.ToString());
            cmd.Parameters.AddWithValue("$sev", q.Sev.ToString());
            cmd.Parameters.AddWithValue("$sha", q.Sha);
            cmd.Parameters.AddWithValue("$size", q.Size);
            cmd.Parameters.AddWithValue("$dt", q.When.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 5. Seed 12 rich activity events across Today, 7 days, and 30 days
        var events = new (ActivityEventType Type, string Title, string Desc, ThreatSeverity Sev, bool Read, DateTime When)[]
        {
            (ActivityEventType.ScanCompleted, "Quét nhanh hoàn tất", "Đã quét 12.480 tệp, không phát hiện mối đe dọa", ThreatSeverity.Low, false, now.AddMinutes(-33)),
            (ActivityEventType.MalwareDetected, "Phát hiện mã độc", "eicar.com - Đã cách ly thành công (SHA-256 Signature)", ThreatSeverity.High, false, now.AddHours(-1).AddMinutes(-6)),
            (ActivityEventType.ScanCompleted, "Quét tùy chọn hoàn tất", "Quét thư mục Downloads: 1.842 tệp, phát hiện 3 mối đe dọa", ThreatSeverity.Medium, false, now.AddHours(-2)),
            (ActivityEventType.FileQuarantined, "Cách ly tệp macro đáng ngờ", "invoice_macro_2025.docm đã mã hóa AES-256-GCM", ThreatSeverity.High, true, now.AddHours(-8)),
            (ActivityEventType.DatabaseUpdated, "Cập nhật cơ sở dữ liệu", "Cập nhật lên phiên bản v2026.12.16 (+20 chữ ký, 6 luật YARA, xác thực Ed25519)", ThreatSeverity.Low, true, now.AddDays(-1).AddHours(-3)),
            (ActivityEventType.FileQuarantined, "Cách ly tệp nguy hiểm", "crack_activator_x64.exe (Ransom.Win32.LockBit.B) đã được cô lập", ThreatSeverity.Critical, true, now.AddDays(-1).AddHours(-5)),
            (ActivityEventType.ProtectionChanged, "Bảo vệ thời gian thực đang bật", "Giám sát tệp tin, tiến trình, mạng và hành vi ransomware đang hoạt động", ThreatSeverity.Low, true, now.AddDays(-2)),
            (ActivityEventType.MalwareDetected, "Cảnh báo Spyware", "keylog_helper.dll khớp chữ ký Spyware.Win32.AgentTesla.K", ThreatSeverity.High, true, now.AddDays(-2).AddHours(-4)),
            (ActivityEventType.FileQuarantined, "Ngăn chặn Backdoor CobaltBeacon", "svchost_updater.exe bị cô lập tự động bởi Heuristic PE + YARA", ThreatSeverity.Critical, true, now.AddDays(-4)),
            (ActivityEventType.ScanCompleted, "Quét toàn bộ hệ thống hoàn tất", "Đã kiểm tra 655.989 tệp trong 15 phút 12 giây", ThreatSeverity.Low, true, now.AddDays(-5)),
            (ActivityEventType.DatabaseUpdated, "Cập nhật chữ ký định kỳ", "Áp dụng gói v2025.01.15 xác thực chữ ký số Ed25519 thành công", ThreatSeverity.Low, true, now.AddDays(-10)),
            (ActivityEventType.SystemInfo, "Khởi tạo CSDL EF Core 10", "Hệ thống đã kích hoạt ràng buộc khóa ngoại (PRAGMA foreign_keys = ON)", ThreatSeverity.Low, true, now.AddDays(-14))
        };

        foreach (var e in events)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO activity_events (id, event_type, title, description, severity, is_read, created_at)
                VALUES ($id, $type, $title, $desc, $sev, $read, $dt);
                """;
            cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$type", e.Type.ToString());
            cmd.Parameters.AddWithValue("$title", e.Title);
            cmd.Parameters.AddWithValue("$desc", e.Desc);
            cmd.Parameters.AddWithValue("$sev", e.Sev.ToString());
            cmd.Parameters.AddWithValue("$read", e.Read ? 1 : 0);
            cmd.Parameters.AddWithValue("$dt", e.When.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 6. Seed 5 exclusions
        var exclusions = new (string Type, string Val, string Reason)[]
        {
            ("Folder", @"C:\Program Files\KryvnixAntivirus", "Thư mục hệ thống của Kryvnix Antivirus"),
            ("Extension", ".pdb", "Biểu tượng gỡ lỗi phát triển phần mềm (.NET / C++)"),
            ("Extension", ".log", "Tệp nhật ký văn bản thuần của hệ thống"),
            ("Folder", @"C:\Windows\System32\DriverStore", "Kho trình điều khiển đã ký số của Microsoft Windows"),
            ("File", @"C:\Windows\System32\notepad.exe", "Tệp đối chứng sạch có chữ ký Authenticode hợp lệ")
        };

        foreach (var ex in exclusions)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO exclusions (id, exclusion_type, value, reason, added_at)
                VALUES ($id, $type, $val, $reason, $dt);
                """;
            cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$type", ex.Type);
            cmd.Parameters.AddWithValue("$val", ex.Val);
            cmd.Parameters.AddWithValue("$reason", ex.Reason);
            cmd.Parameters.AddWithValue("$dt", now.AddDays(-7).ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 7. Seed 5 update history records
        var updates = new (string Ver, int Added, long Total, string Notes, DateTime When)[]
        {
            ("v2026.12.16", 10, 21, "Đồng bộ 20 chữ ký SHA-256 đa danh mục + 6 quy tắc YARA xác thực Ed25519.", now.AddHours(-6)),
            ("v2025.01.15", 12340, 1482640, "Bổ sung chữ ký LockBit 3.0, AgentTesla và quy tắc YARA mới.", now.AddDays(-1).AddHours(-3)),
            ("v2025.01.08", 9820, 1470300, "Tối ưu hóa điểm Heuristic PE và nhận diện Trojan Loader.", now.AddDays(-8)),
            ("v2025.01.01", 15410, 1460480, "Gói chữ ký định kỳ đầu năm xác thực Ed25519.", now.AddDays(-15)),
            ("v2024.12.20", 8420, 1445070, "Cập nhật nhận diện AsyncRAT, RedLineStealer và Polyglot PE Overlay.", now.AddDays(-25))
        };

        foreach (var u in updates)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT INTO update_history (id, version, signatures_added, total_signatures, verified_ed25519, changelog, installed_at)
                VALUES ($id, $ver, $added, $total, 1, $notes, $dt);
                """;
            cmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            cmd.Parameters.AddWithValue("$ver", u.Ver);
            cmd.Parameters.AddWithValue("$added", u.Added);
            cmd.Parameters.AddWithValue("$total", u.Total);
            cmd.Parameters.AddWithValue("$notes", u.Notes);
            cmd.Parameters.AddWithValue("$dt", u.When.ToString("O"));
            await cmd.ExecuteNonQueryAsync(ct);
        }

        // 8. Save default settings & realtime state
        await UpsertSettingAsync(conn, tx, "app_settings_json", JsonSerializer.Serialize(new AppSettings()), ct);
        await UpsertSettingAsync(conn, tx, "realtime_state_json", JsonSerializer.Serialize(new RealtimeProtectionState()), ct);
        await UpsertSettingAsync(conn, tx, "seeded_v1", "true", ct);

        await tx.CommitAsync(ct);
    }

    internal static DateTime? GetRangeStart(TimeRangeFilter range) => range switch
    {
        TimeRangeFilter.Today => DateTime.Today,
        TimeRangeFilter.Last7Days => DateTime.Now.AddDays(-7),
        TimeRangeFilter.Last30Days => DateTime.Now.AddDays(-30),
        _ => null
    };

    public async Task<DashboardStats> GetDashboardStatsAsync(TimeRangeFilter range, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);

        var settings = await LoadSettingsInternalAsync(conn, ct);
        var start = GetRangeStart(range);
        var startIso = start?.ToString("O");

        long totalScanned;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = startIso is null
                ? "SELECT COALESCE(SUM(files_scanned), 0) FROM scan_sessions;"
                : "SELECT COALESCE(SUM(files_scanned), 0) FROM scan_sessions WHERE started_at >= $start;";
            if (startIso is not null) cmd.Parameters.AddWithValue("$start", startIso);
            totalScanned = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
        }

        DateTime? lastScanTime = null;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT MAX(COALESCE(completed_at, started_at)) FROM scan_sessions;";
            var raw = await cmd.ExecuteScalarAsync(ct) as string;
            if (!string.IsNullOrWhiteSpace(raw) && DateTime.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var parsed))
            {
                lastScanTime = parsed;
            }
        }

        int quarantinedCount;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*) FROM quarantine_items WHERE status = 'Quarantined';";
            quarantinedCount = Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
        }

        int activeUnresolved;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*) FROM detections WHERE action_taken = 'Detected';";
            activeUnresolved = Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
        }

        var categoryCounts = new Dictionary<ThreatCategory, int>();
        foreach (var cat in Enum.GetValues<ThreatCategory>())
        {
            categoryCounts[cat] = 0;
        }

        int totalDetections = 0;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = startIso is null
                ? "SELECT category, COUNT(*) FROM detections GROUP BY category;"
                : "SELECT category, COUNT(*) FROM detections WHERE detected_at >= $start GROUP BY category;";
            if (startIso is not null) cmd.Parameters.AddWithValue("$start", startIso);

            await using var reader = await cmd.ExecuteReaderAsync(ct);
            while (await reader.ReadAsync(ct))
            {
                var catRaw = reader.GetString(0);
                var count = reader.GetInt32(1);
                var parsedCat = Enum.TryParse<ThreatCategory>(catRaw, true, out var c) ? c : ThreatCategory.Other;
                categoryCounts[parsedCat] = categoryCounts.GetValueOrDefault(parsedCat) + count;
                totalDetections += count;
            }
        }

        var breakdown = Enum.GetValues<ThreatCategory>()
            .Select(cat => new ThreatCategoryStat
            {
                Category = cat,
                DisplayName = ThreatCategoryMetadata.GetDisplayName(cat),
                Count = categoryCounts[cat],
                Percentage = totalDetections > 0 ? Math.Round(categoryCounts[cat] * 100.0 / totalDetections, 1) : 0.0,
                ColorHex = ThreatCategoryMetadata.GetColorHex(cat)
            })
            .ToList();

        long localSigRows;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT COUNT(*) FROM malware_signatures;";
            localSigRows = Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
        }

        return new DashboardStats
        {
            TotalFilesScanned = totalScanned,
            ThreatsDetected = totalDetections,
            ActiveThreatsCount = activeUnresolved,
            QuarantinedFilesCount = quarantinedCount,
            DatabaseSignaturesCount = localSigRows,
            DatabaseVersion = settings.DatabaseVersion,
            LastScanTime = lastScanTime,
            ThreatBreakdown = breakdown
        };
    }

    public async Task<MalwareSignatureRecord?> FindSignatureBySha256Async(string sha256, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT sha256, threat_name, category, severity, package_version
            FROM malware_signatures
            WHERE LOWER(sha256) = LOWER($sha)
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$sha", sha256);

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;

        return new MalwareSignatureRecord
        {
            Sha256 = reader.GetString(0),
            ThreatName = reader.GetString(1),
            Category = Enum.TryParse<ThreatCategory>(reader.GetString(2), true, out var cat) ? cat : ThreatCategory.Other,
            Severity = Enum.TryParse<ThreatSeverity>(reader.GetString(3), true, out var sev) ? sev : ThreatSeverity.High,
            PackageVersion = reader.GetString(4)
        };
    }

    public async Task<long> GetTotalSignatureCountAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM malware_signatures;";
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task RecordScanSessionAsync(ScanSummary summary, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO scan_sessions (id, scan_mode, target_path, files_scanned, threats_found, duration_ms, status, started_at, completed_at)
            VALUES ($id, $mode, $target, $files, $threats, $dur, $status, $start, $end)
            ON CONFLICT(id) DO UPDATE SET
                scan_mode = excluded.scan_mode,
                target_path = excluded.target_path,
                files_scanned = excluded.files_scanned,
                threats_found = excluded.threats_found,
                duration_ms = excluded.duration_ms,
                status = excluded.status,
                started_at = excluded.started_at,
                completed_at = excluded.completed_at;
            """;
        cmd.Parameters.AddWithValue("$id", summary.SessionId);
        cmd.Parameters.AddWithValue("$mode", summary.Mode.ToString());
        cmd.Parameters.AddWithValue("$target", summary.TargetPath);
        cmd.Parameters.AddWithValue("$files", summary.FilesScanned);
        cmd.Parameters.AddWithValue("$threats", summary.ThreatsFound);
        cmd.Parameters.AddWithValue("$dur", (long)summary.Duration.TotalMilliseconds);
        cmd.Parameters.AddWithValue("$status", summary.Status);
        cmd.Parameters.AddWithValue("$start", summary.StartedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$end", summary.CompletedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<DetectionItem>> GetDetectionsAsync(int limit = 200, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, scan_session_id, file_name, file_path, sha256, threat_name, category, severity, detection_method, heuristic_score, file_size, action_taken, detected_at
            FROM detections
            ORDER BY detected_at DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$limit", limit);

        var items = new List<DetectionItem>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new DetectionItem
            {
                Id = reader.GetString(0),
                ScanSessionId = reader.IsDBNull(1) ? null : reader.GetString(1),
                FileName = reader.GetString(2),
                FilePath = reader.GetString(3),
                Sha256 = reader.GetString(4),
                ThreatName = reader.GetString(5),
                Category = Enum.TryParse<ThreatCategory>(reader.GetString(6), true, out var cat) ? cat : ThreatCategory.Other,
                Severity = Enum.TryParse<ThreatSeverity>(reader.GetString(7), true, out var sev) ? sev : ThreatSeverity.High,
                DetectionMethod = reader.GetString(8),
                HeuristicScore = reader.GetInt32(9),
                FileSize = reader.GetInt64(10),
                ActionTaken = reader.GetString(11),
                DetectedAt = DateTime.Parse(reader.GetString(12), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            });
        }

        return items;
    }


    public async Task RecordDetectionAsync(DetectionItem item, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        if (!string.IsNullOrWhiteSpace(item.ScanSessionId))
        {
            await using var ensureSession = conn.CreateCommand();
            ensureSession.CommandText = """
                INSERT OR IGNORE INTO scan_sessions (id, scan_mode, target_path, files_scanned, threats_found, duration_ms, status, started_at)
                VALUES ($sid, 'Custom', '', 0, 0, 0, 'Running', $dt);
                """;
            ensureSession.Parameters.AddWithValue("$sid", item.ScanSessionId);
            ensureSession.Parameters.AddWithValue("$dt", item.DetectedAt.ToString("O"));
            await ensureSession.ExecuteNonQueryAsync(ct);
        }

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO detections (id, scan_session_id, file_name, file_path, sha256, threat_name, category, severity, detection_method, heuristic_score, file_size, action_taken, detected_at)
            VALUES ($id, $sid, $fname, $fpath, $sha, $tname, $cat, $sev, $method, $hscore, $fsize, $action, $dt);
            """;
        cmd.Parameters.AddWithValue("$id", item.Id);
        cmd.Parameters.AddWithValue("$sid", (object?)item.ScanSessionId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$fname", item.FileName);
        cmd.Parameters.AddWithValue("$fpath", item.FilePath);
        cmd.Parameters.AddWithValue("$sha", item.Sha256);
        cmd.Parameters.AddWithValue("$tname", item.ThreatName);
        cmd.Parameters.AddWithValue("$cat", item.Category.ToString());
        cmd.Parameters.AddWithValue("$sev", item.Severity.ToString());
        cmd.Parameters.AddWithValue("$method", item.DetectionMethod);
        cmd.Parameters.AddWithValue("$hscore", item.HeuristicScore);
        cmd.Parameters.AddWithValue("$fsize", item.FileSize);
        cmd.Parameters.AddWithValue("$action", item.ActionTaken);
        cmd.Parameters.AddWithValue("$dt", item.DetectedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateDetectionActionAsync(string detectionId, string actionTaken, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE detections SET action_taken = $action WHERE id = $id;";
        cmd.Parameters.AddWithValue("$action", actionTaken);
        cmd.Parameters.AddWithValue("$id", detectionId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<int> GetActiveUnresolvedThreatCountAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM detections WHERE action_taken = 'Detected';";
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task<List<QuarantineItem>> GetQuarantineItemsAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, original_name, original_path, vault_file_path, threat_name, category, severity, sha256, file_size, nonce_base64, tag_base64, status, quarantined_at
            FROM quarantine_items
            WHERE status = 'Quarantined'
            ORDER BY quarantined_at DESC;
            """;

        var list = new List<QuarantineItem>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            list.Add(new QuarantineItem
            {
                Id = reader.GetString(0),
                OriginalName = reader.GetString(1),
                OriginalPath = reader.GetString(2),
                VaultFilePath = reader.GetString(3),
                ThreatName = reader.GetString(4),
                Category = Enum.TryParse<ThreatCategory>(reader.GetString(5), true, out var cat) ? cat : ThreatCategory.Other,
                Severity = Enum.TryParse<ThreatSeverity>(reader.GetString(6), true, out var sev) ? sev : ThreatSeverity.High,
                Sha256 = reader.GetString(7),
                FileSize = reader.GetInt64(8),
                NonceBase64 = reader.GetString(9),
                TagBase64 = reader.GetString(10),
                Status = reader.GetString(11),
                QuarantinedAt = DateTime.Parse(reader.GetString(12), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            });
        }

        return list;
    }

    public async Task AddQuarantineItemAsync(QuarantineItem item, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR REPLACE INTO quarantine_items (id, original_name, original_path, vault_file_path, threat_name, category, severity, sha256, file_size, nonce_base64, tag_base64, status, quarantined_at)
            VALUES ($id, $name, $path, $vpath, $threat, $cat, $sev, $sha, $size, $nonce, $tag, $status, $dt);
            """;
        cmd.Parameters.AddWithValue("$id", item.Id);
        cmd.Parameters.AddWithValue("$name", item.OriginalName);
        cmd.Parameters.AddWithValue("$path", item.OriginalPath);
        cmd.Parameters.AddWithValue("$vpath", item.VaultFilePath);
        cmd.Parameters.AddWithValue("$threat", item.ThreatName);
        cmd.Parameters.AddWithValue("$cat", item.Category.ToString());
        cmd.Parameters.AddWithValue("$sev", item.Severity.ToString());
        cmd.Parameters.AddWithValue("$sha", item.Sha256);
        cmd.Parameters.AddWithValue("$size", item.FileSize);
        cmd.Parameters.AddWithValue("$nonce", item.NonceBase64);
        cmd.Parameters.AddWithValue("$tag", item.TagBase64);
        cmd.Parameters.AddWithValue("$status", item.Status);
        cmd.Parameters.AddWithValue("$dt", item.QuarantinedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RemoveQuarantineItemAsync(string quarantineId, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM quarantine_items WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", quarantineId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Escapes SQLite LIKE wildcards (%, _, \) so user search input is treated strictly as literal text.</summary>
    public static string EscapeLikePattern(string input)
    {
        return input
            .Replace("\\", "\\\\")
            .Replace("%", "\\%")
            .Replace("_", "\\_");
    }

    public async Task<List<ActivityEvent>> GetActivityEventsAsync(
        int limit = 100,
        ActivityEventType? typeFilter = null,
        TimeRangeFilter range = TimeRangeFilter.AllTime,
        string? searchText = null,
        CancellationToken ct = default)
    {
        limit = Math.Clamp(limit, 1, 1000);
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();

        var start = GetRangeStart(range);
        var hasSearch = !string.IsNullOrWhiteSpace(searchText);
        var escapedSearch = hasSearch ? $"%{EscapeLikePattern(searchText!.Trim().ToLowerInvariant())}%" : null;

        // Fully static parameterized SQL (zero dynamic SQL string interpolation + LIKE wildcard escaping)
        cmd.CommandText = """
            SELECT id, event_type, title, description, severity, is_read, created_at
            FROM activity_events
            WHERE ($start IS NULL OR created_at >= $start)
              AND ($type IS NULL OR event_type = $type)
              AND ($q IS NULL OR LOWER(title) LIKE $q ESCAPE '\' OR LOWER(description) LIKE $q ESCAPE '\')
            ORDER BY created_at DESC
            LIMIT $limit;
            """;
        cmd.Parameters.AddWithValue("$start", (object?)start?.ToString("O") ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$type", (object?)typeFilter?.ToString() ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$q", (object?)escapedSearch ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$limit", limit);

        var items = new List<ActivityEvent>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add(new ActivityEvent
            {
                Id = reader.GetString(0),
                EventType = Enum.TryParse<ActivityEventType>(reader.GetString(1), true, out var t) ? t : ActivityEventType.SystemInfo,
                Title = reader.GetString(2),
                Description = reader.GetString(3),
                Severity = Enum.TryParse<ThreatSeverity>(reader.GetString(4), true, out var s) ? s : ThreatSeverity.Low,
                IsRead = reader.GetInt32(5) == 1,
                CreatedAt = DateTime.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            });
        }

        return items;
    }

    /// <summary>
    /// Queries ActivityEvents using Entity Framework Core (LINQ to Entities) with custom date-range filtering.
    /// </summary>
    public async Task<List<ActivityEvent>> GetActivityEventsByDateRangeAsync(
        DateTime? fromDate,
        DateTime? toDate,
        ActivityEventType? typeFilter = null,
        string? searchText = null,
        int limit = 300,
        CancellationToken ct = default)
    {
        limit = Math.Clamp(limit, 1, 1000);
        await InitializeAsync(ct);
        await using var ctx = CreateEfContext();

        IQueryable<ActivityEventEntity> query = ctx.ActivityEvents.AsNoTracking();
        if (typeFilter is not null)
        {
            var typeStr = typeFilter.Value.ToString();
            query = query.Where(e => e.EventType == typeStr);
        }

        if (!string.IsNullOrWhiteSpace(searchText))
        {
            var q = searchText.Trim().ToLowerInvariant();
            query = query.Where(e => e.Title.ToLower().Contains(q) || e.Description.ToLower().Contains(q));
        }

        var rows = await query.OrderByDescending(e => e.CreatedAt).Take(limit * 2).ToListAsync(ct);
        var fromBound = fromDate?.Date;
        var toBound = toDate?.Date.AddDays(1).AddTicks(-1);

        var result = new List<ActivityEvent>();
        foreach (var r in rows)
        {
            var created = DateTime.TryParse(r.CreatedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt)
                ? dt
                : DateTime.Now;
            if (fromBound is not null && created < fromBound.Value) continue;
            if (toBound is not null && created > toBound.Value) continue;

            result.Add(new ActivityEvent
            {
                Id = r.Id,
                EventType = Enum.TryParse<ActivityEventType>(r.EventType, true, out var t) ? t : ActivityEventType.SystemInfo,
                Title = r.Title,
                Description = r.Description,
                Severity = Enum.TryParse<ThreatSeverity>(r.Severity, true, out var s) ? s : ThreatSeverity.Low,
                IsRead = r.IsRead == 1,
                CreatedAt = created
            });
            if (result.Count >= limit) break;
        }
        return result;
    }

    /// <summary>
    /// Queries ScanSessions with their related Detections via EF Core Eager Loading (.Include).
    /// </summary>
    public async Task<List<ScanSummary>> GetRecentScanSessionsAsync(int limit = 50, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var ctx = CreateEfContext();

        var sessions = await ctx.ScanSessions
            .AsNoTracking()
            .Include(s => s.Detections)
            .OrderByDescending(s => s.StartedAt)
            .Take(limit)
            .ToListAsync(ct);

        return sessions.Select(s => new ScanSummary
        {
            SessionId = s.Id,
            Mode = Enum.TryParse<ScanMode>(s.ScanMode, true, out var m) ? m : ScanMode.Quick,
            TargetPath = s.TargetPath,
            FilesScanned = s.FilesScanned,
            ThreatsFound = s.ThreatsFound,
            Duration = TimeSpan.FromMilliseconds(s.DurationMs),
            Status = s.Status,
            StartedAt = DateTime.TryParse(s.StartedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var st) ? st : DateTime.Now,
            CompletedAt = !string.IsNullOrWhiteSpace(s.CompletedAt) && DateTime.TryParse(s.CompletedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var co) ? co : DateTime.Now,
            Detections = s.Detections.Select(d => new DetectionItem
            {
                Id = d.Id,
                ScanSessionId = d.ScanSessionId,
                FileName = d.FileName,
                FilePath = d.FilePath,
                Sha256 = d.Sha256,
                ThreatName = d.ThreatName,
                Category = Enum.TryParse<ThreatCategory>(d.Category, true, out var c) ? c : ThreatCategory.Other,
                Severity = Enum.TryParse<ThreatSeverity>(d.Severity, true, out var sv) ? sv : ThreatSeverity.High,
                DetectionMethod = d.DetectionMethod,
                HeuristicScore = d.HeuristicScore,
                FileSize = d.FileSize,
                ActionTaken = d.ActionTaken,
                DetectedAt = DateTime.TryParse(d.DetectedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dd) ? dd : DateTime.Now
            }).ToList()
        }).ToList();
    }

    public async Task<List<LocalYaraRuleRecord>> GetYaraRulesAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var ctx = CreateEfContext();
        var rows = await ctx.YaraRules.AsNoTracking().OrderBy(y => y.RuleName).ToListAsync(ct);
        return rows.Select(r => new LocalYaraRuleRecord
        {
            Id = r.Id.ToString(CultureInfo.InvariantCulture),
            RuleName = r.RuleName,
            Category = r.Category,
            Severity = Enum.TryParse<ThreatSeverity>(r.Severity, true, out var s) ? s : ThreatSeverity.High,
            RuleSource = r.RuleSource,
            Enabled = r.Enabled == 1,
            UpdatedAt = DateTime.TryParse(r.UpdatedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var dt) ? dt : DateTime.Now
        }).ToList();
    }

    public async Task UpsertYaraRulesAsync(IEnumerable<LocalYaraRuleRecord> rules, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var ctx = CreateEfContext();
        foreach (var rule in rules)
        {
            var existing = await ctx.YaraRules.FirstOrDefaultAsync(r => r.RuleName == rule.RuleName, ct);
            if (existing is null)
            {
                ctx.YaraRules.Add(new YaraRuleEntity
                {
                    RuleName = rule.RuleName,
                    Category = rule.Category,
                    Severity = rule.Severity.ToString(),
                    RuleSource = rule.RuleSource,
                    Enabled = rule.Enabled ? 1 : 0,
                    UpdatedAt = rule.UpdatedAt.ToString("O")
                });
            }
            else
            {
                existing.Category = rule.Category;
                existing.Severity = rule.Severity.ToString();
                existing.RuleSource = rule.RuleSource;
                existing.Enabled = rule.Enabled ? 1 : 0;
                existing.UpdatedAt = rule.UpdatedAt.ToString("O");
            }
        }
        await ctx.SaveChangesAsync(ct);
    }

    public async Task AddActivityEventAsync(ActivityEvent ev, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO activity_events (id, event_type, title, description, severity, is_read, created_at)
            VALUES ($id, $type, $title, $desc, $sev, $read, $dt);
            """;
        cmd.Parameters.AddWithValue("$id", ev.Id);
        cmd.Parameters.AddWithValue("$type", ev.EventType.ToString());
        cmd.Parameters.AddWithValue("$title", ev.Title);
        cmd.Parameters.AddWithValue("$desc", ev.Description);
        cmd.Parameters.AddWithValue("$sev", ev.Severity.ToString());
        cmd.Parameters.AddWithValue("$read", ev.IsRead ? 1 : 0);
        cmd.Parameters.AddWithValue("$dt", ev.CreatedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task MarkAllEventsReadAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE activity_events SET is_read = 1 WHERE is_read = 0;";
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task ClearActivityEventsAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM activity_events;";
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<ExclusionItem>> GetExclusionsAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, exclusion_type, value, reason, added_at FROM exclusions ORDER BY added_at DESC;";

        var list = new List<ExclusionItem>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            list.Add(new ExclusionItem
            {
                Id = reader.GetString(0),
                ExclusionType = reader.GetString(1),
                Value = reader.GetString(2),
                Reason = reader.GetString(3),
                AddedAt = DateTime.Parse(reader.GetString(4), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            });
        }

        return list;
    }

    public async Task AddExclusionAsync(ExclusionItem exclusion, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT OR IGNORE INTO exclusions (id, exclusion_type, value, reason, added_at)
            VALUES ($id, $type, $val, $reason, $dt);
            """;
        cmd.Parameters.AddWithValue("$id", exclusion.Id);
        cmd.Parameters.AddWithValue("$type", exclusion.ExclusionType);
        cmd.Parameters.AddWithValue("$val", exclusion.Value);
        cmd.Parameters.AddWithValue("$reason", exclusion.Reason);
        cmd.Parameters.AddWithValue("$dt", exclusion.AddedAt.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task RemoveExclusionAsync(string exclusionId, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM exclusions WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", exclusionId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<UpdateHistoryItem>> GetUpdateHistoryAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, version, signatures_added, total_signatures, verified_ed25519, changelog, installed_at
            FROM update_history
            ORDER BY installed_at DESC;
            """;

        var list = new List<UpdateHistoryItem>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            list.Add(new UpdateHistoryItem
            {
                Id = reader.GetString(0),
                Version = reader.GetString(1),
                SignaturesAdded = reader.GetInt32(2),
                TotalSignatures = reader.GetInt64(3),
                VerifiedEd25519 = reader.GetInt32(4) == 1,
                Changelog = reader.GetString(5),
                InstalledAt = DateTime.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
            });
        }

        return list;
    }

    public async Task<(int Inserted, long Total)> ApplySignatureUpdateTransactionAsync(
        string newVersion,
        List<MalwareSignatureRecord> newSignatures,
        string changelog,
        bool verifiedEd25519,
        CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        var settings = await LoadSettingsInternalAsync(conn, ct);
        var now = DateTime.Now;

        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);

        int insertedCount = 0;
        foreach (var sig in newSignatures)
        {
            await using var cmd = conn.CreateCommand();
            cmd.Transaction = tx;
            cmd.CommandText = """
                INSERT OR IGNORE INTO malware_signatures (sha256, threat_name, category, severity, package_version, added_at)
                VALUES ($sha, $name, $cat, $sev, $ver, $dt);
                """;
            cmd.Parameters.AddWithValue("$sha", sig.Sha256);
            cmd.Parameters.AddWithValue("$name", sig.ThreatName);
            cmd.Parameters.AddWithValue("$cat", sig.Category.ToString());
            cmd.Parameters.AddWithValue("$sev", sig.Severity.ToString());
            cmd.Parameters.AddWithValue("$ver", newVersion);
            cmd.Parameters.AddWithValue("$dt", now.ToString("O"));
            insertedCount += await cmd.ExecuteNonQueryAsync(ct);
        }

        long totalRows;
        await using (var countCmd = conn.CreateCommand())
        {
            countCmd.Transaction = tx;
            countCmd.CommandText = "SELECT COUNT(*) FROM malware_signatures;";
            totalRows = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct));
        }

        settings.DatabaseVersion = newVersion;
        settings.HasPendingUpdate = false;

        await UpsertSettingAsync(conn, tx, "app_settings_json", JsonSerializer.Serialize(settings), ct);

        await using (var histCmd = conn.CreateCommand())
        {
            histCmd.Transaction = tx;
            histCmd.CommandText = """
                INSERT INTO update_history (id, version, signatures_added, total_signatures, verified_ed25519, changelog, installed_at)
                VALUES ($id, $ver, $added, $total, $ed, $notes, $dt);
                """;
            histCmd.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            histCmd.Parameters.AddWithValue("$ver", newVersion);
            histCmd.Parameters.AddWithValue("$added", insertedCount);
            histCmd.Parameters.AddWithValue("$total", totalRows);
            histCmd.Parameters.AddWithValue("$ed", verifiedEd25519 ? 1 : 0);
            histCmd.Parameters.AddWithValue("$notes", changelog);
            histCmd.Parameters.AddWithValue("$dt", now.ToString("O"));
            await histCmd.ExecuteNonQueryAsync(ct);
        }

        await tx.CommitAsync(ct);
        return (insertedCount, totalRows);
    }

    public async Task<AppSettings> LoadSettingsAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        return await LoadSettingsInternalAsync(conn, ct);
    }

    private async Task<AppSettings> LoadSettingsInternalAsync(SqliteConnection conn, CancellationToken ct)
    {
        var raw = await GetSettingValueAsync(conn, "app_settings_json", ct);
        if (string.IsNullOrWhiteSpace(raw)) return new AppSettings();
        return JsonSerializer.Deserialize<AppSettings>(raw) ?? new AppSettings();
    }

    public async Task SaveSettingsAsync(AppSettings settings, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
        await UpsertSettingAsync(conn, tx, "app_settings_json", JsonSerializer.Serialize(settings), ct);
        await tx.CommitAsync(ct);
    }

    public async Task<RealtimeProtectionState> LoadRealtimeStateAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        var raw = await GetSettingValueAsync(conn, "realtime_state_json", ct);
        if (string.IsNullOrWhiteSpace(raw)) return new RealtimeProtectionState();
        return JsonSerializer.Deserialize<RealtimeProtectionState>(raw) ?? new RealtimeProtectionState();
    }

    public async Task SaveRealtimeStateAsync(RealtimeProtectionState state, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
        await UpsertSettingAsync(conn, tx, "realtime_state_json", JsonSerializer.Serialize(state), ct);
        await tx.CommitAsync(ct);
    }

    public async Task EnqueueSyncPayloadAsync(string endpoint, string payloadJson, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO sync_queue (endpoint, payload_json, retry_count, created_at)
            VALUES ($ep, $json, 0, $dt);
            """;
        cmd.Parameters.AddWithValue("$ep", endpoint);
        cmd.Parameters.AddWithValue("$json", payloadJson);
        cmd.Parameters.AddWithValue("$dt", DateTime.Now.ToString("O"));
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<List<(long Id, string Endpoint, string PayloadJson)>> GetPendingSyncPayloadsAsync(int limit = 50, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, endpoint, payload_json FROM sync_queue ORDER BY id ASC LIMIT $limit;";
        cmd.Parameters.AddWithValue("$limit", limit);

        var items = new List<(long, string, string)>();
        await using var reader = await cmd.ExecuteReaderAsync(ct);
        while (await reader.ReadAsync(ct))
        {
            items.Add((reader.GetInt64(0), reader.GetString(1), reader.GetString(2)));
        }
        return items;
    }


    public async Task DeleteSyncPayloadAsync(long id, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "DELETE FROM sync_queue WHERE id = $id;";
        cmd.Parameters.AddWithValue("$id", id);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<int> GetPendingSyncCountAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM sync_queue;";
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct));
    }

    public async Task<UserAccount?> GetUserByUsernameOrEmailAsync(string identifier, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, full_name, username, email, password_hash, role, created_at, last_login_at
            FROM local_users
            WHERE LOWER(username) = LOWER($ident) OR LOWER(email) = LOWER($ident)
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$ident", identifier.Trim());

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;
        return ReadUserAccount(reader);
    }

    public async Task<UserAccount?> GetUserByIdAsync(string userId, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT id, full_name, username, email, password_hash, role, created_at, last_login_at
            FROM local_users
            WHERE id = $id
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$id", userId);

        await using var reader = await cmd.ExecuteReaderAsync(ct);
        if (!await reader.ReadAsync(ct)) return null;
        return ReadUserAccount(reader);
    }

    public async Task<bool> UsernameOrEmailExistsAsync(string username, string email, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT COUNT(*) FROM local_users
            WHERE LOWER(username) = LOWER($u) OR LOWER(email) = LOWER($e);
            """;
        cmd.Parameters.AddWithValue("$u", username.Trim());
        cmd.Parameters.AddWithValue("$e", email.Trim());
        return Convert.ToInt32(await cmd.ExecuteScalarAsync(ct)) > 0;
    }

    public async Task CreateUserAsync(UserAccount user, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO local_users (id, full_name, username, email, password_hash, role, created_at, last_login_at)
            VALUES ($id, $name, $uname, $email, $hash, $role, $created, $last);
            """;
        cmd.Parameters.AddWithValue("$id", user.Id);
        cmd.Parameters.AddWithValue("$name", user.FullName);
        cmd.Parameters.AddWithValue("$uname", user.Username);
        cmd.Parameters.AddWithValue("$email", user.Email);
        cmd.Parameters.AddWithValue("$hash", user.PasswordHash);
        cmd.Parameters.AddWithValue("$role", user.Role);
        cmd.Parameters.AddWithValue("$created", user.CreatedAt.ToString("O"));
        cmd.Parameters.AddWithValue("$last", (object?)user.LastLoginAt?.ToString("O") ?? DBNull.Value);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateUserLastLoginAsync(string userId, DateTime loginTime, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE local_users SET last_login_at = $dt WHERE id = $id;";
        cmd.Parameters.AddWithValue("$dt", loginTime.ToString("O"));
        cmd.Parameters.AddWithValue("$id", userId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task UpdateUserPasswordHashAsync(string userId, string newPasswordHash, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "UPDATE local_users SET password_hash = $hash WHERE id = $id;";
        cmd.Parameters.AddWithValue("$hash", newPasswordHash);
        cmd.Parameters.AddWithValue("$id", userId);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    public async Task<string?> GetActiveSessionUserIdAsync(CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        var val = await GetSettingValueAsync(conn, "active_session_user_id", ct);
        return string.IsNullOrWhiteSpace(val) ? null : val;
    }

    public async Task SetActiveSessionUserIdAsync(string? userId, CancellationToken ct = default)
    {
        await InitializeAsync(ct);
        await using var conn = await OpenConnectionAsync(ct);
        await using var tx = (SqliteTransaction)await conn.BeginTransactionAsync(ct);
        await UpsertSettingAsync(conn, tx, "active_session_user_id", userId ?? string.Empty, ct);
        await tx.CommitAsync(ct);
    }

    private static UserAccount ReadUserAccount(SqliteDataReader reader) => new()
    {
        Id = reader.GetString(0),
        FullName = reader.GetString(1),
        Username = reader.GetString(2),
        Email = reader.GetString(3),
        PasswordHash = reader.GetString(4),
        Role = reader.GetString(5),
        CreatedAt = DateTime.Parse(reader.GetString(6), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind),
        LastLoginAt = reader.IsDBNull(7) ? null : DateTime.Parse(reader.GetString(7), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind)
    };

    private static async Task<string?> GetSettingValueAsync(SqliteConnection conn, string key, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT value FROM app_settings WHERE key = $key LIMIT 1;";
        cmd.Parameters.AddWithValue("$key", key);
        return await cmd.ExecuteScalarAsync(ct) as string;
    }

    private static async Task UpsertSettingAsync(SqliteConnection conn, SqliteTransaction tx, string key, string value, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = """
            INSERT INTO app_settings (key, value) VALUES ($key, $val)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value;
            """;
        cmd.Parameters.AddWithValue("$key", key);
        cmd.Parameters.AddWithValue("$val", value);
        await cmd.ExecuteNonQueryAsync(ct);
    }
}
