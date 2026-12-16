using System.Globalization;
using System.Security.Cryptography;
using KryvnixAntivirus.Api.Data;
using KryvnixAntivirus.Api.Entities;
using Microsoft.EntityFrameworkCore;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace KryvnixAntivirus.Api.Services;

/// <summary>
/// Business Logic Layer (BLL) — uses EF Core DbContext (LINQ to Entities + Eager Loading)
/// together with PBKDF2-SHA256 authentication and Ed25519 signature package signing.
/// </summary>
public sealed class CentralSecurityService
{
    private readonly IDbContextFactory<CentralDbContext> _dbFactory;
    private readonly Ed25519PrivateKeyParameters _edPrivate;
    private readonly Ed25519PublicKeyParameters _edPublic;
    private readonly IConfiguration _config;
    private readonly ILogger<CentralSecurityService> _log;

    public CentralSecurityService(
        IDbContextFactory<CentralDbContext> dbFactory,
        IConfiguration config,
        ILogger<CentralSecurityService> log)
    {
        _dbFactory = dbFactory;
        _config = config;
        _log = log;

        var dbPath = config["DatabasePath"] ?? Path.Combine(AppContext.BaseDirectory, "kryvnix_central.db");
        var dbDir = Path.GetDirectoryName(Path.GetFullPath(dbPath))!;
        Directory.CreateDirectory(dbDir);

        var keyPath = config["Updates:SigningKeyPath"];
        if (string.IsNullOrWhiteSpace(keyPath)) keyPath = Path.Combine(dbDir, "kryvnix_update_signing.key");
        if (File.Exists(keyPath))
        {
            var seed = Convert.FromBase64String(File.ReadAllText(keyPath).Trim());
            _edPrivate = new Ed25519PrivateKeyParameters(seed, 0);
        }
        else
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            _edPrivate = new Ed25519PrivateKeyParameters(seed, 0);
            var keyDir = Path.GetDirectoryName(Path.GetFullPath(keyPath));
            if (!string.IsNullOrEmpty(keyDir)) Directory.CreateDirectory(keyDir);
            File.WriteAllText(keyPath, Convert.ToBase64String(seed));
            _log.LogInformation("Generated new Ed25519 update-signing key at {KeyPath}", keyPath);
        }
        _edPublic = _edPrivate.GeneratePublicKey();
    }

    public string PublicKeyBase64 => Convert.ToBase64String(_edPublic.GetEncoded());

    public (string SignatureBase64, string PublicKeyBase64) SignPayloadEd25519(byte[] payload)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, _edPrivate);
        signer.BlockUpdate(payload, 0, payload.Length);
        return (Convert.ToBase64String(signer.GenerateSignature()), PublicKeyBase64);
    }

    public async Task InitializeAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        await ctx.Database.EnsureCreatedAsync();

        if (!await ctx.Users.AnyAsync())
        {
            var seedPwd = _config["Seed:AdminPassword"];
            if (string.IsNullOrWhiteSpace(seedPwd))
            {
                seedPwd = "KryvnixAdmin@2026";
                _log.LogWarning("Seed:AdminPassword is not configured; seeding admin with the default password. Change it before any real deployment.");
            }
            await CreateUserAsync("admin", "admin@kryvnix.io", "Security Administrator", seedPwd, "Admin");
            await CreateUserAsync("analyst", "analyst@kryvnix.io", "SOC Malware Analyst", "Kryvnix@2026", "Analyst");
            await CreateUserAsync("sinhvien", "sinhvien@kryvnix.io", "Sinh viên Demo LT-Win", "Kryvnix@2026", "Standard");

            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-DESKTOP-MAIN", "WORKSTATION-01", "Windows 11 Pro 24H2", "3.0.0", "v2026.12.16", true));
            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-FINANCE-02", "FINANCE-PC-02", "Windows 11 Enterprise", "3.0.0", "v2026.12.16", true));
            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-LAB-03", "MALWARE-LAB-03", "Windows 10 Pro", "3.0.0", "v2025.01.15", false));
            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-HR-04", "HR-LAPTOP-04", "Windows 11 Pro", "3.0.0", "v2026.12.16", true));
            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-DEV-05", "DEV-SERVER-05", "Windows Server 2022", "3.0.0", "v2026.12.16", true));
            await UpsertDeviceHeartbeatAsync(new HeartbeatRequest("KRV-GW-06", "GATEWAY-WIN-06", "Windows 11 Enterprise", "3.0.0", "v2026.12.16", true));

            await AddSignatureAsync(new CreateSignatureRequest("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File", "Trojan", "High"));
            await AddSignatureAsync(new CreateSignatureRequest("ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa", "Ransom.Win32.WannaCry.Gen", "Ransomware", "Critical"));
            await AddSignatureAsync(new CreateSignatureRequest("24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", "Ransom.Win32.LockBit.B", "Ransomware", "Critical"));
            await AddSignatureAsync(new CreateSignatureRequest("8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12", "Spyware.Win32.AgentTesla.K", "Spyware", "High"));
            await AddSignatureAsync(new CreateSignatureRequest("9f2a3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b", "Worm.Win32.Conficker.C", "Worm", "High"));
            await AddSignatureAsync(new CreateSignatureRequest("a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0", "Backdoor.Win64.CobaltBeacon.A", "Backdoor", "Critical"));
            await AddSignatureAsync(new CreateSignatureRequest("b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012", "Adware.Win32.BrowseFox.Gen", "Adware", "Medium"));
            await AddSignatureAsync(new CreateSignatureRequest("c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef01234", "PUA.Win32.CoinMiner.XMR", "Other", "Medium"));
            await AddSignatureAsync(new CreateSignatureRequest("d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456", "Trojan.Downloader.VBA.Gen", "Trojan", "High"));
            await AddSignatureAsync(new CreateSignatureRequest("e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345678", "Trojan.Win32.Emotet.Loader", "Trojan", "Critical"));
            await AddSignatureAsync(new CreateSignatureRequest("f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789a", "Ransom.Win64.BlackCat.ALPHV", "Ransomware", "Critical"));
            await AddSignatureAsync(new CreateSignatureRequest("3a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456789ab12cd34e", "Backdoor.Win32.AsyncRAT.D", "Backdoor", "Critical"));

            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Ransomware_Note", "Ransomware", "Critical", "rule Kryvnix_Ransomware_Note { strings: $a = \"YOUR FILES HAVE BEEN ENCRYPTED\" nocase condition: $a }"));
            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Encoded_PowerShell", "Trojan", "High", "rule Kryvnix_Encoded_PowerShell { strings: $a = \"powershell -enc \" nocase condition: $a }"));
            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Process_Injection_API", "Trojan", "Critical", "rule Kryvnix_Process_Injection_API { strings: $a = \"VirtualAllocEx\" $b = \"WriteProcessMemory\" $c = \"CreateRemoteThread\" condition: all of them }"));
            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Credential_Dumper", "Spyware", "Critical", "rule Kryvnix_Credential_Dumper { strings: $a = \"sekurlsa::logonpasswords\" nocase condition: $a }"));
            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Reverse_Shell", "Backdoor", "Critical", "rule Kryvnix_Reverse_Shell { strings: $a = \"/bin/sh -i >& /dev/tcp/\" condition: $a }"));
            await AddYaraRuleAsync(new CreateYaraRequest("Kryvnix_Demo_Signature", "Trojan", "High", "rule Kryvnix_Demo_Signature { strings: $a = \"DEMO_MALWARE_SIGNATURE\" nocase condition: $a }"));

            await AddDetectionAsync(new DetectionReportRequest("KRV-DESKTOP-MAIN", "eicar.com", @"C:\Users\Public\Downloads\eicar.com", "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", "EICAR-Test-File", "Trojan", "High", "SHA-256 Signature", 100, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-LAB-03", "lockbit_sim.exe", @"C:\Temp\lockbit_sim.exe", "24d004a104d4d54034dbcffc2a4b19a11f39008a575aa614ea04703480b1022c", "Ransom.Win32.LockBit.B", "Ransomware", "Critical", "Offline AI PE Classifier", 94, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-FINANCE-02", "invoice_macro_2025.docm", @"C:\Users\Public\Documents\invoice_macro_2025.docm", "d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0123456", "Trojan.Downloader.VBA.Gen", "Trojan", "High", "Archive Deep Scan", 88, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-HR-04", "keylog_helper.dll", @"C:\ProgramData\Temp\keylog_helper.dll", "8c5d9e2c8a3b4f7e6a1d0c9b2e4f8a7c6d5e3f1a2b4c6d8e0f1a3b5c7d9e0f12", "Spyware.Win32.AgentTesla.K", "Spyware", "High", "SHA-256 Signature", 100, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-DEV-05", "svchost_updater.exe", @"C:\ProgramData\Cache\svchost_updater.exe", "a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0", "Backdoor.Win64.CobaltBeacon.A", "Backdoor", "Critical", "YARA Rule", 96, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-GW-06", "AnhDemo_GiaMao.jpg", @"C:\Demo\AnhDemo_GiaMao.jpg", "44d88612fea8a8f36de82e1278abb02f44d88612fea8a8f36de82e1278abb02f", "Heuristic.Polyglot.JPEG.PE", "Trojan", "High", "PE 7-Step Static", 79, "Detected"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-DESKTOP-MAIN", "browser_toolbar_setup.exe", @"C:\Users\Public\Downloads\browser_toolbar_setup.exe", "b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012", "Adware.Win32.BrowseFox.Gen", "Adware", "Medium", "SHA-256 Signature", 100, "Quarantined"));
            await AddDetectionAsync(new DetectionReportRequest("KRV-LAB-03", "Demo_Injection_YARA.exe", @"C:\Demo\Demo_Injection_YARA.exe", "e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345678", "YARA.Kryvnix_Process_Injection_API", "Trojan", "Critical", "YARA + Import API", 95, "Quarantined"));

            // Seed historical remote_commands (linked via FK to devices)
            ctx.RemoteCommands.AddRange(
                new RemoteCommandEntity { DeviceId = "KRV-DESKTOP-MAIN", Command = "SCAN:Quick", Consumed = 1, CreatedAt = DateTime.UtcNow.AddHours(-6).ToString("O") },
                new RemoteCommandEntity { DeviceId = "KRV-LAB-03", Command = "SCAN:Full", Consumed = 1, CreatedAt = DateTime.UtcNow.AddHours(-3).ToString("O") },
                new RemoteCommandEntity { DeviceId = "KRV-FINANCE-02", Command = "SCAN:Quick", Consumed = 0, CreatedAt = DateTime.UtcNow.AddMinutes(-15).ToString("O") }
            );
            await ctx.SaveChangesAsync();

            await LogAuditAsync("system", "SYSTEM_INIT", "Kryvnix Central Management API v3.0.0 (EF Core 3-Layer) initialized");
            await LogAuditAsync("admin", "USER_LOGIN", "Admin authenticated via JWT");
            await LogAuditAsync("admin", "SIGNATURE_ADD", "Seeded 12 baseline SHA-256 malware signatures");
            await LogAuditAsync("admin", "YARA_ADD", "Published 6 YARA detection rules to Ed25519 update feed");
            await LogAuditAsync("admin", "REMOTE_SCAN", "Dispatched Full scan to KRV-LAB-03");
            await LogAuditAsync("KRV-DESKTOP-MAIN", "DETECTION_REPORTED", "EICAR-Test-File quarantined on WORKSTATION-01");
            await LogAuditAsync("KRV-DEV-05", "DETECTION_REPORTED", "Backdoor.Win64.CobaltBeacon.A isolated on DEV-SERVER-05");
        }
    }

    public async Task<ApiUserEntity?> CreateUserAsync(string username, string email, string fullName, string password, string role)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var normUser = username.Trim().ToLowerInvariant();
        var normEmail = email.Trim().ToLowerInvariant();
        var exists = await ctx.Users.AnyAsync(u => u.Username.ToLower() == normUser || u.Email.ToLower() == normEmail);
        if (exists) return null;

        var user = new ApiUserEntity
        {
            Id = Guid.NewGuid().ToString("N"),
            Username = username.Trim(),
            Email = normEmail,
            FullName = fullName,
            Role = role,
            PasswordHash = HashPassword(password),
            CreatedAt = DateTime.UtcNow.ToString("O")
        };
        ctx.Users.Add(user);
        await ctx.SaveChangesAsync();
        return user;
    }

    public async Task<ApiUserEntity?> VerifyUserAsync(string identifier, string password)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var ident = identifier.Trim().ToLowerInvariant();
        var user = await ctx.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Username.ToLower() == ident || u.Email.ToLower() == ident);
        return user is not null && VerifyHash(password, user.PasswordHash) ? user : null;
    }

    public async Task<object> UpsertDeviceHeartbeatAsync(HeartbeatRequest req)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var now = DateTime.UtcNow.ToString("O");
        var status = req.RealtimeEnabled ? "Protected" : "Attention";

        var existing = await ctx.Devices.FirstOrDefaultAsync(d => d.DeviceId == req.DeviceId);
        if (existing is null)
        {
            ctx.Devices.Add(new DeviceEntity
            {
                DeviceId = req.DeviceId,
                Hostname = req.Hostname,
                OsVersion = req.OsVersion,
                AgentVersion = req.AgentVersion,
                DbVersion = req.DbVersion,
                RealtimeEnabled = req.RealtimeEnabled ? 1 : 0,
                Status = status,
                LastHeartbeat = now
            });
        }
        else
        {
            existing.Hostname = req.Hostname;
            existing.OsVersion = req.OsVersion;
            existing.AgentVersion = req.AgentVersion;
            existing.DbVersion = req.DbVersion;
            existing.RealtimeEnabled = req.RealtimeEnabled ? 1 : 0;
            existing.Status = status;
            existing.LastHeartbeat = now;
        }
        await ctx.SaveChangesAsync();
        return new { req.DeviceId, req.Hostname, req.OsVersion, req.AgentVersion, req.DbVersion, req.RealtimeEnabled, status, lastHeartbeat = now };
    }

    public async Task<List<object>> GetDevicesAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var devices = await ctx.Devices
            .AsNoTracking()
            .Include(d => d.Detections)
            .OrderByDescending(d => d.LastHeartbeat)
            .ToListAsync();

        return devices.Select(d => (object)new
        {
            deviceId = d.DeviceId,
            hostname = d.Hostname,
            osVersion = d.OsVersion,
            agentVersion = d.AgentVersion,
            dbVersion = d.DbVersion,
            realtimeEnabled = d.RealtimeEnabled == 1,
            status = d.Status,
            lastHeartbeat = d.LastHeartbeat,
            detectionCount = d.Detections.Count
        }).ToList();
    }

    public async Task QueueRemoteCommandAsync(string deviceId, string command)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        if (!await ctx.Devices.AnyAsync(d => d.DeviceId == deviceId))
        {
            ctx.Devices.Add(new DeviceEntity
            {
                DeviceId = deviceId,
                Hostname = deviceId,
                OsVersion = "Windows",
                AgentVersion = "3.0.0",
                DbVersion = "v2025.01.15",
                RealtimeEnabled = 1,
                Status = "Protected",
                LastHeartbeat = DateTime.UtcNow.ToString("O")
            });
        }

        ctx.RemoteCommands.Add(new RemoteCommandEntity
        {
            DeviceId = deviceId,
            Command = command,
            Consumed = 0,
            CreatedAt = DateTime.UtcNow.ToString("O")
        });
        await ctx.SaveChangesAsync();
    }

    public async Task<List<string>> ConsumePendingCommandsAsync(string deviceId)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var pending = await ctx.RemoteCommands
            .Where(rc => rc.DeviceId == deviceId && rc.Consumed == 0)
            .OrderBy(rc => rc.Id)
            .ToListAsync();

        var commands = pending.Select(p => p.Command).ToList();
        if (pending.Count > 0)
        {
            foreach (var p in pending) p.Consumed = 1;
            await ctx.SaveChangesAsync();
        }
        return commands;
    }

    public async Task<List<SignatureFeedItem>> GetSignatureFeedAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.Signatures.AsNoTracking().OrderBy(s => s.Id).ToListAsync();
        return rows.Select(s =>
        {
            var added = DateTime.TryParse(s.AddedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var d) ? d.ToUniversalTime() : DateTime.UnixEpoch;
            return new SignatureFeedItem(s.Sha256.ToLowerInvariant(), s.ThreatName, s.Category, s.Severity, added);
        }).ToList();
    }

    public async Task<List<YaraFeedItem>> GetEnabledYaraFeedAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.YaraRules.AsNoTracking().Where(y => y.Enabled == 1).OrderBy(y => y.Id).ToListAsync();
        return rows.Select(y =>
        {
            var upd = DateTime.TryParse(y.UpdatedAt, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var d) ? d.ToUniversalTime() : DateTime.UnixEpoch;
            return new YaraFeedItem(y.RuleName, y.Category, y.Severity, y.RuleSource, y.Enabled == 1, upd);
        }).ToList();
    }

    public async Task<List<object>> GetSignaturesAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.Signatures.AsNoTracking().OrderByDescending(s => s.Id).ToListAsync();
        return rows.Select(s => (object)new { id = s.Id, sha256 = s.Sha256, threatName = s.ThreatName, category = s.Category, severity = s.Severity, addedAt = s.AddedAt }).ToList();
    }

    public async Task<object> AddSignatureAsync(CreateSignatureRequest req)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var sha = req.Sha256.Trim().ToLowerInvariant();
        var existing = await ctx.Signatures.FirstOrDefaultAsync(s => s.Sha256 == sha);
        if (existing is not null)
        {
            return new { id = existing.Id, sha256 = existing.Sha256, threatName = existing.ThreatName, category = existing.Category, severity = existing.Severity, addedAt = existing.AddedAt };
        }

        var entity = new SignatureEntity
        {
            Sha256 = sha,
            ThreatName = req.ThreatName.Trim(),
            Category = req.Category,
            Severity = req.Severity,
            AddedAt = DateTime.UtcNow.ToString("O")
        };
        ctx.Signatures.Add(entity);
        await ctx.SaveChangesAsync();
        return new { id = entity.Id, sha256 = entity.Sha256, threatName = entity.ThreatName, category = entity.Category, severity = entity.Severity, addedAt = entity.AddedAt };
    }

    public async Task DeleteSignatureAsync(long id)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var entity = await ctx.Signatures.FindAsync(id);
        if (entity is not null)
        {
            ctx.Signatures.Remove(entity);
            await ctx.SaveChangesAsync();
        }
    }

    public async Task<List<object>> GetYaraRulesAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.YaraRules.AsNoTracking().OrderByDescending(y => y.Id).ToListAsync();
        return rows.Select(y => (object)new { id = y.Id, ruleName = y.RuleName, category = y.Category, severity = y.Severity, ruleSource = y.RuleSource, enabled = y.Enabled == 1, updatedAt = y.UpdatedAt }).ToList();
    }

    public async Task<object> AddYaraRuleAsync(CreateYaraRequest req)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var now = DateTime.UtcNow.ToString("O");
        var name = req.RuleName.Trim();
        var existing = await ctx.YaraRules.FirstOrDefaultAsync(y => y.RuleName == name);
        if (existing is null)
        {
            existing = new YaraRuleEntity
            {
                RuleName = name,
                Category = req.Category,
                Severity = req.Severity,
                RuleSource = req.RuleSource,
                Enabled = 1,
                UpdatedAt = now
            };
            ctx.YaraRules.Add(existing);
        }
        else
        {
            existing.Category = req.Category;
            existing.Severity = req.Severity;
            existing.RuleSource = req.RuleSource;
            existing.Enabled = 1;
            existing.UpdatedAt = now;
        }
        await ctx.SaveChangesAsync();
        return new { id = existing.Id, ruleName = existing.RuleName, category = existing.Category, severity = existing.Severity, ruleSource = existing.RuleSource, enabled = true, updatedAt = now };
    }

    public async Task ToggleYaraRuleAsync(long id)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var entity = await ctx.YaraRules.FindAsync(id);
        if (entity is not null)
        {
            entity.Enabled = entity.Enabled == 1 ? 0 : 1;
            entity.UpdatedAt = DateTime.UtcNow.ToString("O");
            await ctx.SaveChangesAsync();
        }
    }

    public async Task DeleteYaraRuleAsync(long id)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var entity = await ctx.YaraRules.FindAsync(id);
        if (entity is not null)
        {
            ctx.YaraRules.Remove(entity);
            await ctx.SaveChangesAsync();
        }
    }

    public async Task<object> AddDetectionAsync(DetectionReportRequest req)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        if (!await ctx.Devices.AnyAsync(d => d.DeviceId == req.DeviceId))
        {
            ctx.Devices.Add(new DeviceEntity
            {
                DeviceId = req.DeviceId,
                Hostname = req.DeviceId,
                OsVersion = "Windows",
                AgentVersion = "3.0.0",
                DbVersion = "v2025.01.15",
                RealtimeEnabled = 1,
                Status = "Attention",
                LastHeartbeat = DateTime.UtcNow.ToString("O")
            });
        }

        var entity = new DetectionEntity
        {
            Id = Guid.NewGuid().ToString("N"),
            DeviceId = req.DeviceId,
            FileName = req.FileName,
            FilePath = req.FilePath,
            Sha256 = req.Sha256,
            ThreatName = req.ThreatName,
            Category = req.Category,
            Severity = req.Severity,
            DetectionMethod = req.DetectionMethod,
            HeuristicScore = req.HeuristicScore,
            ActionTaken = req.ActionTaken,
            DetectedAt = DateTime.UtcNow.ToString("O")
        };
        ctx.Detections.Add(entity);
        await ctx.SaveChangesAsync();
        return new { id = entity.Id, req.DeviceId, req.FileName, req.ThreatName, req.Category, req.Severity, req.DetectionMethod, req.ActionTaken, detectedAt = entity.DetectedAt };
    }

    public async Task<List<object>> GetDetectionsAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.Detections.AsNoTracking().OrderByDescending(d => d.DetectedAt).Take(100).ToListAsync();
        return rows.Select(d => (object)new { id = d.Id, deviceId = d.DeviceId, fileName = d.FileName, filePath = d.FilePath, sha256 = d.Sha256, threatName = d.ThreatName, category = d.Category, severity = d.Severity, detectionMethod = d.DetectionMethod, heuristicScore = d.HeuristicScore, actionTaken = d.ActionTaken, detectedAt = d.DetectedAt }).ToList();
    }

    public async Task LogAuditAsync(string actor, string action, string details)
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        ctx.AuditLogs.Add(new AuditLogEntity
        {
            Actor = actor,
            Action = action,
            Details = details,
            CreatedAt = DateTime.UtcNow.ToString("O")
        });
        await ctx.SaveChangesAsync();
    }

    public async Task<List<object>> GetAuditLogsAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var rows = await ctx.AuditLogs.AsNoTracking().OrderByDescending(a => a.Id).Take(100).ToListAsync();
        return rows.Select(a => (object)new { id = a.Id, actor = a.Actor, action = a.Action, details = a.Details, createdAt = a.CreatedAt }).ToList();
    }

    public async Task<object> GetFleetSummaryAsync()
    {
        await using var ctx = await _dbFactory.CreateDbContextAsync();
        var totalEndpoints = await ctx.Devices.CountAsync();
        var totalSignatures = await ctx.Signatures.CountAsync();
        var totalYaraRules = await ctx.YaraRules.CountAsync();
        var totalDetections = await ctx.Detections.CountAsync();
        var recentAudit = await ctx.AuditLogs.AsNoTracking().OrderByDescending(a => a.Id).Take(10)
            .Select(a => new { id = a.Id, actor = a.Actor, action = a.Action, details = a.Details, createdAt = a.CreatedAt })
            .ToListAsync();

        return new
        {
            totalEndpoints,
            totalSignatures,
            totalYaraRules,
            totalDetections,
            latestDbVersion = $"v{DateTime.UtcNow:yyyy.MM.dd}",
            recentAudit
        };
    }

    private static string HashPassword(string pwd)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(pwd, salt, 120_000, HashAlgorithmName.SHA256, 32);
        return $"PBKDF2-SHA256$120000${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    private static bool VerifyHash(string pwd, string stored)
    {
        var p = stored.Split('$');
        if (p.Length != 4) return false;
        var salt = Convert.FromBase64String(p[2]);
        var expected = Convert.FromBase64String(p[3]);
        var actual = Rfc2898DeriveBytes.Pbkdf2(pwd, salt, int.Parse(p[1]), HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
