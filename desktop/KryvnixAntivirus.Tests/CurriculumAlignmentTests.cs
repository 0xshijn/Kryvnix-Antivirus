using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using KryvnixAntivirus.Desktop.ViewModels;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace KryvnixAntivirus.Tests;

public sealed class CurriculumAlignmentTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly LocalDatabaseService _db;

    public CurriculumAlignmentTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixDocAlign_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "test.db"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* locked temp cleanup */ }
    }

    [Fact]
    public async Task EfCore_ScanSessionWithDetections_EagerLoadsViaForeignKey()
    {
        await _db.InitializeAsync();
        var sessionId = Guid.NewGuid().ToString("N");

        // Record detection first (just like HybridScanEngineService during a live scan), then finalize session
        await _db.RecordDetectionAsync(new DetectionItem
        {
            ScanSessionId = sessionId,
            FileName = "polyglot_test.jpg",
            FilePath = @"C:\Demo\polyglot_test.jpg",
            Sha256 = new string('a', 64),
            ThreatName = "Heuristic.Polyglot.PE",
            Category = ThreatCategory.Trojan,
            Severity = ThreatSeverity.High,
            DetectionMethod = "PE 7-Step",
            HeuristicScore = 82,
            FileSize = 48000,
            ActionTaken = "Detected",
            DetectedAt = DateTime.Now
        });

        await _db.RecordScanSessionAsync(new ScanSummary
        {
            SessionId = sessionId,
            Mode = ScanMode.Custom,
            TargetPath = @"C:\Demo",
            FilesScanned = 9,
            ThreatsFound = 1,
            Duration = TimeSpan.FromMilliseconds(350),
            Status = "Completed",
            StartedAt = DateTime.Now.AddSeconds(-1),
            CompletedAt = DateTime.Now
        });

        var sessions = await _db.GetRecentScanSessionsAsync(20);
        var match = sessions.FirstOrDefault(s => s.SessionId == sessionId);
        Assert.NotNull(match);
        Assert.Equal("Completed", match!.Status);
        Assert.Single(match.Detections);
        Assert.Equal("polyglot_test.jpg", match.Detections[0].FileName);
    }

    [Fact]
    public async Task EfCore_ActivityEventsDateRangeFilter_FiltersAccurately()
    {
        await _db.InitializeAsync();
        var targetDate = new DateTime(2026, 5, 15, 10, 30, 0);
        await _db.AddActivityEventAsync(new ActivityEvent
        {
            EventType = ActivityEventType.ScanCompleted,
            Title = "Custom Range Marker Event",
            Description = "Verified via EF Core LINQ",
            Severity = ThreatSeverity.Low,
            CreatedAt = targetDate
        });

        var found = await _db.GetActivityEventsByDateRangeAsync(
            new DateTime(2026, 5, 14),
            new DateTime(2026, 5, 16),
            ActivityEventType.ScanCompleted,
            "Custom Range Marker");

        Assert.Single(found);
        Assert.Equal("Custom Range Marker Event", found[0].Title);

        var outside = await _db.GetActivityEventsByDateRangeAsync(
            new DateTime(2026, 6, 1),
            new DateTime(2026, 6, 5),
            ActivityEventType.ScanCompleted,
            "Custom Range Marker");

        Assert.Empty(outside);
    }

    [Fact]
    public void Oop_ThreatRecordComparableAndQuarantineComparer_SortMultiCriteriaCorrectly()
    {
        var items = new List<QuarantineItem>
        {
            new() { OriginalName = "zeta.exe", ThreatName = "Adware.Low", Severity = ThreatSeverity.Low, FileSize = 100, QuarantinedAt = DateTime.Now.AddHours(-3) },
            new() { OriginalName = "alpha.dll", ThreatName = "Ransom.Crit", Severity = ThreatSeverity.Critical, FileSize = 5000, QuarantinedAt = DateTime.Now.AddHours(-1) },
            new() { OriginalName = "mid.bin", ThreatName = "Trojan.High", Severity = ThreatSeverity.High, FileSize = 20000, QuarantinedAt = DateTime.Now.AddHours(-2) }
        };

        // IComparable<ThreatRecordBase> via QuarantineSortCriterion.SeverityHighToLow
        items.Sort(new QuarantineItemComparer(QuarantineSortCriterion.SeverityHighToLow));
        Assert.Equal("alpha.dll", items[0].OriginalName);
        Assert.Equal("mid.bin", items[1].OriginalName);
        Assert.Equal("zeta.exe", items[2].OriginalName);

        // SizeLargestFirst
        items.Sort(new QuarantineItemComparer(QuarantineSortCriterion.SizeLargestFirst));
        Assert.Equal("mid.bin", items[0].OriginalName);

        // FileNameAsc
        items.Sort(new QuarantineItemComparer(QuarantineSortCriterion.FileNameAsc));
        Assert.Equal("alpha.dll", items[0].OriginalName);
        Assert.Equal("mid.bin", items[1].OriginalName);
        Assert.Equal("zeta.exe", items[2].OriginalName);
    }

    [Fact]
    public void XmlConfigSerializer_RoundTripPreservesSettingsAndExclusions()
    {
        var xmlPath = Path.Combine(_tempRoot, "config.xml");
        var settings = new AppSettings
        {
            ScanThreadCount = 6,
            MaxFileSizeMb = 256,
            HeuristicThreshold = 75,
            BackendApiBaseUrl = "http://localhost:9090/api/v1",
            EnableTamperProtection = true
        };
        var exclusions = new List<ExclusionItem>
        {
            new() { ExclusionType = "Folder", Value = @"C:\Dev\Safe", Reason = "Build cache" },
            new() { ExclusionType = "Extension", Value = ".tmp", Reason = "Temporary files" }
        };

        XmlConfigSerializer.SaveToFile(xmlPath, settings, exclusions);
        Assert.True(File.Exists(xmlPath));

        var loaded = XmlConfigSerializer.LoadFromFile(xmlPath);
        Assert.Equal(6, loaded.Settings.ScanThreadCount);
        Assert.Equal(256, loaded.Settings.MaxFileSizeMb);
        Assert.Equal(75, loaded.Settings.HeuristicThreshold);
        Assert.Equal("http://localhost:9090/api/v1", loaded.Settings.BackendApiBaseUrl);
        Assert.True(loaded.Settings.EnableTamperProtection);
        Assert.Equal(2, loaded.Exclusions.Count);
        Assert.Contains(loaded.Exclusions, e => e.Value == @"C:\Dev\Safe");
    }

    [Fact]
    public async Task AuthService_RegisterLocalAccount_DoesNotJamSyncQueue()
    {
        await _db.InitializeAsync();
        var auth = new AuthService(_db);
        var res = await auth.RegisterAsync("Sinh Viên Test", "svtest", "sv@example.com", "Password123", "Password123");
        Assert.True(res.Success);
        Assert.Equal(0, await _db.GetPendingSyncCountAsync());
    }

    [Fact]
    public async Task SignatureUpdate_IncludesAndPersistsYaraRulesFromEd25519Feed()
    {
        await _db.InitializeAsync();
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = gen.GenerateKeyPair();
        var priv = (Ed25519PrivateKeyParameters)pair.Private;
        var pubB64 = Convert.ToBase64String(((Ed25519PublicKeyParameters)pair.Public).GetEncoded());

        var payloadBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            version = "v2026.12.16-1s-1y",
            signatures = new[]
            {
                new { sha256 = new string('b', 64), threatName = "Trojan.Feed.Test", category = "Trojan", severity = "High" }
            },
            yaraRules = new[]
            {
                new { ruleName = "Synced_Backend_Yara", category = "Trojan", severity = "Critical", ruleSource = "rule Synced_Backend_Yara { strings: $a = \"SYNC_TEST\" condition: $a }", enabled = true }
            }
        }));

        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        signer.BlockUpdate(payloadBytes, 0, payloadBytes.Length);
        var sigB64 = Convert.ToBase64String(signer.GenerateSignature());

        var envelope = JsonSerializer.Serialize(new
        {
            version = "v2026.12.16-1s-1y",
            signatureCount = 1,
            yaraRuleCount = 1,
            publishedAt = DateTime.UtcNow,
            payload = Convert.ToBase64String(payloadBytes),
            ed25519Signature = sigB64,
            ed25519PublicKey = pubB64
        });

        var handler = new InlineHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(envelope, Encoding.UTF8, "application/json")
        });
        var updater = new SignatureUpdateService(_db, new HttpClient(handler));

        var result = await updater.CheckAndApplyUpdatesAsync();
        Assert.True(result.Success, result.Message);
        Assert.Equal(1, result.YaraRulesUpdated);

        var savedYara = await _db.GetYaraRulesAsync();
        Assert.Contains(savedYara, r => r.RuleName == "Synced_Backend_Yara" && r.Enabled);
    }

    [Fact]
    public void SettingsViewModel_ObservableValidator_FlagsInvalidInputs()
    {
        var validUrl = SettingsViewModel.ValidateBackendUrl("http://localhost:8080/api/v1", new System.ComponentModel.DataAnnotations.ValidationContext(new object()));
        var badUrl = SettingsViewModel.ValidateBackendUrl("not-a-valid-url", new System.ComponentModel.DataAnnotations.ValidationContext(new object()));

        Assert.Equal(System.ComponentModel.DataAnnotations.ValidationResult.Success, validUrl);
        Assert.NotEqual(System.ComponentModel.DataAnnotations.ValidationResult.Success, badUrl);
    }

    private sealed class InlineHandler(Func<HttpRequestMessage, HttpResponseMessage> fn) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(fn(request));
    }
}
