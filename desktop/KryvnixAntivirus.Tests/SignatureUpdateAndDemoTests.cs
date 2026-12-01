using System.IO;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Text.Json;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;
using Xunit;

namespace KryvnixAntivirus.Tests;

public sealed class SignatureUpdateAndDemoTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly LocalDatabaseService _db;

    public SignatureUpdateAndDemoTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixUpd_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "test.db"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* locked temp cleanup */ }
    }

    // ---------- helpers ----------

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Calls);
            return Task.FromResult(responder(request));
        }
    }

    private sealed class ThrowingHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new HttpRequestException("backend offline");
    }

    private static (Ed25519PrivateKeyParameters Priv, string PubB64) NewKey()
    {
        var gen = new Ed25519KeyPairGenerator();
        gen.Init(new Ed25519KeyGenerationParameters(new SecureRandom()));
        var pair = gen.GenerateKeyPair();
        return ((Ed25519PrivateKeyParameters)pair.Private, Convert.ToBase64String(((Ed25519PublicKeyParameters)pair.Public).GetEncoded()));
    }

    private static string Sha(int n) => n.ToString("x").PadLeft(64, 'a');

    private static byte[] PayloadBytes(string version, params string[] sha) =>
        Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            version,
            signatures = sha.Select((s, i) => new
            {
                sha256 = s,
                threatName = $"Test.Threat.{i}",
                category = i % 2 == 0 ? "Trojan" : "Ransomware",
                severity = "High"
            })
        }));

    private static string Envelope(string version, byte[] payload, Ed25519PrivateKeyParameters priv, string pubB64, byte[]? signedBytes = null)
    {
        var signer = new Ed25519Signer();
        signer.Init(true, priv);
        var toSign = signedBytes ?? payload;
        signer.BlockUpdate(toSign, 0, toSign.Length);
        var sig = signer.GenerateSignature();
        return JsonSerializer.Serialize(new
        {
            version,
            signatureCount = 3,
            publishedAt = DateTime.UtcNow,
            payload = Convert.ToBase64String(payload),
            ed25519Signature = Convert.ToBase64String(sig),
            ed25519PublicKey = pubB64
        });
    }

    private static HttpResponseMessage Json(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private SignatureUpdateService Updater(Func<HttpRequestMessage, HttpResponseMessage> responder) =>
        new(_db, new HttpClient(new FakeHandler(responder)));

    // ---------- signature update ----------

    [Fact]
    public async Task Update_ValidSignedPayload_IsVerifiedAppliedAndKeyPinned()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var payload = PayloadBytes("v2026.12.01", Sha(1), Sha(2), Sha(3));
        var body = Envelope("v2026.12.01", payload, priv, pub);
        var updater = Updater(req =>
        {
            Assert.EndsWith("/updates/latest", req.RequestUri!.AbsolutePath);
            return Json(body);
        });
        var before = await _db.GetTotalSignatureCountAsync();

        var result = await updater.CheckAndApplyUpdatesAsync();

        Assert.True(result.Success, result.Message);
        Assert.True(result.Ed25519Verified);
        Assert.Equal(3, result.SignaturesAdded);
        Assert.Equal(before + 3, result.TotalSignatures);
        Assert.Equal(before + 3, await _db.GetTotalSignatureCountAsync());

        var settings = await _db.LoadSettingsAsync();
        Assert.Equal(pub, settings.UpdateServerPublicKey);
        Assert.Equal("v2026.12.01", settings.DatabaseVersion);
        Assert.False(settings.HasPendingUpdate);
        Assert.Equal(SignatureUpdateService.ComputeKeyFingerprint(pub), result.PinnedKeyFingerprint);
        Assert.Equal(16, result.PinnedKeyFingerprint.Length);

        var found = await _db.FindSignatureBySha256Async(Sha(2));
        Assert.NotNull(found);
        Assert.Equal(ThreatCategory.Ransomware, found!.Category);

        var history = await _db.GetUpdateHistoryAsync();
        Assert.Contains(history, h => h.Version == "v2026.12.01" && h.VerifiedEd25519 && h.SignaturesAdded == 3 && h.TotalSignatures == before + 3);

        // Same version again -> already up to date, still verified
        var again = await updater.CheckAndApplyUpdatesAsync();
        Assert.True(again.Success);
        Assert.True(again.AlreadyUpToDate);
        Assert.True(again.Ed25519Verified);
    }

    [Fact]
    public async Task Update_TamperedPayload_IsRejectedAndNothingApplied()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var signedPayload = PayloadBytes("v2026.12.02", Sha(10));
        var tampered = PayloadBytes("v2026.12.02", Sha(10), Sha(11)); // extra signature injected after signing
        var body = Envelope("v2026.12.02", tampered, priv, pub, signedBytes: signedPayload);
        var updater = Updater(_ => Json(body));
        var before = await _db.GetTotalSignatureCountAsync();
        var versionBefore = (await _db.LoadSettingsAsync()).DatabaseVersion;

        var result = await updater.CheckAndApplyUpdatesAsync();

        Assert.False(result.Success);
        Assert.False(result.Ed25519Verified);
        Assert.Equal(before, await _db.GetTotalSignatureCountAsync());
        var settings = await _db.LoadSettingsAsync();
        Assert.Equal(versionBefore, settings.DatabaseVersion);
        Assert.True(string.IsNullOrEmpty(settings.UpdateServerPublicKey), "key must not be pinned after a failed verification");
    }

    [Fact]
    public async Task Update_PinnedKeyMismatch_IsRejected()
    {
        await _db.InitializeAsync();
        var (privA, pubA) = NewKey();
        var (privB, pubB) = NewKey();

        var first = Updater(_ => Json(Envelope("v2026.12.03", PayloadBytes("v2026.12.03", Sha(20)), privA, pubA)));
        Assert.True((await first.CheckAndApplyUpdatesAsync()).Success);
        var countAfterFirst = await _db.GetTotalSignatureCountAsync();

        // Attacker/other server: perfectly valid signature, but with a different key
        var second = Updater(_ => Json(Envelope("v2026.12.04", PayloadBytes("v2026.12.04", Sha(21)), privB, pubB)));
        var result = await second.CheckAndApplyUpdatesAsync();

        Assert.False(result.Success);
        Assert.False(result.Ed25519Verified);
        Assert.Contains("khóa", result.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(countAfterFirst, await _db.GetTotalSignatureCountAsync());
        var settings = await _db.LoadSettingsAsync();
        Assert.Equal(pubA, settings.UpdateServerPublicKey);
        Assert.Equal("v2026.12.03", settings.DatabaseVersion);

        // Reset the pin -> the new key is trusted on first use
        await second.ResetPinnedKeyAsync();
        Assert.True(string.IsNullOrEmpty((await _db.LoadSettingsAsync()).UpdateServerPublicKey));
        Assert.True((await second.CheckAndApplyUpdatesAsync()).Success);
        Assert.Equal(pubB, (await _db.LoadSettingsAsync()).UpdateServerPublicKey);
    }

    [Fact]
    public async Task Update_PayloadVersionMismatch_IsRejected()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var updater = Updater(_ => Json(Envelope("v2026.12.05", PayloadBytes("v1999.01.01", Sha(30)), priv, pub)));
        var before = await _db.GetTotalSignatureCountAsync();

        var result = await updater.CheckAndApplyUpdatesAsync();

        Assert.False(result.Success);
        Assert.Equal(before, await _db.GetTotalSignatureCountAsync());
    }

    [Fact]
    public async Task Update_InvalidSha256EntriesAreSkipped_ValidOnesApplied()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var updater = Updater(_ => Json(Envelope("v2026.12.06", PayloadBytes("v2026.12.06", Sha(40), "not-a-hash", new string('z', 64)), priv, pub)));

        var result = await updater.CheckAndApplyUpdatesAsync();

        Assert.True(result.Success, result.Message);
        Assert.Equal(1, result.SignaturesAdded);
    }

    [Fact]
    public async Task Update_BackendOffline_FailsCleanlyAndAppliesNothing()
    {
        await _db.InitializeAsync();
        var updater = new SignatureUpdateService(_db, new HttpClient(new ThrowingHandler()));
        var before = await _db.GetTotalSignatureCountAsync();
        var settingsBefore = await _db.LoadSettingsAsync();

        var result = await updater.CheckAndApplyUpdatesAsync();

        Assert.False(result.Success);
        Assert.False(result.Ed25519Verified);
        Assert.False(string.IsNullOrWhiteSpace(result.Message));
        Assert.Equal(before, await _db.GetTotalSignatureCountAsync());
        var settings = await _db.LoadSettingsAsync();
        Assert.Equal(settingsBefore.DatabaseVersion, settings.DatabaseVersion);
        Assert.Equal(settingsBefore.HasPendingUpdate, settings.HasPendingUpdate);

        var check = await updater.CheckForUpdatesAsync();
        Assert.False(check.Success);
    }

    [Fact]
    public async Task Update_ServerError500_Fails()
    {
        await _db.InitializeAsync();
        var updater = Updater(_ => new HttpResponseMessage(HttpStatusCode.InternalServerError));
        var result = await updater.CheckAndApplyUpdatesAsync();
        Assert.False(result.Success);
    }

    [Fact]
    public async Task CheckOnly_SetsHasPendingUpdateFromServerVersion_WithoutApplying()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var before = await _db.GetTotalSignatureCountAsync();

        var settings = await _db.LoadSettingsAsync();
        settings.DatabaseVersion = "v2026.12.07";
        settings.HasPendingUpdate = true;
        await _db.SaveSettingsAsync(settings);

        var same = Updater(_ => Json(Envelope("v2026.12.07", PayloadBytes("v2026.12.07", Sha(50)), priv, pub)));
        var r1 = await same.CheckForUpdatesAsync();
        Assert.True(r1.Success);
        Assert.True(r1.AlreadyUpToDate);
        Assert.False((await _db.LoadSettingsAsync()).HasPendingUpdate);

        var newer = Updater(_ => Json(Envelope("v2026.12.08", PayloadBytes("v2026.12.08", Sha(51)), priv, pub)));
        var r2 = await newer.CheckForUpdatesAsync();
        Assert.True(r2.Success);
        Assert.False(r2.AlreadyUpToDate);
        Assert.Equal("v2026.12.08", r2.NewVersion);
        Assert.True((await _db.LoadSettingsAsync()).HasPendingUpdate);
        Assert.Equal(before, await _db.GetTotalSignatureCountAsync());
        Assert.Equal("v2026.12.07", (await _db.LoadSettingsAsync()).DatabaseVersion);
    }

    [Fact]
    public async Task Scheduler_RunsWhenDue_SkipsWithinInterval_AndLogsFailureWhenOffline()
    {
        await _db.InitializeAsync();
        var (priv, pub) = NewKey();
        var updater = Updater(_ => Json(Envelope("v2026.12.09", PayloadBytes("v2026.12.09", Sha(60)), priv, pub)));
        var scheduler = new UpdateSchedulerService(_db, updater);
        var now = DateTime.UtcNow;

        Assert.True(await scheduler.RunIfDueAsync(now));
        Assert.Equal("v2026.12.09", (await _db.LoadSettingsAsync()).DatabaseVersion);

        Assert.False(await scheduler.RunIfDueAsync(now.AddMinutes(30)), "must honour the configured interval");

        var interval = (await _db.LoadSettingsAsync()).AutoUpdateIntervalHours;
        var offline = new UpdateSchedulerService(_db, new SignatureUpdateService(_db, new HttpClient(new ThrowingHandler())));
        Assert.True(await offline.RunIfDueAsync(now.AddHours(interval + 1)));
        var events = await _db.GetActivityEventsAsync(20);
        Assert.Contains(events, e => e.Title.Contains("tự động thất bại"));
    }

    // ---------- backend client ----------

    [Fact]
    public void Heartbeat_ParseCommands_AcceptsStringsAndObjectsDefensively()
    {
        var cmds = BackendApiClient.ParseCommands("""
            { "ok": true, "pendingCommands": [ "SCAN:Quick", { "id": 7, "command": "SCAN:Full" }, { "Command": "SCAN:Custom", "Id": "x" }, 5, {"foo":1}, "" ] }
            """);
        Assert.Equal(3, cmds.Count);
        Assert.Equal("SCAN:Quick", cmds[0].Command);
        Assert.Null(cmds[0].Id);
        Assert.Equal("SCAN:Full", cmds[1].Command);
        Assert.Equal("7", cmds[1].Id);
        Assert.Equal("SCAN:Custom", cmds[2].Command);

        Assert.Empty(BackendApiClient.ParseCommands("not json"));
        Assert.Empty(BackendApiClient.ParseCommands("{}"));
        Assert.Empty(BackendApiClient.ParseCommands("""{"pendingCommands": null}"""));
    }

    [Fact]
    public async Task Heartbeat_Offline_IsNotQueued_ButDetectionsAre()
    {
        await _db.InitializeAsync();
        var api = new BackendApiClient(new HttpClient(new ThrowingHandler()), _db);

        var hb = await api.SendHeartbeatWithCommandsAsync();
        Assert.False(hb.Ok);
        Assert.Empty(hb.Commands);
        Assert.Equal(0, await _db.GetPendingSyncCountAsync());

        await api.ReportDetectionAsync(new DetectionItem { FileName = "a.bin", FilePath = @"C:\a.bin", Sha256 = Sha(1), ThreatName = "T" });
        Assert.Equal(1, await _db.GetPendingSyncCountAsync());
    }

    [Fact]
    public async Task Heartbeat_Online_ReturnsPendingCommands()
    {
        await _db.InitializeAsync();
        var api = new BackendApiClient(
            new HttpClient(new FakeHandler(_ => Json("""{"pendingCommands":["SCAN:Quick"]}"""))), _db);

        var hb = await api.SendHeartbeatWithCommandsAsync();

        Assert.True(hb.Ok);
        Assert.Single(hb.Commands);
        Assert.Equal("SCAN:Quick", hb.Commands[0].Command);
    }

    // ---------- real counts / demo samples ----------

    [Fact]
    public async Task SignatureCount_IsRealRowCount_AndYaraCountIsRealRuleCount()
    {
        await _db.InitializeAsync();
        var total = await _db.GetTotalSignatureCountAsync();
        var stats = await _db.GetDashboardStatsAsync(TimeRangeFilter.Last7Days);

        Assert.Equal(total, stats.DatabaseSignaturesCount);
        Assert.InRange(total, 1, 1000); // seeded 10 + demo signature, no fake 1.48M catalog
        Assert.Equal(5, LocalThreatAnalyzer.BuiltInRuleCount);
    }

    [Fact]
    public async Task DemoSignature_IsInsertedOnEveryInit_AndIsIdempotent()
    {
        await _db.InitializeAsync();
        var count = await _db.GetTotalSignatureCountAsync();
        var sig = await _db.FindSignatureBySha256Async(DemoSampleCatalog.SignatureMatchSha256);
        Assert.NotNull(sig);
        Assert.Equal(DemoSampleCatalog.SignatureMatchThreatName, sig!.ThreatName);

        // A second service instance on the same (already seeded) database must not duplicate it
        var db2 = new LocalDatabaseService(_db.DatabasePath);
        await db2.InitializeAsync();
        Assert.Equal(count, await db2.GetTotalSignatureCountAsync());
    }

    private async Task AssertSamplesGetExpectedVerdicts(string folder)
    {
        var analyzer = new LocalThreatAnalyzer(_db);
        var svc = new DemoSampleService();
        foreach (var entry in svc.BuildEntries())
        {
            var path = Path.Combine(folder, entry.FileName);
            Assert.True(File.Exists(path), $"missing sample {entry.FileName}");
            var hit = await analyzer.AnalyzeFileAsync(path, heuristicThreshold: 65, maxFileSizeBytes: 100L * 1024 * 1024);

            if (entry.ExpectedClean)
            {
                Assert.True(hit is null, $"{entry.FileName} should be clean but got {hit?.ThreatName} via {hit?.DetectionMethod}");
                continue;
            }

            Assert.True(hit is not null, $"{entry.FileName} should be detected");
            Assert.StartsWith(entry.ExpectedThreatName!, hit!.ThreatName);
            Assert.Equal(entry.ExpectedDetectionLayer, hit.DetectionMethod);
        }
    }

    [Fact]
    public async Task DemoSamples_GeneratedSet_GetsExpectedVerdictsFromRealAnalyzer()
    {
        await _db.InitializeAsync();
        var folder = Path.Combine(_tempRoot, "DemoSamples");
        var svc = new DemoSampleService();

        await svc.GenerateAsync(folder);
        await AssertSamplesGetExpectedVerdicts(folder);

        // generation is idempotent / overwrites
        await svc.GenerateAsync(folder);
        Assert.Equal(svc.BuildEntries().Count, Directory.GetFiles(folder).Length);
    }

    [Fact]
    public async Task DemoSamples_ContainNoEicarOrRealAttackToolStrings()
    {
        var forbidden = new[] { "EICAR", "mimikatz", "sekurlsa", "powershell -enc", "/dev/tcp/", "Invoke-Expression" };
        foreach (var entry in new DemoSampleService().BuildEntries())
        {
            var text = Encoding.ASCII.GetString(entry.Content);
            foreach (var f in forbidden)
            {
                Assert.DoesNotContain(f, text, StringComparison.OrdinalIgnoreCase);
            }
        }
        await Task.CompletedTask;
    }

    private static string? FindCommittedSamplesFolder()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "samples");
            if (Directory.Exists(candidate) && File.Exists(Path.Combine(candidate, "README.md"))) return candidate;
            dir = dir.Parent;
        }
        return null;
    }

    [Fact]
    public async Task CommittedSamplesFolder_MatchesGeneratorAndGetsExpectedVerdicts()
    {
        await _db.InitializeAsync();
        var folder = FindCommittedSamplesFolder();
        Assert.True(folder is not null, "top-level samples/ folder not found");

        // Byte-exact for everything except zips (deflate output may vary between runtime builds)
        foreach (var entry in new DemoSampleService().BuildEntries().Where(e => !e.FileName.EndsWith(".zip")))
        {
            Assert.Equal(entry.Content, await File.ReadAllBytesAsync(Path.Combine(folder!, entry.FileName)));
        }

        var sigFile = await File.ReadAllBytesAsync(Path.Combine(folder!, "06_signature_match.dat"));
        var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(sigFile)).ToLowerInvariant();
        Assert.Equal(DemoSampleCatalog.SignatureMatchSha256, hash);

        await AssertSamplesGetExpectedVerdicts(folder!);
    }
}
