using System.Buffers.Binary;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.Json;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Xunit;

namespace KryvnixAntivirus.Tests;

#pragma warning disable CS0067 // events of the fakes are intentionally never raised

public sealed class SandboxAndSensorTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly string _sandbox;
    private readonly LocalDatabaseService _db;

    public SandboxAndSensorTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixSbx_" + Guid.NewGuid().ToString("N"));
        _sandbox = Path.Combine(_tempRoot, "DemoSamples");
        Directory.CreateDirectory(_sandbox);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "test.db"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* locked temp cleanup */ }
    }

    // ---------- fakes ----------

    private sealed class FakeRealtime : IRealtimeProtectionService
    {
        public RealtimeProtectionState CurrentState { get; set; } = new();
        public IReadOnlyList<string> MonitoredPaths { get; } = [];
        public List<SecurityAlert> Alerts { get; } = [];
        public List<DetectionItem> Threats { get; } = [];
        public event EventHandler<RealtimeProtectionState>? StateChanged;
        public event EventHandler<DetectionItem>? ThreatIntercepted;
        public event EventHandler<string>? MonitorActivityLogged;
        public event EventHandler<SecurityAlert>? AlertRaised;
        public void RaiseThreat(DetectionItem detection) => Threats.Add(detection);
        public void RaiseAlert(SecurityAlert alert) => Alerts.Add(alert);
        public Task InitializeAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task UpdateStateAsync(RealtimeProtectionState newState, CancellationToken ct = default) => Task.CompletedTask;
        public Task TriggerManualFileCheckAsync(string filePath, CancellationToken ct = default) => Task.CompletedTask;
        public void Dispose() { }
    }

    private sealed class FakeTcp(params TcpConnectionInfo[] conns) : ITcpConnectionProvider
    {
        public IReadOnlyList<TcpConnectionInfo> GetConnections() => conns;
    }

    private sealed class FakeIpc(bool connected, Func<string, NativeScanResult?> scan) : IEngineIpcClient
    {
        public int ScanCalls;
        public Task<EngineStatusSnapshot> CheckStatusAsync(string pipeName, bool simulateUnavailable = false, CancellationToken ct = default)
            => Task.FromResult(new EngineStatusSnapshot { IsNativeServiceConnected = connected, IsEngineOperational = true });
        public Task<JsonDocument?> SendRequestAsync(string pipeName, object requestPayload, int timeoutMs = 1500, CancellationToken ct = default)
            => Task.FromResult<JsonDocument?>(null);
        public Task<NativeScanResult?> ScanFileAsync(string pipeName, string path, int timeoutMs = 3000, CancellationToken ct = default)
        {
            Interlocked.Increment(ref ScanCalls);
            return Task.FromResult(scan(path));
        }
    }

    // ---------- Demo Sandbox policy ----------

    [Fact]
    public void Sandbox_InsideOutsideTraversalAndCase()
    {
        var root = _sandbox;
        Assert.True(DemoSandbox.IsInside(root, root));
        Assert.True(DemoSandbox.IsInside(Path.Combine(root, "a.txt"), root));
        Assert.True(DemoSandbox.IsInside(Path.Combine(root, "sub", "deep", "a.txt"), root));
        Assert.True(DemoSandbox.IsInside(root.ToUpperInvariant() + Path.DirectorySeparatorChar + "A.TXT", root));
        Assert.True(DemoSandbox.IsInside(root + Path.DirectorySeparatorChar, root));

        Assert.False(DemoSandbox.IsInside(Path.GetTempPath(), root));
        Assert.False(DemoSandbox.IsInside(root + "2" + Path.DirectorySeparatorChar + "a.txt", root)); // sibling with common prefix
        Assert.False(DemoSandbox.IsInside(Path.Combine(root, "..", "other", "a.txt"), root));
        Assert.False(DemoSandbox.IsInside(Path.Combine(root, "sub", "..", "..", "x.txt"), root));
        Assert.True(DemoSandbox.IsInside(Path.Combine(root, "sub", "..", "ok.txt"), root)); // traversal that stays inside
        Assert.False(DemoSandbox.IsInside("", root));
        Assert.False(DemoSandbox.IsInside(null, root));
        Assert.False(DemoSandbox.IsInside("bad\0path", root));
    }

    [Fact]
    public void Sandbox_DefaultRootIsLocalAppDataDemoSamples()
    {
        var expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KryvnixAntivirus", "DemoSamples");
        Assert.Equal(expected, DemoSandbox.Root);
        Assert.True(DemoSandbox.IsInside(Path.Combine(expected, "01_clean_notes.txt")));
        Assert.False(DemoSandbox.IsInside(Environment.GetFolderPath(Environment.SpecialFolder.Desktop)));
    }

    [Fact]
    public void ResolveTargets_QuickAndFullMapToSandbox_CustomOutsideIsRefused()
    {
        var file = Path.Combine(_sandbox, "x.txt");
        File.WriteAllText(file, "hi");

        Assert.Equal([_sandbox], HybridScanEngineService.ResolveTargets(ScanMode.Quick, null, _sandbox));
        Assert.Equal([_sandbox], HybridScanEngineService.ResolveTargets(ScanMode.Full, null, _sandbox));
        Assert.Equal([file], HybridScanEngineService.ResolveTargets(ScanMode.Custom, [file], _sandbox));

        var ex = Assert.Throws<InvalidOperationException>(() =>
            HybridScanEngineService.ResolveTargets(ScanMode.Custom, [Path.GetTempPath()], _sandbox));
        Assert.Equal(DemoSandbox.RefusalMessage, ex.Message);
    }

    // ---------- Behavior detection ----------

    [Fact]
    public void Behavior_MassModificationThresholdAndWindow()
    {
        var d = new BehaviorDetector();
        var t0 = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);

        for (int i = 0; i < BehaviorDetector.MassModificationThreshold - 1; i++)
            Assert.Null(d.Record($@"C:\s\f{i}.txt", false, t0.AddMilliseconds(i * 10)));

        // 30th distinct file inside the window -> alert
        var alert = d.Record(@"C:\s\f29.txt", false, t0.AddSeconds(1));
        Assert.NotNull(alert);
        Assert.True(alert!.FileCount >= BehaviorDetector.MassModificationThreshold);

        // Slow modifications (spread beyond the window) never trigger
        var slow = new BehaviorDetector();
        for (int i = 0; i < 100; i++)
            Assert.Null(slow.Record($@"C:\s\g{i}.txt", false, t0.AddSeconds(i * 2)));

        // Repeated events for the SAME file do not count as many files
        var same = new BehaviorDetector();
        for (int i = 0; i < 200; i++)
            Assert.Null(same.Record(@"C:\s\one.txt", false, t0.AddMilliseconds(i)));
    }

    [Fact]
    public void Behavior_SuspiciousRenamesAndCooldown()
    {
        var d = new BehaviorDetector();
        var t0 = new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc);
        BehaviorAlert? alert = null;
        for (int i = 0; i < BehaviorDetector.SuspiciousRenameThreshold; i++)
            alert = d.Record($@"C:\s\doc{i}.docx.locked", true, t0.AddMilliseconds(i));
        Assert.NotNull(alert);
        Assert.Equal(BehaviorDetector.SuspiciousRenameThreshold, alert!.SuspiciousRenameCount);

        // cooldown: further bursts within 60 s are silent
        for (int i = 0; i < 40; i++)
            Assert.Null(d.Record($@"C:\s\again{i}.txt", false, t0.AddSeconds(5).AddMilliseconds(i)));

        // after the cooldown a new burst alerts again
        BehaviorAlert? second = null;
        var t1 = t0.AddSeconds(BehaviorDetector.CooldownSeconds + 20);
        for (int i = 0; i < 40; i++)
            second = d.Record($@"C:\s\later{i}.txt", false, t1.AddMilliseconds(i)) ?? second;
        Assert.NotNull(second);

        Assert.True(BehaviorDetector.IsSuspiciousExtension(@"C:\a\b.ENCRYPTED"));
        Assert.False(BehaviorDetector.IsSuspiciousExtension(@"C:\a\b.txt"));
        // normal renames are not "suspicious"
        var d2 = new BehaviorDetector();
        for (int i = 0; i < 10; i++)
            Assert.Null(d2.Record($@"C:\s\n{i}.txt", true, t0.AddMilliseconds(i)));
    }

    // ---------- Network blocklist / shield ----------

    [Fact]
    public void Blocklist_BuiltInUserEntriesAndInvalidInput()
    {
        var plain = NetworkBlocklist.Build(null);
        Assert.True(plain.TryMatch("203.0.113.66", out var label));
        Assert.Equal("Kryvnix.Demo.BlockedC2", label);
        Assert.False(plain.TryMatch("8.8.8.8", out _));
        Assert.False(plain.TryMatch("not-an-ip", out _));
        Assert.False(plain.TryMatch((string?)null, out _));

        var custom = NetworkBlocklist.Build(["10.9.8.7 MyLab", "  ", "garbage", "2001:db8::1", "10.9.8.7"]);
        Assert.Equal(plain.Count + 1, custom.Count);
        Assert.True(custom.TryMatch("10.9.8.7", out var l2));
        Assert.False(string.IsNullOrWhiteSpace(l2));
        Assert.True(custom.TryMatch(IPAddress.Parse("203.0.113.66"), out _));
    }

    [Fact]
    public async Task NetworkShield_AlertsOncePerIpPidAndRespectsSwitches()
    {
        await _db.InitializeAsync();
        var rt = new FakeRealtime();
        var conns = new FakeTcp(
            new TcpConnectionInfo(IPAddress.Parse("203.0.113.66"), 443, Environment.ProcessId, 5),
            new TcpConnectionInfo(IPAddress.Parse("8.8.8.8"), 53, Environment.ProcessId, 5),
            new TcpConnectionInfo(IPAddress.Parse("203.0.113.66"), 80, Environment.ProcessId, 1)); // not established
        var shield = new NetworkShieldService(_db, rt, conns);
        var now = DateTime.UtcNow;

        Assert.Equal(1, await shield.ScanOnceAsync(now));
        Assert.Single(rt.Alerts);
        Assert.Contains("203.0.113.66", rt.Alerts[0].Message);
        Assert.Contains("không chặn", rt.Alerts[0].Message);

        Assert.Equal(0, await shield.ScanOnceAsync(now.AddMinutes(5)));   // within 10 min
        Assert.Equal(1, await shield.ScanOnceAsync(now.AddMinutes(11)));  // after cooldown
        Assert.Equal(2, rt.Alerts.Count);

        rt.CurrentState = new RealtimeProtectionState { NetworkShieldEnabled = false };
        Assert.Equal(0, await shield.ScanOnceAsync(now.AddMinutes(40)));
        rt.CurrentState = new RealtimeProtectionState { IsMasterEnabled = false };
        Assert.Equal(0, await shield.ScanOnceAsync(now.AddMinutes(60)));
    }

    // ---------- Quarantine failure paths ----------

    private EncryptedQuarantineService NewQuarantine() =>
        new(_db, Path.Combine(_tempRoot, "vault"), _sandbox);

    [Fact]
    public async Task Restore_SeededItemWithoutVaultFile_FailsWithDemoMessage_DeleteStillWorks()
    {
        await _db.InitializeAsync();
        var q = NewQuarantine();
        var item = new QuarantineItem
        {
            OriginalName = "seed.exe",
            OriginalPath = Path.Combine(_sandbox, "seed.exe"),
            VaultFilePath = string.Empty,
            ThreatName = "Seed.Demo"
        };
        await _db.AddQuarantineItemAsync(item);

        var ex = await Assert.ThrowsAsync<QuarantineOperationException>(() => q.RestoreFileAsync(item));
        Assert.Equal("Mục mẫu (demo) không có tệp mã hóa để khôi phục", ex.Message);
        Assert.False(File.Exists(item.OriginalPath));
        Assert.Contains(await q.GetAllItemsAsync(), i => i.Id == item.Id);

        await q.DeletePermanentlyAsync(item);
        Assert.DoesNotContain(await q.GetAllItemsAsync(), i => i.Id == item.Id);
    }

    [Fact]
    public async Task Quarantine_WhenOriginalCannotBeDeleted_RollsBackVaultAndDbRow()
    {
        await _db.InitializeAsync();
        var q = NewQuarantine();
        var path = Path.Combine(_sandbox, "locked.bin");
        await File.WriteAllTextAsync(path, "KRYVNIX locked payload");
        var det = new DetectionItem { FileName = "locked.bin", FilePath = path, ThreatName = "T", FileSize = 22 };
        await _db.RecordDetectionAsync(det);

        // readers allowed, but no FileShare.Delete -> File.Delete fails with a sharing violation
        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = await Assert.ThrowsAsync<QuarantineOperationException>(() => q.QuarantineFileAsync(det));
            Assert.Contains("Không thể xóa tệp gốc", ex.Message);
        }

        Assert.True(File.Exists(path));
        Assert.Empty(Directory.GetFiles(q.VaultDirectory, "*.kqv"));
        Assert.DoesNotContain(await q.GetAllItemsAsync(), i => i.OriginalName == "locked.bin");
    }

    [Fact]
    public async Task Quarantine_AndRestore_OutsideSandboxAreRefused()
    {
        await _db.InitializeAsync();
        var q = NewQuarantine();

        var outside = Path.Combine(_tempRoot, "outside.bin");
        await File.WriteAllTextAsync(outside, "x");
        var det = new DetectionItem { FileName = "outside.bin", FilePath = outside, ThreatName = "T" };
        var ex = await Assert.ThrowsAsync<QuarantineOperationException>(() => q.QuarantineFileAsync(det));
        Assert.Equal(DemoSandbox.FileOperationRefusalMessage, ex.Message);
        Assert.True(File.Exists(outside));

        // inside quarantine works, restoring to a path outside the sandbox does not
        var inside = Path.Combine(_sandbox, "in.bin");
        await File.WriteAllTextAsync(inside, "payload");
        var det2 = new DetectionItem { FileName = "in.bin", FilePath = inside, ThreatName = "T", FileSize = 7 };
        await _db.RecordDetectionAsync(det2);
        var qi = await q.QuarantineFileAsync(det2);
        await Assert.ThrowsAsync<QuarantineOperationException>(() => q.RestoreFileAsync(qi, outside + ".restored"));
        Assert.True(File.Exists(qi.VaultFilePath));
        Assert.False(File.Exists(outside + ".restored"));
    }

    // ---------- precedence fix ----------

    [Theory]
    [InlineData(".exe", 100, false)]
    [InlineData(".dll", 255, false)]
    [InlineData(".scr", 10, false)]
    [InlineData(".sys", 256, true)]
    [InlineData(".exe", 4096, true)]
    [InlineData(".txt", 4096, false)]
    public void PeInspection_LengthGuardAppliesToEveryExtension(string ext, int len, bool expected)
        => Assert.Equal(expected, LocalThreatAnalyzer.ShouldInspectAsPe(ext, len));

    // ---------- pipe client / native layer ----------

    private static async Task<byte[]> ReadFrame(Stream s, CancellationToken ct)
    {
        var lenBuf = new byte[4];
        await s.ReadExactlyAsync(lenBuf, ct);
        var buf = new byte[BinaryPrimitives.ReadUInt32LittleEndian(lenBuf)];
        await s.ReadExactlyAsync(buf, ct);
        return buf;
    }

    private static async Task WriteFrame(Stream s, string json, CancellationToken ct)
    {
        var payload = Encoding.UTF8.GetBytes(json);
        var len = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(len, (uint)payload.Length);
        await s.WriteAsync(len, ct);
        await s.WriteAsync(payload, ct);
        await s.FlushAsync(ct);
    }

    private static Task<string> ServeOnce(string pipe, Func<string, string?> responder, int delayMs = 0)
    {
        return Task.Run(async () =>
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await using var server = new NamedPipeServerStream(pipe, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            await server.WaitForConnectionAsync(cts.Token);
            var request = Encoding.UTF8.GetString(await ReadFrame(server, cts.Token));
            if (delayMs > 0) await Task.Delay(delayMs, cts.Token);
            var resp = responder(request);
            if (resp is not null)
            {
                try { await WriteFrame(server, resp, cts.Token); } catch { /* client gone (timeout test) */ }
            }
            return request;
        });
    }

    [Fact]
    public async Task PipeClient_ScanFile_ParsesInfectedAndCleanResponses()
    {
        var pipe = "KryvnixTest_" + Guid.NewGuid().ToString("N");
        var client = new NamedPipeEngineClient();

        var server = ServeOnce(pipe, _ =>
            "{\"ok\":true,\"infected\":true,\"threatName\":\"Native.Test\",\"sha256\":\"abc\",\"entropy\":7.5,\"size\":123}");
        var res = await client.ScanFileAsync(pipe, @"C:\tmp\ünï\a b.exe", 3000);
        var request = JsonDocument.Parse(await server).RootElement;
        Assert.Equal("scan_file", request.GetProperty("command").GetString());
        Assert.Equal(@"C:\tmp\ünï\a b.exe", request.GetProperty("path").GetString());
        Assert.NotNull(res);
        Assert.True(res!.Infected);
        Assert.Equal("Native.Test", res.ThreatName);
        Assert.Equal("abc", res.Sha256);
        Assert.Equal(7.5, res.Entropy);
        Assert.Equal(123, res.Size);

        var server2 = ServeOnce(pipe, _ => "{\"ok\":true,\"infected\":false,\"sha256\":\"def\",\"entropy\":1.0,\"size\":5}");
        var clean = await client.ScanFileAsync(pipe, @"C:\a.txt", 3000);
        await server2;
        Assert.NotNull(clean);
        Assert.False(clean!.Infected);
    }

    [Fact]
    public async Task PipeClient_ScanFile_ErrorsMalformedTimeoutAndMissingServerReturnNull()
    {
        var client = new NamedPipeEngineClient();

        var pipe1 = "KryvnixTest_" + Guid.NewGuid().ToString("N");
        var s1 = ServeOnce(pipe1, _ => "{\"ok\":false,\"error\":\"file_not_found\"}");
        Assert.Null(await client.ScanFileAsync(pipe1, @"C:\missing.bin", 3000));
        await s1;

        var pipe2 = "KryvnixTest_" + Guid.NewGuid().ToString("N");
        var s2 = ServeOnce(pipe2, _ => "this is not json");
        Assert.Null(await client.ScanFileAsync(pipe2, @"C:\a.bin", 3000));
        await s2;

        var pipe3 = "KryvnixTest_" + Guid.NewGuid().ToString("N");
        var s3 = ServeOnce(pipe3, _ => "{\"ok\":true,\"infected\":false}", delayMs: 2000);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Assert.Null(await client.ScanFileAsync(pipe3, @"C:\a.bin", 300));
        Assert.True(sw.ElapsedMilliseconds < 1500, $"timeout took {sw.ElapsedMilliseconds} ms");
        await s3;

        // no server at all
        Assert.Null(await client.ScanFileAsync("KryvnixTest_none_" + Guid.NewGuid().ToString("N"), @"C:\a.bin", 300));
    }

    [Fact]
    public async Task HybridScan_UsesNativeAsExtraLayer_OnlyWhenManagedFindsNothing_AndFallsBackOnErrors()
    {
        await _db.InitializeAsync();
        var clean = Path.Combine(_sandbox, "clean_but_native_flags.txt");
        var marker = Path.Combine(_sandbox, "managed_hit.txt");
        await File.WriteAllTextAsync(clean, "just some harmless text");
        await File.WriteAllTextAsync(marker, "KRYVNIX-SIMULATED-THREAT-MARKER");
        var analyzer = new LocalThreatAnalyzer(_db);

        // native connected: flags the clean file; managed already flags the marker file (must stay managed)
        var ipc = new FakeIpc(true, p => new NativeScanResult { Infected = true, ThreatName = "Native.Flag", Sha256 = "aa", Size = 10 });
        var scanner = new HybridScanEngineService(_db, analyzer, ipc, _sandbox);
        var summary = await scanner.StartScanAsync(ScanMode.Quick);
        var native = summary.Detections.Single(d => d.FileName == "clean_but_native_flags.txt");
        Assert.Equal("Native Engine (C++)", native.DetectionMethod);
        Assert.Equal("Native.Flag", native.ThreatName);
        var managed = summary.Detections.Single(d => d.FileName == "managed_hit.txt");
        Assert.NotEqual("Native Engine (C++)", managed.DetectionMethod);

        // native not connected: never asked
        var ipcOff = new FakeIpc(false, _ => throw new InvalidOperationException("must not be called"));
        var s2 = await new HybridScanEngineService(_db, analyzer, ipcOff, _sandbox).StartScanAsync(ScanMode.Quick);
        Assert.Equal(0, ipcOff.ScanCalls);
        Assert.Single(s2.Detections);

        // native errors (null) -> silently managed-only
        var ipcErr = new FakeIpc(true, _ => null);
        var s3 = await new HybridScanEngineService(_db, analyzer, ipcErr, _sandbox).StartScanAsync(ScanMode.Quick);
        Assert.Single(s3.Detections);
    }

    // ---------- single instance / tamper guard ----------

    [Fact]
    public async Task SingleInstance_SecondInstanceForwardsArgsToPrimary()
    {
        var id = Guid.NewGuid().ToString("N");
        using var primary = new SingleInstanceService("Local\\KryvnixTest.Single." + id, "KryvnixTest.Activation." + id);
        using var secondary = new SingleInstanceService("Local\\KryvnixTest.Single." + id, "KryvnixTest.Activation." + id);

        Assert.True(primary.TryAcquire());
        Assert.False(secondary.TryAcquire());

        var received = new TaskCompletionSource<string[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        primary.StartListening(args => { received.TrySetResult(args); return Task.CompletedTask; });

        Assert.True(await secondary.SendToPrimaryAsync(["--scan", @"C:\x y\z"]));
        var args = await received.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(["--scan", @"C:\x y\z"], args);
    }

    [Fact]
    public async Task TamperGuard_AsksOnlyWhenTamperProtectionIsOn()
    {
        await _db.InitializeAsync();
        int asked = 0;
        var guardNo = new TamperProtectionService(_db, () => { asked++; return false; });

        var s = await _db.LoadSettingsAsync();
        s.EnableTamperProtection = false;
        await _db.SaveSettingsAsync(s);
        Assert.True(await guardNo.ConfirmDisableAsync());
        Assert.Equal(0, asked);

        s.EnableTamperProtection = true;
        await _db.SaveSettingsAsync(s);
        Assert.False(await guardNo.ConfirmDisableAsync());
        Assert.Equal(1, asked);
        Assert.True(await new TamperProtectionService(_db, () => true).ConfirmDisableAsync());
    }

    [Fact]
    public async Task ShellIntegration_IsInertAndNeverReportsRegistered()
    {
        var shell = new ShellIntegrationService();
        Assert.False(shell.RegisterContextMenu());
        Assert.False(shell.UnregisterContextMenu());
        Assert.False(shell.IsContextMenuRegistered());
        var guard = new SystemSecurityGuardService(new AuthenticodeVerifier());
        Assert.False(await guard.TerminateProcessAsync(Environment.ProcessId));
        Assert.False(guard.RemoveHkcuStartupEntry("anything"));
    }
}
