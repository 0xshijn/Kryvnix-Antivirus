using System.IO;
using System.Text;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Xunit;

namespace KryvnixAntivirus.Tests;

public sealed class CoreEngineAndUiTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly LocalDatabaseService _db;

    public CoreEngineAndUiTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "test.db"));
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true);
        }
        catch
        {
            // Ignore locked temp cleanup
        }
    }

    [Fact]
    public async Task EicarTestPayload_IsDetectedBySha256AndEicarEngine()
    {
        await _db.InitializeAsync();
        var analyzer = new LocalThreatAnalyzer(_db);

        // Use in-memory analysis so host Windows Defender does not delete the test file mid-test
        const string eicar = @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-" + @"STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        var eicarBytes = Encoding.ASCII.GetBytes(eicar);

        var result = await analyzer.AnalyzeBytesAsync("eicar.com", @"C:\Test\eicar.com", eicarBytes, heuristicThreshold: 65);

        Assert.NotNull(result);
        Assert.Equal("EICAR-Test-File", result!.ThreatName);
        Assert.Equal(ThreatCategory.Trojan, result.Category);
        Assert.Equal("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", result.Sha256);
    }

    [Fact]
    public async Task DiskScan_DetectsYaraThreatSampleOnDisk()
    {
        await _db.InitializeAsync();
        var analyzer = new LocalThreatAnalyzer(_db);

        var samplePath = Path.Combine(_tempRoot, "kryvnix_sample.bin");
        await File.WriteAllTextAsync(samplePath, "KRYVNIX-SIMULATED-THREAT-MARKER", Encoding.ASCII);

        var result = await analyzer.AnalyzeFileAsync(samplePath, heuristicThreshold: 65, maxFileSizeBytes: 10 * 1024 * 1024);

        Assert.NotNull(result);
        Assert.Equal("YARA.Kryvnix.TestTrojan", result!.ThreatName);
        Assert.Equal("YARA Rule", result.DetectionMethod);
    }

    [Fact]
    public async Task BenignTextFile_DoesNotTriggerFalsePositive()
    {
        await _db.InitializeAsync();
        var analyzer = new LocalThreatAnalyzer(_db);

        var safePath = Path.Combine(_tempRoot, "notes.txt");
        await File.WriteAllTextAsync(safePath, "Hello Kryvnix Antivirus — normal clean document.");

        var result = await analyzer.AnalyzeFileAsync(safePath, heuristicThreshold: 65, maxFileSizeBytes: 10 * 1024 * 1024);

        Assert.Null(result);
    }

    [Fact]
    public async Task SyntheticSuspiciousPe_TriggersPeHeuristicAndEntropyScoring()
    {
        await _db.InitializeAsync();
        var analyzer = new LocalThreatAnalyzer(_db);

        // Build minimal valid PE header with UPX section, RWX flags, and suspicious injection API strings
        var buffer = new byte[2048];
        buffer[0] = (byte)'M';
        buffer[1] = (byte)'Z';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x3C, 4), 0x80);

        // PE\0\0 at 0x80
        buffer[0x80] = (byte)'P';
        buffer[0x81] = (byte)'E';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x86, 2), (ushort)1); // NumberOfSections = 1
        BitConverter.TryWriteBytes(buffer.AsSpan(0x94, 2), (ushort)0xE0); // OptionalHeaderSize

        int secOffset = 0x80 + 24 + 0xE0;
        Encoding.ASCII.GetBytes("UPX0\0\0\0\0").CopyTo(buffer, secOffset);
        BitConverter.TryWriteBytes(buffer.AsSpan(secOffset + 36, 4), 0xE0000020u); // RWX section

        var apis = Encoding.ASCII.GetBytes("VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0NtUnmapViewOfSection\0");
        apis.CopyTo(buffer, secOffset + 64);

        var (isPe, score, _, indicators) = analyzer.AnalyzePeAndHeuristics(buffer);

        Assert.True(isPe);
        Assert.True(score >= 65, $"Expected heuristic score >= 65, got {score}");
        Assert.Contains("Packer:UPX0", indicators);
        Assert.Contains("VirtualAllocEx", indicators);
    }

    [Fact]
    public async Task Aes256GcmQuarantine_EncryptsRestoresAndDeletesCleanly()
    {
        await _db.InitializeAsync();
        var vaultDir = Path.Combine(_tempRoot, "vault");
        var sandbox = Path.Combine(_tempRoot, "sandbox");
        Directory.CreateDirectory(sandbox);
        var quarantine = new EncryptedQuarantineService(_db, vaultDir, sandbox);

        var originalPath = Path.Combine(sandbox, "suspicious_sample.bin");
        var originalPayload = Encoding.UTF8.GetBytes("KRYVNIX-QUARANTINE-ROUNDTRIP-PAYLOAD-1234567890");
        await File.WriteAllBytesAsync(originalPath, originalPayload);

        var detection = new DetectionItem
        {
            FileName = "suspicious_sample.bin",
            FilePath = originalPath,
            Sha256 = "abcdef",
            ThreatName = "Trojan.Test.Roundtrip",
            Category = ThreatCategory.Trojan,
            Severity = ThreatSeverity.High,
            FileSize = originalPayload.Length
        };
        await _db.RecordDetectionAsync(detection);

        // 1. Quarantine (encrypt & remove original)
        var qItem = await quarantine.QuarantineFileAsync(detection);
        Assert.False(File.Exists(originalPath));
        Assert.True(File.Exists(qItem.VaultFilePath));

        var vaultBytes = await File.ReadAllBytesAsync(qItem.VaultFilePath);
        Assert.NotEqual(originalPayload, vaultBytes); // Must be encrypted

        // 2. Restore (decrypt & verify exact bytes)
        var restoredPath = await quarantine.RestoreFileAsync(qItem);
        Assert.True(File.Exists(restoredPath));
        Assert.False(File.Exists(qItem.VaultFilePath));
        var restoredBytes = await File.ReadAllBytesAsync(restoredPath);
        Assert.Equal(originalPayload, restoredBytes);
    }

    [Fact]
    public void ProtectionStateEvaluation_ReflectsAllFiveRequiredStates()
    {
        var ipc = new NamedPipeEngineClient();
        var analyzer = new LocalThreatAnalyzer(_db);
        var quarantine = new EncryptedQuarantineService(_db, Path.Combine(_tempRoot, "v2"));
        var scanner = new HybridScanEngineService(_db, analyzer, ipc);
        using var realtime = new RealtimeProtectionService(_db, analyzer, quarantine, scanner);
        using var tray = new SystemTrayService();
        var stateSvc = new AppStateService(_db, ipc, realtime, tray);

        var operational = new EngineStatusSnapshot { IsEngineOperational = true };
        var offline = new EngineStatusSnapshot { IsEngineOperational = false };
        var allOn = new RealtimeProtectionState();
        var partialOff = new RealtimeProtectionState { IsMasterEnabled = true, NetworkShieldEnabled = false };
        var masterOff = new RealtimeProtectionState { IsMasterEnabled = false };
        var settings = new AppSettings();

        Assert.Equal(ProtectionState.ServiceUnavailable, stateSvc.EvaluateProtectionState(offline, allOn, 0, settings));
        Assert.Equal(ProtectionState.ThreatDetected, stateSvc.EvaluateProtectionState(operational, allOn, 2, settings));
        Assert.Equal(ProtectionState.ProtectionDisabled, stateSvc.EvaluateProtectionState(operational, masterOff, 0, settings));
        Assert.Equal(ProtectionState.AttentionRequired, stateSvc.EvaluateProtectionState(operational, partialOff, 0, settings));
        Assert.Equal(ProtectionState.Protected, stateSvc.EvaluateProtectionState(operational, allOn, 0, settings));
    }

    [Fact]
    public async Task DashboardStats_CalculatesPercentagesAccuratelyFromSqliteData()
    {
        await _db.InitializeAsync();
        var stats = await _db.GetDashboardStatsAsync(TimeRangeFilter.Last7Days);

        Assert.True(stats.TotalFilesScanned > 0);
        Assert.Equal(246, stats.ThreatsDetected);
        Assert.Equal(7, stats.ThreatBreakdown.Count);
        Assert.Equal(246, stats.ThreatBreakdown.Sum(x => x.Count));

        var trojan = stats.ThreatBreakdown.Single(x => x.Category == ThreatCategory.Trojan);
        Assert.Equal(90, trojan.Count);
        Assert.Equal(36.6, trojan.Percentage);
    }

    [Fact]
    public async Task Auth_RegisterAndLoginByUsernameOrEmail_HashesWithPbkdf2()
    {
        await _db.InitializeAsync();
        var auth = new AuthService(_db);

        var reg = await auth.RegisterAsync("Nguyễn Minh Khôi", "minhkhoi", "khoi@kryvnix.io", "Kryvnix@2026", "Kryvnix@2026");

        Assert.True(reg.Success);
        Assert.NotNull(reg.User);
        Assert.True(auth.IsAuthenticated);
        Assert.StartsWith("PBKDF2-SHA256$120000$", reg.User!.PasswordHash);
        Assert.DoesNotContain("Kryvnix@2026", reg.User.PasswordHash);

        await auth.LogoutAsync();
        Assert.False(auth.IsAuthenticated);

        // Login via username
        var loginUser = await auth.LoginAsync("minhkhoi", "Kryvnix@2026");
        Assert.True(loginUser.Success);

        // Login via email (case-insensitive)
        var loginEmail = await auth.LoginAsync("KHOI@KRYVNIX.IO", "Kryvnix@2026");
        Assert.True(loginEmail.Success);

        // Wrong password fails
        var wrong = await auth.LoginAsync("minhkhoi", "WrongPass999");
        Assert.False(wrong.Success);
    }

    [Fact]
    public async Task Auth_RejectsDuplicateAccountsAndWeakPasswords()
    {
        await _db.InitializeAsync();
        var auth = new AuthService(_db);

        var weak = await auth.RegisterAsync("Test User", "user1", "u1@example.com", "12345", "12345");
        Assert.False(weak.Success);

        var mismatch = await auth.RegisterAsync("Test User", "user1", "u1@example.com", "StrongPass1", "StrongPass2");
        Assert.False(mismatch.Success);

        var ok = await auth.RegisterAsync("Test User", "user1", "u1@example.com", "StrongPass1", "StrongPass1");
        Assert.True(ok.Success);

        var dupUser = await auth.RegisterAsync("Other User", "USER1", "u2@example.com", "StrongPass1", "StrongPass1");
        Assert.False(dupUser.Success);

        var dupEmail = await auth.RegisterAsync("Other User", "user2", "U1@example.com", "StrongPass1", "StrongPass1");
        Assert.False(dupEmail.Success);
    }

    [Fact]
    public async Task Auth_SessionRestoreAndChangePassword_WorkEndToEnd()
    {
        await _db.InitializeAsync();
        var auth1 = new AuthService(_db);

        var reg = await auth1.RegisterAsync("Trần An", "tranan", "an@kryvnix.io", "SecurePass123", "SecurePass123", rememberSession: true);
        Assert.True(reg.Success);

        // Simulate app restart with a fresh AuthService instance
        var auth2 = new AuthService(_db);
        await auth2.InitializeAsync();
        Assert.True(auth2.IsAuthenticated);
        Assert.Equal("tranan", auth2.CurrentUser!.Username);

        // Change password
        var changed = await auth2.ChangePasswordAsync("SecurePass123", "NewStrongPass456!", "NewStrongPass456!");
        Assert.True(changed.Success);

        await auth2.LogoutAsync();
        Assert.False((await auth2.LoginAsync("tranan", "SecurePass123")).Success);
        Assert.True((await auth2.LoginAsync("tranan", "NewStrongPass456!")).Success);
    }

    [Fact]
    public void Authenticode_WindowsSystemBinary_IsVerifiedTrusted()
    {
        var verifier = new AuthenticodeVerifier();
        var notepadPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe");
        var res = verifier.VerifyFile(notepadPath);

        Assert.True(res.IsValidSignature, $"Expected cmd.exe to have valid Windows Authenticode signature, got {res.Status}");
        Assert.False(string.IsNullOrWhiteSpace(res.SignerName));
    }

    [Fact]
    public void OfflineAiPeClassifier_ScoresSuspiciousUnsignedPeHigherThanSignedPe()
    {
        var ml = new PeMlClassifierService();

        var buffer = new byte[2048];
        buffer[0] = (byte)'M'; buffer[1] = (byte)'Z';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x3C, 4), 0x80);
        buffer[0x80] = (byte)'P'; buffer[0x81] = (byte)'E';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x86, 2), (ushort)1);
        BitConverter.TryWriteBytes(buffer.AsSpan(0x94, 2), (ushort)0xE0);
        int sec = 0x80 + 24 + 0xE0;
        Encoding.ASCII.GetBytes("UPX0\0\0\0\0").CopyTo(buffer, sec);
        BitConverter.TryWriteBytes(buffer.AsSpan(sec + 36, 4), 0xE0000020u);
        Encoding.ASCII.GetBytes("VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0CryptEncrypt\0IsDebuggerPresent\0").CopyTo(buffer, sec + 64);

        var unsignedRes = ml.ClassifyPe(buffer, isDigitallySigned: false);
        var signedRes = ml.ClassifyPe(buffer, isDigitallySigned: true);

        Assert.True(unsignedRes.IsPe);
        Assert.True(unsignedRes.IsMalicious, $"Expected AI probability >= 68%, got {unsignedRes.ConfidencePercent}%");
        Assert.True(unsignedRes.MalwareProbability > signedRes.MalwareProbability);
    }

    [Fact]
    public async Task DeepArchiveScanner_DetectsThreatHiddenInsideZipFile()
    {
        await _db.InitializeAsync();
        var analyzer = new LocalThreatAnalyzer(_db);

        var zipPath = Path.Combine(_tempRoot, "suspicious_bundle.zip");
        using (var archive = System.IO.Compression.ZipFile.Open(zipPath, System.IO.Compression.ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("nested_payload.txt");
            await using var writer = new StreamWriter(entry.Open());
            await writer.WriteAsync("KRYVNIX-SIMULATED-THREAT-MARKER inside archive");
        }

        var hit = await analyzer.AnalyzeFileAsync(zipPath, heuristicThreshold: 65, maxFileSizeBytes: 20 * 1024 * 1024);

        Assert.NotNull(hit);
        Assert.Contains("Archive", hit!.DetectionMethod);
        Assert.Equal("YARA.Kryvnix.TestTrojan", hit.ThreatName);
    }

    [Fact]
    public async Task DpapiQuarantineKey_UsesKdp1ProtectedEnvelope()
    {
        await _db.InitializeAsync();
        var vaultDir = Path.Combine(_tempRoot, "dpapi_vault");
        var sandbox = Path.Combine(_tempRoot, "sandbox");
        Directory.CreateDirectory(sandbox);
        var quarantine = new EncryptedQuarantineService(_db, vaultDir, sandbox);

        var samplePath = Path.Combine(sandbox, "dpapi_test.bin");
        await File.WriteAllBytesAsync(samplePath, Encoding.UTF8.GetBytes("DPAPI-TEST-PAYLOAD"));

        var det = new DetectionItem { FileName = "dpapi_test.bin", FilePath = samplePath, Sha256 = "1234", ThreatName = "Test", FileSize = 18 };
        await _db.RecordDetectionAsync(det);
        await quarantine.QuarantineFileAsync(det);

        var keyBytes = await File.ReadAllBytesAsync(Path.Combine(vaultDir, ".vault.key"));
        Assert.True(keyBytes.Length > 32);
        Assert.Equal("KDP1", Encoding.ASCII.GetString(keyBytes, 0, 4));
    }

    [Fact]
    public async Task SystemSecurityGuard_EnumeratesLiveWindowsProcessesAndStartupEntries()
    {
        var guard = new SystemSecurityGuardService(new AuthenticodeVerifier());
        var procs = await guard.GetMonitoredProcessesAsync();
        var startups = await guard.GetStartupEntriesAsync();

        Assert.NotEmpty(procs);
        Assert.NotNull(startups);
    }

    [Fact]
    public async Task PeInspector_NotepadExe_ReturnsSafeWithMicrosoftSignature()
    {
        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);
        var notepadPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "notepad.exe");

        var report = await inspector.InspectFileAsync(notepadPath);

        Assert.True(report.Header.IsValidPe);
        Assert.True(report.Header.HasMzSignature);
        Assert.True(report.Header.HasPeSignature);
        Assert.True(report.General.IsSigned, $"Expected notepad.exe to have valid Windows Authenticode signature, got {report.General.SignatureStatus}");
        Assert.Equal(RiskVerdict.Safe, report.FinalVerdict);
        Assert.Equal(0, report.RiskScore);
        Assert.Empty(report.RiskIndicators);
        Assert.NotEmpty(report.Sections);
        Assert.Contains(report.Sections, s => s.Name.Equals(".text", StringComparison.OrdinalIgnoreCase));
        Assert.False(string.IsNullOrWhiteSpace(report.ToMarkdownReport()));
    }

    [Theory]
    [InlineData(16u, 0xF0000000u, false)] // REPRO: TimeDateStamp is a content hash (reads as 2097), not a date
    [InlineData(2u, 0xF0000000u, true)]   // CODEVIEW only: a 2097 build date really is abnormal
    [InlineData(16u, 0u, true)]           // A wiped timestamp stays abnormal even with a REPRO entry
    public async Task PeInspector_FutureTimestamp_IsAbnormalUnlessReproducibleBuild(uint debugType, uint timeDateStamp, bool expectedAbnormal)
    {
        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);

        // Section .text is mapped RVA 0x1000 -> file offset 0x400; the debug entry sits at its start
        var debugEntry = new byte[28];
        BitConverter.TryWriteBytes(debugEntry.AsSpan(12, 4), debugType);
        var bytes = BuildSyntheticPe(
            timeDateStamp,
            sections: [(".text", 0x1000, 1024, 1024, 0x400, 0x60000020u)],
            payloadAt0x400: debugEntry);

        int debugDirectory = 0x80 + 24 + 112 + 6 * 8;
        BitConverter.TryWriteBytes(bytes.AsSpan(debugDirectory, 4), 0x1000u);
        BitConverter.TryWriteBytes(bytes.AsSpan(debugDirectory + 4, 4), 28u);

        var report = await inspector.InspectBytesAsync("tool.exe", @"C:\Demo\tool.exe", bytes, isSigned: true);

        Assert.True(report.Header.IsValidPe);
        Assert.Equal(expectedAbnormal, report.Header.HasAbnormalCompileTime);
        Assert.Equal(expectedAbnormal ? 1 : 0, report.WeakCount);
    }

    [Fact]
    public async Task PeInspector_FakePdfExePackedUpx_ReturnsSuspiciousYellowVerdict()
    {
        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);

        var bytes = BuildSyntheticPe(
            timeDateStamp: 0, // 1970-01-01 abnormal compile time
            sections:
            [
                ("UPX0", 0x1000, 65536, 0, 0, 0xE0000080u),          // RawSize = 0, VirtSize = 65536, RWX
                ("UPX1", 0x11000, 4096, 4096, 0x400, 0xE0000040u)    // High entropy payload at offset 0x400
            ],
            payloadAt0x400: BuildHighEntropyBytes(4096, seed: 42));

        var report = await inspector.InspectBytesAsync(
            "HoaDon_Thang12.pdf.exe",
            @"C:\Demo\HoaDon_Thang12.pdf.exe",
            bytes,
            isSigned: false);

        Assert.True(report.Header.IsValidPe);
        Assert.True(report.General.HasFakeDoubleExtension);
        Assert.True(report.Header.HasAbnormalCompileTime);
        Assert.Contains(report.Sections, s => s.Name == "UPX0" && s.IsEmptyOnDisk && s.IsPackerOrUnusualName);
        Assert.Contains(report.Sections, s => s.Name == "UPX1" && s.Entropy >= 7.2 && s.IsRwx);
        Assert.Equal(0, report.StrongCount);
        Assert.Equal(RiskVerdict.Suspicious, report.FinalVerdict);
    }

    [Fact]
    public async Task PeInspector_InjectionTripleAndYara_ReturnsDangerousRedVerdict()
    {
        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);

        var payloadText =
            "VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0" +
            "powershell -enc SQBFAFgA\0" +
            @"Software\Microsoft\Windows\CurrentVersion\Run\0" +
            "http://198.51.100.42/dropper.bin\0";
        var payloadBytes = new byte[4096];
        Encoding.ASCII.GetBytes(payloadText).CopyTo(payloadBytes, 0);

        var bytes = BuildSyntheticPe(
            timeDateStamp: 0x67000000u,
            sections:
            [
                (".text", 0x1000, 4096, 4096, 0x400, 0xE0000020u)
            ],
            payloadAt0x400: payloadBytes);

        var report = await inspector.InspectBytesAsync(
            "Demo_Injection_Sample.exe",
            @"C:\Demo\Demo_Injection_Sample.exe",
            bytes,
            isSigned: false);

        Assert.True(report.Header.IsValidPe);
        Assert.Contains(report.SensitiveApiGroups, g => g.IsStrongIndicator && g.MatchedApis.Count >= 3);
        Assert.Contains(report.YaraMatches, y => y.RuleName == "Nghi_Ngo_Chen_Ma");
        Assert.Contains(report.SuspiciousStrings, s => s.Category == "Suspicious Command");
        Assert.Contains(report.SuspiciousStrings, s => s.Category == "Registry Run");
        Assert.True(report.StrongCount >= 2);
        Assert.Equal(RiskVerdict.Dangerous, report.FinalVerdict);
    }

    [Fact]
    public async Task PeInspector_RenamedJpgPe_StillDetectedAsMzPe()
    {
        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);

        var bytes = BuildSyntheticPe(
            timeDateStamp: 0x67000000u,
            sections: [(".text", 0x1000, 512, 512, 0x400, 0x60000020u)],
            payloadAt0x400: Encoding.ASCII.GetBytes("Benign PE body renamed to jpg"));

        var report = await inspector.InspectBytesAsync("AnhDemo.jpg", @"C:\Demo\AnhDemo.jpg", bytes, isSigned: false);

        Assert.True(report.Header.IsValidPe);
        Assert.True(report.Header.HasMzSignature);
        Assert.True(report.Header.HasPeSignature);
        Assert.True(report.Header.IsDisguisedNonPeExtension);
        Assert.Equal(RiskVerdict.Suspicious, report.FinalVerdict);
    }

    [Fact]
    public void DynamicYaraEvaluator_CustomRuleAddedAtRuntime_MatchesExpectedOffset()
    {
        var inspector = new StaticPeInspectorService(_db);

        var bytes = BuildSyntheticPe(
            timeDateStamp: 0x67000000u,
            sections: [(".text", 0x1000, 512, 512, 0x400, 0x60000020u)],
            payloadAt0x400: Encoding.ASCII.GetBytes("prefix_marker_demo_malware_signature_suffix"));

        var customRule = new YaraRuleDefinition
        {
            Name = "Custom_Presentation_Rule",
            Category = "Live Demo",
            RuleSource = """
                rule Custom_Presentation_Rule {
                    strings:
                        $marker = "DEMO_MALWARE_SIGNATURE" nocase
                    condition:
                        uint16(0) == 0x5A4D and all of them
                }
                """
        };

        var matches = inspector.EvaluateYaraRules(bytes, [customRule]);

        var hit = Assert.Single(matches);
        Assert.Equal("Custom_Presentation_Rule", hit.RuleName);
        Assert.StartsWith("0x", hit.FirstOffsetHex);
        Assert.NotEqual("0x0", hit.FirstOffsetHex);
    }

    [Fact]
    public async Task DemoSamplesPack_AllCompiledSamplesMatchExpectedVerdicts()
    {
        string? demoDir = null;
        var cur = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 8 && cur is not null; i++, cur = cur.Parent)
        {
            var repoDemo = Path.Combine(cur.FullName, "demo");
            if (File.Exists(Path.Combine(repoDemo, "Demo_Injection_YARA.exe")))
            {
                demoDir = repoDemo;
                break;
            }
        }
        demoDir ??= Directory.Exists(@"C:\Users\Shiin\Downloads\LT-Win\Demo\DemoSamples")
            ? @"C:\Users\Shiin\Downloads\LT-Win\Demo\DemoSamples"
            : null;
        if (demoDir is null) return;

        await _db.InitializeAsync();
        var inspector = new StaticPeInspectorService(_db);

        // 1. Real JPG demo image (Kaito Kid) -> Safe (not PE, no polyglot)
        var imgReport = await inspector.InspectFileAsync(Path.Combine(demoDir, "AnhDemo_Goc.jpg"));
        Assert.False(imgReport.Header.IsValidPe);
        Assert.False(imgReport.Header.IsEmbeddedPolyglotPe);
        Assert.Equal(RiskVerdict.Safe, imgReport.FinalVerdict);
        Assert.Equal(0, imgReport.RiskScore);

        // 2. Openable JPEG Polyglot (looks & opens identically to AnhDemo_Goc.jpg, hides PE after FF D9) -> Suspicious (Yellow)
        var fakeJpg = await inspector.InspectFileAsync(Path.Combine(demoDir, "AnhDemo_GiaMao.jpg"));
        Assert.True(fakeJpg.Header.IsValidPe);
        Assert.True(fakeJpg.Header.IsEmbeddedPolyglotPe);
        Assert.True(fakeJpg.Header.IsDisguisedNonPeExtension);
        Assert.NotEqual("0x0", fakeJpg.Header.EmbeddedPeOffsetHex);
        Assert.Equal(RiskVerdict.Suspicious, fakeJpg.FinalVerdict);

        // 3. Kaito-Kid-icon double-extension UPX-packed PE -> Suspicious (Yellow)
        var imgUpx = await inspector.InspectFileAsync(Path.Combine(demoDir, "AnhDemo.jpg.exe"));
        Assert.True(imgUpx.Header.IsValidPe);
        Assert.True(imgUpx.General.HasFakeDoubleExtension);
        Assert.Contains(imgUpx.Sections, s => s.Name == "UPX0" && s.IsEmptyOnDisk);
        Assert.Contains(imgUpx.Sections, s => s.Name == "UPX1" && s.Entropy >= 7.2);
        Assert.Equal(RiskVerdict.Suspicious, imgUpx.FinalVerdict);

        // 4. Openable PDF Polyglot (opens cleanly in PDF viewer, hides PE after %%EOF) -> Suspicious (Yellow)
        var fakePdf = await inspector.InspectFileAsync(Path.Combine(demoDir, "TaiLieu_GiaMao.pdf"));
        Assert.True(fakePdf.Header.IsValidPe);
        Assert.True(fakePdf.Header.IsEmbeddedPolyglotPe);
        Assert.True(fakePdf.Header.IsDisguisedNonPeExtension);
        Assert.Equal(RiskVerdict.Suspicious, fakePdf.FinalVerdict);

        // 5. PDF-icon double-extension UPX-packed PE (Slide 2 & Slide 9 HoaDon.pdf.exe) -> Suspicious (Yellow)
        var pdfUpx = await inspector.InspectFileAsync(Path.Combine(demoDir, "HoaDon_Thang12.pdf.exe"));
        Assert.True(pdfUpx.Header.IsValidPe);
        Assert.True(pdfUpx.General.HasFakeDoubleExtension);
        Assert.Contains(pdfUpx.Sections, s => s.Name == "UPX0" && s.IsEmptyOnDisk);
        Assert.Contains(pdfUpx.Sections, s => s.Name == "UPX1" && s.Entropy >= 7.2);
        Assert.Equal(RiskVerdict.Suspicious, pdfUpx.FinalVerdict);

        // 6. YARA signature demo -> Dangerous (Red)
        var yaraSig = await inspector.InspectFileAsync(Path.Combine(demoDir, "Demo_YARA_Signature.exe"));
        Assert.Contains(yaraSig.YaraMatches, y => y.RuleName == "Demo_Malware_Signature");
        Assert.Equal(RiskVerdict.Dangerous, yaraSig.FinalVerdict);

        // 7. Real IAT Process Injection + Strings + YARA demo -> Dangerous (Red)
        var inj = await inspector.InspectFileAsync(Path.Combine(demoDir, "Demo_Injection_YARA.exe"));
        Assert.Contains(inj.SensitiveApiGroups, g => g.IsStrongIndicator);
        Assert.Contains(inj.YaraMatches, y => y.RuleName == "Nghi_Ngo_Chen_Ma");
        Assert.Contains(inj.YaraMatches, y => y.RuleName == "Demo_Malware_Signature");
        Assert.Contains(inj.SuspiciousStrings, s => s.Category == "Suspicious Command");
        Assert.Contains(inj.SuspiciousStrings, s => s.Category == "Registry Run");
        Assert.Equal(RiskVerdict.Dangerous, inj.FinalVerdict);
    }

    private static byte[] BuildSyntheticPe(
        uint timeDateStamp,
        (string Name, uint VirtualAddress, uint VirtualSize, uint RawSize, uint RawPtr, uint Characteristics)[] sections,
        byte[]? payloadAt0x400 = null)
    {
        int totalSize = Math.Max(0x400 + (payloadAt0x400?.Length ?? 0), 2048);
        var buf = new byte[totalSize];

        // DOS Header
        buf[0] = (byte)'M';
        buf[1] = (byte)'Z';
        BitConverter.TryWriteBytes(buf.AsSpan(0x3C, 4), 0x80);

        // PE Signature + COFF Header at 0x80
        int pe = 0x80;
        buf[pe] = (byte)'P';
        buf[pe + 1] = (byte)'E';
        BitConverter.TryWriteBytes(buf.AsSpan(pe + 4, 2), (ushort)0x8664); // x64
        BitConverter.TryWriteBytes(buf.AsSpan(pe + 6, 2), (ushort)sections.Length);
        BitConverter.TryWriteBytes(buf.AsSpan(pe + 8, 4), timeDateStamp);
        BitConverter.TryWriteBytes(buf.AsSpan(pe + 20, 2), (ushort)0xF0); // SizeOfOptionalHeader (PE32+)
        BitConverter.TryWriteBytes(buf.AsSpan(pe + 22, 2), (ushort)0x0022); // EXECUTABLE_IMAGE

        // Optional Header (PE32+)
        int opt = pe + 24;
        BitConverter.TryWriteBytes(buf.AsSpan(opt, 2), (ushort)0x20B); // PE32+
        BitConverter.TryWriteBytes(buf.AsSpan(opt + 16, 4), sections.Length > 0 ? sections[0].VirtualAddress : 0x1000u); // AddressOfEntryPoint
        BitConverter.TryWriteBytes(buf.AsSpan(opt + 24, 8), 0x140000000UL); // ImageBase

        // Section Table
        int secStart = opt + 0xF0;
        for (int i = 0; i < sections.Length; i++)
        {
            var s = sections[i];
            int off = secStart + i * 40;
            var nameBytes = Encoding.ASCII.GetBytes(s.Name);
            Array.Copy(nameBytes, 0, buf, off, Math.Min(8, nameBytes.Length));
            BitConverter.TryWriteBytes(buf.AsSpan(off + 8, 4), s.VirtualSize);
            BitConverter.TryWriteBytes(buf.AsSpan(off + 12, 4), s.VirtualAddress);
            BitConverter.TryWriteBytes(buf.AsSpan(off + 16, 4), s.RawSize);
            BitConverter.TryWriteBytes(buf.AsSpan(off + 20, 4), s.RawPtr);
            BitConverter.TryWriteBytes(buf.AsSpan(off + 36, 4), s.Characteristics);
        }

        if (payloadAt0x400 is not null)
        {
            Array.Copy(payloadAt0x400, 0, buf, 0x400, payloadAt0x400.Length);
        }

        return buf;
    }

    private static byte[] BuildHighEntropyBytes(int length, int seed)
    {
        var rng = new Random(seed);
        var data = new byte[length];
        rng.NextBytes(data);
        return data;
    }
}
