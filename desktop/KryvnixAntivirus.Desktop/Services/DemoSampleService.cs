using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>One file of the deterministic demo sample set plus the verdict the real analyzer pipeline must produce.</summary>
public sealed record DemoSampleEntry(
    string FileName,
    byte[] Content,
    bool ExpectedClean,
    string? ExpectedThreatName,
    string? ExpectedDetectionLayer,
    string Description);

/// <summary>
/// Constants shared between the sample generator and the signature database.
/// None of the samples contain EICAR or real attack-tool strings: only Kryvnix-specific markers are used.
/// </summary>
public static class DemoSampleCatalog
{
    public const string SignatureMatchThreatName = "Kryvnix.Demo.SignatureMatch";
    public const string YaraMarker = "KRYVNIX-SIMULATED-THREAT-MARKER";
    public const string RansomNotePhrase = "YOUR FILES HAVE BEEN ENCRYPTED";

    // Fixed bytes (explicit \n line endings, ASCII only) so the SHA-256 is stable on every machine.
    public static readonly byte[] SignatureMatchBytes = Encoding.ASCII.GetBytes(
        "KRYVNIX DEMO SIGNATURE-MATCH SAMPLE v1\n" +
        "Tep mau vo hai dung de kiem thu phat hien theo chu ky SHA-256.\n" +
        "Harmless demo file: it is detected only because its SHA-256 is in the demo signature list.\n");

    public static string SignatureMatchSha256 { get; } = Convert.ToHexString(SHA256.HashData(SignatureMatchBytes)).ToLowerInvariant();
}

public interface IDemoSampleService
{
    string DefaultFolder { get; }
    IReadOnlyList<DemoSampleEntry> BuildEntries();
    Task<string> GenerateAsync(string? folder = null, CancellationToken ct = default);
}

public sealed class DemoSampleService : IDemoSampleService
{
    public string DefaultFolder { get; } = DemoSandbox.Root;

    public IReadOnlyList<DemoSampleEntry> BuildEntries() =>
    [
        new("01_clean_notes.txt",
            Ascii("Ghi chu cuoc hop Kryvnix\n- Kiem tra ke hoach demo\n- Chuan bi bao cao tuan\nDay la tai lieu sach, khong co noi dung doc hai.\n"),
            true, null, null, "Tai lieu van ban sach"),

        new("02_clean_config.json",
            Ascii("{\n  \"appName\": \"KryvnixDemo\",\n  \"theme\": \"dark\",\n  \"autoUpdate\": true,\n  \"retries\": 3\n}\n"),
            true, null, null, "Tep cau hinh JSON sach"),

        new("03_clean_script.ps1",
            Ascii("# Kryvnix demo: script sach, chi in ra man hinh\nWrite-Host \"Xin chao tu Kryvnix demo\"\nWrite-Host \"Khong thuc hien thay doi nao tren he thong\"\n"),
            true, null, null, "Script PowerShell vo hai (chi Write-Host)"),

        new("04_yara_marker_test.txt",
            Ascii($"{DemoSampleCatalog.YaraMarker}\nTep mau vo hai de kiem thu quy tac YARA noi bo cua Kryvnix.\n"),
            false, "YARA.Kryvnix.TestTrojan", "YARA Rule", "Chuoi danh dau kiem thu YARA"),

        new("05_ransom_note_pattern.txt",
            Ascii($"[DEMO - KHONG PHAI MA DOC THAT]\n{DemoSampleCatalog.RansomNotePhrase}\nDay chi la van ban mau de kich hoat quy tac mau ghi chu tong tien.\n"),
            false, "YARA.Ransomware.NotePattern", "YARA Rule", "Van ban mau theo mau ghi chu ransomware"),

        new("06_signature_match.dat",
            DemoSampleCatalog.SignatureMatchBytes,
            false, DemoSampleCatalog.SignatureMatchThreatName, "SHA-256 Signature", "Khop chu ky SHA-256 trong CSDL"),

        new("07_archive_with_marker.zip",
            BuildZip(("nested/payload.txt", Ascii($"{DemoSampleCatalog.YaraMarker} (ben trong tep nen)\n"))),
            false, "YARA.Kryvnix.TestTrojan", "Archive (YARA Rule)", "Tep ZIP chua tep danh dau"),

        new("08_zip_bomb_ratio.zip",
            BuildZip(("zeros.bin", new byte[6 * 1024 * 1024])),
            false, "Archive.ZipBomb.Suspicious", "Archive Deep Scan", "ZIP ty le nen cuc cao (6 MB toan so 0)"),

        new("09_pe_stub_suspicious.exe",
            BuildSyntheticPeStub(),
            false, "Heuristic.PE", "PE Heuristic + AI", "Khung PE tong hop khong the chay (UPX + RWX + API tiem ma)")
    ];

    public async Task<string> GenerateAsync(string? folder = null, CancellationToken ct = default)
    {
        var target = string.IsNullOrWhiteSpace(folder) ? DefaultFolder : folder;
        Directory.CreateDirectory(target);
        DemoSandbox.MarkGenerating();
        foreach (var entry in BuildEntries())
        {
            ct.ThrowIfCancellationRequested();
            var path = Path.Combine(target, entry.FileName);
            if (File.Exists(path)) File.SetAttributes(path, FileAttributes.Normal);
            await File.WriteAllBytesAsync(path, entry.Content, ct);
        }
        DemoSandbox.MarkGenerating();
        return target;
    }

    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);

    private static byte[] BuildZip(params (string Name, byte[] Data)[] files)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (name, data) in files)
            {
                var e = zip.CreateEntry(name, CompressionLevel.SmallestSize);
                e.LastWriteTime = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero); // deterministic output
                using var s = e.Open();
                s.Write(data, 0, data.Length);
            }
        }
        return ms.ToArray();
    }

    /// <summary>Non-runnable PE skeleton (no valid optional header) with a UPX section name, an RWX section and injection API strings.</summary>
    private static byte[] BuildSyntheticPeStub()
    {
        var buffer = new byte[2048];
        buffer[0] = (byte)'M';
        buffer[1] = (byte)'Z';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x3C, 4), 0x80);
        buffer[0x80] = (byte)'P';
        buffer[0x81] = (byte)'E';
        BitConverter.TryWriteBytes(buffer.AsSpan(0x86, 2), (ushort)1);
        BitConverter.TryWriteBytes(buffer.AsSpan(0x94, 2), (ushort)0xE0);

        int secOffset = 0x80 + 24 + 0xE0;
        Encoding.ASCII.GetBytes("UPX0\0\0\0\0").CopyTo(buffer, secOffset);
        BitConverter.TryWriteBytes(buffer.AsSpan(secOffset + 36, 4), 0xE0000020u);
        Encoding.ASCII.GetBytes("VirtualAllocEx\0WriteProcessMemory\0CreateRemoteThread\0NtUnmapViewOfSection\0")
            .CopyTo(buffer, secOffset + 64);
        return buffer;
    }
}
