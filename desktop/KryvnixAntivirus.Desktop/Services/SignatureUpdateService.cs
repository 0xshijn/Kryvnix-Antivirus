using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace KryvnixAntivirus.Desktop.Services;

public interface ISignatureUpdateService
{
    /// <summary>Downloads the latest signed package from the backend, verifies it and applies it atomically.</summary>
    Task<SignatureUpdateResult> CheckAndApplyUpdatesAsync(IProgress<(int Percent, string Status)>? progress = null, CancellationToken ct = default, bool automatic = false);

    /// <summary>Only asks the backend for the latest version and updates <c>HasPendingUpdate</c>; nothing is applied.</summary>
    Task<SignatureUpdateResult> CheckForUpdatesAsync(CancellationToken ct = default);

    /// <summary>Removes the pinned update-server public key (next update trusts the key on first use again).</summary>
    Task ResetPinnedKeyAsync(CancellationToken ct = default);

    bool VerifyEd25519Signature(byte[] payload, byte[] signature, byte[] publicKeyBytes);
}

public sealed partial class SignatureUpdateService : ISignatureUpdateService
{
    private const int MaxPayloadBytes = 64 * 1024 * 1024;
    private static readonly JsonSerializerOptions JsonOpts = new(JsonSerializerDefaults.Web);

    private readonly ILocalDatabaseService _db;
    private readonly HttpClient _http;

    public SignatureUpdateService(ILocalDatabaseService db, HttpClient http)
    {
        _db = db;
        _http = http;
        try { _http.Timeout = TimeSpan.FromSeconds(30); } catch (InvalidOperationException) { /* client already used */ }
    }

    [GeneratedRegex("^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256Regex();

    private sealed class UpdateEnvelope
    {
        public string? Version { get; set; }
        public int SignatureCount { get; set; }
        public int YaraRuleCount { get; set; }
        public DateTime? PublishedAt { get; set; }
        public string? Payload { get; set; }
        public string? Ed25519Signature { get; set; }
        public string? Ed25519PublicKey { get; set; }
    }

    private sealed class UpdatePayload
    {
        public string? Version { get; set; }
        public List<PayloadSignature>? Signatures { get; set; }
        public List<PayloadYaraRule>? YaraRules { get; set; }
    }

    private sealed class PayloadYaraRule
    {
        public string? RuleName { get; set; }
        public string? Category { get; set; }
        public string? Severity { get; set; }
        public string? RuleSource { get; set; }
        public bool Enabled { get; set; } = true;
    }

    private sealed class PayloadSignature
    {
        public string? Sha256 { get; set; }
        public string? ThreatName { get; set; }
        public string? Category { get; set; }
        public string? Severity { get; set; }
    }

    public static string ComputeKeyFingerprint(string? publicKeyBase64)
    {
        if (string.IsNullOrWhiteSpace(publicKeyBase64)) return string.Empty;
        try
        {
            var bytes = Convert.FromBase64String(publicKeyBase64);
            return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()[..16];
        }
        catch (FormatException)
        {
            return string.Empty;
        }
    }

    public bool VerifyEd25519Signature(byte[] payload, byte[] signature, byte[] publicKeyBytes)
    {
        try
        {
            if (publicKeyBytes.Length != 32 || signature.Length != 64) return false;
            var publicKey = new Ed25519PublicKeyParameters(publicKeyBytes, 0);
            var verifier = new Ed25519Signer();
            verifier.Init(false, publicKey);
            verifier.BlockUpdate(payload, 0, payload.Length);
            return verifier.VerifySignature(signature);
        }
        catch
        {
            return false;
        }
    }

    public async Task ResetPinnedKeyAsync(CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        settings.UpdateServerPublicKey = string.Empty;
        await _db.SaveSettingsAsync(settings, ct);
    }

    private static SignatureUpdateResult Fail(string message, string fingerprint = "") => new()
    {
        Success = false,
        Ed25519Verified = false,
        Message = message,
        PinnedKeyFingerprint = fingerprint
    };

    private async Task<(UpdateEnvelope? Envelope, string? Error)> FetchLatestAsync(AppSettings settings, CancellationToken ct)
    {
        var url = $"{settings.BackendApiBaseUrl.TrimEnd('/')}/updates/latest";
        try
        {
            using var resp = await _http.GetAsync(url, ct);
            if (!resp.IsSuccessStatusCode)
            {
                return (null, $"Máy chủ cập nhật trả về lỗi HTTP {(int)resp.StatusCode}.");
            }

            var json = await resp.Content.ReadAsStringAsync(ct);
            var env = JsonSerializer.Deserialize<UpdateEnvelope>(json, JsonOpts);
            if (env is null || string.IsNullOrWhiteSpace(env.Version))
            {
                return (null, "Phản hồi từ máy chủ cập nhật không hợp lệ (thiếu phiên bản).");
            }
            return (env, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, "Hết thời gian chờ khi kết nối máy chủ cập nhật.");
        }
        catch (HttpRequestException)
        {
            return (null, "Không thể kết nối máy chủ cập nhật (backend không hoạt động hoặc mất mạng).");
        }
        catch (JsonException)
        {
            return (null, "Phản hồi từ máy chủ cập nhật không phải JSON hợp lệ.");
        }
    }

    public async Task<SignatureUpdateResult> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        var (env, error) = await FetchLatestAsync(settings, ct);
        var fp = ComputeKeyFingerprint(settings.UpdateServerPublicKey);
        if (env is null) return Fail(error ?? "Không thể kiểm tra cập nhật.", fp);

        var pending = !string.Equals(env.Version, settings.DatabaseVersion, StringComparison.OrdinalIgnoreCase);
        if (settings.HasPendingUpdate != pending)
        {
            // Re-load right before saving to minimise the window for overwriting concurrent settings changes.
            var fresh = await _db.LoadSettingsAsync(ct);
            fresh.HasPendingUpdate = pending;
            await _db.SaveSettingsAsync(fresh, ct);
        }

        return new SignatureUpdateResult
        {
            Success = true,
            AlreadyUpToDate = !pending,
            NewVersion = env.Version!,
            TotalSignatures = await _db.GetTotalSignatureCountAsync(ct),
            Ed25519Verified = false, // check-only does not verify the package
            PinnedKeyFingerprint = fp,
            Message = pending
                ? $"Có bản cập nhật mới trên máy chủ: {env.Version} (hiện tại {settings.DatabaseVersion})."
                : $"Cơ sở dữ liệu ({settings.DatabaseVersion}) đang ở phiên bản mới nhất."
        };
    }

    public async Task<SignatureUpdateResult> CheckAndApplyUpdatesAsync(
        IProgress<(int Percent, string Status)>? progress = null,
        CancellationToken ct = default,
        bool automatic = false)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        var pinned = settings.UpdateServerPublicKey ?? string.Empty;
        var pinnedFp = ComputeKeyFingerprint(pinned);

        progress?.Report((10, "Đang kết nối máy chủ phân phối chữ ký Kryvnix..."));
        var (env, error) = await FetchLatestAsync(settings, ct);
        if (env is null) return Fail(error ?? "Cập nhật thất bại.", pinnedFp);

        progress?.Report((35, $"Đã tải gói chữ ký {env.Version}. Đang kiểm tra khóa công khai..."));

        // --- decode (all base64 fields) ---
        byte[] payloadBytes, sigBytes, keyBytes;
        try
        {
            payloadBytes = Convert.FromBase64String(env.Payload ?? string.Empty);
            sigBytes = Convert.FromBase64String(env.Ed25519Signature ?? string.Empty);
            keyBytes = Convert.FromBase64String(env.Ed25519PublicKey ?? string.Empty);
        }
        catch (FormatException)
        {
            return Fail("Gói cập nhật bị lỗi định dạng base64. Đã từ chối, không áp dụng thay đổi nào.", pinnedFp);
        }

        if (payloadBytes.Length == 0 || payloadBytes.Length > MaxPayloadBytes)
        {
            return Fail("Kích thước gói cập nhật không hợp lệ. Đã từ chối.", pinnedFp);
        }

        // --- public key trust (TOFU pinning) ---
        var receivedKeyB64 = Convert.ToBase64String(keyBytes);
        if (!string.IsNullOrEmpty(pinned) && !string.Equals(pinned, receivedKeyB64, StringComparison.Ordinal))
        {
            return Fail(
                $"Khóa công khai của máy chủ ({ComputeKeyFingerprint(receivedKeyB64)}) KHÔNG khớp khóa đã ghim ({pinnedFp}). Gói cập nhật bị từ chối.",
                pinnedFp);
        }

        // --- signature verification ---
        progress?.Report((55, "Đang xác thực chữ ký số Ed25519 cho gói cập nhật..."));
        if (!VerifyEd25519Signature(payloadBytes, sigBytes, keyBytes))
        {
            return Fail("Xác thực chữ ký Ed25519 thất bại. Gói cập nhật đã bị từ chối.", pinnedFp);
        }

        if (string.IsNullOrEmpty(pinned))
        {
            // Trust on first use: signature is valid under the received key, so pin it.
            var fresh = await _db.LoadSettingsAsync(ct);
            fresh.UpdateServerPublicKey = receivedKeyB64;
            await _db.SaveSettingsAsync(fresh, ct);
            pinned = receivedKeyB64;
            pinnedFp = ComputeKeyFingerprint(pinned);
        }

        // --- already up to date? (signature already verified above) ---
        if (!settings.HasPendingUpdate && string.Equals(settings.DatabaseVersion, env.Version, StringComparison.OrdinalIgnoreCase))
        {
            progress?.Report((100, "Cơ sở dữ liệu mã độc đã là phiên bản mới nhất."));
            return new SignatureUpdateResult
            {
                Success = true,
                AlreadyUpToDate = true,
                NewVersion = settings.DatabaseVersion,
                TotalSignatures = await _db.GetTotalSignatureCountAsync(ct),
                Ed25519Verified = true,
                PinnedKeyFingerprint = pinnedFp,
                Message = $"Cơ sở dữ liệu ({settings.DatabaseVersion}) đã được cập nhật mới nhất."
            };
        }

        // --- parse payload ---
        progress?.Report((72, "Đang phân tích gói chữ ký..."));
        UpdatePayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<UpdatePayload>(payloadBytes, JsonOpts);
        }
        catch (JsonException)
        {
            return Fail("Nội dung gói cập nhật không phải JSON hợp lệ. Đã từ chối.", pinnedFp);
        }

        if (payload is null || !string.Equals(payload.Version, env.Version, StringComparison.Ordinal))
        {
            return Fail("Phiên bản trong gói cập nhật không khớp phiên bản công bố. Đã từ chối.", pinnedFp);
        }

        var records = new List<MalwareSignatureRecord>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int invalid = 0;
        foreach (var s in payload.Signatures ?? [])
        {
            var sha = s.Sha256?.Trim() ?? string.Empty;
            if (!Sha256Regex().IsMatch(sha))
            {
                invalid++;
                continue;
            }
            sha = sha.ToLowerInvariant();
            if (!seen.Add(sha)) continue;

            var name = string.IsNullOrWhiteSpace(s.ThreatName) ? "Unknown.Threat" : s.ThreatName.Trim();
            if (name.Length > 200) name = name[..200];

            records.Add(new MalwareSignatureRecord
            {
                Sha256 = sha,
                ThreatName = name,
                Category = Enum.TryParse<ThreatCategory>(s.Category, true, out var cat) && Enum.IsDefined(cat) ? cat : ThreatCategory.Other,
                Severity = Enum.TryParse<ThreatSeverity>(s.Severity, true, out var sev) && Enum.IsDefined(sev) ? sev : ThreatSeverity.High,
                PackageVersion = env.Version!
            });
        }

        var yaraRules = new List<LocalYaraRuleRecord>();
        foreach (var y in payload.YaraRules ?? [])
        {
            if (string.IsNullOrWhiteSpace(y.RuleName) || string.IsNullOrWhiteSpace(y.RuleSource)) continue;
            yaraRules.Add(new LocalYaraRuleRecord
            {
                RuleName = y.RuleName.Trim(),
                Category = string.IsNullOrWhiteSpace(y.Category) ? "Custom" : y.Category.Trim(),
                Severity = Enum.TryParse<ThreatSeverity>(y.Severity, true, out var ysev) && Enum.IsDefined(ysev) ? ysev : ThreatSeverity.High,
                RuleSource = y.RuleSource,
                Enabled = y.Enabled,
                UpdatedAt = DateTime.Now
            });
        }

        progress?.Report((88, $"Đang ghi giao dịch SQLite ({records.Count:N0} chữ ký, {yaraRules.Count:N0} luật YARA)..."));
        var changelog = $"Gói {env.Version}: {records.Count:N0} chữ ký"
                        + (yaraRules.Count > 0 ? $", {yaraRules.Count:N0} luật YARA" : string.Empty)
                        + $", xác thực Ed25519 (khóa {pinnedFp})"
                        + (invalid > 0 ? $"; bỏ qua {invalid:N0} mục SHA-256 không hợp lệ." : ".");
        var (inserted, total) = await _db.ApplySignatureUpdateTransactionAsync(env.Version!, records, changelog, verifiedEd25519: true, ct);
        if (yaraRules.Count > 0)
        {
            await _db.UpsertYaraRulesAsync(yaraRules, ct);
        }

        await _db.AddActivityEventAsync(new ActivityEvent
        {
            EventType = ActivityEventType.DatabaseUpdated,
            Title = automatic ? "Cập nhật cơ sở dữ liệu tự động" : "Cập nhật cơ sở dữ liệu",
            Description = $"Cập nhật lên phiên bản {env.Version} (+{inserted:N0} chữ ký mới"
                          + (yaraRules.Count > 0 ? $", {yaraRules.Count:N0} luật YARA" : string.Empty)
                          + ", Ed25519 hợp lệ)",
            Severity = ThreatSeverity.Low,
            IsRead = false,
            CreatedAt = DateTime.Now
        }, ct);

        progress?.Report((100, $"Đã cập nhật thành công lên {env.Version}."));

        return new SignatureUpdateResult
        {
            Success = true,
            AlreadyUpToDate = false,
            NewVersion = env.Version!,
            SignaturesAdded = inserted,
            YaraRulesUpdated = yaraRules.Count,
            TotalSignatures = total,
            Ed25519Verified = true,
            PinnedKeyFingerprint = pinnedFp,
            Message = $"Cập nhật thành công phiên bản {env.Version} (+{inserted:N0} chữ ký mới"
                      + (yaraRules.Count > 0 ? $", {yaraRules.Count:N0} luật YARA)." : ").")
        };
    }
}
