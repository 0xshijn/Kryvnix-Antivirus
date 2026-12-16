using System.Text.RegularExpressions;

namespace KryvnixAntivirus.Api.Services;

/// <summary>
/// Defense-in-depth input allowlist validator for all Backend API endpoints.
/// Works alongside Entity Framework Core parameterized queries to reject malformed or injection-like payloads early.
/// </summary>
public static partial class InputSecurityValidator
{
    private static readonly HashSet<string> AllowedCategories = new(StringComparer.OrdinalIgnoreCase)
    {
        "Trojan", "Ransomware", "Spyware", "Worm", "Backdoor", "Adware", "Other", "Custom"
    };

    private static readonly HashSet<string> AllowedSeverities = new(StringComparer.OrdinalIgnoreCase)
    {
        "Low", "Medium", "High", "Critical"
    };

    private static readonly HashSet<string> AllowedScanModes = new(StringComparer.OrdinalIgnoreCase)
    {
        "Quick", "Full"
    };

    [GeneratedRegex(@"^[a-zA-Z0-9._-]{3,32}$")]
    private static partial Regex UsernameRegex();

    [GeneratedRegex(@"^[^@\s'""`;\\]{1,64}@[^@\s'""`;\\]{1,190}\.[^@\s'""`;\\]{2,32}$")]
    private static partial Regex EmailRegex();

    [GeneratedRegex(@"^[a-zA-Z0-9._-]{2,64}$")]
    private static partial Regex DeviceIdRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[a-zA-Z0-9_.-]{3,128}$")]
    private static partial Regex YaraRuleNameRegex();

    public static bool IsValidUsername(string? value) =>
        !string.IsNullOrWhiteSpace(value) && UsernameRegex().IsMatch(value.Trim());

    public static bool IsValidEmail(string? value) =>
        !string.IsNullOrWhiteSpace(value) && EmailRegex().IsMatch(value.Trim());

    public static bool IsValidDeviceId(string? value) =>
        !string.IsNullOrWhiteSpace(value) && DeviceIdRegex().IsMatch(value.Trim());

    public static bool IsValidSha256(string? value) =>
        !string.IsNullOrWhiteSpace(value) && Sha256Regex().IsMatch(value.Trim());

    public static bool IsValidYaraRuleName(string? value) =>
        !string.IsNullOrWhiteSpace(value) && YaraRuleNameRegex().IsMatch(value.Trim());

    public static bool IsAllowedCategory(string? value) =>
        !string.IsNullOrWhiteSpace(value) && AllowedCategories.Contains(value.Trim());

    public static bool IsAllowedSeverity(string? value) =>
        !string.IsNullOrWhiteSpace(value) && AllowedSeverities.Contains(value.Trim());

    public static bool IsAllowedScanMode(string? value) =>
        !string.IsNullOrWhiteSpace(value) && AllowedScanModes.Contains(value.Trim());
}
