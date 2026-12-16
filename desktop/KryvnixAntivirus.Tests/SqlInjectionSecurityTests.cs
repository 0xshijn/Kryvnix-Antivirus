using System.IO;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;
using Xunit;

namespace KryvnixAntivirus.Tests;

/// <summary>
/// Automated SQL Injection &amp; LIKE Wildcard Injection security tests against both ADO.NET parameterized queries and EF Core LINQ.
/// </summary>
public sealed class SqlInjectionSecurityTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly LocalDatabaseService _db;

    public SqlInjectionSecurityTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), "KryvnixSqli_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempRoot);
        _db = new LocalDatabaseService(Path.Combine(_tempRoot, "sqli_test.db"));
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true); }
        catch { /* locked temp cleanup */ }
    }

    [Theory]
    [InlineData("' OR '1'='1")]
    [InlineData("admin'--")]
    [InlineData("' OR 1=1 --")]
    [InlineData("'; DROP TABLE local_users; --")]
    [InlineData("' UNION SELECT id, full_name, username, email, password_hash, role, created_at, last_login_at FROM local_users --")]
    public async Task AuthLogin_ClassicSqlInjectionPayloads_NeverBypassOrDropTables(string maliciousIdentifier)
    {
        await _db.InitializeAsync();
        var auth = new AuthService(_db);

        var result = await auth.LoginAsync(maliciousIdentifier, "anything");
        Assert.False(result.Success);
        Assert.Null(result.User);

        // Verify seeded admin account still exists intact (no DROP/DELETE occurred)
        var admin = await _db.GetUserByUsernameOrEmailAsync("admin");
        Assert.NotNull(admin);
    }

    [Theory]
    [InlineData("'; DROP TABLE activity_events; --")]
    [InlineData("' OR 1=1 --")]
    [InlineData("test' UNION SELECT 1,2,3,4,5,6,7 --")]
    public async Task ActivitySearch_SqlInjectionPayloads_AreTreatedAsLiteralText(string payload)
    {
        await _db.InitializeAsync();
        var before = await _db.GetActivityEventsAsync(50);
        Assert.NotEmpty(before);

        var sqlResults = await _db.GetActivityEventsAsync(50, searchText: payload);
        var efResults = await _db.GetActivityEventsByDateRangeAsync(null, null, searchText: payload);

        Assert.Empty(sqlResults);
        Assert.Empty(efResults);

        // Table must remain intact
        var after = await _db.GetActivityEventsAsync(50);
        Assert.Equal(before.Count, after.Count);
    }

    [Fact]
    public async Task ActivitySearch_LikeWildcardCharacters_AreEscapedLiterally()
    {
        await _db.InitializeAsync();
        await _db.AddActivityEventAsync(new ActivityEvent
        {
            EventType = ActivityEventType.SystemInfo,
            Title = "Literal 100% CPU_Check",
            Description = "Contains % and _ characters",
            Severity = ThreatSeverity.Low,
            CreatedAt = DateTime.Now
        });

        // Searching bare "%" must ONLY match events that literally contain '%', NOT every row in the table!
        var percentMatches = await _db.GetActivityEventsAsync(100, searchText: "%");
        Assert.Single(percentMatches);
        Assert.Contains("100%", percentMatches[0].Title);

        // Searching bare "_" must ONLY match events literally containing '_', NOT arbitrary 1-char matches
        var underscoreMatches = await _db.GetActivityEventsAsync(100, searchText: "_");
        Assert.All(underscoreMatches, ev =>
            Assert.True(ev.Title.Contains('_') || ev.Description.Contains('_')));
    }

    [Fact]
    public async Task SignatureLookup_SqlInjectionPayload_ReturnsNullAndPreservesTable()
    {
        await _db.InitializeAsync();
        var countBefore = await _db.GetTotalSignatureCountAsync();

        var hit = await _db.FindSignatureBySha256Async("' OR '1'='1' --");
        Assert.Null(hit);

        var hitDrop = await _db.FindSignatureBySha256Async("'; DROP TABLE malware_signatures; --");
        Assert.Null(hitDrop);

        Assert.Equal(countBefore, await _db.GetTotalSignatureCountAsync());
    }
}
