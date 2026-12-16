using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using KryvnixAntivirus.Api.Data;
using KryvnixAntivirus.Api.Entities;
using KryvnixAntivirus.Api.Services;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls(builder.Configuration["Urls"] ?? "http://0.0.0.0:8080");

const string DefaultJwtSecret = "KryvnixAntivirusSuperSecretJwtSigningKey2026!@#";
var configuredJwtSecret = builder.Configuration["Jwt:Secret"];
var usingDefaultJwtSecret = string.IsNullOrWhiteSpace(configuredJwtSecret);
var jwtSecret = usingDefaultJwtSecret ? DefaultJwtSecret : configuredJwtSecret!;
var signingKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret));

// DAL — Entity Framework Core DbContextFactory (SQLite with FK enforcement)
var dbPath = builder.Configuration["DatabasePath"] ?? Path.Combine(AppContext.BaseDirectory, "kryvnix_central.db");
var dbDir = Path.GetDirectoryName(Path.GetFullPath(dbPath))!;
Directory.CreateDirectory(dbDir);
var sqliteConnStr = new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadWriteCreate }.ToString();
builder.Services.AddDbContextFactory<CentralDbContext>(opt => opt.UseSqlite(sqliteConnStr));

// BLL — Central Security Service
builder.Services.AddSingleton<CentralSecurityService>();

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(opt =>
    {
        opt.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = "KryvnixAntivirus.Api",
            ValidAudience = "KryvnixAntivirus.Clients",
            IssuerSigningKey = signingKey,
            NameClaimType = "name",
            RoleClaimType = "role"
        };
        opt.MapInboundClaims = false;
        opt.Events = new JwtBearerEvents
        {
            OnMessageReceived = ctx =>
            {
                var accessToken = ctx.Request.Query["access_token"];
                if (!string.IsNullOrEmpty(accessToken) && ctx.HttpContext.Request.Path.StartsWithSegments("/hubs"))
                    ctx.Token = accessToken;
                return Task.CompletedTask;
            }
        };
    });

builder.Services.AddAuthorization(o => o.AddPolicy("AdminOnly", p => p.RequireAuthenticatedUser().RequireRole("Admin")));
builder.Services.AddSignalR();
builder.Services.AddCors(opt =>
{
    var origins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>();
    if (origins is null || origins.Length == 0) origins = new[] { "http://localhost:5173", "http://localhost:3000" };
    opt.AddDefaultPolicy(p => p
        .WithOrigins(origins)
        .AllowAnyHeader()
        .AllowAnyMethod()
        .AllowCredentials());
});

var app = builder.Build();
if (usingDefaultJwtSecret)
    app.Logger.LogWarning("Jwt:Secret is not configured; using the built-in default signing secret. Set Jwt:Secret in production.");
app.UseCors();
app.UseAuthentication();
app.UseAuthorization();

var store = app.Services.GetRequiredService<CentralSecurityService>();
await store.InitializeAsync();

app.MapHub<SecurityHub>("/hubs/security").RequireAuthorization();

app.MapGet("/api/v1/health", () => Results.Ok(new
{
    status = "healthy",
    service = "Kryvnix Antivirus Central API",
    version = "3.0.0",
    orm = "Entity Framework Core 10",
    timestamp = DateTime.UtcNow
}));

// ==================== AUTH & RBAC ====================
app.MapPost("/api/v1/auth/register", async (RegisterRequest req, CentralSecurityService db) =>
{
    if (!InputSecurityValidator.IsValidUsername(req.Username))
        return Results.BadRequest(new { error = "Tên đăng nhập không hợp lệ (3–32 ký tự chữ, số, ., _, -)." });
    if (!InputSecurityValidator.IsValidEmail(req.Email))
        return Results.BadRequest(new { error = "Địa chỉ email không hợp lệ." });
    if (string.IsNullOrWhiteSpace(req.Password) || req.Password.Length < 8 || req.Password.Length > 128)
        return Results.BadRequest(new { error = "Mật khẩu phải từ 8 đến 128 ký tự." });
    if (req.FullName is not null && req.FullName.Length > 120)
        return Results.BadRequest(new { error = "Họ tên vượt quá 120 ký tự." });

    var created = await db.CreateUserAsync(req.Username.Trim(), req.Email.Trim(), req.FullName?.Trim() ?? req.Username, req.Password, "Standard");
    if (created is null)
    {
        return Results.Conflict(new { error = "Tên đăng nhập hoặc email đã tồn tại." });
    }

    await db.LogAuditAsync(created.Username, "USER_REGISTER", $"Registered account {created.Email}");
    var token = GenerateJwt(created, signingKey);
    return Results.Ok(new { token, user = new { created.Id, created.Username, created.Email, created.FullName, created.Role } });
});

app.MapPost("/api/v1/auth/login", async (LoginRequest req, CentralSecurityService db) =>
{
    if (string.IsNullOrWhiteSpace(req.UsernameOrEmail) || req.UsernameOrEmail.Length > 256 ||
        string.IsNullOrWhiteSpace(req.Password) || req.Password.Length > 128)
    {
        return Results.Unauthorized();
    }
    var user = await db.VerifyUserAsync(req.UsernameOrEmail, req.Password);
    if (user is null) return Results.Unauthorized();

    await db.LogAuditAsync(user.Username, "USER_LOGIN", "Authenticated via JWT");
    var token = GenerateJwt(user, signingKey);
    return Results.Ok(new { token, user = new { user.Id, user.Username, user.Email, user.FullName, user.Role } });
});

// ==================== DASHBOARD & FLEET SUMMARY ====================
app.MapGet("/api/v1/dashboard/summary", async (CentralSecurityService db) => Results.Ok(await db.GetFleetSummaryAsync())).RequireAuthorization();

// ==================== ENDPOINT / DEVICE MANAGEMENT ====================
app.MapGet("/api/v1/devices", async (CentralSecurityService db) => Results.Ok(await db.GetDevicesAsync())).RequireAuthorization();

app.MapPost("/api/v1/devices/heartbeat", async (HeartbeatRequest req, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    if (!InputSecurityValidator.IsValidDeviceId(req.DeviceId))
        return Results.BadRequest(new { error = "DeviceId không hợp lệ." });
    var device = await db.UpsertDeviceHeartbeatAsync(req);
    await hub.Clients.All.SendAsync("DeviceUpdated", device);
    return Results.Ok(new { ok = true, device, pendingCommands = await db.ConsumePendingCommandsAsync(req.DeviceId) });
});

app.MapPost("/api/v1/devices/{deviceId}/remote-scan", async (string deviceId, RemoteScanRequest req, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    if (!InputSecurityValidator.IsValidDeviceId(deviceId) || !InputSecurityValidator.IsAllowedScanMode(req.Mode))
        return Results.BadRequest(new { error = "DeviceId hoặc chế độ quét (Quick/Full) không hợp lệ." });
    await db.QueueRemoteCommandAsync(deviceId, $"SCAN:{req.Mode}");
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "REMOTE_SCAN", $"Dispatched {req.Mode} scan to {deviceId}");
    await hub.Clients.All.SendAsync("RemoteScanRequested", new { deviceId, mode = req.Mode, issuedAt = DateTime.UtcNow });
    return Results.Ok(new { ok = true, message = $"Đã gửi lệnh quét {req.Mode} tới thiết bị {deviceId}." });
}).RequireAuthorization("AdminOnly");

// ==================== MALWARE SIGNATURES CRUD ====================
app.MapGet("/api/v1/signatures", async (CentralSecurityService db) => Results.Ok(await db.GetSignaturesAsync())).RequireAuthorization();

app.MapPost("/api/v1/signatures", async (CreateSignatureRequest req, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    if (!InputSecurityValidator.IsValidSha256(req.Sha256))
        return Results.BadRequest(new { error = "SHA-256 phải gồm đúng 64 ký tự thập lục phân (hex)." });
    if (string.IsNullOrWhiteSpace(req.ThreatName) || req.ThreatName.Length > 200)
        return Results.BadRequest(new { error = "Tên mối đe dọa không hợp lệ (1–200 ký tự)." });
    if (!InputSecurityValidator.IsAllowedCategory(req.Category) || !InputSecurityValidator.IsAllowedSeverity(req.Severity))
        return Results.BadRequest(new { error = "Nhóm mã độc hoặc mức độ nghiêm trọng không hợp lệ." });

    var item = await db.AddSignatureAsync(req);
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "SIGNATURE_ADD", $"{req.ThreatName} ({req.Sha256[..Math.Min(12, req.Sha256.Length)]})");
    await hub.Clients.All.SendAsync("SignaturesChanged");
    return Results.Ok(item);
}).RequireAuthorization("AdminOnly");

app.MapDelete("/api/v1/signatures/{id:long}", async (long id, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    await db.DeleteSignatureAsync(id);
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "SIGNATURE_DELETE", $"Deleted signature #{id}");
    await hub.Clients.All.SendAsync("SignaturesChanged");
    return Results.Ok(new { ok = true });
}).RequireAuthorization("AdminOnly");

// ==================== YARA RULES CRUD ====================
app.MapGet("/api/v1/yara", async (CentralSecurityService db) => Results.Ok(await db.GetYaraRulesAsync())).RequireAuthorization();

app.MapPost("/api/v1/yara", async (CreateYaraRequest req, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    if (!InputSecurityValidator.IsValidYaraRuleName(req.RuleName))
        return Results.BadRequest(new { error = "Tên quy tắc YARA chỉ gồm chữ, số, _, ., - (3–128 ký tự)." });
    if (string.IsNullOrWhiteSpace(req.RuleSource) || req.RuleSource.Length > 16384)
        return Results.BadRequest(new { error = "Nội dung luật YARA không hợp lệ (tối đa 16 KB)." });
    if (!InputSecurityValidator.IsAllowedCategory(req.Category) || !InputSecurityValidator.IsAllowedSeverity(req.Severity))
        return Results.BadRequest(new { error = "Nhóm hoặc mức độ luật YARA không hợp lệ." });

    var rule = await db.AddYaraRuleAsync(req);
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "YARA_ADD", req.RuleName);
    await hub.Clients.All.SendAsync("SignaturesChanged");
    return Results.Ok(rule);
}).RequireAuthorization("AdminOnly");

app.MapPatch("/api/v1/yara/{id:long}/toggle", async (long id, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    await db.ToggleYaraRuleAsync(id);
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "YARA_TOGGLE", $"Toggled YARA rule #{id}");
    await hub.Clients.All.SendAsync("SignaturesChanged");
    return Results.Ok(new { ok = true });
}).RequireAuthorization("AdminOnly");

app.MapDelete("/api/v1/yara/{id:long}", async (long id, ClaimsPrincipal user, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    await db.DeleteYaraRuleAsync(id);
    await db.LogAuditAsync(user.Identity?.Name ?? "unknown", "YARA_DELETE", $"Deleted YARA rule #{id}");
    await hub.Clients.All.SendAsync("SignaturesChanged");
    return Results.Ok(new { ok = true });
}).RequireAuthorization("AdminOnly");

// ==================== DETECTIONS & TELEMETRY ====================
app.MapGet("/api/v1/detections", async (CentralSecurityService db) => Results.Ok(await db.GetDetectionsAsync())).RequireAuthorization();

app.MapPost("/api/v1/detections", async (DetectionReportRequest req, CentralSecurityService db, IHubContext<SecurityHub> hub) =>
{
    if (!InputSecurityValidator.IsValidDeviceId(req.DeviceId) || string.IsNullOrWhiteSpace(req.FileName) || req.FileName.Length > 260)
        return Results.BadRequest(new { error = "Thông tin báo cáo phát hiện không hợp lệ." });
    var saved = await db.AddDetectionAsync(req);
    await db.LogAuditAsync(req.DeviceId, "DETECTION_REPORTED", $"{req.ThreatName} on {req.FileName}");
    await hub.Clients.All.SendAsync("DetectionAlert", saved);
    return Results.Ok(saved);
});

// ==================== ED25519 SIGNED SIGNATURE + YARA UPDATE FEED ====================
app.MapGet("/api/v1/updates/latest", async (CentralSecurityService db) =>
{
    var sigs = await db.GetSignatureFeedAsync();
    var yaras = await db.GetEnabledYaraFeedAsync();
    var newestSig = sigs.Count == 0 ? DateTime.UnixEpoch : sigs.Max(s => s.AddedAt);
    var newestYara = yaras.Count == 0 ? DateTime.UnixEpoch : yaras.Max(y => y.UpdatedAt);
    var newest = newestSig >= newestYara ? newestSig : newestYara;
    var version = $"v{newest.ToUniversalTime():yyyy.MM.dd}-{sigs.Count}s-{yaras.Count}y";

    var payloadObj = new
    {
        version,
        signatures = sigs.Select(s => new { sha256 = s.Sha256, threatName = s.ThreatName, category = s.Category, severity = s.Severity }).ToArray(),
        yaraRules = yaras.Select(y => new { ruleName = y.RuleName, category = y.Category, severity = y.Severity, ruleSource = y.RuleSource, enabled = y.Enabled }).ToArray()
    };
    var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payloadObj);
    var (sigBase64, pubBase64) = db.SignPayloadEd25519(payloadBytes);

    return Results.Ok(new
    {
        version,
        signatureCount = sigs.Count,
        yaraRuleCount = yaras.Count,
        publishedAt = DateTime.UtcNow,
        payload = Convert.ToBase64String(payloadBytes),
        ed25519Signature = sigBase64,
        ed25519PublicKey = pubBase64
    });
});

app.MapGet("/api/v1/updates/public-key", (CentralSecurityService db) => Results.Ok(new { ed25519PublicKey = db.PublicKeyBase64 }));

// ==================== AUDIT LOGS ====================
app.MapGet("/api/v1/audit", async (CentralSecurityService db) => Results.Ok(await db.GetAuditLogsAsync())).RequireAuthorization();

app.Run();

static string GenerateJwt(ApiUserEntity user, SymmetricSecurityKey key)
{
    var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);
    var claims = new[]
    {
        new Claim(JwtRegisteredClaimNames.Sub, user.Id),
        new Claim("name", user.Username),
        new Claim("email", user.Email),
        new Claim("role", user.Role)
    };
    var token = new JwtSecurityToken(
        issuer: "KryvnixAntivirus.Api",
        audience: "KryvnixAntivirus.Clients",
        claims: claims,
        expires: DateTime.UtcNow.AddHours(12),
        signingCredentials: creds);
    return new JwtSecurityTokenHandler().WriteToken(token);
}

public sealed class SecurityHub : Hub { }
