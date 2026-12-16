using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

public interface IBackendApiClient
{
    Task<bool> SendDeviceHeartbeatAsync(CancellationToken ct = default);
    /// <summary>Sends a heartbeat and returns the commands queued for this device by the admin console.</summary>
    Task<HeartbeatResult> SendHeartbeatWithCommandsAsync(CancellationToken ct = default);
    Task ReportDetectionAsync(DetectionItem detection, CancellationToken ct = default);
    Task<int> FlushOfflineSyncQueueAsync(CancellationToken ct = default);
}

/// <summary>Result of a heartbeat: <see cref="Ok"/> only when the backend answered 2xx.</summary>
public sealed record HeartbeatResult(bool Ok, IReadOnlyList<RemoteCommand> Commands)
{
    public static HeartbeatResult Failed { get; } = new(false, []);
}

/// <summary>A pending remote command (e.g. "SCAN:Quick"); <see cref="Id"/> is null when the server sent a bare string.</summary>
public sealed record RemoteCommand(string? Id, string Command);

public sealed class BackendApiClient : IBackendApiClient
{
    private readonly HttpClient _httpClient;
    private readonly ILocalDatabaseService _db;

    public BackendApiClient(HttpClient httpClient, ILocalDatabaseService db)
    {
        _httpClient = httpClient;
        _httpClient.Timeout = TimeSpan.FromSeconds(4);
        _db = db;
    }

    public async Task<bool> SendDeviceHeartbeatAsync(CancellationToken ct = default)
        => (await SendHeartbeatWithCommandsAsync(ct)).Ok;

    public async Task<HeartbeatResult> SendHeartbeatWithCommandsAsync(CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        var realtime = await _db.LoadRealtimeStateAsync(ct);
        var payload = new
        {
            deviceId = settings.DeviceId,
            hostname = Environment.MachineName,
            osVersion = Environment.OSVersion.ToString(),
            agentVersion = "3.0.0",
            dbVersion = settings.DatabaseVersion,
            realtimeEnabled = realtime.IsMasterEnabled,
            timestamp = DateTime.UtcNow
        };

        try
        {
            // Heartbeats are not queued while offline: a stale heartbeat carries no value once connectivity returns.
            var url = $"{settings.BackendApiBaseUrl.TrimEnd('/')}/devices/heartbeat";
            using var resp = await _httpClient.PostAsJsonAsync(url, payload, ct);
            if (!resp.IsSuccessStatusCode) return HeartbeatResult.Failed;

            var commands = ParseCommands(await resp.Content.ReadAsStringAsync(ct));
            await FlushOfflineSyncQueueAsync(ct);
            return new HeartbeatResult(true, commands);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return HeartbeatResult.Failed;
        }
    }

    /// <summary>Defensively parses <c>pendingCommands</c>: items may be plain strings or objects with command/Command (+ optional id).</summary>
    public static IReadOnlyList<RemoteCommand> ParseCommands(string? json)
    {
        var list = new List<RemoteCommand>();
        if (string.IsNullOrWhiteSpace(json)) return list;
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return list;

            JsonElement arr = default;
            var found = false;
            foreach (var prop in doc.RootElement.EnumerateObject())
            {
                if (string.Equals(prop.Name, "pendingCommands", StringComparison.OrdinalIgnoreCase))
                {
                    arr = prop.Value;
                    found = true;
                    break;
                }
            }
            if (!found || arr.ValueKind != JsonValueKind.Array) return list;

            foreach (var item in arr.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String)
                {
                    var s = item.GetString();
                    if (!string.IsNullOrWhiteSpace(s)) list.Add(new RemoteCommand(null, s.Trim()));
                }
                else if (item.ValueKind == JsonValueKind.Object)
                {
                    string? cmd = null, id = null;
                    foreach (var p in item.EnumerateObject())
                    {
                        if (p.Value.ValueKind is not (JsonValueKind.String or JsonValueKind.Number)) continue;
                        if (string.Equals(p.Name, "command", StringComparison.OrdinalIgnoreCase)) cmd = p.Value.ToString();
                        else if (string.Equals(p.Name, "id", StringComparison.OrdinalIgnoreCase)) id = p.Value.ToString();
                    }
                    if (!string.IsNullOrWhiteSpace(cmd)) list.Add(new RemoteCommand(id, cmd.Trim()));
                }
            }
        }
        catch (JsonException)
        {
            // Malformed body: ignore commands
        }
        return list;
    }
    public async Task ReportDetectionAsync(DetectionItem detection, CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        var dto = new
        {
            deviceId = settings.DeviceId,
            fileName = detection.FileName,
            filePath = detection.FilePath,
            sha256 = detection.Sha256,
            threatName = detection.ThreatName,
            category = detection.Category.ToString(),
            severity = detection.Severity.ToString(),
            detectionMethod = detection.DetectionMethod,
            heuristicScore = detection.HeuristicScore,
            actionTaken = detection.ActionTaken
        };
        var json = JsonSerializer.Serialize(dto);

        try
        {
            var url = $"{settings.BackendApiBaseUrl.TrimEnd('/')}/detections";
            using var resp = await _httpClient.PostAsJsonAsync(url, dto, ct);
            if (!resp.IsSuccessStatusCode)
            {
                await _db.EnqueueSyncPayloadAsync("/detections", json, ct);
            }
        }
        catch
        {
            await _db.EnqueueSyncPayloadAsync("/detections", json, ct);
        }
    }

    public async Task<int> FlushOfflineSyncQueueAsync(CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        var baseUrl = settings.BackendApiBaseUrl.TrimEnd('/');
        var queued = await _db.GetPendingSyncPayloadsAsync(50, ct);
        int synced = 0;

        foreach (var (id, endpoint, payloadJson) in queued)
        {
            try
            {
                var url = $"{baseUrl}/{endpoint.TrimStart('/')}";
                using var content = new StringContent(payloadJson, Encoding.UTF8, "application/json");
                using var resp = await _httpClient.PostAsync(url, content, ct);
                if (resp.IsSuccessStatusCode)
                {
                    await _db.DeleteSyncPayloadAsync(id, ct);
                    synced++;
                }
                else if ((int)resp.StatusCode is >= 400 and < 500)
                {
                    // Drop permanently malformed 4xx payloads so they do not wedge the offline sync queue.
                    await _db.DeleteSyncPayloadAsync(id, ct);
                }
            }
            catch
            {
                break; // Backend offline
            }
        }

        return synced;
    }
}
