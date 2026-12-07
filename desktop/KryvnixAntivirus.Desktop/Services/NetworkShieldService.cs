using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>Pure IPv4 blocklist: built-in demo entries (RFC 5737 documentation addresses) plus optional user entries.</summary>
public sealed class NetworkBlocklist
{
    /// <summary>Built-in entries. All are TEST-NET documentation addresses, never routable on the real internet.</summary>
    public static readonly IReadOnlyDictionary<string, string> BuiltIn = new Dictionary<string, string>
    {
        ["203.0.113.66"] = "Kryvnix.Demo.BlockedC2",
        ["198.51.100.66"] = "Kryvnix.Demo.BlockedPhishing",
        ["192.0.2.66"] = "Kryvnix.Demo.BlockedMiner"
    };

    private readonly Dictionary<string, string> _entries = new(StringComparer.Ordinal);

    public int Count => _entries.Count;

    public static NetworkBlocklist Build(IEnumerable<string>? userEntries)
    {
        var list = new NetworkBlocklist();
        foreach (var kv in BuiltIn) list._entries[kv.Key] = kv.Value;

        if (userEntries is not null)
        {
            foreach (var raw in userEntries)
            {
                if (string.IsNullOrWhiteSpace(raw)) continue;
                var parts = raw.Split([' ', '=', ',', ';', '\t'], 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (parts.Length == 0) continue;
                if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) continue;
                list._entries[ip.ToString()] = parts.Length > 1 ? parts[1] : "Người dùng thêm";
            }
        }
        return list;
    }

    /// <summary>Returns the entry label when the IPv4 address is on the list.</summary>
    public bool TryMatch(string? ip, out string label)
    {
        label = string.Empty;
        if (string.IsNullOrWhiteSpace(ip) || !IPAddress.TryParse(ip, out var parsed)) return false;
        return _entries.TryGetValue(parsed.ToString(), out label!);
    }

    public bool TryMatch(IPAddress ip, out string label) => TryMatch(ip.ToString(), out label);
}

public readonly record struct TcpConnectionInfo(IPAddress RemoteAddress, int RemotePort, int OwningPid, uint State);

public interface ITcpConnectionProvider
{
    IReadOnlyList<TcpConnectionInfo> GetConnections();
}

/// <summary>Reads the IPv4 TCP table with owning PIDs via iphlpapi!GetExtendedTcpTable.</summary>
public sealed class IpHelperTcpConnectionProvider : ITcpConnectionProvider
{
    private const int AfInet = 2;
    private const int TcpTableOwnerPidAll = 5;
    private const uint ErrorInsufficientBuffer = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int pdwSize, bool bOrder, int ulAf, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    public IReadOnlyList<TcpConnectionInfo> GetConnections()
    {
        var result = new List<TcpConnectionInfo>();
        int size = 0;
        uint rc = GetExtendedTcpTable(IntPtr.Zero, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
        if (rc != ErrorInsufficientBuffer && rc != 0) return result;

        for (int attempt = 0; attempt < 3; attempt++)
        {
            size += 4096;
            var buffer = Marshal.AllocHGlobal(size);
            try
            {
                rc = GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0);
                if (rc == ErrorInsufficientBuffer) continue;
                if (rc != 0) return result;

                int count = Marshal.ReadInt32(buffer);
                var rowPtr = buffer + 4;
                int rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
                for (int i = 0; i < count; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                    var addrBytes = BitConverter.GetBytes(row.RemoteAddr); // stored in network byte order
                    int port = (int)(((row.RemotePort & 0xFF) << 8) | ((row.RemotePort >> 8) & 0xFF));
                    result.Add(new TcpConnectionInfo(new IPAddress(addrBytes), port, (int)row.OwningPid, row.State));
                    rowPtr += rowSize;
                }
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return result;
    }
}

public interface INetworkShieldService : IDisposable
{
    void Start();
    /// <summary>Runs one inspection pass; returns the number of new alerts raised.</summary>
    Task<int> ScanOnceAsync(DateTime utcNow, CancellationToken ct = default);
}

/// <summary>
/// Network Shield: periodically inspects active TCP connections and ALERTS when a remote IPv4 address is on the blocklist.
/// It only detects and notifies; it does not block or terminate any traffic.
/// </summary>
public sealed class NetworkShieldService : BackgroundWorkerBase, INetworkShieldService
{
    public static readonly TimeSpan AlertCooldown = TimeSpan.FromMinutes(10);
    private const int StateSynSent = 2;
    private const int StateEstablished = 5;

    private readonly ILocalDatabaseService _db;
    private readonly IRealtimeProtectionService _realtime;
    private readonly ITcpConnectionProvider _tcp;
    private readonly TimeSpan _interval;
    private readonly Dictionary<string, DateTime> _lastAlert = new();

    public NetworkShieldService(
        ILocalDatabaseService db,
        IRealtimeProtectionService realtime,
        ITcpConnectionProvider? tcp = null,
        TimeSpan? interval = null)
    {
        _db = db;
        _realtime = realtime;
        _tcp = tcp ?? new IpHelperTcpConnectionProvider();
        _interval = interval ?? TimeSpan.FromSeconds(10);
    }

    protected override async Task RunLoopAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), ct);
        while (!ct.IsCancellationRequested)
        {
            try { await ScanOnceAsync(DateTime.UtcNow, ct); }
            catch (OperationCanceledException) { throw; }
            catch { /* never crash the loop */ }
            await Task.Delay(_interval, ct);
        }
    }

    public async Task<int> ScanOnceAsync(DateTime utcNow, CancellationToken ct = default)
    {
        var state = _realtime.CurrentState;
        if (!state.IsMasterEnabled || !state.NetworkShieldEnabled) return 0;

        var settings = await _db.LoadSettingsAsync(ct);
        var blocklist = NetworkBlocklist.Build(settings.NetworkBlocklistEntries);

        var expired = _lastAlert.Where(kv => utcNow - kv.Value > AlertCooldown).Select(kv => kv.Key).ToList();
        foreach (var k in expired) _lastAlert.Remove(k);

        int raised = 0;
        foreach (var conn in _tcp.GetConnections())
        {
            if (conn.State != StateEstablished && conn.State != StateSynSent) continue;
            if (!blocklist.TryMatch(conn.RemoteAddress, out var label)) continue;

            var ip = conn.RemoteAddress.ToString();
            var key = $"{ip}|{conn.OwningPid}";
            if (_lastAlert.TryGetValue(key, out var last) && utcNow - last < AlertCooldown) continue;
            _lastAlert[key] = utcNow;

            var processName = ResolveProcessName(conn.OwningPid);
            var title = "Network Shield: phát hiện kết nối tới địa chỉ trong danh sách chặn";
            var message = $"Tiến trình {processName} (PID {conn.OwningPid}) kết nối tới {ip}:{conn.RemotePort} ({label}). Kryvnix chỉ phát hiện và cảnh báo, không chặn lưu lượng mạng.";

            await _db.AddActivityEventAsync(new Models.ActivityEvent
            {
                EventType = ActivityEventType.MalwareDetected,
                Title = title,
                Description = message,
                Severity = ThreatSeverity.High,
                IsRead = false,
                CreatedAt = DateTime.Now
            }, ct);

            _realtime.RaiseAlert(new SecurityAlert { Title = "Kryvnix Antivirus — Network Shield", Message = message, IsWarning = true });
            raised++;
        }
        return raised;
    }

    private static string ResolveProcessName(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return p.ProcessName;
        }
        catch
        {
            return "không xác định";
        }
    }
}
