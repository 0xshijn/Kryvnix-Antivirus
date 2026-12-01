using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>
/// Single-instance guard: a named mutex decides who is "primary"; later launches forward their command-line
/// arguments to the primary through a small named pipe (one JSON array of strings per connection) and exit.
/// </summary>
public sealed class SingleInstanceService : IDisposable
{
    public const string DefaultMutexName = "Local\\KryvnixAntivirus.SingleInstance";
    public const string DefaultPipeName = "KryvnixAntivirus.Activation";
    private const int MaxMessageBytes = 64 * 1024;

    private readonly string _mutexName;
    private readonly string _pipeName;
    private Mutex? _mutex;
    private bool _owned;
    private CancellationTokenSource? _cts;

    public SingleInstanceService(string? mutexName = null, string? pipeName = null)
    {
        _mutexName = mutexName ?? DefaultMutexName;
        _pipeName = pipeName ?? DefaultPipeName;
    }

    /// <summary>True when this process is the first instance (and now owns the mutex).</summary>
    public bool TryAcquire()
    {
        _mutex = new Mutex(initiallyOwned: true, _mutexName, out bool createdNew);
        _owned = createdNew;
        if (!createdNew)
        {
            _mutex.Dispose();
            _mutex = null;
        }
        return createdNew;
    }

    /// <summary>Primary instance only: listens for forwarded arguments and invokes <paramref name="onActivation"/> for each message.</summary>
    public void StartListening(Func<string[], Task> onActivation)
    {
        if (!_owned || _cts is not null) return;
        _cts = new CancellationTokenSource();
        var token = _cts.Token;
        _ = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await using var server = new NamedPipeServerStream(
                        _pipeName, PipeDirection.In, 1,
                        PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                    await server.WaitForConnectionAsync(token);

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(TimeSpan.FromSeconds(3));
                    var args = await ReadMessageAsync(server, timeout.Token);
                    if (args is not null) await onActivation(args);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // bad client / timeout: keep listening
                    try { await Task.Delay(100, token); } catch { break; }
                }
            }
        });
    }

    private static async Task<string[]?> ReadMessageAsync(Stream stream, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[4096];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
        {
            ms.Write(buffer, 0, read);
            if (ms.Length > MaxMessageBytes) return null;
        }
        try
        {
            return JsonSerializer.Deserialize<string[]>(Encoding.UTF8.GetString(ms.ToArray()));
        }
        catch
        {
            return null;
        }
    }

    /// <summary>Secondary instance: forwards the arguments to the primary. Returns false when the primary could not be reached.</summary>
    public async Task<bool> SendToPrimaryAsync(string[] args, int timeoutMs = 3000)
    {
        try
        {
            await using var client = new NamedPipeClientStream(".", _pipeName, PipeDirection.Out, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
            using var cts = new CancellationTokenSource(timeoutMs);
            await client.ConnectAsync(cts.Token);
            var payload = JsonSerializer.SerializeToUtf8Bytes(args);
            await client.WriteAsync(payload, cts.Token);
            await client.FlushAsync(cts.Token);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        try { _cts?.Cancel(); } catch { }
        _cts?.Dispose();
        _cts = null;
        if (_owned && _mutex is not null)
        {
            try { _mutex.ReleaseMutex(); } catch { }
            _mutex.Dispose();
        }
        _mutex = null;
        _owned = false;
    }
}
