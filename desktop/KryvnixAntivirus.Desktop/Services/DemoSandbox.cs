using System.IO;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>
/// Demo Sandbox policy (always on). The app only scans, watches, quarantines, restores and deletes files that live
/// inside <see cref="Root"/>; it never touches the rest of the machine and writes no registry values.
/// </summary>
public static class DemoSandbox
{
    public const string RefusalMessage = "Bản demo chỉ quét dữ liệu mẫu trong thư mục DemoSamples";
    public const string FileOperationRefusalMessage = "Bản demo chỉ thao tác trên tệp nằm trong thư mục DemoSamples";
    public const string DisabledInDemoTooltip = "Đã tắt trong bản demo";
    public const string UnavailableInDemoNote = "Không khả dụng trong bản demo";

    /// <summary>%LOCALAPPDATA%\KryvnixAntivirus\DemoSamples</summary>
    public static string Root { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "KryvnixAntivirus",
        "DemoSamples");

    private static long _quietUntilTicks;

    /// <summary>True for a few seconds after the app itself (re)generated the demo samples, so realtime does not react to its own writes.</summary>
    public static bool IsQuiet => DateTime.UtcNow.Ticks < Interlocked.Read(ref _quietUntilTicks);

    public static void MarkGenerating(int seconds = 4)
        => Interlocked.Exchange(ref _quietUntilTicks, DateTime.UtcNow.AddSeconds(seconds).Ticks);

    /// <summary>
    /// True when <paramref name="path"/> equals the root or is located below it. Paths are normalised with
    /// <see cref="Path.GetFullPath(string)"/> (so "..\" traversal is resolved) and compared case-insensitively.
    /// </summary>
    public static bool IsInside(string? path, string? root = null)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            var fullRoot = Path.GetFullPath(string.IsNullOrWhiteSpace(root) ? Root : root)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var fullPath = Path.GetFullPath(path)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (fullPath.Equals(fullRoot, StringComparison.OrdinalIgnoreCase)) return true;
            return fullPath.StartsWith(fullRoot + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>Makes sure the sandbox folder exists and contains every sample file; regenerates them otherwise.</summary>
    public static async Task EnsureSamplesAsync(IDemoSampleService samples, CancellationToken ct = default)
    {
        try
        {
            bool complete = Directory.Exists(Root);
            if (complete)
            {
                foreach (var entry in samples.BuildEntries())
                {
                    var p = Path.Combine(Root, entry.FileName);
                    if (!File.Exists(p) || new FileInfo(p).Length != entry.Content.Length)
                    {
                        complete = false;
                        break;
                    }
                }
            }

            if (!complete) await samples.GenerateAsync(Root, ct);
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            // Never block startup on sample generation problems.
        }
    }
}
