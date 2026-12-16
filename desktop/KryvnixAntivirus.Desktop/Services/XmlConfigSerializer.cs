using System.IO;
using System.Text;
using System.Xml.Serialization;
using KryvnixAntivirus.Desktop.Models;

namespace KryvnixAntivirus.Desktop.Services;

/// <summary>
/// XML configuration bundle for exporting/importing Kryvnix settings and exclusions (Lab 02/04 XML Serialization).
/// </summary>
[XmlRoot("KryvnixConfiguration")]
public sealed class KryvnixXmlConfigBundle
{
    [XmlAttribute("version")]
    public string FormatVersion { get; set; } = "3.0";

    [XmlAttribute("exportedAt")]
    public string ExportedAt { get; set; } = DateTime.Now.ToString("O");

    public XmlSettingsSection Settings { get; set; } = new();

    [XmlArray("Exclusions")]
    [XmlArrayItem("Exclusion")]
    public List<XmlExclusionEntry> Exclusions { get; set; } = [];
}

public sealed class XmlSettingsSection
{
    public bool MinimizeToTrayOnClose { get; set; } = true;
    public bool ShowDesktopNotifications { get; set; } = true;
    public int ScanThreadCount { get; set; } = 4;
    public int MaxFileSizeMb { get; set; } = 100;
    public bool ScanArchives { get; set; } = true;
    public int HeuristicThreshold { get; set; } = 65;
    public string DefaultThreatAction { get; set; } = "Ask";
    public bool UseNativeServiceWhenAvailable { get; set; } = true;
    public string NamedPipeName { get; set; } = "KryvnixAntivirusPipe";
    public string BackendApiBaseUrl { get; set; } = "http://localhost:8080/api/v1";
    public int AutoUpdateIntervalHours { get; set; } = 4;
    public bool EnableAiPeClassifier { get; set; } = true;
    public bool EnableTamperProtection { get; set; }
}

public sealed class XmlExclusionEntry
{
    [XmlAttribute("type")]
    public string ExclusionType { get; set; } = "Folder";

    public string Value { get; set; } = string.Empty;
    public string Reason { get; set; } = string.Empty;
}

public static class XmlConfigSerializer
{
    private static readonly XmlSerializer Serializer = new(typeof(KryvnixXmlConfigBundle));

    public static void SaveToFile(string filePath, AppSettings settings, IEnumerable<ExclusionItem> exclusions)
    {
        var bundle = new KryvnixXmlConfigBundle
        {
            ExportedAt = DateTime.Now.ToString("O"),
            Settings = new XmlSettingsSection
            {
                MinimizeToTrayOnClose = settings.MinimizeToTrayOnClose,
                ShowDesktopNotifications = settings.ShowDesktopNotifications,
                ScanThreadCount = settings.ScanThreadCount,
                MaxFileSizeMb = settings.MaxFileSizeMb,
                ScanArchives = settings.ScanArchives,
                HeuristicThreshold = settings.HeuristicThreshold,
                DefaultThreatAction = settings.DefaultThreatAction,
                UseNativeServiceWhenAvailable = settings.UseNativeServiceWhenAvailable,
                NamedPipeName = settings.NamedPipeName,
                BackendApiBaseUrl = settings.BackendApiBaseUrl,
                AutoUpdateIntervalHours = settings.AutoUpdateIntervalHours,
                EnableAiPeClassifier = settings.EnableAiPeClassifier,
                EnableTamperProtection = settings.EnableTamperProtection
            },
            Exclusions = exclusions.Select(e => new XmlExclusionEntry
            {
                ExclusionType = e.ExclusionType,
                Value = e.Value,
                Reason = e.Reason
            }).ToList()
        };

        using var fs = new FileStream(filePath, FileMode.Create, FileAccess.Write, FileShare.None);
        using var writer = new StreamWriter(fs, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        Serializer.Serialize(writer, bundle);
    }

    public static KryvnixXmlConfigBundle LoadFromFile(string filePath)
    {
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var reader = new StreamReader(fs, Encoding.UTF8);
        return Serializer.Deserialize(reader) as KryvnixXmlConfigBundle
               ?? throw new InvalidDataException("Tệp XML cấu hình không hợp lệ hoặc bị trống.");
    }
}
