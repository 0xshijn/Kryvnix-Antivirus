namespace KryvnixAntivirus.Desktop.Services;

public interface IShellIntegrationService
{
    bool IsContextMenuRegistered();
    bool RegisterContextMenu();
    bool UnregisterContextMenu();
}

/// <summary>
/// Demo Sandbox: Explorer context-menu integration is DISABLED. This implementation never reads or writes the registry;
/// every call is a no-op that reports "not registered / not done".
/// </summary>
public sealed class ShellIntegrationService : IShellIntegrationService
{
    public bool IsContextMenuRegistered() => false;
    public bool RegisterContextMenu() => false;
    public bool UnregisterContextMenu() => false;
}
