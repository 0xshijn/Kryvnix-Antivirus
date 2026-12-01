using System.Windows;
using KryvnixAntivirus.Desktop.Data;

namespace KryvnixAntivirus.Desktop.Services;

public interface IMasterSwitchGuard
{
    /// <summary>
    /// Returns true when the realtime master switch may be turned off. With Tamper Protection enabled the user must
    /// confirm (Yes/No) first; otherwise it returns true immediately.
    /// </summary>
    Task<bool> ConfirmDisableAsync(CancellationToken ct = default);
}

/// <summary>
/// Tamper Protection (Demo Sandbox edition): it only asks for confirmation before protection is switched off from the app UI.
/// It does not watch or restore any registry values or files on the machine.
/// </summary>
public sealed class TamperProtectionService : IMasterSwitchGuard
{
    private readonly ILocalDatabaseService _db;
    private readonly Func<bool> _confirm;

    public TamperProtectionService(ILocalDatabaseService db, Func<bool>? confirm = null)
    {
        _db = db;
        _confirm = confirm ?? ShowConfirmDialog;
    }

    public async Task<bool> ConfirmDisableAsync(CancellationToken ct = default)
    {
        var settings = await _db.LoadSettingsAsync(ct);
        if (!settings.EnableTamperProtection) return true;
        return _confirm();
    }

    private static bool ShowConfirmDialog()
    {
        var result = MessageBox.Show(
            "Chống can thiệp đang bật.\nBạn có chắc muốn TẮT Bảo vệ thời gian thực không? Thiết bị sẽ không được bảo vệ chủ động.",
            "Xác nhận tắt bảo vệ",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning,
            MessageBoxResult.No);
        return result == MessageBoxResult.Yes;
    }
}
