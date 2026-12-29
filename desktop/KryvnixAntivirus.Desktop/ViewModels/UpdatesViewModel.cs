using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using KryvnixAntivirus.Desktop.Data;
using KryvnixAntivirus.Desktop.Models;
using KryvnixAntivirus.Desktop.Services;

namespace KryvnixAntivirus.Desktop.ViewModels;

public partial class UpdatesViewModel : ObservableObject
{
    private readonly ILocalDatabaseService _db;
    private readonly ISignatureUpdateService _updateService;
    private readonly IAppStateService _appState;

    [ObservableProperty] private string _databaseVersion = "v2025.01.15";
    [ObservableProperty] private long _totalSignatures;
    [ObservableProperty] private int _yaraRuleCount = LocalThreatAnalyzer.BuiltInRuleCount;
    [ObservableProperty] private string _appVersion = $"v{typeof(UpdatesViewModel).Assembly.GetName().Version?.ToString(3)}";
    [ObservableProperty] private bool _hasPendingUpdate;
    [ObservableProperty] private bool _isUpdating;
    [ObservableProperty] private int _updateProgress;
    [ObservableProperty] private string _updateStatusText = "Nhấn Kiểm tra để so sánh với máy chủ cập nhật.";
    [ObservableProperty] private string _ed25519BadgeText = "Ed25519 Chưa xác thực";
    [ObservableProperty] private string _pinnedKeyFingerprint = "Chưa ghim khóa";
    [ObservableProperty] private bool _hasPinnedKey;
    [ObservableProperty] private int _autoUpdateIntervalIndex = 1; // 4 giờ

    public List<string> AutoUpdateOptions { get; } = ["Mỗi 1 giờ", "Mỗi 4 giờ (Khuyến nghị)", "Mỗi 12 giờ", "Mỗi 24 giờ"];
    public ObservableCollection<UpdateHistoryItem> History { get; } = [];

    public UpdatesViewModel(
        ILocalDatabaseService db,
        ISignatureUpdateService updateService,
        IAppStateService appState)
    {
        _db = db;
        _updateService = updateService;
        _appState = appState;
    }

    public async Task LoadAsync()
    {
        var settings = await _db.LoadSettingsAsync();
        DatabaseVersion = settings.DatabaseVersion;
        HasPendingUpdate = settings.HasPendingUpdate;
        TotalSignatures = await _db.GetTotalSignatureCountAsync();
        HasPinnedKey = !string.IsNullOrEmpty(settings.UpdateServerPublicKey);
        PinnedKeyFingerprint = HasPinnedKey
            ? SignatureUpdateService.ComputeKeyFingerprint(settings.UpdateServerPublicKey)
            : "Chưa ghim khóa";
        AutoUpdateIntervalIndex = settings.AutoUpdateIntervalHours switch
        {
            1 => 0,
            4 => 1,
            12 => 2,
            _ => 3
        };

        if (!IsUpdating)
        {
            UpdateStatusText = HasPendingUpdate
                ? "Có thể có bản cập nhật mới. Nhấn Kiểm tra & Cập nhật để tải và xác thực."
                : $"Cơ sở dữ liệu {DatabaseVersion} đang ở phiên bản mới nhất.";
        }

        var hist = await _db.GetUpdateHistoryAsync();
        History.Clear();
        foreach (var item in hist) History.Add(item);
    }

    partial void OnAutoUpdateIntervalIndexChanged(int value)
    {
        _ = SaveIntervalAsync(value);
    }

    private async Task SaveIntervalAsync(int index)
    {
        var settings = await _db.LoadSettingsAsync();
        settings.AutoUpdateIntervalHours = index switch { 0 => 1, 1 => 4, 2 => 12, _ => 24 };
        await _db.SaveSettingsAsync(settings);
    }

    [RelayCommand]
    private async Task CheckOnlyAsync()
    {
        if (IsUpdating) return;
        IsUpdating = true;
        try
        {
            var result = await _updateService.CheckForUpdatesAsync();
            await LoadAsync();
            UpdateStatusText = result.Message;
            await _appState.RefreshGlobalStateAsync();
        }
        catch (Exception ex)
        {
            UpdateStatusText = $"Kiểm tra thất bại: {ex.Message}";
        }
        finally
        {
            IsUpdating = false;
        }
    }

    [RelayCommand]
    private async Task ResetPinnedKeyAsync()
    {
        await _updateService.ResetPinnedKeyAsync();
        await LoadAsync();
        UpdateStatusText = "Đã xóa khóa công khai đã ghim. Lần cập nhật tiếp theo sẽ tin cậy khóa của máy chủ ở lần đầu (TOFU).";
    }

    [RelayCommand]
    private async Task CheckAndUpdateAsync()
    {
        if (IsUpdating) return;
        IsUpdating = true;
        UpdateProgress = 5;

        try
        {
            var progress = new Progress<(int Percent, string Status)>(p =>
            {
                UpdateProgress = p.Percent;
                UpdateStatusText = p.Status;
            });

            var result = await _updateService.CheckAndApplyUpdatesAsync(progress);
            Ed25519BadgeText = result.Ed25519Verified ? "Ed25519 Hợp lệ" : "Ed25519 Không xác thực được";

            await LoadAsync();
            UpdateStatusText = result.Message;
            await _appState.RefreshGlobalStateAsync();
        }
        catch (Exception ex)
        {
            UpdateStatusText = $"Cập nhật thất bại: {ex.Message}";
        }
        finally
        {
            IsUpdating = false;
        }
    }
}
