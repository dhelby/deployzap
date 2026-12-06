using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DeployZap.App.Views;

public sealed partial class ServerAccessView : WizardPage
{
    private AppViewModel? _subscribed;
    private bool _syncingPassword;

    public ServerAccessView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += (_, _) => SyncFromViewModel();
        Unloaded += (_, _) => Subscribe(null);
    }

    private void OnDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args)
    {
        Subscribe(args.NewValue as AppViewModel);
        SyncFromViewModel();
    }

    private void Subscribe(AppViewModel? value)
    {
        if (_subscribed is not null) _subscribed.PropertyChanged -= ViewModel_PropertyChanged;
        _subscribed = value;
        if (_subscribed is not null) _subscribed.PropertyChanged += ViewModel_PropertyChanged;
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName is nameof(AppViewModel.Config) or nameof(AppViewModel.PendingResumeTarget)) SyncFromViewModel();
        if (args.PropertyName == nameof(AppViewModel.ServerInspection)) UpdateInspection();
        if (args.PropertyName == nameof(AppViewModel.IsStep1Busy))
        {
            if (DispatcherQueue.HasThreadAccess) RefreshHistoryList();
            else DispatcherQueue.TryEnqueue(RefreshHistoryList);
        }
    }

    private void RefreshHistoryList()
    {
        if (Vm is null) return;
        HistoryItems.ItemsSource = null;
        HistoryItems.ItemsSource = Vm.HistoryEntries;
    }

    private void SyncFromViewModel()
    {
        if (Vm is null) return;
        _syncingPassword = true;
        if (CurrentPasswordBox.Password != Vm.Config.CurrentPassword) CurrentPasswordBox.Password = Vm.Config.CurrentPassword;
        _syncingPassword = false;
        UpdateInspection();
    }

    private void UpdateInspection()
    {
        var inspection = Vm?.ServerInspection;
        CleanPanel.Visibility = inspection?.Installation.IsClean == true ? Visibility.Visible : Visibility.Collapsed;
        ExistingPanel.Visibility = inspection is not null && !inspection.Installation.IsClean ? Visibility.Visible : Visibility.Collapsed;
    }

    private void CurrentPassword_Changed(object sender, RoutedEventArgs e)
    {
        if (_syncingPassword || Vm is null) return;
        var filtered = DeployConfig.FilterASCIIPassword(CurrentPasswordBox.Password);
        if (filtered != CurrentPasswordBox.Password)
        {
            _syncingPassword = true;
            CurrentPasswordBox.Password = filtered;
            _syncingPassword = false;
        }
        Vm.Config.CurrentPassword = filtered;
    }

    private void RevealCurrentPassword_Click(object sender, RoutedEventArgs e)
    {
        var reveal = CurrentPasswordBox.PasswordRevealMode != PasswordRevealMode.Visible;
        CurrentPasswordBox.PasswordRevealMode = reveal ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
        CurrentPasswordEye.Glyph = reveal ? "\uED1A" : "\uE7B3";
    }

    private async void Cleanup_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        var report = Vm.ServerInspection?.Installation;
        var body = report is null ? Vm.Text["CleanupConfirmBody"] : Vm.Text.CleanupConfirmMessage(report);
        var confirmed = await ConfirmAsync(Vm.Text["CleanupConfirmTitle"], body, Vm.Text["CleanupConfirmAction"], true);
        if (confirmed) await Vm.RunServerCleanupAsync();
    }

    private void ResumePending_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null || Vm.IsStep1Busy) return;
        Vm.ResumePendingDeployment();
    }

    private void ResumeHistory_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null || Vm.IsStep1Busy) return;
        if (sender is Button { Tag: ServerHistoryEntry entry }) Vm.ResumeFromHistoryEntry(entry);
    }

    private void DeleteHistory_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id }) Vm?.DeleteHistoryEntry(id);
    }

    private void ClearHistory_Click(object sender, RoutedEventArgs e) => Vm?.ClearHistory();

    private async void SaveHistoryLog_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null || Vm.IsStep1Busy || sender is not Button { Tag: ServerHistoryEntry entry }) return;
        var source = SessionLogWriter.ResolveLogFilePath(entry.LogFilePath, entry.DisplayHost);
        if (source is null || !File.Exists(source)) return;
        var destination = await PickTextSavePathAsync($"DeployZap-{entry.DisplayHost}-log");
        if (destination is null) return;
        try
        {
            await File.WriteAllBytesAsync(destination, SecureFileWriter.ReadPrivateBytes(source));
            ShowToastKey("SavedLog");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }
}
