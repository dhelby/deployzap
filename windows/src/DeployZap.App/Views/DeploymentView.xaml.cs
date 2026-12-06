using System.Collections.Specialized;
using DeployZap.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DeployZap.App.Views;

public sealed partial class DeploymentView : WizardPage
{
    private AppViewModel? _subscribed;

    public DeploymentView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Unloaded += (_, _) => Subscribe(null);
    }

    private void OnDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args) => Subscribe(args.NewValue as AppViewModel);

    private void Subscribe(AppViewModel? value)
    {
        if (_subscribed is not null) _subscribed.Logs.CollectionChanged -= Logs_CollectionChanged;
        _subscribed = value;
        if (_subscribed is not null) _subscribed.Logs.CollectionChanged += Logs_CollectionChanged;
    }

    private void Logs_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e)
    {
        if (_subscribed?.ShowTerminalLog != true || _subscribed.Logs.Count == 0) return;
        LogScroller.UpdateLayout();
        LogScroller.ChangeView(null, LogScroller.ScrollableHeight, null);
    }

    private void ToggleLog_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.ShowTerminalLog = !Vm.ShowTerminalLog;
    }

    private void ShowLogFromError_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.ShowTerminalLog = true;
    }

    private async void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        var confirmed = await ConfirmAsync(Vm.Text["CancelConfirmTitle"], Vm.Text["CancelConfirmBody"], Vm.Text["CancelDeployment"], true);
        if (confirmed) Vm.CancelDeployment();
    }

    private void Retry_Click(object sender, RoutedEventArgs e) => Vm?.RetryFromFailedStage();

    private void CopyLog_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        CopyText(Vm.BuildFullLogReport());
        ShowToastKey("CopiedLog");
    }

    private async void SaveLog_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null) return;
        var path = await PickTextSavePathAsync($"DeployZap-{Vm.Config.TrimmedHost}-log");
        if (path is null) return;
        try
        {
            await File.WriteAllTextAsync(path, Vm.BuildFullLogReport());
            ShowToastKey("SavedLog");
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException) { }
    }
}
