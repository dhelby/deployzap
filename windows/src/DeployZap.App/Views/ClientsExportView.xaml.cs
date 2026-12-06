using System.Collections.Specialized;
using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace DeployZap.App.Views;

public sealed partial class ClientsExportView : WizardPage
{
    private AppViewModel? _subscribed;
    private DeployConfig? _config;

    public ClientsExportView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += (_, _) => RefreshClients();
        Unloaded += (_, _) => Subscribe(null);
    }

    private void OnDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args) => Subscribe(args.NewValue as AppViewModel);

    private void Subscribe(AppViewModel? value)
    {
        if (_subscribed is not null) _subscribed.PropertyChanged -= ViewModel_PropertyChanged;
        if (_config is not null)
        {
            _config.PropertyChanged -= Config_PropertyChanged;
            _config.Clients.CollectionChanged -= Clients_CollectionChanged;
        }
        _subscribed = value;
        _config = value?.Config;
        if (_subscribed is not null) _subscribed.PropertyChanged += ViewModel_PropertyChanged;
        if (_config is not null)
        {
            _config.PropertyChanged += Config_PropertyChanged;
            _config.Clients.CollectionChanged += Clients_CollectionChanged;
        }
        RefreshClients();
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(AppViewModel.Config)) Subscribe(_subscribed);
        if (args.PropertyName == nameof(AppViewModel.Text)) RefreshClients();
    }

    private void Config_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName is nameof(DeployConfig.SaveConfFiles) or nameof(DeployConfig.SaveQRAndVpnURI)
            or nameof(DeployConfig.ProtocolVersion) or nameof(DeployConfig.DisableCPS)) RefreshClients();
        UpdateSummary();
    }

    private void RefreshClients()
    {
        if (Vm is null) return;
        var language = Vm.Language;
        if (DeviceIos is not null)
        {
            DeviceIos.Text = ClientDeviceType.Ios.Label(language);
            DeviceAndroid.Text = ClientDeviceType.Android.Label(language);
            DeviceMacos.Text = ClientDeviceType.Macos.Label(language);
            DeviceWindows.Text = ClientDeviceType.Windows.Label(language);
            DeviceLinux.Text = ClientDeviceType.Linux.Label(language);
            DeviceRouter.Text = ClientDeviceType.Router.Label(language);
        }
        ClientsItems.ItemsSource = null;
        ClientsItems.ItemsSource = Vm.Config.Clients;
        UpdateSummary();
        QueueRemoveButtons();
    }

    private void Clients_CollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) => QueueRemoveButtons();

    private void QueueRemoveButtons()
    {
        if (DispatcherQueue is null) UpdateRemoveButtons();
        else DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, UpdateRemoveButtons);
    }

    private void UpdateRemoveButtons()
    {
        if (ClientsItems is null) return;
        var enabled = Vm is not null && Vm.Config.Clients.Count > 1;
        foreach (var item in ClientsItems.Items)
        {
            if (ClientsItems.ContainerFromItem(item) is DependencyObject container) SetRemoveButtonEnabled(container, enabled);
        }
    }

    private static void SetRemoveButtonEnabled(DependencyObject root, bool enabled)
    {
        var count = VisualTreeHelper.GetChildrenCount(root);
        for (var i = 0; i < count; i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is Button { Tag: Guid } button)
            {
                button.IsEnabled = enabled;
                return;
            }
            SetRemoveButtonEnabled(child, enabled);
        }
    }

    private void UpdateSummary()
    {
        if (Vm is null || LaunchHost is null) return;
        var config = Vm.Config;
        LaunchHost.Text = string.IsNullOrWhiteSpace(config.TrimmedHost) ? "—" : config.TrimmedHost;
        var initialPort = Vm.EffectiveStep1SSHPort ?? config.InitialSSHPortNumber ?? 22;
        var targetPort = config.TargetSSHPortNumber ?? initialPort;
        var sshPortText = config.ChangeSSHPort && targetPort != initialPort ? $":{initialPort} → :{targetPort}" : $":{initialPort}";
        var passwordText = Vm.Text[config.ChangeRootPassword ? "NewRootPassword" : "PasswordUnchanged"];
        LaunchSSHPort.Text = $"{sshPortText} · {passwordText}";
        var udpText = config.AwgPortMode switch
        {
            AWGPortMode.Random => Vm.Text["RandomPort"],
            AWGPortMode.Port443 => "UDP :443",
            _ => $"UDP :{config.CustomAWGPort}"
        };
        LaunchProtocol.Text = $"AmneziaWG {DeployConfig.ProtocolRawValue(config.ProtocolVersion)} · {udpText}";
    }

    private void CopyNewPassword_Click(object sender, RoutedEventArgs e)
    {
        CopyText(Vm?.Config.NewRootPassword);
        ShowToastKey("CopiedPassword");
    }

    private void AddDevice_Click(object sender, RoutedEventArgs e)
    {
        if (sender is MenuFlyoutItem { Tag: string value }) Vm?.AddClient(Enum.Parse<ClientDeviceType>(value));
    }

    private void RemoveDevice_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is Button button) button.IsEnabled = Vm is not null && Vm.Config.Clients.Count > 1;
    }

    private void RemoveDevice_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null || Vm.Config.Clients.Count <= 1) return;
        if (sender is Button { Tag: Guid id }) Vm.RemoveClient(id);
    }

    private void ClientType_Loaded(object sender, RoutedEventArgs e)
    {
        if (sender is not ComboBox { Tag: ClientDevice client } combo) return;
        combo.ItemsSource = Enum.GetValues<ClientDeviceType>();
        combo.SelectedItem = client.Type;
    }

    private void ClientType_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (sender is ComboBox { Tag: ClientDevice client, SelectedItem: ClientDeviceType type }) client.Type = type;
    }

    private async void ChooseFolder_Click(object sender, RoutedEventArgs e)
    {
        var path = await PickFolderAsync();
        if (path is not null) Vm?.SetExportFolder(path);
    }

    private void ExportFolder_LostFocus(object sender, RoutedEventArgs e) => Vm?.MarkExportFolderEdited();
}
