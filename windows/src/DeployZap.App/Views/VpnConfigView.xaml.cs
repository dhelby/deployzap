using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace DeployZap.App.Views;

public sealed partial class VpnConfigView : WizardPage
{
    private AppViewModel? _subscribed;

    public VpnConfigView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += (_, _) => SyncSelections();
        Unloaded += (_, _) => Subscribe(null);
    }

    private void OnDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args)
    {
        Subscribe(args.NewValue as AppViewModel);
        SyncSelections();
    }

    private void Subscribe(AppViewModel? value)
    {
        if (_subscribed is not null) _subscribed.PropertyChanged -= ViewModel_PropertyChanged;
        _subscribed = value;
        if (_subscribed is not null) _subscribed.PropertyChanged += ViewModel_PropertyChanged;
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(AppViewModel.Config)) SyncSelections();
    }

    private void SyncSelections()
    {
        if (Vm is null) return;
        Protocol31.IsChecked = Vm.Config.ProtocolVersion == AWGProtocolVersion.V31;
        Protocol20.IsChecked = Vm.Config.ProtocolVersion == AWGProtocolVersion.V20;
        PresetDefault.IsChecked = Vm.Config.ObfuscationPreset == AWGPreset.Default;
        PresetMobile.IsChecked = Vm.Config.ObfuscationPreset == AWGPreset.Mobile;
        PortRandom.IsChecked = Vm.Config.AwgPortMode == AWGPortMode.Random;
        Port443.IsChecked = Vm.Config.AwgPortMode == AWGPortMode.Port443;
        PortCustom.IsChecked = Vm.Config.AwgPortMode == AWGPortMode.Custom;
        RouteAll.IsChecked = Vm.Config.RoutingMode == AWGRoutingMode.All;
        RouteAmnezia.IsChecked = Vm.Config.RoutingMode == AWGRoutingMode.Amnezia;
        RouteCustom.IsChecked = Vm.Config.RoutingMode == AWGRoutingMode.Custom;
        IPv6Disable.IsChecked = Vm.Config.Ipv6Policy == IPv6Policy.Disable;
        IPv6Host.IsChecked = Vm.Config.Ipv6Policy == IPv6Policy.AllowHost;
        IPv6Tunnel.IsChecked = Vm.Config.Ipv6Policy == IPv6Policy.EnableTunnel;
    }

    private void Protocol_Checked(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is RadioButton { IsChecked: true, Tag: string value })
            Vm.Config.ProtocolVersion = Enum.Parse<AWGProtocolVersion>(value);
    }

    private void Preset_Checked(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is RadioButton { IsChecked: true, Tag: string value })
            Vm.Config.ObfuscationPreset = Enum.Parse<AWGPreset>(value);
    }

    private void PortMode_Checked(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is RadioButton { IsChecked: true, Tag: string value })
            Vm.Config.AwgPortMode = Enum.Parse<AWGPortMode>(value);
    }

    private void Routing_Checked(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is RadioButton { IsChecked: true, Tag: string value })
            Vm.Config.RoutingMode = Enum.Parse<AWGRoutingMode>(value);
    }

    private void IPv6_Checked(object sender, RoutedEventArgs e)
    {
        if (Vm is not null && sender is RadioButton { IsChecked: true, Tag: string value })
            Vm.Config.Ipv6Policy = Enum.Parse<IPv6Policy>(value);
    }

    private void ToggleAdvanced_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is not null) Vm.ShowAdvancedSettings = !Vm.ShowAdvancedSettings;
    }
}
