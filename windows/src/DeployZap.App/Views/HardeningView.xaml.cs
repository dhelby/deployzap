using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;

namespace DeployZap.App.Views;

public sealed partial class HardeningView : WizardPage
{
    private AppViewModel? _subscribed;
    private DeployConfig? _config;
    private bool _syncingPassword;

    public HardeningView()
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
        if (_config is not null) _config.PropertyChanged -= Config_PropertyChanged;
        _subscribed = value;
        _config = value?.Config;
        if (_subscribed is not null) _subscribed.PropertyChanged += ViewModel_PropertyChanged;
        if (_config is not null) _config.PropertyChanged += Config_PropertyChanged;
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(AppViewModel.Config))
        {
            if (_config is not null) _config.PropertyChanged -= Config_PropertyChanged;
            _config = _subscribed?.Config;
            if (_config is not null) _config.PropertyChanged += Config_PropertyChanged;
            SyncFromViewModel();
        }
    }

    private void Config_PropertyChanged(object? sender, PropertyChangedEventArgs args) => UpdateState();

    private void SyncFromViewModel()
    {
        if (Vm is null) return;
        _syncingPassword = true;
        if (NewPasswordBox.Password != Vm.Config.NewRootPassword) NewPasswordBox.Password = Vm.Config.NewRootPassword;
        _syncingPassword = false;
        UpdateState();
    }

    private void NewPassword_Changed(object sender, RoutedEventArgs e)
    {
        if (_syncingPassword || Vm is null) return;
        var filtered = DeployConfig.FilterASCIIPassword(NewPasswordBox.Password);
        if (filtered != NewPasswordBox.Password)
        {
            _syncingPassword = true;
            NewPasswordBox.Password = filtered;
            _syncingPassword = false;
        }
        Vm.Config.NewRootPassword = filtered;
        UpdateState();
    }

    private void UpdateState()
    {
        if (Vm is null) return;
        var config = Vm.Config;
        var bits = DeployConfig.PasswordStrengthBits(config.NewRootPassword);
        PasswordStrength.Value = bits;
        var weak = config.NewRootPassword.Length < 8 || bits < 50;
        var good = !weak && bits < 80;
        PasswordBits.Text = Vm.Text[weak ? "StrengthWeak" : good ? "StrengthGood" : "StrengthStrong"];
        var strengthBrush = Brush(weak ? "DzErrorBrush" : good ? "DzWarningBrush" : "DzOkBrush");
        PasswordBits.Foreground = strengthBrush;
        PasswordStrength.Foreground = strengthBrush;
        PasswordTooShortWarning.IsOpen = config.NewRootPassword.Length < 8;
        PasswordAsciiWarning.IsOpen = !DeployConfig.IsASCIIPassword(config.NewRootPassword);

        var conflict = config.HasPortConflictWithAWG;
        var valid = config.IsNewSSHPortValid && !conflict;
        PortStatusText.Text = Vm.Text[conflict ? "PortConflictAWG" : valid ? "PortAvailable" : "PortInvalid"];
        PortStatusIcon.Glyph = valid ? "\uE73E" : "\uEA39";
        var statusBrush = Brush(valid ? "DzOkBrush" : "DzErrorBrush");
        PortStatusText.Foreground = statusBrush;
        PortStatusIcon.Foreground = statusBrush;
        PortStatusPanel.Background = Brush(valid ? "DzOkBadgeBrush" : "DzErrorBadgeBrush");
        PortStatusPanel.BorderBrush = Brush(valid ? "DzOkStrokeBrush" : "DzErrorStrokeBrush");
    }

    private static Brush Brush(string key) => Infrastructure.BoolToBrushConverter.ResourceBrush(key);

    private void RevealNewPassword_Click(object sender, RoutedEventArgs e)
    {
        var reveal = NewPasswordBox.PasswordRevealMode != PasswordRevealMode.Visible;
        NewPasswordBox.PasswordRevealMode = reveal ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
        NewPasswordEye.Glyph = reveal ? "\uED1A" : "\uE7B3";
    }

    private void GeneratePassword_Click(object sender, RoutedEventArgs e)
    {
        Vm?.RegeneratePassword();
        SyncFromViewModel();
    }

    private void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        CopyText(Vm?.Config.NewRootPassword);
        ShowToastKey("CopiedPassword");
    }

    private void GeneratePort_Click(object sender, RoutedEventArgs e) => Vm?.RegenerateSSHPort();
}
