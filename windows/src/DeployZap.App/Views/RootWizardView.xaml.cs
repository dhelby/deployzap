using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using DeployZap.App.Infrastructure;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.UI.ViewManagement;

namespace DeployZap.App.Views;

public sealed partial class RootWizardView : UserControl
{
    private readonly UISettings _uiSettings = new();
    private readonly DispatcherTimer _toastTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private AppViewModel? _viewModel;
    private DeployConfig? _config;
    private FrameworkElement[] _pages = [];
    private int _shownStepIndex = -1;

    public RootWizardView()
    {
        InitializeComponent();
        var brandPath = Path.Combine(AppContext.BaseDirectory, "Assets", "App.png");
        if (File.Exists(brandPath))
            BrandMark.Source = new Microsoft.UI.Xaml.Media.Imaging.BitmapImage(new Uri(brandPath));
        _pages = [WelcomePage, ServerAccessPage, HardeningPage, VpnConfigPage, ClientsExportPage, DeploymentPage, SummaryPage];
        _toastTimer.Tick += (_, _) => { Toast.Visibility = Visibility.Collapsed; _toastTimer.Stop(); };
        Loaded += (_, _) => ApplyState(false);
        ActualThemeChanged += (_, _) => PaintSegments();
        Unloaded += (_, _) => Subscribe(null);
    }

    public AppViewModel? ViewModel
    {
        get => _viewModel;
        set
        {
            if (ReferenceEquals(_viewModel, value)) return;
            Subscribe(null);
            _viewModel = value;
            DataContext = value;
            Subscribe(value);
            ApplyState(false);
        }
    }

    private void Subscribe(AppViewModel? value)
    {
        if (_viewModel is not null)
        {
            _viewModel.StepChanged -= ViewModel_StepChanged;
            _viewModel.PropertyChanged -= ViewModel_PropertyChanged;
        }
        if (_config is not null) _config.PropertyChanged -= Config_PropertyChanged;
        _config = value?.Config;
        if (value is not null)
        {
            value.StepChanged += ViewModel_StepChanged;
            value.PropertyChanged += ViewModel_PropertyChanged;
        }
        if (_config is not null) _config.PropertyChanged += Config_PropertyChanged;
    }

    private void ViewModel_StepChanged() => ApplyState(true);

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(AppViewModel.Config) && _viewModel is not null)
        {
            if (_config is not null) _config.PropertyChanged -= Config_PropertyChanged;
            _config = _viewModel.Config;
            if (_config is not null) _config.PropertyChanged += Config_PropertyChanged;
        }
        ApplyState(false);
    }

    private void Config_PropertyChanged(object? sender, PropertyChangedEventArgs args) => UpdateTargetCard();

    private void ApplyState(bool animate)
    {
        if (_viewModel is null || _pages.Length != 7) return;
        var index = (int)_viewModel.CurrentStep;
        if (index != _shownStepIndex)
        {
            _shownStepIndex = index;
            for (var item = 0; item < _pages.Length; item++) _pages[item].Visibility = item == index ? Visibility.Visible : Visibility.Collapsed;
            PageScroller.ChangeView(null, 0, null, true);
            if (animate && _uiSettings.AnimationsEnabled) AnimatePage(_pages[index]);
        }
        UpdateTargetCard();
        UpdatePrimaryChrome();
        ThemeSystem.IsChecked = _viewModel.Appearance == AppAppearance.System;
        ThemeDark.IsChecked = _viewModel.Appearance == AppAppearance.Dark;
        ThemeLight.IsChecked = _viewModel.Appearance == AppAppearance.Light;
        LanguageRu.IsChecked = _viewModel.Language == AppLanguage.Ru;
        LanguageEn.IsChecked = _viewModel.Language == AppLanguage.En;
        PaintSegments();
    }

    private void PaintSegments()
    {
        var primary = BoolToBrushConverter.ResourceBrush("TextFillColorPrimaryBrush");
        var secondary = BoolToBrushConverter.ResourceBrush("TextFillColorSecondaryBrush");
        Paint(ThemeSystem, primary, secondary);
        Paint(ThemeDark, primary, secondary);
        Paint(ThemeLight, primary, secondary);
        Paint(LanguageRu, primary, secondary);
        Paint(LanguageEn, primary, secondary);
    }

    private static void Paint(RadioButton button, Brush primary, Brush secondary)
    {
        var selected = button.IsChecked == true;
        button.Foreground = selected ? primary : secondary;
        button.FontWeight = selected ? FontWeights.SemiBold : FontWeights.Medium;
    }

    private void UpdateTargetCard()
    {
        if (_viewModel is null) return;
        TargetCard.Visibility = _viewModel.ConfirmedSteps.Contains(WizardStep.ServerAccess) ? Visibility.Visible : Visibility.Collapsed;
        TargetHostText.Text = _viewModel.Config.TrimmedHost;
        var config = _viewModel.Config;
        var initialPort = config.InitialSSHPortNumber?.ToString() ?? config.CurrentSSHPort;
        var sshPortDisplay = initialPort;
        if (_viewModel.ConfirmedSteps.Contains(WizardStep.Hardening) && config.IsStep2Valid && config.ChangeSSHPort && config.TargetSSHPortNumber is { } target)
        {
            sshPortDisplay = _viewModel.CurrentStep < WizardStep.Deployment && target.ToString() != initialPort
                ? $"{initialPort} → :{target}"
                : target.ToString();
        }
        TargetPortText.Text = $"SSH :{sshPortDisplay}";
        TargetClientsText.Text = _viewModel.Text.DevicesCount(config.Clients.Count);
        TargetClientsText.Visibility = _viewModel.ConfirmedSteps.Contains(WizardStep.ClientsExport) ? Visibility.Visible : Visibility.Collapsed;
    }

    private static void AnimatePage(FrameworkElement page)
    {
        page.Opacity = 0;
        var transform = new TranslateTransform { Y = 10 };
        page.RenderTransform = transform;
        var storyboard = new Storyboard();
        var opacity = new DoubleAnimation { To = 1, Duration = TimeSpan.FromMilliseconds(180) };
        Storyboard.SetTarget(opacity, page);
        Storyboard.SetTargetProperty(opacity, "Opacity");
        var movement = new DoubleAnimation { To = 0, Duration = TimeSpan.FromMilliseconds(200) };
        Storyboard.SetTarget(movement, transform);
        Storyboard.SetTargetProperty(movement, "Y");
        storyboard.Children.Add(opacity);
        storyboard.Children.Add(movement);
        storyboard.Begin();
    }

    private void Step_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: WizardStep step }) _viewModel?.JumpToStep(step);
    }

    private void UpdatePrimaryChrome()
    {
        if (_viewModel is null) return;
        if (_viewModel.CurrentStep == WizardStep.ServerAccess)
        {
            switch (_viewModel.Step1Action)
            {
                case Step1PrimaryAction.Testing:
                    PrimaryRing.Visibility = Visibility.Visible;
                    PrimaryGlyph.Visibility = Visibility.Collapsed;
                    NextChevron.Visibility = Visibility.Collapsed;
                    return;
                case Step1PrimaryAction.TestConnection:
                    PrimaryGlyph.Glyph = "\uE968";
                    break;
                case Step1PrimaryAction.TrustChangedHostKey:
                    PrimaryGlyph.Glyph = "\uE72E";
                    break;
                case Step1PrimaryAction.ResumeDeployment:
                    PrimaryGlyph.Glyph = "\uE72C";
                    break;
                default:
                    PrimaryRing.Visibility = Visibility.Collapsed;
                    PrimaryGlyph.Visibility = Visibility.Collapsed;
                    NextChevron.Visibility = Visibility.Visible;
                    return;
            }
            PrimaryRing.Visibility = Visibility.Collapsed;
            PrimaryGlyph.Visibility = Visibility.Visible;
            NextChevron.Visibility = Visibility.Collapsed;
            return;
        }
        PrimaryRing.Visibility = Visibility.Collapsed;
        PrimaryGlyph.Visibility = _viewModel.CurrentStep is WizardStep.ClientsExport or WizardStep.Summary ? Visibility.Visible : Visibility.Collapsed;
        PrimaryGlyph.Glyph = _viewModel.CurrentStep == WizardStep.Summary ? "\uE8B7" : "\uE945";
        NextChevron.Visibility = _viewModel.CurrentStep is WizardStep.ClientsExport or WizardStep.Summary ? Visibility.Collapsed : Visibility.Visible;
    }

    private void Back_Click(object sender, RoutedEventArgs e) => _viewModel?.GoBack();
    private async void Next_Click(object sender, RoutedEventArgs e)
    {
        if (_viewModel is null || !_viewModel.IsPrimaryEnabled) return;
        if (_viewModel.CurrentStep != WizardStep.ServerAccess)
        {
            _viewModel.GoNext();
            return;
        }
        switch (_viewModel.Step1Action)
        {
            case Step1PrimaryAction.TestConnection:
                await _viewModel.TestSSHConnectionAsync();
                break;
            case Step1PrimaryAction.TrustChangedHostKey:
                await _viewModel.TrustChangedHostKeyAsync();
                break;
            case Step1PrimaryAction.ResumeDeployment:
                _viewModel.ResumePendingDeployment();
                break;
            case Step1PrimaryAction.ProceedNext:
                _viewModel.GoNext();
                break;
        }
    }
    private void Another_Click(object sender, RoutedEventArgs e) => _viewModel?.ResetForNewServer();

    private void Theme_Checked(object sender, RoutedEventArgs e)
    {
        if (_viewModel is null || sender is not RadioButton button) return;
        if (button == ThemeSystem) _viewModel.Appearance = AppAppearance.System;
        else if (button == ThemeDark) _viewModel.Appearance = AppAppearance.Dark;
        else if (button == ThemeLight) _viewModel.Appearance = AppAppearance.Light;
    }

    private void Language_Checked(object sender, RoutedEventArgs e)
    {
        if (_viewModel is null || sender is not RadioButton button) return;
        _viewModel.Language = button == LanguageRu ? AppLanguage.Ru : AppLanguage.En;
        ApplyState(false);
    }

    public void ShowToast(string message)
    {
        ToastText.Text = message;
        Toast.Visibility = Visibility.Visible;
        _toastTimer.Stop();
        _toastTimer.Start();
    }
}
