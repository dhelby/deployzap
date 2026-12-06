using DeployZap.App.ViewModels;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.Graphics;
using Windows.UI;

namespace DeployZap.App;

public partial class MainWindow : Window
{
    private bool _closeDialogOpen;
    private bool _allowClose;
    private AppWindow? _appWindow;

    public MainWindow()
    {
        InitializeComponent();
        SystemBackdrop = new MicaBackdrop();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(TitleBarGrid);
        Title = "DeployZap";
        var handle = WinRT.Interop.WindowNative.GetWindowHandle(this);
        var windowId = Win32Interop.GetWindowIdFromWindow(handle);
        _appWindow = AppWindow.GetFromWindowId(windowId);
        _appWindow.Title = "DeployZap";
        _appWindow.Resize(new SizeInt32(1180, 820));
        CenterWindow(_appWindow);
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "App.ico");
        if (File.Exists(iconPath)) _appWindow.SetIcon(iconPath);
        _appWindow.Closing += OnClosing;
        var viewModel = new AppViewModel(DispatcherQueue);
        App.ActiveViewModel = viewModel;
        Wizard.DataContext = viewModel;
        Wizard.ViewModel = viewModel;
        viewModel.AppearanceChanged += ApplyAppearance;
        WindowRoot.ActualThemeChanged += (_, _) =>
        {
            ApplyTitleBar();
            DispatcherQueue.TryEnqueue(ViewModel.RefreshThemeBrushes);
        };
        WindowRoot.Loaded += (_, _) => ApplyAppearance();
        Closed += (_, _) => viewModel.PrepareForForcedTermination();
        ApplyAppearance();
    }

    public AppViewModel ViewModel => (AppViewModel)Wizard.DataContext;
    public void ShowToast(string message) => Wizard.ShowToast(message);

    private void ApplyAppearance()
    {
        if (WindowRoot.XamlRoot is null) return;
        WindowRoot.RequestedTheme = ViewModel.Appearance switch
        {
            Core.Models.AppAppearance.Light => ElementTheme.Light,
            Core.Models.AppAppearance.Dark => ElementTheme.Dark,
            _ => ElementTheme.Default
        };
        ApplyTitleBar();
        DispatcherQueue.TryEnqueue(Microsoft.UI.Dispatching.DispatcherQueuePriority.Low, ViewModel.RefreshThemeBrushes);
    }

    private void ApplyTitleBar()
    {
        if (_appWindow is null || WindowRoot.XamlRoot is null) return;
        var dark = WindowRoot.ActualTheme == ElementTheme.Dark;
        var titleBar = _appWindow.TitleBar;
        var transparent = Color.FromArgb(0, 0, 0, 0);
        var foreground = dark ? Color.FromArgb(255, 255, 255, 255) : Color.FromArgb(255, 32, 32, 32);
        var inactive = dark ? Color.FromArgb(255, 160, 160, 160) : Color.FromArgb(255, 110, 110, 110);
        var hover = dark ? Color.FromArgb(32, 255, 255, 255) : Color.FromArgb(20, 0, 0, 0);
        var pressed = dark ? Color.FromArgb(48, 255, 255, 255) : Color.FromArgb(32, 0, 0, 0);
        titleBar.BackgroundColor = transparent;
        titleBar.InactiveBackgroundColor = transparent;
        titleBar.ButtonBackgroundColor = transparent;
        titleBar.ButtonInactiveBackgroundColor = transparent;
        titleBar.ButtonForegroundColor = foreground;
        titleBar.ButtonHoverForegroundColor = foreground;
        titleBar.ButtonPressedForegroundColor = foreground;
        titleBar.ButtonInactiveForegroundColor = inactive;
        titleBar.ButtonHoverBackgroundColor = hover;
        titleBar.ButtonPressedBackgroundColor = pressed;
    }

    private static void CenterWindow(AppWindow appWindow)
    {
        var display = DisplayArea.GetFromWindowId(appWindow.Id, DisplayAreaFallback.Nearest);
        if (display is null) return;
        var workArea = display.WorkArea;
        appWindow.Move(new PointInt32(workArea.X + (workArea.Width - appWindow.Size.Width) / 2,
            workArea.Y + (workArea.Height - appWindow.Size.Height) / 2));
    }

    private async void OnClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        if (_allowClose || !ViewModel.IsBusy) return;
        args.Cancel = true;
        if (_closeDialogOpen) return;
        _closeDialogOpen = true;
        try
        {
            var dialog = new ContentDialog
            {
                XamlRoot = WindowRoot.XamlRoot,
                Title = ViewModel.Text["CloseConfirmTitle"],
                Content = ViewModel.Text.QuitMessage(ViewModel.ActiveDeploymentStageTitle),
                PrimaryButtonText = ViewModel.Text["QuitStop"], CloseButtonText = ViewModel.Text["QuitStay"],
                DefaultButton = ContentDialogButton.Close
            };
            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                ViewModel.PrepareForForcedTermination();
                _allowClose = true;
                Close();
            }
        }
        finally { _closeDialogOpen = false; }
    }
}
