using System.ComponentModel;
using DeployZap.App.ViewModels;
using DeployZap.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
using QRCoder;
using Windows.Storage.Streams;

namespace DeployZap.App.Views;

public sealed partial class SummaryView : WizardPage
{
    private AppViewModel? _subscribed;

    public SummaryView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        Loaded += (_, _) => SyncResult();
        Unloaded += (_, _) => Subscribe(null);
    }

    private void OnDataContextChanged(FrameworkElement sender, DataContextChangedEventArgs args)
    {
        Subscribe(args.NewValue as AppViewModel);
        SyncResult();
    }

    private void Subscribe(AppViewModel? value)
    {
        if (_subscribed is not null) _subscribed.PropertyChanged -= ViewModel_PropertyChanged;
        _subscribed = value;
        if (_subscribed is not null) _subscribed.PropertyChanged += ViewModel_PropertyChanged;
    }

    private void ViewModel_PropertyChanged(object? sender, PropertyChangedEventArgs args)
    {
        if (args.PropertyName == nameof(AppViewModel.DeploymentResult)) SyncResult();
    }

    private void SyncResult()
    {
        SummaryPassword.Password = Vm?.DeploymentResult?.FinalRootPassword ?? string.Empty;
    }

    private void RevealPassword_Click(object sender, RoutedEventArgs e)
    {
        var reveal = SummaryPassword.PasswordRevealMode != PasswordRevealMode.Visible;
        SummaryPassword.PasswordRevealMode = reveal ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
        SummaryPasswordEye.Glyph = reveal ? "\uED1A" : "\uE7B3";
    }

    private void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        CopyText(Vm?.DeploymentResult?.FinalRootPassword);
        ShowToastKey("CopiedPassword");
    }

    private void CopySSH_Click(object sender, RoutedEventArgs e)
    {
        if (Vm?.DeploymentResult is not { } result) return;
        CopyText($"ssh -p {result.FinalSSHPort} {result.RootUser}@{result.Host}");
        ShowToastKey("CopiedSSH");
    }

    private void OpenFolder_Click(object sender, RoutedEventArgs e) => Vm?.OpenExportFolder();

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

    private async void ShowQR_Click(object sender, RoutedEventArgs e)
    {
        if (Vm is null || XamlRoot is null || sender is not Button { Tag: ExportedClientArtifact artifact }) return;
        var showsVpn = false;
        BitmapImage? image = null;
        if (artifact.ConfQRPath is { } confQr && File.Exists(confQr)) image = new BitmapImage(new Uri(confQr));
        else if (artifact.VpnURIQRPath is { } vpnQr && File.Exists(vpnQr))
        {
            image = new BitmapImage(new Uri(vpnQr));
            showsVpn = true;
        }
        else if (await TryQrBitmapAsync(ReadConfPayload(artifact.ConfPath)) is { } confImage) image = confImage;
        else if (await TryQrBitmapAsync(artifact.VpnURIContent) is { } vpnImage)
        {
            image = vpnImage;
            showsVpn = true;
        }
        var content = new StackPanel { Spacing = 12, HorizontalAlignment = HorizontalAlignment.Center };
        content.Children.Add(new TextBlock
        {
            Text = showsVpn ? Vm.Text["QRModalSubtitle"] : Vm.Text["QRModalConfSubtitle"],
            TextWrapping = TextWrapping.Wrap,
            TextAlignment = TextAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Center,
            Opacity = 0.8
        });
        if (image is not null)
        {
            var qr = new Image
            {
                Source = image,
                Width = 204,
                Height = 204,
                Stretch = Microsoft.UI.Xaml.Media.Stretch.Uniform
            };
            content.Children.Add(new Border
            {
                Background = new Microsoft.UI.Xaml.Media.SolidColorBrush(Microsoft.UI.Colors.White),
                CornerRadius = new CornerRadius(12),
                Padding = new Thickness(16),
                Child = qr,
                HorizontalAlignment = HorizontalAlignment.Center
            });
        }
        else
        {
            content.Children.Add(new TextBlock
            {
                Text = Vm.Text["QRUnavailable"],
                TextWrapping = TextWrapping.Wrap,
                TextAlignment = TextAlignment.Center,
                FontSize = 12
            });
        }
        if (!string.IsNullOrEmpty(artifact.VpnURIContent))
        {
            var copyLabel = new TextBlock { Text = Vm.Text["Copy"] };
            var uriButton = new Button { Content = copyLabel, Style = Application.Current.Resources["SecondaryButtonStyle"] as Style };
            uriButton.Click += (_, _) =>
            {
                CopyText(artifact.VpnURIContent);
                copyLabel.Text = Vm.Text["Copied"];
            };
            var row = new Grid { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            var uriText = new TextBlock
            {
                Text = artifact.VpnURIContent,
                FontSize = 10,
                FontFamily = new Microsoft.UI.Xaml.Media.FontFamily("Consolas"),
                TextTrimming = TextTrimming.CharacterEllipsis,
                VerticalAlignment = VerticalAlignment.Center
            };
            Grid.SetColumn(uriButton, 1);
            row.Children.Add(uriText);
            row.Children.Add(uriButton);
            content.Children.Add(row);
        }
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = artifact.Name,
            Content = content,
            CloseButtonText = Vm.Text["Close"]
        };
        await dialog.ShowAsync();
    }

    private static string? ReadConfPayload(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try
        {
            var text = File.ReadAllText(path).Trim();
            return text.Length == 0 ? null : text;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static async Task<BitmapImage?> TryQrBitmapAsync(string? payload)
    {
        if (string.IsNullOrEmpty(payload)) return null;
        byte[]? bytes = null;
        foreach (var level in new[] { QRCodeGenerator.ECCLevel.Q, QRCodeGenerator.ECCLevel.L })
        {
            try
            {
                using var generator = new QRCodeGenerator();
                using var data = generator.CreateQrCode(payload, level);
                using var png = new PngByteQRCode(data);
                bytes = png.GetGraphic(10, true);
                break;
            }
            catch (QRCoder.Exceptions.DataTooLongException)
            {
            }
        }
        if (bytes is null) return null;
        var bitmap = new BitmapImage();
        using var stream = new InMemoryRandomAccessStream();
        using (var writer = new DataWriter(stream.GetOutputStreamAt(0)))
        {
            writer.WriteBytes(bytes);
            await writer.StoreAsync();
            writer.DetachStream();
        }
        stream.Seek(0);
        await bitmap.SetSourceAsync(stream);
        return bitmap;
    }

    private void CopyVpnUri_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: ExportedClientArtifact artifact }) return;
        CopyText(artifact.VpnURIContent);
        ShowToastKey("CopiedVpn");
    }

    private void BackToServer_Click(object sender, RoutedEventArgs e) => Vm?.JumpToStep(WizardStep.ServerAccess);
}
