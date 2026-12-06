using DeployZap.App.ViewModels;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.ApplicationModel.DataTransfer;
using Windows.Storage.Pickers;

namespace DeployZap.App.Views;

public abstract class WizardPage : UserControl
{
    protected AppViewModel? Vm => DataContext as AppViewModel;

    protected static void CopyText(string? text)
    {
        if (string.IsNullOrEmpty(text)) return;
        var package = new DataPackage();
        package.SetText(text);
        var options = new ClipboardContentOptions { IsAllowedInHistory = false, IsRoamable = false };
        Clipboard.SetContentWithOptions(package, options);
        Clipboard.Flush();
    }

    protected void ShowToastKey(string key)
    {
        if (Vm is not null) App.MainWindow?.ShowToast(Vm.Text[key]);
    }

    protected void ShowCopiedToast() => ShowToastKey("Copied");

    protected static async Task<string?> PickFolderAsync()
    {
        var picker = new FolderPicker { SuggestedStartLocation = PickerLocationId.Desktop };
        picker.FileTypeFilter.Add("*");
        WinRT.Interop.InitializeWithWindow.Initialize(picker, App.MainWindowHandle);
        var folder = await picker.PickSingleFolderAsync();
        return folder?.Path;
    }

    protected static async Task<string?> PickTextSavePathAsync(string suggestedName)
    {
        var picker = new FileSavePicker
        {
            SuggestedStartLocation = PickerLocationId.Desktop,
            SuggestedFileName = suggestedName
        };
        picker.FileTypeChoices.Add("Text", [".txt"]);
        picker.DefaultFileExtension = ".txt";
        WinRT.Interop.InitializeWithWindow.Initialize(picker, App.MainWindowHandle);
        var file = await picker.PickSaveFileAsync();
        return file?.Path;
    }

    protected async Task<bool> ConfirmAsync(string title, string body, string primaryText, bool destructive = false)
    {
        if (Vm is null || XamlRoot is null) return false;
        var dialog = new ContentDialog
        {
            XamlRoot = XamlRoot,
            Title = title,
            Content = body,
            PrimaryButtonText = primaryText,
            CloseButtonText = Vm.Text["Cancel"],
            DefaultButton = ContentDialogButton.Close
        };
        if (destructive) dialog.PrimaryButtonStyle = Application.Current.Resources["AccentButtonStyle"] as Style;
        return await dialog.ShowAsync() == ContentDialogResult.Primary;
    }
}
