using DeployZap.App.ViewModels;
using Microsoft.UI.Xaml;

namespace DeployZap.App;

public partial class App : Application
{
    public static MainWindow? MainWindow { get; private set; }
    public static AppViewModel? ActiveViewModel { get; internal set; }
    public static nint MainWindowHandle => MainWindow is null ? 0 : WinRT.Interop.WindowNative.GetWindowHandle(MainWindow);

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, eventArgs) =>
        {
            try
            {
                var directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DeployZap");
                Directory.CreateDirectory(directory);
                File.WriteAllText(Path.Combine(directory, "last-crash.txt"), eventArgs.Exception?.ToString() ?? eventArgs.Message);
            }
            catch { }
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        MainWindow = new MainWindow();
        MainWindow.Activate();
    }
}
