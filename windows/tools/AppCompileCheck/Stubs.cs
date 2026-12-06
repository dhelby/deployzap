using DeployZap.App.Views;
using Microsoft.UI.Xaml.Controls;

namespace DeployZap.App
{
    public partial class App
    {
        public void InitializeComponent() { }
    }

    public partial class MainWindow
    {
        internal Grid WindowRoot = new();
        internal Grid TitleBarGrid = new();
        internal RootWizardView Wizard = new();
        private void InitializeComponent() { }
    }
}

namespace DeployZap.App.Views
{
    public partial class RootWizardView
    {
        internal Border TargetCard = new();
        internal TextBlock TargetHostText = new();
        internal TextBlock TargetPortText = new();
        internal TextBlock TargetClientsText = new();
        internal RadioButton ThemeSystem = new();
        internal RadioButton ThemeDark = new();
        internal RadioButton ThemeLight = new();
        internal RadioButton LanguageRu = new();
        internal RadioButton LanguageEn = new();
        internal ScrollViewer PageScroller = new();
        internal Grid PagesHost = new();
        internal WelcomeView WelcomePage = new();
        internal ServerAccessView ServerAccessPage = new();
        internal HardeningView HardeningPage = new();
        internal VpnConfigView VpnConfigPage = new();
        internal ClientsExportView ClientsExportPage = new();
        internal DeploymentView DeploymentPage = new();
        internal SummaryView SummaryPage = new();
        internal InfoBar Toast = new();
        private void InitializeComponent() { }
    }

    public partial class WelcomeView { private void InitializeComponent() { } }

    public partial class ServerAccessView
    {
        internal PasswordBox CurrentPasswordBox = new();
        internal FontIcon CurrentPasswordEye = new();
        internal Border CleanPanel = new();
        internal Border ExistingPanel = new();
        private void InitializeComponent() { }
    }

    public partial class HardeningView
    {
        internal PasswordBox NewPasswordBox = new();
        internal FontIcon NewPasswordEye = new();
        internal ProgressBar PasswordStrength = new();
        internal TextBlock PasswordBits = new();
        private void InitializeComponent() { }
    }

    public partial class VpnConfigView
    {
        internal RadioButton Protocol31 = new();
        internal RadioButton Protocol20 = new();
        internal RadioButton PresetDefault = new();
        internal RadioButton PresetMobile = new();
        internal RadioButton PortRandom = new();
        internal RadioButton Port443 = new();
        internal RadioButton PortCustom = new();
        internal RadioButton RouteAll = new();
        internal RadioButton RouteAmnezia = new();
        internal RadioButton RouteCustom = new();
        internal RadioButton IPv6Disable = new();
        internal RadioButton IPv6Host = new();
        internal RadioButton IPv6Tunnel = new();
        private void InitializeComponent() { }
    }

    public partial class ClientsExportView
    {
        internal ItemsControl ClientsItems = new();
        internal TextBox ExportFolderBox = new();
        internal TextBlock LaunchSSHPort = new();
        internal TextBlock LaunchProtocol = new();
        internal TextBlock LaunchAWGPort = new();
        private void InitializeComponent() { }
    }

    public partial class DeploymentView
    {
        internal ScrollViewer LogScroller = new();
        internal ItemsControl LogItems = new();
        private void InitializeComponent() { }
    }

    public partial class SummaryView
    {
        internal PasswordBox SummaryPassword = new();
        internal FontIcon SummaryPasswordEye = new();
        private void InitializeComponent() { }
    }
}
