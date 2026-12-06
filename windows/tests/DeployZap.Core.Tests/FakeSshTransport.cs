using System.Text;
using DeployZap.Core.Models;
using DeployZap.Core.Services;

namespace DeployZap.Core.Tests;

internal sealed record FakeSSHCall(
    SSHCredentials Credentials,
    string Command,
    byte[]? StdinData,
    int ConnectTimeoutSeconds,
    SSHHostKeyPolicy HostKeyPolicy);

internal sealed class FakeSshTransport : ISSHTransport
{
    public required Func<FakeSSHCall, SSHCommandResult> RunHandler { get; init; }
    public Func<string, int, bool> PinnedHandler { get; init; } = (_, _) => true;
    public Action<string, int, int>? MigrationHandler { get; init; }
    public List<FakeSSHCall> Calls { get; } = [];
    public List<(SSHCredentials Credentials, bool AllowTrustOnFirstUse)> Inspections { get; } = [];
    public List<(string Host, int FromPort, int ToPort)> Migrations { get; } = [];
    public List<(string Host, int Port)> Resets { get; } = [];

    public Task<SSHCommandResult> RunAsync(SSHCredentials credentials, string command, byte[]? stdinData = null,
        int connectTimeoutSeconds = 15, SSHHostKeyPolicy hostKeyPolicy = SSHHostKeyPolicy.Strict,
        Action<string>? onOutputLine = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var call = new FakeSSHCall(credentials, command, stdinData, connectTimeoutSeconds, hostKeyPolicy);
        Calls.Add(call);
        var result = RunHandler(call);
        if (onOutputLine is not null)
        {
            foreach (var line in (result.Stdout + "\n" + result.Stderr).Split('\n', StringSplitOptions.RemoveEmptyEntries))
                onOutputLine(line.TrimEnd('\r'));
        }
        return Task.FromResult(result);
    }

    public async Task<ServerInspection> InspectServerAsync(SSHCredentials credentials, bool allowTrustOnFirstUse = true,
        CancellationToken cancellationToken = default)
    {
        Inspections.Add((credentials, allowTrustOnFirstUse));
        var result = await RunAsync(credentials, HardeningScripts.BuildInspectionScript(), connectTimeoutSeconds: 12,
            cancellationToken: cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0)
            throw new SSHException(UserFacingError.ClassifySSHStderr(result.Stderr, result.ExitCode,
                credentials.Host, credentials.Port, result.Stdout), result.Stderr);
        return HardeningScripts.ParseInspectionOutput(result.Stdout);
    }

    public Task MigrateHostKeyAsync(string host, int fromPort, int toPort, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Migrations.Add((host, fromPort, toPort));
        MigrationHandler?.Invoke(host, fromPort, toPort);
        return Task.CompletedTask;
    }

    public Task ResetHostKeyAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Resets.Add((host, port));
        return Task.CompletedTask;
    }

    public Task<bool> HasPinnedHostKeyAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(PinnedHandler(host, port));
    }
}

internal static class ReleaseSignatureFixture
{
    public const string Digest = "5cf061b792946ce29e2c69f99e46c49d4b135d0154aead5b184fd7a1da48ca31994de9bc876a99506ec2469e2e29d8d2786545964c8aca9f9c61590787124710";
    public const string Minisig = """
        untrusted comment: signature from minisign secret key
        RUQXfpABHIpZPgfAaJV5+nUG1QmsvoVCA0wtA5fRpREvMVFgaGWK4dVKiPP/Ppd6RkM4KglvUECA23OR2Ro/wcFrM5sZ6W5Pgwk=
        trusted comment: amneziawg-installer v6.3.13 install_amneziawg.sh
        /FAv5NmkEaMvvwyRktlWXT2IidOF8jRnjYORHsm9GSl3XRl9awT4amV0uwEg3BgUvsxqrRpHLESm3ERPV1X1BQ==
        """;

    public const string PromoteCommand = "set -euo pipefail; mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh; chmod +x /root/deployzap/install_amneziawg.sh";

    public static string DownloadOutput(string? minisig = null) => $"""
        SCRIPT_VERSION=6.3.13
        DZ_INSTALLER_B2SUM={Digest}
        ===DZ_MINISIG_BEGIN===
        {minisig ?? Minisig}
        ===DZ_MINISIG_END===

        """;

    public static string CleanInspectionOutput() => """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04 LTS
        DZ_KERNEL=6.8.0-generic
        DZ_ARCH=x86_64
        DZ_UID=0
        DZ_SSH_CLIENT=198.51.100.2 51000 22
        DZ_AWG_IF=0
        DZ_AWG_CONF=0
        DZ_AWG_SVC=0
        DZ_BIV_INIT=0
        DZ_BIV_MANAGE=0
        DZ_BIV_STATE=
        DZ_BIV_HELPERS=0
        DZ_AWG_KMOD=0
        DZ_AWG_PKGS=0
        DZ_AWG_DOCKER=0
        DZ_INSTALLER_PRESENT=0

        """;
}

internal sealed class FakeDeploymentServer
{
    private const string ReadBootCommand = "cat /proc/sys/kernel/random/boot_id";
    private const string ReadSetupCommand = "if [ -e /root/awg/setup_state ]; then V=$(cat /root/awg/setup_state) && printf 'DZ_SETUP_STATE=%s\\n' \"$V\"; else printf 'DZ_SETUP_STATE_ABSENT=1\\n'; fi";
    private const string EvaluateProbeCommand = "printf 'BOOT=%s\\nSTATE=%s\\n' \"$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo '')\" \"$(cat /root/awg/setup_state 2>/dev/null || echo 0)\"";
    private const string ResumeInstallerCommand = "[ -x /root/deployzap/install_amneziawg.sh ] || { echo 'DZ_INSTALLER_MISSING=1' >&2; exit 127; }; grep -q -- '--no-reboot' /root/deployzap/install_amneziawg.sh || { echo 'DZ_INSTALLER_LEGACY_NO_REBOOT=1' >&2; exit 64; }; bash /root/deployzap/install_amneziawg.sh --yes --no-reboot --no-color --ssh-port=2222";
    private readonly HashSet<int> _pins = [22];
    private readonly HashSet<string> _aptScripts;
    private bool _dualListening;
    private bool _portMoved;
    private string _currentPassword = "CurrentPassword!1";

    public FakeDeploymentServer()
    {
        _aptScripts =
        [
            HardeningScripts.BuildAptPrepareScript(false, upgradeAptSafely: true),
            HardeningScripts.BuildAptPrepareScript(false, repairDpkgState: true),
            HardeningScripts.BuildAptPrepareScript(false)
        ];
        Transport = new FakeSshTransport
        {
            RunHandler = Handle,
            PinnedHandler = (_, port) => _pins.Contains(port),
            MigrationHandler = (_, fromPort, toPort) =>
            {
                _pins.Remove(fromPort);
                _pins.Add(toPort);
            }
        };
    }

    public FakeSshTransport Transport { get; }
    public int? SetupState { get; set; }
    public string BootId { get; set; } = "boot-before-installation";
    public bool FailInstaller { get; set; }
    public bool ClientsAlreadyExist { get; set; }
    public bool RejectUnmanagedClient { get; set; }
    public CancellationTokenSource? CancelOnInstaller { get; set; }
    public Dictionary<int, string> PendingRebootMarkers { get; } = [];
    public List<int> Reboots { get; } = [];

    private SSHCommandResult Handle(FakeSSHCall call)
    {
        var command = call.Command;
        if (command == HardeningScripts.BuildInspectionScript())
            return Success(ReleaseSignatureFixture.CleanInspectionOutput());
        if (command == ReadSetupCommand)
            return Success(SetupState is { } state ? $"DZ_SETUP_STATE={state}\n" : "DZ_SETUP_STATE_ABSENT=1\n");
        if (command == HardeningScripts.BuildCompletedInstallProbeScript())
            return Success(CompletedInstallationOutput(SetupState >= 3));
        if (command == HardeningScripts.BuildInstallerDownloadAndHashScript())
            return Success(ReleaseSignatureFixture.DownloadOutput());
        if (command == ReleaseSignatureFixture.PromoteCommand)
            return Success();
        if (_aptScripts.Contains(command))
            return Success("DZ_APT_READY=1\n");
        if (command.StartsWith("mkdir -p /root/deployzap && umask 077 && TMP=$(mktemp ", StringComparison.Ordinal))
        {
            var rebootNumber = command.Contains("pending_reboot_1_boot_id", StringComparison.Ordinal) ? 1 : 2;
            PendingRebootMarkers[rebootNumber] = BootId;
            return Success("DZ_PENDING_REBOOT_SAVED=1\n");
        }
        if (command.StartsWith("if [ -e '/root/deployzap/pending_reboot_", StringComparison.Ordinal))
        {
            var rebootNumber = command.Contains("pending_reboot_1_boot_id", StringComparison.Ordinal) ? 1 : 2;
            return Success(PendingRebootMarkers.TryGetValue(rebootNumber, out var boot)
                ? $"DZ_PENDING_REBOOT_BOOT={boot}\n"
                : "DZ_PENDING_REBOOT_ABSENT=1\n");
        }
        if (command == ReadBootCommand) return Success(BootId + "\n");
        if (command == EvaluateProbeCommand) return Success($"BOOT={BootId}\nSTATE={SetupState ?? 0}\n");
        if (command == HardeningScripts.BuildSSHPortDualListenProbeScript(22, 2222))
        {
            return _portMoved && call.Credentials.Port == 2222
                ? Success("""
                    DZ_OK
                    DZ_OLD_SSH_PORT_OPEN=0
                    DZ_SSH_MIG_STATE=completed
                    DZ_SSH_MIG_PHASE=confirmed
                    DZ_SSH_WATCHDOG_ARMED=0
                    DZ_SSH_LEGACY_MIGRATION=0
                    DZ_SSH_READ_ERROR=0

                    """)
                : new SSHCommandResult(255, string.Empty, "Connection refused");
        }
        if (command == "echo DZ_OK")
        {
            return call.Credentials.Password == _currentPassword
                ? Success("DZ_OK\n")
                : new SSHCommandResult(255, string.Empty, "Permission denied");
        }
        if (command == "chpasswd")
        {
            var expected = "root:NewPassword!234\n";
            if (call.StdinData is null || Encoding.UTF8.GetString(call.StdinData) != expected)
                return new SSHCommandResult(1, string.Empty, "invalid chpasswd input");
            _currentPassword = "NewPassword!234";
            return Success();
        }
        if (command == HardeningScripts.BuildSSHPortDualListenScript(22, 2222))
        {
            _dualListening = true;
            return Success("DZ_SSH_DUAL_LISTENING=22,2222\n");
        }
        if (command == "echo DZ_RECONNECTED")
            return _dualListening && call.Credentials.Port == 2222 && call.Credentials.Password == _currentPassword
                ? Success("DZ_RECONNECTED\n")
                : new SSHCommandResult(255, string.Empty, "Connection refused");
        if (command == HardeningScripts.BuildSSHPortFinalizeScript(2222, 22, watchdogSeconds: 45, pruneOldPortUfw: false))
        {
            _portMoved = true;
            _pins.Add(2222);
            return Success("DZ_SSH_PORT_CHANGED=2222\n");
        }
        if (command == HardeningScripts.BuildSSHPortConfirmScript(2222, 22))
            return Success("DZ_SSH_PORT_CONFIRMED=2222\n");
        if (command.StartsWith("bash /root/deployzap/install_amneziawg.sh ", StringComparison.Ordinal))
            return RunFirstInstallerPass();
        if (command == ResumeInstallerCommand)
        {
            if (SetupState == 2)
            {
                SetupState = 3;
                return new SSHCommandResult(75, string.Empty, string.Empty);
            }
            if (SetupState >= 3) return Success("Installer final pass completed\n");
            return new SSHCommandResult(1, string.Empty, "Unexpected installer state");
        }
        if (command == HardeningScripts.BuildControlledRebootScript())
        {
            if (SetupState == 2)
            {
                BootId = "boot-after-reboot-1";
                Reboots.Add(1);
            }
            else if (SetupState >= 3)
            {
                BootId = "boot-after-reboot-2";
                Reboots.Add(2);
            }
            return Success("DZ_REBOOT_TRIGGERED=1\n");
        }
        if (command.Contains("export CLIENT_DNS=", StringComparison.Ordinal) &&
            command.Contains("DZ_DNS_UPDATED=1", StringComparison.Ordinal))
            return Success("DZ_DNS_UPDATED=1\n");
        if (command == HardeningScripts.BuildRemoveBundledProfilesScript() + "\n" + HardeningScripts.BuildLiveServerProbeScript(2222))
            return Success("DZ_BUNDLED_REMOVED=1\n" + LiveProbeOutput());
        if (command == HardeningScripts.BuildLiveServerProbeScript(2222)) return Success(LiveProbeOutput());
        if (command.Contains("DZ_UFW_CLEANED=1", StringComparison.Ordinal) &&
            command.Contains("DZ_F2B_ACTIVE=1", StringComparison.Ordinal))
            return Success("DZ_UFW_CLEANED=1\nDZ_UFW_PORT22_REMOVED=1\nDZ_F2B_ACTIVE=1\n");
        if (command == HardeningScripts.BuildAddAndFetchClientsScript(["phone"], false))
            return ClientsAlreadyExist || RejectUnmanagedClient
                ? new SSHCommandResult(1, """{"command":"add","ok":false,"added":0,"failed":1,"results":[{"name":"phone","status":"exists"}]}""", "client exists")
                : Success(ClientBundleOutput());
        if (command == HardeningScripts.BuildVerifyAndFetchClientsScript(["phone"]))
            return Success($"DZ_CLIENT_STATUS:phone:CONF=1:PEER=1:PSK=1:MANAGED={(RejectUnmanagedClient ? 0 : 1)}\n" + ClientBundleOutput());
        if (command.StartsWith("rm -f /root/deployzap/", StringComparison.Ordinal)) return Success();
        throw new InvalidOperationException($"Unexpected SSH command on port {call.Credentials.Port}: {command}");
    }

    private SSHCommandResult RunFirstInstallerPass()
    {
        if (CancelOnInstaller is not null)
        {
            SetupState = 2;
            CancelOnInstaller.Cancel();
            return new SSHCommandResult(75, string.Empty, string.Empty);
        }
        if (FailInstaller) return new SSHCommandResult(1, string.Empty, "Failed to fetch http://archive.ubuntu.com/package");
        SetupState = 2;
        return new SSHCommandResult(75, string.Empty, string.Empty);
    }

    private static string CompletedInstallationOutput(bool complete) => $"""
        DZ_INSTALL_MANAGE={(complete ? 1 : 0)}
        DZ_INSTALL_CONF={(complete ? 1 : 0)}
        DZ_INSTALL_SVC={(complete ? 1 : 0)}
        DZ_INSTALL_IFACE={(complete ? 1 : 0)}

        """;

    private static string LiveProbeOutput() => """
        DZ_AWG_ADDR=10.9.9.1/24
        DZ_AWG_PORT=51820
        DZ_AWG_PROTO=3.1
        DZ_CUR_SSH_CLIENT=198.51.100.2 51000 2222
        DZ_UFW_ACTIVE=1
        DZ_UFW_PORT22_PRESENT=0
        DZ_F2B_ACTIVE=1

        """;

    private static string ClientBundleOutput()
    {
        static string Entry(string extension, byte[] data) =>
            $"===DZ_BEGIN:phone:{extension}===\n{Convert.ToBase64String(data)}\n===DZ_END:phone:{extension}===\n";
        return "===DZ_BUNDLE_START===\n" +
            Entry("conf", Encoding.UTF8.GetBytes("[Interface]\nPrivateKey = test\n")) +
            Entry("png", PngTestData.ValidRgba()) +
            Entry("vpnuri", Encoding.UTF8.GetBytes("vpn://test-configuration\n")) +
            Entry("vpnuri.png", PngTestData.ValidRgba());
    }

    private static SSHCommandResult Success(string stdout = "") => new(0, stdout, string.Empty);
}
