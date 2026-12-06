using System.Diagnostics;
using System.Text.RegularExpressions;
using DeployZap.Core.Models;
using DeployZap.Core.Services;
using Xunit;

namespace DeployZap.Core.Tests;

public sealed class HardeningScriptsTests
{
    public static IEnumerable<object[]> RenderedScriptCases()
    {
        yield return Case("inspection", HardeningScripts.BuildInspectionScript(),
            "DZ_OS_ID=", "DZ_SSH_CLIENT=", "DZ_AWG_IF=", "DZ_INSTALLER_PRESENT=");
        yield return Case("bivlked-uninstall", HardeningScripts.BuildBivlkedUninstallScript(), "DZ_CLEANUP_SCRIPT_DONE=1");
        yield return Case("remove-bundled-profiles", HardeningScripts.BuildRemoveBundledProfilesScript(), "DZ_BUNDLED_REMOVED=1");
        yield return Case("completed-install-probe", HardeningScripts.BuildCompletedInstallProbeScript(),
            "DZ_INSTALL_MANAGE=", "DZ_INSTALL_CONF=", "DZ_INSTALL_SVC=", "DZ_INSTALL_IFACE=");
        yield return Case("add-fetch-clients", HardeningScripts.BuildAddAndFetchClientsScript(["phone", "odd'name"], true),
            "manage_amneziawg.sh add 'phone' 'odd'\"'\"'name' --no-psk --no-color --json", "===DZ_BEGIN:", "===DZ_END:");
        yield return Case("verify-fetch-clients", HardeningScripts.BuildVerifyAndFetchClientsScript(["phone", "odd'name"]),
            "DZ_CLIENT_STATUS:", "===DZ_BUNDLE_START===", "===DZ_BEGIN:", "===DZ_END:");
        yield return Case("installer-download-hash", HardeningScripts.BuildInstallerDownloadAndHashScript(
                "https://example.test/installer's.sh", "https://example.test/installer's.sh.minisig"),
            "'https://example.test/installer'\"'\"'s.sh'", "DZ_INSTALLER_B2SUM=", "===DZ_MINISIG_BEGIN===", "===DZ_MINISIG_END===");
        yield return Case("third-party-cleanup", HardeningScripts.BuildThirdPartyAWGCleanupScript(
                new ExistingInstallationReport(ExistingInstallationKind.ThirdPartyAWG, Enum.GetValues<DetectedAWGArtifact>())),
            "DZ_CLEANUP_SCRIPT_DONE=1", "docker", "awg-quick@awg0");
        yield return Case("apt-prepare", HardeningScripts.BuildAptPrepareScript(true, true, true, true),
            "set -euo pipefail", "Acquire::ForceIPv4", "DZ_APT_READY=1");
        yield return Case("apt-cleanup-fallback", HardeningScripts.BuildAptCleanupTemporaryFallbackScript(),
            "99-deployzap-ipv4-fallback.conf");
        yield return Case("ssh-port-dual-listen", HardeningScripts.BuildSSHPortDualListenScript(22, 2222),
            "OLD_PORT=22", "NEW_PORT=2222", "DZ_SSH_DUAL_LISTENING=", "load_ufw_unified_rules");
        yield return Case("ssh-port-dual-listen-probe", HardeningScripts.BuildSSHPortDualListenProbeScript(22),
            "DZ_OK", "DZ_OLD_SSH_PORT_OPEN=");
        yield return Case("ssh-port-finalize", HardeningScripts.BuildSSHPortFinalizeScript(2222, 22),
            "NEW_PORT=2222", "OLD_PORT=22", "DZ_SSH_PORT_CHANGED=${NEW_PORT}", "load_ufw_unified_rules");
        yield return Case("ssh-port-rollback", HardeningScripts.BuildSSHPortRollbackScript(22, 2222),
            "OLD_PORT=22", "NEW_PORT=2222", "DZ_SSH_PORT_ROLLED_BACK=");
        yield return Case("update-client-dns", HardeningScripts.BuildUpdateClientDNSScript("1.1.1.1, 1.0.0.1")!,
            "DZ_DNS='1.1.1.1, 1.0.0.1'", "DZ_DNS_UPDATED=1");
        yield return Case("live-server-probe", HardeningScripts.BuildLiveServerProbeScript(2222),
            "SSH_PORT=2222", "DZ_AWG_ADDR=", "DZ_AWG_PORT=", "DZ_AWG_PROTO=", "DZ_F2B_ACTIVE=");
        yield return Case("ufw-cleanup", HardeningScripts.BuildUFWCleanupScript(2222, 51820, 2200),
            "SSH_PORT=2222", "AWG_PORT=51820", "2200", "DZ_UFW_CLEANED=1", "DZ_UFW_PREV_PORT_REMOVED=1");
        var jail = HardeningScripts.BuildFail2banJailLocal(2222, "10.9.9.1/24", "198.51.100.2", extraIgnoreIPs: "192.0.2.1");
        yield return Case("fail2ban-apply", HardeningScripts.BuildFail2banApplyScript(jail),
            "port = 2222", "10.9.9.0/24", "DZ_F2B_ACTIVE=1", "DEPLOYZAP_JAIL_LOCAL_EOF");
    }

    [Theory]
    [MemberData(nameof(RenderedScriptCases))]
    public void RenderedScripts_ContainRequiredTokensAndNoPlaceholders(string name, string script, string[] requiredTokens)
    {
        Assert.False(string.IsNullOrWhiteSpace(script), name);
        foreach (var token in requiredTokens) Assert.Contains(token, script, StringComparison.Ordinal);
        Assert.DoesNotMatch(new Regex("__[A-Z0-9_]+__", RegexOptions.CultureInvariant), script);
    }

    [Theory]
    [MemberData(nameof(RenderedScriptCases))]
    public void RenderedScripts_PassBashSyntaxCheckWhenAvailable(string name, string script, string[] requiredTokens)
    {
        _ = requiredTokens;
        var bash = FindBash();
        if (bash is null) return;
        using var temp = new TestTempDirectory();
        var path = temp.FilePath($"{name}-{Guid.NewGuid():N}.sh");
        File.WriteAllText(path, script);
        var start = new ProcessStartInfo(bash)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        start.ArgumentList.Add("-n");
        start.ArgumentList.Add(path);
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Cannot start bash");
        if (!process.WaitForExit(10_000))
        {
            process.Kill(entireProcessTree: true);
            Assert.Fail($"bash -n timed out for {name}");
        }
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        Assert.True(process.ExitCode == 0, $"{name}: bash -n exited {process.ExitCode}. {stdout} {stderr}");
    }

    [Theory]
    [InlineData("SCRIPT_VERSION='6.3.12'\nDZ_INSTALLER_B2SUM=abc", "6.3.12")]
    [InlineData("readonly SCRIPT_VERSION=\"6.3.12\" # upstream release", "6.3.12")]
    [InlineData("export SCRIPT_VERSION=6.3.12", "6.3.12")]
    [InlineData("SCRIPT_VERSION=6.3.12", "6.3.12")]
    [InlineData("HELPER_SCRIPT_VERSION=\"1.2.3\"\nSCRIPT_VERSION=\"6.3.12\"", "6.3.12")]
    [InlineData("# SCRIPT_VERSION=\"1.2.3\"\nSCRIPT_VERSION=\"6.3.12\"", "6.3.12")]
    [InlineData("SCRIPT_VERSION=\nDZ_INSTALLER_B2SUM=abc", null)]
    [InlineData("DZ_INSTALLER_B2SUM=abc", null)]
    public void ParseInstallerScriptVersion_ParsesOnlyExactAssignment(string output, string? expected)
    {
        Assert.Equal(expected, HardeningScripts.ParseInstallerScriptVersion(output));
    }

    [Fact]
    public void CleanupScripts_UseCompletionMarkerRatherThanSuccessClaim()
    {
        var baseScript = HardeningScripts.BuildBivlkedUninstallScript();
        var thirdPartyScript = HardeningScripts.BuildThirdPartyAWGCleanupScript(
            new ExistingInstallationReport(ExistingInstallationKind.ThirdPartyAWG, [DetectedAWGArtifact.ServerConf]));
        foreach (var script in new[] { baseScript, thirdPartyScript })
        {
            Assert.Contains("DZ_CLEANUP_SCRIPT_DONE=1", script, StringComparison.Ordinal);
            Assert.DoesNotContain("DZ_CLEANUP_OK=1", script, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SSHScripts_FailClosedOnSocketReadAndKeepSnapshot()
    {
        var dual = HardeningScripts.BuildSSHPortDualListenScript(22, 2222);
        Assert.Contains("DZ_SS_READ_FAILED=1", dual, StringComparison.Ordinal);
        var precheck = dual.IndexOf("if [ \"$REUSING_SNAP\" -eq 0 ] && ! dz_ss_snapshot; then", StringComparison.Ordinal);
        Assert.True(precheck >= 0);
        var aborted = dual.IndexOf("DZ_SSH_PRECHECK_ABORTED=1", precheck, StringComparison.Ordinal);
        Assert.True(aborted > precheck);
        var rollback = HardeningScripts.BuildSSHPortRollbackScript(22, 2222);
        Assert.Contains("cannot read SSH listeners; refusing blind rollback without snapshot", rollback, StringComparison.Ordinal);
        var read = rollback.IndexOf("if ! SS_RB_OUT=$(ss -H -tln 2>/dev/null); then", StringComparison.Ordinal);
        Assert.True(read >= 0);
        var failed = rollback.IndexOf("DZ_SSH_ROLLBACK_FAILED=${SNAP_DIR}", read, StringComparison.Ordinal);
        Assert.True(failed > read);
    }

    [Fact]
    public void ParseSSHMigrationProbeOutput_RejectsTruncatedActiveAndCorruptMarkers()
    {
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Error, HardeningScripts.ParseSSHMigrationProbeOutput("DZ_OK\n").Kind);
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Error,
            HardeningScripts.ParseSSHMigrationProbeOutput("DZ_SSH_MIG_STATE=active\n").Kind);
        var orphan = HardeningScripts.ParseSSHMigrationProbeOutput(Probe("error", "orphan", "0", "0", "0", "0"));
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Error, orphan.Kind);
        Assert.Contains("Orphaned SSH migration snapshot", orphan.Reason, StringComparison.Ordinal);
        var active = HardeningScripts.ParseSSHMigrationProbeOutput(Probe("active", "awaiting_confirm", "0", "1", "0", "0"));
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Active, active.Kind);
        Assert.Equal("awaiting_confirm", active.Phase);
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Completed,
            HardeningScripts.ParseSSHMigrationProbeOutput(Probe("completed", "confirmed", "0", "0", "0", "0")).Kind);
        Assert.Equal(HardeningScripts.SSHMigrationProbeKind.Error,
            HardeningScripts.ParseSSHMigrationProbeOutput(Probe("completed", "confirmed", "1", "0", "0", "0")).Kind);
    }

    [Fact]
    public void FinalizeAndConfirm_ReplaceWatchdogBeforeWritingUnitAndDisarmAfterSnapshot()
    {
        var finalize = HardeningScripts.BuildSSHPortFinalizeScript(2222, 22, 45, false);
        var started = finalize.IndexOf("systemd-run --quiet --unit=\"$WD_UNIT\"", StringComparison.Ordinal);
        var stopped = finalize.IndexOf("systemctl stop \"${OLD_WD_UNIT}.timer\"", StringComparison.Ordinal);
        var written = finalize.IndexOf("dz_write_state_file \"$SNAP_DIR/watchdog.unit\"", StringComparison.Ordinal);
        Assert.True(started >= 0 && started < stopped && stopped < written);
        Assert.Contains("PHASE=\"awaiting_confirm\"", finalize, StringComparison.Ordinal);
        Assert.DoesNotContain("PHASE=\"confirmed\"", finalize, StringComparison.Ordinal);
        var confirm = HardeningScripts.BuildSSHPortConfirmScript(2222, 22);
        var snapshot = confirm.IndexOf("if ! dz_ss_snapshot; then", StringComparison.Ordinal);
        var disarm = confirm.IndexOf("dz_disarm_ssh_watchdog \"$SNAP_DIR\"", StringComparison.Ordinal);
        Assert.True(snapshot >= 0 && snapshot < disarm);
    }

    [Fact]
    public void ClientAndBundledScripts_TrustOnlyConfirmedServerState()
    {
        var add = HardeningScripts.BuildAddAndFetchClientsScript(["phone"], false);
        Assert.Contains("status=created", add, StringComparison.Ordinal);
        Assert.Contains("rm -f /root/deployzap/pending_add_clients", add, StringComparison.Ordinal);
        Assert.DoesNotContain("pending_add_clients", add.Replace("rm -f /root/deployzap/pending_add_clients 2>/dev/null || true", "", StringComparison.Ordinal), StringComparison.Ordinal);
        var verify = HardeningScripts.BuildVerifyAndFetchClientsScript(["phone"]);
        Assert.Contains("grep -Fxq \"${name}|${PUB}\"", verify, StringComparison.Ordinal);
        Assert.Contains("[ ! -L \"$MANAGED_FILE\" ]", verify, StringComparison.Ordinal);
        var bundled = HardeningScripts.BuildRemoveBundledProfilesScript();
        var peerError = bundled.IndexOf("failed to read live awg0 peers via awg", StringComparison.Ordinal);
        var removePending = bundled.IndexOf("rm -f \"$PENDING_BUNDLED_FILE\"", StringComparison.Ordinal);
        Assert.True(peerError >= 0 && peerError < removePending);
        Assert.Contains("exit 1", bundled[peerError..removePending], StringComparison.Ordinal);
    }

    [Fact]
    public void UfwCleanup_AbortsWhenNumberedStatusCannotBeRead()
    {
        var script = HardeningScripts.BuildUFWCleanupScript(2222, 51820, 2200);
        Assert.Contains("DZ_UFW_STATUS_READ_FAILED=1", script, StringComparison.Ordinal);
        Assert.Contains("DZ_SS_READ_FAILED=1", script, StringComparison.Ordinal);
        Assert.DoesNotContain("head -n1", script, StringComparison.Ordinal);
        Assert.DoesNotContain("ufw status numbered |", script, StringComparison.Ordinal);
    }

    [Fact]
    public void AptPrepare_KeepsRetriesDisabledForUbuntu2404And2604()
    {
        var script = HardeningScripts.BuildAptPrepareScript(true, upgradeAptSafely: true);
        Assert.Contains("Acquire::Retries \"0\"", script, StringComparison.Ordinal);
        Assert.DoesNotContain("Acquire::Retries \"5\"", script, StringComparison.Ordinal);
        Assert.Contains("24.04) DZ_APT_MIN=\"2.8.4ubuntu0.1\"", script, StringComparison.Ordinal);
        Assert.Contains("26.04) DZ_APT_MIN=\"3.2.1ubuntu0.1\"", script, StringComparison.Ordinal);
    }

    [Fact]
    public void InstallerVersion_Requires6311AndNoRebootExit()
    {
        var current = HardeningScripts.ParseInstallerTrustedCommentVersion("amneziawg-installer v6.3.13 install_amneziawg.sh");
        var old = HardeningScripts.ParseInstallerTrustedCommentVersion("amneziawg-installer v6.3.10 install_amneziawg.sh");
        Assert.True(HardeningScripts.IsInstallerVersionAtLeast(current, (6, 3, 11)));
        Assert.False(HardeningScripts.IsInstallerVersionAtLeast(old, (6, 3, 11)));
        Assert.False(HardeningScripts.IsInstallerVersionAtLeast(null, (6, 3, 11)));
        Assert.Contains("DZ_REBOOT_TRIGGERED=1", HardeningScripts.BuildControlledRebootScript(), StringComparison.Ordinal);
    }

    private static string Probe(string state, string phase, string oldOpen, string watchdog, string legacy, string readError) =>
        $"DZ_OK\nDZ_OLD_SSH_PORT_OPEN={oldOpen}\nDZ_SSH_MIG_STATE={state}\nDZ_SSH_MIG_PHASE={phase}\nDZ_SSH_WATCHDOG_ARMED={watchdog}\nDZ_SSH_LEGACY_MIGRATION={legacy}\nDZ_SSH_READ_ERROR={readError}\n";

    private static object[] Case(string name, string script, params string[] tokens) => [name, script, tokens];

    private static string? FindBash()
    {
        var paths = Environment.GetEnvironmentVariable("PATH")?.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries) ?? [];
        foreach (var directory in paths)
        {
            foreach (var fileName in new[] { "bash", "bash.exe" })
            {
                var candidate = Path.Combine(directory, fileName);
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }
}
