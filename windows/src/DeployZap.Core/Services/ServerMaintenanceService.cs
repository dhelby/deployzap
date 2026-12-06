using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public sealed class ServerMaintenanceService(ISSHTransport ssh)
{
    public Task<ServerInspection> InspectAsync(DeployConfig config, int? portOverride = null,
        bool allowTrustOnFirstUse = true, CancellationToken cancellationToken = default)
    {
        var credentials = Credentials(config, portOverride);
        return ssh.InspectServerAsync(credentials, allowTrustOnFirstUse, cancellationToken);
    }

    public async Task<ServerInspection> TrustChangedHostKeyAndInspectAsync(DeployConfig config, int? portOverride = null,
        CancellationToken cancellationToken = default)
    {
        var credentials = Credentials(config, portOverride);
        await ssh.ResetHostKeyAsync(credentials.Host, credentials.Port, cancellationToken).ConfigureAwait(false);
        return await ssh.InspectServerAsync(credentials, true, cancellationToken).ConfigureAwait(false);
    }

    public async Task<ServerInspection> CleanupAsync(DeployConfig config, ExistingInstallationReport report,
        int? portOverride = null, Action<string>? onOutputLine = null, Action<LogMessage>? onLog = null,
        CancellationToken cancellationToken = default)
    {
        var credentials = Credentials(config, portOverride);
        string script;
        if (report.SupportsBaseUninstall)
        {
            var download = await ssh.RunAsync(credentials, HardeningScripts.BuildInstallerDownloadAndHashScript(),
                connectTimeoutSeconds: 20, cancellationToken: cancellationToken).ConfigureAwait(false);
            if (download.ExitCode != 0) throw Failure(download, credentials, true);
            var parsed = HardeningScripts.ParseInstallerHashAndMinisig(download.Stdout);
            var verification = parsed is null ? null : MinisignVerifier.VerifyPrehashed(parsed.Value.Blake2b512Hex,
                parsed.Value.MinisigText, requiredTrustedCommentSubstrings: ["amneziawg-installer ", " install_amneziawg.sh"]);
            if (verification is not { IsValid: true })
            {
                try
                {
                    await ssh.RunAsync(credentials, "rm -f /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh.minisig",
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
                catch (SSHException) { }
                throw new SSHException(new UserFacingError(UserFacingErrorCode.InstallerSignatureInvalid, Detail: verification?.Reason));
            }
            var scriptVersion = HardeningScripts.ParseInstallerScriptVersion(download.Stdout);
            onLog?.Invoke(LogMessage.Create(LogMessageKind.InstallerSignatureVerified,
                verification.TrustedComment ?? string.Empty, scriptVersion ?? string.Empty, parsed!.Value.Blake2b512Hex));
            var promote = await ssh.RunAsync(credentials,
                "set -euo pipefail; mv /root/deployzap/install_amneziawg.sh.pending /root/deployzap/install_amneziawg.sh; chmod +x /root/deployzap/install_amneziawg.sh",
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (promote.ExitCode != 0) throw Failure(promote, credentials);
            script = HardeningScripts.BuildBivlkedUninstallScript();
        }
        else script = HardeningScripts.BuildThirdPartyAWGCleanupScript(report);

        var result = await ssh.RunAsync(credentials, script, connectTimeoutSeconds: 20,
            onOutputLine: onOutputLine, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (result.ExitCode != 0 || !result.Stdout.Contains("DZ_CLEANUP_SCRIPT_DONE=1", StringComparison.Ordinal))
            throw Failure(result, credentials, true);
        return await ssh.InspectServerAsync(credentials, true, cancellationToken).ConfigureAwait(false);
    }

    private static SSHCredentials Credentials(DeployConfig config, int? portOverride)
    {
        var port = portOverride ?? config.InitialSSHPortNumber ?? throw new DeploymentException(new UserFacingError(UserFacingErrorCode.InvalidConfiguration));
        return new SSHCredentials(config.TrimmedHost, port, config.SshUser.Trim(), config.CurrentPassword);
    }

    private static SSHException Failure(SSHCommandResult result, SSHCredentials credentials, bool stdout = false) =>
        new(UserFacingError.ClassifySSHStderr(result.Stderr, result.ExitCode, credentials.Host, credentials.Port,
            stdout ? result.Stdout : string.Empty), result.Stderr);
}
