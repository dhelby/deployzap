using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using DeployZap.Core.Models;

namespace DeployZap.Core.Services;

public static partial class HardeningScripts
{
    public const string DefaultInstallerURL = "https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh";
    public const string DefaultInstallerMinisigURL = "https://github.com/bivlked/amneziawg-installer/releases/latest/download/install_amneziawg.sh.minisig";

    private static readonly Assembly ResourceAssembly = typeof(HardeningScripts).Assembly;
    private static readonly ConcurrentDictionary<string, string> Resources = new(StringComparer.Ordinal);

    [GeneratedRegex("\u001b\\[[0-9;?]*[ -/]*[@-~]", RegexOptions.CultureInvariant)]
    private static partial Regex AnsiRegex();

    [GeneratedRegex(@"\[IP:\s*[0-9a-fA-F:]*:[0-9a-fA-F:]+\s+[0-9]+\]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex IPv6RepositoryRegex();

    public sealed record RemoteClientStatus(bool HasConf, bool IsServerPeer, bool HasPSK, bool? IsManaged = null);
    public enum SSHMigrationProbeKind { Completed, Active, Error }
    public sealed record SSHMigrationProbeState(
        SSHMigrationProbeKind Kind, string Phase = "", bool OldPortOpen = false, bool WatchdogArmed = false, string Reason = "");
    public enum CompletedInstallProbeResult { Complete, NotInstalled, Inconsistent }

    public static string ShellQuote(string value) => "'" + value.Replace("'", "'\"'\"'", StringComparison.Ordinal) + "'";
    public static string StripANSICodes(string input) => AnsiRegex().Replace(input, string.Empty);

    private static string Resource(string name) => Resources.GetOrAdd(name, static resourceName =>
    {
        var fullName = ResourceAssembly.GetManifestResourceNames().SingleOrDefault(
            candidate => candidate.EndsWith(".ServerScripts." + resourceName, StringComparison.Ordinal))
            ?? throw new InvalidOperationException($"Embedded server script is missing: {resourceName}");
        using var stream = ResourceAssembly.GetManifestResourceStream(fullName)
            ?? throw new InvalidOperationException($"Embedded server script cannot be opened: {resourceName}");
        using var reader = new StreamReader(stream, new UTF8Encoding(false, true), true);
        return reader.ReadToEnd().Replace("\r\n", "\n", StringComparison.Ordinal);
    });

    private static string Render(string name, params (string Key, string Value)[] replacements)
    {
        var result = Resource(name);
        foreach (var (key, value) in replacements)
            result = result.Replace("__" + key + "__", value, StringComparison.Ordinal);
        return result;
    }

    private static string Port(int value)
    {
        if (value is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(value));
        return value.ToString(CultureInfo.InvariantCulture);
    }

    private static string UfwAuditFunctions() =>
        Resource("ufw-audit-functions.sh").Replace("__UFW_AWK_PORT_MATCHERS__", Resource("ufw-awk-port-matchers.awk"), StringComparison.Ordinal);

    public static string BuildInspectionScript() => Resource("inspection.sh");
    public static string BuildBivlkedUninstallScript() => Resource("bivlked-uninstall.sh");
    public static string BuildRemoveBundledProfilesScript() => Resource("remove-bundled-profiles.sh");
    public static string BuildCompletedInstallProbeScript() => Resource("completed-install-probe.sh");

    public static string BuildAddAndFetchClientsScript(IEnumerable<string> clientNames, bool disablePSK)
    {
        var quotedNames = string.Join(' ', clientNames.Select(ShellQuote));
        if (quotedNames.Length == 0) throw new ArgumentException("At least one client is required", nameof(clientNames));
        return Render("add-fetch-clients.sh",
            ("QUOTED_NAMES", quotedNames), ("PSK_FLAG", disablePSK ? "--no-psk" : "--psk"));
    }

    public static string BuildVerifyAndFetchClientsScript(IEnumerable<string> clientNames)
    {
        var quotedNames = string.Join(' ', clientNames.Select(ShellQuote));
        if (quotedNames.Length == 0) throw new ArgumentException("At least one client is required", nameof(clientNames));
        return Render("verify-fetch-clients.sh", ("QUOTED_NAMES", quotedNames));
    }

    public static Dictionary<string, RemoteClientStatus> ParseClientStatusOutput(string output)
    {
        var statuses = new Dictionary<string, RemoteClientStatus>(StringComparer.Ordinal);
        foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!line.StartsWith("DZ_CLIENT_STATUS:", StringComparison.Ordinal)) continue;
            var parts = line.Split(':');
            if (parts.Length < 5) continue;
            bool? managed = null;
            if (parts.Contains("MANAGED=1", StringComparer.Ordinal)) managed = true;
            else if (parts.Contains("MANAGED=0", StringComparer.Ordinal)) managed = false;
            statuses[parts[1]] = new RemoteClientStatus(
                parts.Contains("CONF=1", StringComparer.Ordinal),
                parts.Contains("PEER=1", StringComparer.Ordinal),
                parts.Contains("PSK=1", StringComparer.Ordinal),
                managed);
        }
        return statuses;
    }

    public static Dictionary<string, Dictionary<string, byte[]>> ParseClientBundleOutput(string output)
    {
        var result = new Dictionary<string, Dictionary<string, byte[]>>(StringComparer.Ordinal);
        string? currentName = null;
        string? currentExtension = null;
        var chunks = new List<string>();
        foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("===DZ_BEGIN:", StringComparison.Ordinal) && line.EndsWith("===", StringComparison.Ordinal))
            {
                var inner = line["===DZ_BEGIN:".Length..^3];
                var colon = inner.IndexOf(':');
                if (colon >= 0)
                {
                    currentName = inner[..colon];
                    currentExtension = inner[(colon + 1)..];
                    chunks.Clear();
                }
            }
            else if (line.StartsWith("===DZ_END:", StringComparison.Ordinal) && line.EndsWith("===", StringComparison.Ordinal))
            {
                if (currentName is not null && currentExtension is not null)
                {
                    try
                    {
                        var bytes = Convert.FromBase64String(string.Concat(chunks));
                        if (!result.TryGetValue(currentName, out var artifacts))
                        {
                            artifacts = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                            result[currentName] = artifacts;
                        }
                        artifacts[currentExtension] = bytes;
                    }
                    catch (FormatException)
                    {
                        // Invalid artifacts are rejected by the exporter's required-file checks.
                    }
                }
                currentName = null;
                currentExtension = null;
                chunks.Clear();
            }
            else if (currentName is not null)
            {
                chunks.Add(line);
            }
        }
        return result;
    }

    public static string NormalizeToNetworkCIDR(string input)
    {
        var trimmed = input.Trim();
        var parts = trimmed.Split('/');
        if (parts.Length != 2 || !int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix) || prefix is < 0 or > 32)
            return trimmed;
        var octets = parts[0].Split('.');
        if (octets.Length != 4 || octets.Any(part => !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _)))
            return trimmed;
        var values = octets.Select(byte.Parse).ToArray();
        var address = ((uint)values[0] << 24) | ((uint)values[1] << 16) | ((uint)values[2] << 8) | values[3];
        var mask = prefix == 0 ? 0U : uint.MaxValue << (32 - prefix);
        var network = address & mask;
        return $"{network >> 24 & 0xff}.{network >> 16 & 0xff}.{network >> 8 & 0xff}.{network & 0xff}/{prefix}";
    }

    public static string ExtractIPv4FromSSHClient(string raw)
    {
        var first = raw.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? string.Empty;
        if (first.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) first = first[7..];
        var parts = first.Split('.');
        if (parts.Length != 4 || parts.Any(part => part.Length is 0 or > 3 ||
            !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))) return string.Empty;
        return IPAddress.TryParse(first, out var address) && address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? first : string.Empty;
    }

    public static ServerInspection ParseInspectionOutput(string output)
    {
        var values = ParseKeyValues(output);
        var ipv4 = ExtractIPv4FromSSHClient(values.GetValueOrDefault("DZ_SSH_CLIENT") ?? string.Empty);
        return new ServerInspection(
            values.GetValueOrDefault("DZ_OS_ID") ?? "unknown",
            values.GetValueOrDefault("DZ_OS_VERSION") ?? "unknown",
            values.GetValueOrDefault("DZ_OS_PRETTY") ?? "Linux",
            values.GetValueOrDefault("DZ_KERNEL") ?? "unknown",
            values.GetValueOrDefault("DZ_ARCH") ?? "unknown",
            ipv4,
            (values.GetValueOrDefault("DZ_UID") ?? "0") == "0",
            ParseExistingInstallation(values));
    }

    private static Dictionary<string, string> ParseKeyValues(string output)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var equals = line.IndexOf('=');
            if (equals < 0) continue;
            values[line[..equals].Trim()] = line[(equals + 1)..].Trim();
        }
        return values;
    }

    private static ExistingInstallationReport ParseExistingInstallation(Dictionary<string, string> values)
    {
        bool Flag(string key) => values.GetValueOrDefault(key) == "1";
        var artifacts = new List<DetectedAWGArtifact>();
        if (Flag("DZ_AWG_IF")) artifacts.Add(DetectedAWGArtifact.InterfaceAwg0);
        if (Flag("DZ_AWG_CONF")) artifacts.Add(DetectedAWGArtifact.ServerConf);
        if (Flag("DZ_AWG_SVC")) artifacts.Add(DetectedAWGArtifact.SystemdService);
        if (Flag("DZ_BIV_INIT")) artifacts.Add(DetectedAWGArtifact.BivlkedConfig);
        if (Flag("DZ_BIV_MANAGE")) artifacts.Add(DetectedAWGArtifact.BivlkedManageScript);
        int? setupState = int.TryParse(values.GetValueOrDefault("DZ_BIV_STATE"), out var parsedState) ? parsedState : null;
        if (setupState > 0) artifacts.Add(DetectedAWGArtifact.BivlkedSetupState);
        if (Flag("DZ_BIV_HELPERS")) artifacts.Add(DetectedAWGArtifact.BivlkedHelpers);
        if (Flag("DZ_AWG_KMOD")) artifacts.Add(DetectedAWGArtifact.KernelModule);
        if (Flag("DZ_AWG_PKGS")) artifacts.Add(DetectedAWGArtifact.AmneziaPackages);
        if (Flag("DZ_AWG_DOCKER")) artifacts.Add(DetectedAWGArtifact.DockerContainer);

        var tunnels = (values.GetValueOrDefault("DZ_AWG_TUNNELS") ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.Ordinal).ToArray();
        var hasBivlkedMarker = artifacts.Any(item => item is DetectedAWGArtifact.BivlkedConfig or
            DetectedAWGArtifact.BivlkedManageScript or DetectedAWGArtifact.BivlkedHelpers or DetectedAWGArtifact.BivlkedSetupState);
        var hasLiveTrace = artifacts.Any(item => item is DetectedAWGArtifact.InterfaceAwg0 or DetectedAWGArtifact.ServerConf);
        var kind = artifacts.Count == 0 ? ExistingInstallationKind.Clean
            : hasBivlkedMarker ? setupState is >= 1 and <= 6 && !hasLiveTrace
                ? ExistingInstallationKind.BivlkedIncomplete : ExistingInstallationKind.BivlkedInstaller
            : ExistingInstallationKind.ThirdPartyAWG;
        return new ExistingInstallationReport(kind, artifacts,
            EmptyToNull(values.GetValueOrDefault("DZ_BIV_VER")),
            EmptyToNull(values.GetValueOrDefault("DZ_BIV_PROTO")),
            setupState, tunnels, Flag("DZ_INSTALLER_PRESENT"));
    }

    private static string? EmptyToNull(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    public static string BuildInstallerDownloadAndHashScript(
        string installerURL = DefaultInstallerURL, string minisigURL = DefaultInstallerMinisigURL) =>
        Render("installer-download-hash.sh",
            ("INSTALLER_URL_QUOTED", ShellQuote(installerURL)),
            ("MINISIG_URL_QUOTED", ShellQuote(minisigURL)));

    public static (string Blake2b512Hex, string MinisigText)? ParseInstallerHashAndMinisig(string output)
    {
        var hash = string.Empty;
        var inSignature = false;
        var signatureLines = new List<string>();
        foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith("DZ_INSTALLER_B2SUM=", StringComparison.Ordinal))
                hash = line["DZ_INSTALLER_B2SUM=".Length..].Trim();
            else if (line == "===DZ_MINISIG_BEGIN===") { inSignature = true; signatureLines.Clear(); }
            else if (line == "===DZ_MINISIG_END===") inSignature = false;
            else if (inSignature && line.Length > 0) signatureLines.Add(line);
        }
        return hash.Length > 0 && signatureLines.Count > 0
            ? (hash, string.Join('\n', signatureLines)) : null;
    }

    public static (int Major, int Minor, int Patch)? ParseInstallerTrustedCommentVersion(string? trustedComment)
    {
        if (string.IsNullOrWhiteSpace(trustedComment)) return null;
        foreach (var token in trustedComment.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
        {
            if (!token.StartsWith('v')) continue;
            var parts = token[1..].Split('.');
            if (parts.Length == 3 &&
                int.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major) &&
                int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var minor) &&
                int.TryParse(parts[2], NumberStyles.None, CultureInfo.InvariantCulture, out var patch))
                return (major, minor, patch);
        }
        return null;
    }

    public static bool IsInstallerVersionAtLeast((int Major, int Minor, int Patch)? version, (int Major, int Minor, int Patch) minimum)
    {
        if (version is not { } found) return false;
        if (found.Major != minimum.Major) return found.Major > minimum.Major;
        if (found.Minor != minimum.Minor) return found.Minor > minimum.Minor;
        return found.Patch >= minimum.Patch;
    }

    public static string BuildControlledRebootScript() =>
        """
        set -euo pipefail
        sync
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
          nohup sh -c 'sleep 1; systemctl reboot || reboot' >/dev/null 2>&1 </dev/null &
          echo "DZ_REBOOT_TRIGGERED=1"
          exit 0
        fi
        if command -v reboot >/dev/null 2>&1; then
          if [ -d /run/systemd/system ]; then
            nohup sh -c 'sleep 1; reboot' >/dev/null 2>&1 </dev/null &
            echo "DZ_REBOOT_TRIGGERED=1"
            exit 0
          fi
          reboot
          echo "DZ_REBOOT_TRIGGERED=1"
          exit 0
        fi
        echo "ERROR: Neither systemctl nor reboot command is available." >&2
        exit 1

        """;

    public static string? ParseInstallerScriptVersion(string output)
    {
        const string marker = "SCRIPT_VERSION=";
        foreach (var rawLine in output.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            while (true)
            {
                var separator = line.IndexOfAny([' ', '\t']);
                if (separator <= 0) break;
                var prefix = line[..separator];
                if (prefix != "readonly" && prefix != "export") break;
                line = line[(separator + 1)..].TrimStart();
            }
            if (!line.StartsWith(marker, StringComparison.Ordinal)) continue;
            var value = line[marker.Length..].Trim();
            var hashIndex = value.IndexOf('#');
            if (hashIndex >= 0) value = value[..hashIndex].Trim();
            if (value.Length >= 2 && ((value.StartsWith('"') && value.EndsWith('"')) ||
                (value.StartsWith('\'') && value.EndsWith('\''))))
                value = value[1..^1];
            value = value.Trim();
            if (value.Length > 0) return value;
        }
        return null;
    }

    public static string BuildThirdPartyAWGCleanupScript(ExistingInstallationReport report)
    {
        var artifacts = report.ArtifactList.ToHashSet();
        var script = new StringBuilder(Resource("third-party-prefix.sh"));
        if (artifacts.Contains(DetectedAWGArtifact.DockerContainer)) script.Append(Resource("third-party-docker-backup.sh"));
        script.Append(Resource("third-party-archive.sh"));
        if (artifacts.Contains(DetectedAWGArtifact.DockerContainer)) script.Append(Resource("third-party-docker-remove.sh"));
        if (artifacts.Contains(DetectedAWGArtifact.SystemdService) || artifacts.Contains(DetectedAWGArtifact.InterfaceAwg0))
            script.Append(Resource("third-party-services.sh"));
        if (artifacts.Contains(DetectedAWGArtifact.ServerConf) || artifacts.Contains(DetectedAWGArtifact.InterfaceAwg0))
            script.Append(Resource("third-party-network.sh"));
        if (artifacts.Contains(DetectedAWGArtifact.KernelModule) || artifacts.Contains(DetectedAWGArtifact.AmneziaPackages))
            script.Append(Resource("third-party-packages.sh"));
        script.Append(Resource("third-party-suffix.sh"));
        return script.ToString();
    }

    public static string BuildAptPrepareScript(bool refreshLists, bool repairDpkgState = false,
        bool prewarmAmneziaPackages = false, bool upgradeAptSafely = false)
    {
        var lines = new List<string>
        {
            "set -euo pipefail", "export DEBIAN_FRONTEND=noninteractive", "mkdir -p /etc/apt/apt.conf.d",
            Resource("apt-patch-functions.sh").TrimEnd('\r', '\n'),
            "dz_write_apt_resilience_dropin",
            "test -s /etc/apt/apt.conf.d/99-deployzap-resilience.conf && grep -q 'Acquire::Retries \"0\";' /etc/apt/apt.conf.d/99-deployzap-resilience.conf"
        };
        if (upgradeAptSafely) lines.AddRange([
            "if ! apt-get check >/dev/null 2>&1; then",
            "  echo \"[DeployZap] Repairing interrupted dpkg state...\"",
            "  dpkg --configure -a --force-confdef --force-confold || true",
            "fi",
            "APT_UPG_OK=0",
            "for attempt in 1 2 3; do",
            "  DZ_APT_OPTS=(-o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60 -o Acquire::http::Pipeline-Depth=0 -o Acquire::https::Pipeline-Depth=0)",
            "  if [ -n \"$(ip -4 route show default 2>/dev/null || true)\" ]; then DZ_APT_OPTS+=(-o Acquire::ForceIPv4=true); fi",
            "  if apt-get \"${DZ_APT_OPTS[@]}\" update --error-on=any && apt-get \"${DZ_APT_OPTS[@]}\" install -y --only-upgrade apt; then",
            "    APT_UPG_OK=1",
            "    break",
            "  fi",
            "  if [ \"$attempt\" -lt 3 ]; then",
            "    WAIT=$((attempt * 5))",
            "    echo \"[DeployZap] Safe apt self-upgrade failed (attempt ${attempt}/3), retrying in ${WAIT}s...\"",
            "    sleep \"$WAIT\"",
            "  fi",
            "done",
            "if [ \"$APT_UPG_OK\" -ne 1 ]; then",
            "  echo \"ERROR: safe apt self-upgrade (Acquire::Retries=0) failed after 3 attempts\" >&2",
            "  exit 1",
            "fi",
            "DZ_APT_PATCHED=1",
            "if ! dz_is_apt_patched; then",
            "  DZ_APT_PATCHED=0",
            "  echo \"[DeployZap] WARNING: apt version '${DZ_APT_VER:-unknown}' is below CVE-2026-109518 threshold '${DZ_APT_MIN}' — keeping Acquire::Retries=0\"",
            "fi",
            "echo \"DZ_APT_VERSION=${DZ_APT_VER:-unknown}\"",
            "echo \"DZ_APT_PATCHED=${DZ_APT_PATCHED}\""
        ]);
        if ((refreshLists || repairDpkgState) && !upgradeAptSafely) lines.AddRange([
            "if ! apt-get check >/dev/null 2>&1; then",
            "  echo \"[DeployZap] Repairing interrupted dpkg state...\"",
            "  dpkg --configure -a --force-confdef --force-confold || true",
            "fi"]);
        if (refreshLists)
        {
            if (prewarmAmneziaPackages) lines.Add("if ! apt-cache show amneziawg-dkms >/dev/null 2>&1; then");
            lines.AddRange([
                "APT_OK=0", "for attempt in 1 2 3; do",
                "  if [ -n \"$(ip -4 route show default 2>/dev/null || true)\" ]; then",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update --error-on=any; then",
                "      APT_OK=1", "      break", "    fi", "  else",
                "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 update --error-on=any; then",
                "      APT_OK=1", "      break", "    fi", "  fi", "  if [ \"$attempt\" -lt 3 ]; then",
                "    WAIT=$((attempt * 10))",
                "    echo \"[DeployZap] apt-get update failed (attempt ${attempt}/3), retrying in ${WAIT}s...\"",
                "    sleep \"$WAIT\"", "  fi", "done", "if [ \"$APT_OK\" -ne 1 ]; then",
                "  echo \"ERROR: apt-get update failed after 3 attempts\" >&2", "  exit 1", "fi"]);
            if (prewarmAmneziaPackages) lines.Add("fi");
        }
        if (prewarmAmneziaPackages) lines.AddRange([
            "PREWARM_PKGS=\"\"", "for pkg in amneziawg-dkms amneziawg-tools amneziawg; do",
            "  if apt-cache show \"$pkg\" >/dev/null 2>&1; then", "    PREWARM_PKGS=\"${PREWARM_PKGS} ${pkg}\"", "  fi", "done",
            "if [ -n \"$PREWARM_PKGS\" ]; then", "  for _dz_dl in 1 2 3 4 5 6; do",
            "    if apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true install -y -d --fix-missing $PREWARM_PKGS; then",
            "      break", "    fi",
            "    if [ \"$_dz_dl\" -lt 6 ]; then",
            "      echo \"[DeployZap] PPA cache pre-warm attempt ${_dz_dl}/6 incomplete, retrying in 6s...\"", "      sleep 6",
            "    fi", "  done", "fi"]);
        lines.Add("echo 'DZ_APT_READY=1'");
        return string.Join('\n', lines) + "\n";
    }

    public static string BuildFinalizeBaseArtifactsScript(string? dnsCommand)
    {
        var lines = new List<string>
        {
            "set -euo pipefail",
            Resource("apt-patch-functions.sh").TrimEnd('\r', '\n'),
            "if [ -e /root/awg/setup_state ]; then",
            "  echo \"DZ_FINALIZE_STATE_PRESENT=$(tr -cd '0-9' < /root/awg/setup_state 2>/dev/null || echo 1)\"",
            "  exit 42",
            "fi",
            "DZ_IM=$([ -f /root/awg/manage_amneziawg.sh ] && echo 1 || echo 0)",
            "DZ_IC=$([ -s /etc/amnezia/amneziawg/awg0.conf ] && echo 1 || echo 0)",
            "DZ_IS=$(systemctl is-active --quiet awg-quick@awg0 2>/dev/null && echo 1 || echo 0)",
            "DZ_II=$(ip link show awg0 >/dev/null 2>&1 && echo 1 || echo 0)",
            "if [ \"$DZ_IM\" != \"1\" ] || [ \"$DZ_IC\" != \"1\" ] || [ \"$DZ_IS\" != \"1\" ] || [ \"$DZ_II\" != \"1\" ]; then",
            "  printf 'DZ_INSTALL_MANAGE=%s\\nDZ_INSTALL_CONF=%s\\nDZ_INSTALL_SVC=%s\\nDZ_INSTALL_IFACE=%s\\n' \"$DZ_IM\" \"$DZ_IC\" \"$DZ_IS\" \"$DZ_II\"",
            "  echo \"DZ_FINALIZE_INCOMPLETE=1\"",
            "  exit 43",
            "fi"
        };
        if (!string.IsNullOrEmpty(dnsCommand)) lines.Add(dnsCommand);
        lines.AddRange([
            "rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf /root/deployzap/pending_reboot_1_boot_id /root/deployzap/pending_reboot_2_boot_id",
            "if dz_is_apt_patched; then",
            "  rm -f /etc/apt/apt.conf.d/99-deployzap-resilience.conf",
            "  test ! -e /etc/apt/apt.conf.d/99-deployzap-resilience.conf && test ! -e /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf",
            "else",
            "  mkdir -p /etc/apt/apt.conf.d",
            "  if [ ! -s /etc/apt/apt.conf.d/99-deployzap-resilience.conf ] || ! grep -q 'Acquire::Retries \"0\";' /etc/apt/apt.conf.d/99-deployzap-resilience.conf 2>/dev/null; then",
            "    dz_write_apt_resilience_dropin",
            "  fi",
            "  echo 'DZ_APT_RETRIES_LOCKED_UNPATCHED=1'",
            "fi"
        ]);
        return string.Join('\n', lines) + "\n";
    }

    public static string BuildAptCleanupTemporaryFallbackScript() =>
        "rm -f /etc/apt/apt.conf.d/99-deployzap-ipv4-fallback.conf 2>/dev/null || true";

    public static bool IsTransientAptRepositoryError(string output)
    {
        var lower = output.ToLowerInvariant();
        string[] direct = ["failed to fetch", "unable to fetch some archives", "some index files failed to download",
            "hash sum mismatch", "file has unexpected size", "mirror sync in progress", "temporary failure resolving",
            "could not get lock /var/lib/dpkg", "could not get lock /var/lib/apt", "unable to acquire the dpkg"];
        if (direct.Any(lower.Contains)) return true;
        if (lower.Contains("503") && lower.Contains("service unavailable")) return true;
        if (lower.Contains("502") && lower.Contains("bad gateway")) return true;
        if (lower.Contains("504") && lower.Contains("gateway timeout")) return true;
        if (lower.Contains("429") && lower.Contains("too many requests")) return true;
        return lower.Contains("ppa.launchpadcontent.net") && (lower.Contains("timed out") || lower.Contains("connection reset") ||
            lower.Contains("connection refused") || lower.Contains("could not handshake") || lower.Contains("500"));
    }

    public static bool ContainsExactRebootCommandFailure(string output)
    {
        var lower = output.ToLowerInvariant();
        string[] markers = ["команда reboot не удалась", "команда reboot не найдена", "не удалось выполнить перезагрузку",
            "не удалось перезагрузить", "ошибка перезагрузки", "reboot command failed", "failed to reboot",
            "failed to execute reboot", "reboot: command not found", "reboot: operation not permitted",
            "reboot: must be superuser", "error: reboot failed"];
        return markers.Any(lower.Contains);
    }

    public static bool ContainsExplicitRebootFailure(string output)
    {
        if (ContainsExactRebootCommandFailure(output)) return true;
        var lower = output.ToLowerInvariant();
        string[] markers = ["перезагрузите сервер вручную", "перезагрузите систему вручную", "выполните перезагрузку вручную",
            "failed to connect to bus", "failed to talk to init daemon", "system has not been booted with systemd",
            "reboot manually", "please reboot the server manually"];
        return markers.Any(lower.Contains);
    }

    public static bool ContainsIPv6RepositoryError(string output) => IPv6RepositoryRegex().IsMatch(output);

    public static string BuildSSHPortDualListenScript(int oldPort, int newPort) => Render("ssh-port-dual-listen.sh",
        ("OLD_PORT", Port(oldPort)), ("NEW_PORT", Port(newPort)),
        ("SSH_SNAPSHOT_HELPERS", SnapshotHelpers()), ("UFW_AUDIT_FUNCTIONS", UfwAuditFunctions()));

    public static string BuildSSHPortDualListenProbeScript(int oldPort, int? newPort = null) =>
        Render("ssh-port-dual-listen-probe.sh",
            ("OLD_PORT", Port(oldPort)),
            ("REQ_NEW_PORT_QUOTED", ShellQuote(newPort is { } port ? Port(port) : "")),
            ("SSH_SNAPSHOT_HELPERS", SnapshotHelpers()));

    public static string BuildSSHPortFinalizeScript(int newPort, int? oldPort = null, int watchdogSeconds = 45, bool pruneOldPortUfw = true)
    {
        var script = new StringBuilder(Render("ssh-port-finalize-base.sh",
            ("NEW_PORT", Port(newPort)),
            ("OLD_PORT_OR_EMPTY", oldPort is { } port ? Port(port) : ""),
            ("WATCHDOG_SECONDS", Math.Max(0, watchdogSeconds).ToString(CultureInfo.InvariantCulture)),
            ("SSH_SNAPSHOT_HELPERS", SnapshotHelpers())));
        script.Append('\n');
        script.Append(pruneOldPortUfw ? Resource("ssh-port-finalize-confirmed.sh") : Resource("ssh-port-finalize-awaiting.sh"));
        if (pruneOldPortUfw && oldPort is { } prunePort && prunePort != newPort)
        {
            script.Append('\n');
            script.Append(PruneOldPort(prunePort));
        }
        script.Append("\necho \"DZ_SSH_PORT_CHANGED=${NEW_PORT}\"\n");
        return script.ToString();
    }

    public static string BuildSSHPortConfirmScript(int newPort, int? oldPort = null)
    {
        var script = new StringBuilder(Render("ssh-port-confirm.sh",
            ("NEW_PORT", Port(newPort)),
            ("OLD_PORT_OR_EMPTY", oldPort is { } port ? Port(port) : ""),
            ("SSH_SNAPSHOT_HELPERS", SnapshotHelpers()),
            ("UFW_AUDIT_FUNCTIONS", UfwAuditFunctions())));
        if (oldPort is { } prunePort && prunePort != newPort)
        {
            script.Append('\n');
            script.Append(PruneOldPort(prunePort));
        }
        return script.ToString();
    }

    public static SSHMigrationProbeState ParseSSHMigrationProbeOutput(string output)
    {
        var markers = new Dictionary<string, string>(StringComparer.Ordinal);
        var hasDzOk = false;
        foreach (var rawLine in output.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0) continue;
            if (line == "DZ_OK") { hasDzOk = true; continue; }
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line[..eq];
            if (key.StartsWith("DZ_", StringComparison.Ordinal)) markers[key] = line[(eq + 1)..];
        }

        markers.TryGetValue("DZ_SSH_MIG_STATE", out var migState);
        var migPhase = markers.GetValueOrDefault("DZ_SSH_MIG_PHASE") ?? "";
        var readError = markers.GetValueOrDefault("DZ_SSH_READ_ERROR") == "1";
        var readReason = markers.GetValueOrDefault("DZ_SSH_READ_ERROR_REASON") ?? "";
        var legacyMig = markers.GetValueOrDefault("DZ_SSH_LEGACY_MIGRATION") == "1";
        var watchdogArmed = markers.GetValueOrDefault("DZ_SSH_WATCHDOG_ARMED") == "1";
        markers.TryGetValue("DZ_OLD_SSH_PORT_OPEN", out var oldOpenRaw);
        if (readError || migState == "error" || legacyMig || migPhase is "orphan_armed" or "orphan" or "state_error" or "lock_error")
        {
            var reason = legacyMig
                ? "Legacy or orphaned SSH migration watchdog detected; resolve before retrying"
                : migPhase is "orphan_armed" or "orphan"
                    ? "Orphaned SSH migration snapshot detected without valid active pointer; resolve before retrying"
                    : readReason.Length > 0
                        ? $"Failed to verify SSH migration state ({readReason}); resolve before retrying"
                        : "Unknown or corrupted SSH migration state detected; resolve before retrying";
            return new SSHMigrationProbeState(SSHMigrationProbeKind.Error, Reason: reason);
        }

        static bool IsFlag(string? value) => value is "0" or "1";
        if (!hasDzOk || !IsFlag(oldOpenRaw) || !IsFlag(markers.GetValueOrDefault("DZ_SSH_WATCHDOG_ARMED")) ||
            !IsFlag(markers.GetValueOrDefault("DZ_SSH_LEGACY_MIGRATION")) || markers.GetValueOrDefault("DZ_SSH_READ_ERROR") != "0" ||
            !markers.ContainsKey("DZ_SSH_MIG_PHASE") || migState is not ("active" or "completed"))
            return new SSHMigrationProbeState(SSHMigrationProbeKind.Error, Reason: "Incomplete SSH migration probe output; resolve before retrying");

        var oldPortOpen = oldOpenRaw == "1";
        if (migState == "active")
        {
            var known = migPhase is "dual_listen" or "finalizing" or "awaiting_confirm";
            var phase = known ? migPhase : oldPortOpen ? "dual_listen" : "awaiting_confirm";
            return new SSHMigrationProbeState(SSHMigrationProbeKind.Active, phase, oldPortOpen, watchdogArmed);
        }
        if (!oldPortOpen && !watchdogArmed) return new SSHMigrationProbeState(SSHMigrationProbeKind.Completed);
        return new SSHMigrationProbeState(SSHMigrationProbeKind.Error, Reason: "SSH migration probe did not confirm a clean completed state");
    }

    public static string BuildSSHPortRollbackScript(int oldPort, int newPort) => Render("ssh-port-rollback.sh",
        ("OLD_PORT", Port(oldPort)), ("NEW_PORT", Port(newPort)), ("SSH_SNAPSHOT_HELPERS", SnapshotHelpers()));

    private static string SnapshotHelpers() => Resource("ssh-snapshot-helpers.sh").TrimEnd('\r', '\n');

    private static string PruneOldPort(int oldPort) => Render("ssh-port-finalize-old.sh",
        ("OLD_PORT", Port(oldPort)), ("UFW_AUDIT_FUNCTIONS", UfwAuditFunctions()));

    public static string? BuildUpdateClientDNSScript(string dnsList)
    {
        var normalized = DeployConfig.NormalizedDNSList(dnsList);
        if (normalized is null) return null;
        return normalized.Length == 0 ? string.Empty : Render("update-client-dns.sh", ("NORMALIZED_DNS_QUOTED", ShellQuote(normalized)));
    }

    public static string BuildLiveServerProbeScript(int activeSSHPort) =>
        Render("live-server-probe.sh",
            ("ACTIVE_SSH_PORT", Port(activeSSHPort)),
            ("UFW_AUDIT_FUNCTIONS", UfwAuditFunctions()),
            ("UFW_AWK_PORT_MATCHERS", Resource("ufw-awk-port-matchers.awk")));

    public static string BuildUFWCleanupScript(int activeSSHPort, int awgPort, int? previousSSHPort = null)
    {
        var previousCleanup = string.Empty;
        var previousVerify = string.Empty;
        if (previousSSHPort is { } previous && previous != activeSSHPort && previous != 22)
        {
            previousCleanup = Render("ufw-cleanup-previous.sh", ("PREVIOUS_SSH_PORT", Port(previous)));
            previousVerify = Render("ufw-cleanup-previous-verify.sh", ("PREVIOUS_SSH_PORT", Port(previous)));
        }
        return Render("ufw-cleanup.sh", ("ACTIVE_SSH_PORT", Port(activeSSHPort)), ("AWG_PORT", Port(awgPort)),
            ("UFW_AUDIT_FUNCTIONS", UfwAuditFunctions()), ("PREVIOUS_CLEANUP_BLOCK", previousCleanup),
            ("PREVIOUS_VERIFY_BLOCK", previousVerify));
    }

    private static string SanitizeINIToken(string? raw, string fallback = "")
    {
        var cleaned = string.Concat((raw ?? string.Empty).Where(character =>
            character is >= (char)0x21 and <= (char)0x7e && character is not ('[' or ']' or '=' or '#' or ';')));
        return cleaned.Length == 0 ? fallback : cleaned;
    }

    public static string FormatFail2banExclusions(string awgSubnetCIDR, string clientIPv4, string extraIgnoreIPs = "")
    {
        var entries = new List<string>();
        void Add(string value) { if (value.Length > 0 && !entries.Contains(value, StringComparer.Ordinal)) entries.Add(value); }
        Add(SanitizeINIToken(NormalizeToNetworkCIDR(awgSubnetCIDR)));
        Add(SanitizeINIToken(clientIPv4));
        foreach (var item in extraIgnoreIPs.Split([',', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            Add(SanitizeINIToken(item));
        return string.Join(", ", entries);
    }

    public static string BuildFail2banJailLocal(int sshPort, string awgSubnetCIDR, string clientIPv4,
        string banTime = "1y", string findTime = "2h", int maxRetry = 2, string extraIgnoreIPs = "")
    {
        var entries = new List<string> { "127.0.0.1/8", "::1" };
        void Add(string value) { if (value.Length > 0 && !entries.Contains(value, StringComparer.Ordinal)) entries.Add(value); }
        Add(SanitizeINIToken(NormalizeToNetworkCIDR(awgSubnetCIDR)));
        Add(SanitizeINIToken(clientIPv4));
        foreach (var item in extraIgnoreIPs.Split([',', ' ', '\t', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
            Add(SanitizeINIToken(item));
        return Render("fail2ban-jail.local", ("SSH_PORT", Port(sshPort)), ("IGNORE_LINE", string.Join(' ', entries)),
            ("BAN_TIME", SanitizeINIToken(banTime, "1y")), ("FIND_TIME", SanitizeINIToken(findTime, "2h")),
            ("MAX_RETRY", Math.Max(1, maxRetry).ToString(CultureInfo.InvariantCulture)));
    }

    public static string BuildFail2banApplyScript(string jailLocalContent) => Render("fail2ban-apply.sh",
        ("DELIMITER", "DEPLOYZAP_JAIL_LOCAL_EOF"),
        ("JAIL_LOCAL_CONTENT", jailLocalContent.TrimEnd('\r', '\n')),
        ("APT_PATCH_FUNCTIONS", Resource("apt-patch-functions.sh").TrimEnd('\r', '\n')));

    public static CompletedInstallProbeResult? ParseCompletedInstallProbeOutput(string stdout)
    {
        bool? manage = null, conf = null, service = null, iface = null;
        foreach (var raw in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = raw.Trim();
            if (line.StartsWith("DZ_INSTALL_MANAGE=", StringComparison.Ordinal)) manage = line.EndsWith('1');
            else if (line.StartsWith("DZ_INSTALL_CONF=", StringComparison.Ordinal)) conf = line.EndsWith('1');
            else if (line.StartsWith("DZ_INSTALL_SVC=", StringComparison.Ordinal)) service = line.EndsWith('1');
            else if (line.StartsWith("DZ_INSTALL_IFACE=", StringComparison.Ordinal)) iface = line.EndsWith('1');
        }
        if (manage is not { } m || conf is not { } c || service is not { } s || iface is not { } i) return null;
        if (m && c && s && i) return CompletedInstallProbeResult.Complete;
        if (!m && !c && !s && !i) return CompletedInstallProbeResult.NotInstalled;
        return CompletedInstallProbeResult.Inconsistent;
    }
}
