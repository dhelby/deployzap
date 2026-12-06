#!/usr/bin/env python3
"""One-time extraction of static Swift multiline Bash bodies into reviewable resources."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "macos/Sources/DeployZapCore/Services/HardeningScripts.swift"
OUT = ROOT / "windows/src/DeployZap.Core/ServerScripts"
OUT.mkdir(parents=True, exist_ok=True)
text = SOURCE.read_text(encoding="utf-8")

TARGETS = {
    "buildInspectionScript": "inspection.sh",
    "buildBivlkedUninstallScript": "bivlked-uninstall.sh",
    "buildRemoveBundledProfilesScript": "remove-bundled-profiles.sh",
    "buildCompletedInstallProbeScript": "completed-install-probe.sh",
    "private static var ufwAwkPortMatchers": "ufw-awk-port-matchers.awk",
    "private static var ufwAuditShellFunctions": "ufw-audit-functions.sh",
    "buildAddAndFetchClientsScript": "add-fetch-clients.sh",
    "buildVerifyAndFetchClientsScript": "verify-fetch-clients.sh",
    "buildInstallerDownloadAndHashScript": "installer-download-hash.sh",
    "buildSSHPortDualListenScript": "ssh-port-dual-listen.sh",
    "buildSSHPortDualListenProbeScript": "ssh-port-dual-listen-probe.sh",
    "buildSSHPortRollbackScript": "ssh-port-rollback.sh",
    "buildUpdateClientDNSScript": "update-client-dns.sh",
    "buildLiveServerProbeScript": "live-server-probe.sh",
    "buildFail2banJailLocal": "fail2ban-jail.local",
    "buildFail2banApplyScript": "fail2ban-apply.sh",
    "public static func buildSSHPortFinalizeScript": "ssh-port-finalize-base.sh",
    "if let oldPort, oldPort != newPort {\n            script += \"\"\"": "ssh-port-finalize-old.sh",
    "public static func buildUFWCleanupScript": "ufw-cleanup-previous.sh",
    "prevVerifyBlock = \"\"\"": "ufw-cleanup-previous-verify.sh",
    "return \"\"\"\n        set -euo pipefail\n        SSH_PORT=": "ufw-cleanup.sh",
}

ARRAY_TARGETS = {
    '"#!/usr/bin/env bash",': "third-party-prefix.sh",
    '"AWG_CONTAINERS=()",': "third-party-docker-backup.sh",
    '"if [ \\"${#REQ_FILES[@]}\\" -gt 0 ] || find': "third-party-archive.sh",
    '"# 2. Stop and remove AmneziaWG Docker containers using the exact verified IDs",': "third-party-docker-remove.sh",
    '"# 3. Stop and disable awg-quick / exact AmneziaWG helper systemd services",': "third-party-services.sh",
    '"# 4. Clean UFW rules for old AWG ports/interfaces (preserving SSH rules)",': "third-party-network.sh",
    '"# 6. Unload amneziawg kernel module, purge AmneziaWG packages & DKMS",': "third-party-packages.sh",
    '"# 7. Clean residual AmneziaWG runtime files",': "third-party-suffix.sh",
}

TOKENS = {
    "Self.ufwAwkPortMatchers": "__UFW_AWK_PORT_MATCHERS__",
    "Self.ufwAuditShellFunctions": "__UFW_AUDIT_FUNCTIONS__",
    "quotedNames": "__QUOTED_NAMES__",
    "pskFlag": "__PSK_FLAG__",
    "shellQuote(installerURL)": "__INSTALLER_URL_QUOTED__",
    "shellQuote(minisigURL)": "__MINISIG_URL_QUOTED__",
    "oldPort": "__OLD_PORT__",
    "newPort": "__NEW_PORT__",
    "normalized": "__NORMALIZED_DNS_QUOTED__",
    "shellQuote(normalized)": "__NORMALIZED_DNS_QUOTED__",
    "activeSSHPort": "__ACTIVE_SSH_PORT__",
    "ignoreLine": "__IGNORE_LINE__",
    "safeBanTime": "__BAN_TIME__",
    "safeFindTime": "__FIND_TIME__",
    "safeRetries": "__MAX_RETRY__",
    "sshPort": "__SSH_PORT__",
    "delimiter": "__DELIMITER__",
    "jailLocalContent": "__JAIL_LOCAL_CONTENT__",
    "prev": "__PREVIOUS_SSH_PORT__",
    "awgPort": "__AWG_PORT__",
    "prevCleanupBlock": "__PREVIOUS_CLEANUP_BLOCK__",
    "prevVerifyBlock": "__PREVIOUS_VERIFY_BLOCK__",
}


def decode_swift(raw: str) -> str:
    result = []
    i = 0
    while i < len(raw):
        if raw[i] != "\\" or i + 1 >= len(raw):
            result.append(raw[i])
            i += 1
            continue
        nxt = raw[i + 1]
        simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\", '"': '"'}
        if nxt in simple:
            result.append(simple[nxt])
            i += 2
            continue
        if nxt == "u" and i + 2 < len(raw) and raw[i + 2] == "{":
            end = raw.index("}", i + 3)
            result.append(chr(int(raw[i + 3:end], 16)))
            i = end + 1
            continue
        if nxt == "(":
            depth = 1
            end = i + 2
            while end < len(raw) and depth:
                if raw[end] == "(":
                    depth += 1
                elif raw[end] == ")":
                    depth -= 1
                end += 1
            if depth:
                raise ValueError(f"Unclosed interpolation at {i}")
            expression = raw[i + 2:end - 1]
            if expression not in TOKENS:
                raise ValueError(f"Unknown interpolation: {expression}")
            result.append(TOKENS[expression])
            i = end
            continue
        raise ValueError(f"Unsupported Swift escape at {i}: {raw[i:i+16]!r}")
    return "".join(result).strip("\n") + "\n"


for marker, filename in TARGETS.items():
    start = text.index(marker)
    literal_start = text.index('"""', start) + 3
    literal_end = text.index('"""', literal_start)
    raw = text[literal_start:literal_end]
    if raw.startswith("\n"):
        raw = raw[1:]
    lines = raw.splitlines(keepends=True)
    nonempty = [line for line in lines if line.strip()]
    indent = min((len(line) - len(line.lstrip(" ")) for line in nonempty), default=0)
    raw = "".join(line[indent:] if line.strip() else line for line in lines)
    decoded = decode_swift(raw)
    (OUT / filename).write_text(decoded, encoding="utf-8", newline="\n")
    print(f"{filename}: {len(decoded.splitlines())} lines")


def extract_string_array(anchor: str) -> str:
    anchor_start = text.index(anchor)
    array_start = max(
        text.rfind("var lines: [String] = [", 0, anchor_start),
        text.rfind("lines.append(contentsOf: [", 0, anchor_start),
    )
    if array_start < 0:
        raise ValueError(f"Array start not found for {anchor}")
    array_start = text.rfind("[", array_start, anchor_start)
    depth = 1
    in_string = False
    escaped = False
    cursor = array_start + 1
    strings = []
    string_start = -1
    while cursor < len(text) and depth:
        char = text[cursor]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                strings.append(decode_swift(text[string_start:cursor]).rstrip("\n"))
                in_string = False
        elif char == '"':
            in_string = True
            string_start = cursor + 1
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
        cursor += 1
    if depth or in_string:
        raise ValueError(f"Unclosed array for {anchor}")
    return "\n".join(strings) + "\n"


for marker, filename in ARRAY_TARGETS.items():
    decoded = extract_string_array(marker)
    (OUT / filename).write_text(decoded, encoding="utf-8", newline="\n")
    print(f"{filename}: {len(decoded.splitlines())} lines")
