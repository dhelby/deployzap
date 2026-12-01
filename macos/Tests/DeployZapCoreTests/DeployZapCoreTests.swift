import Foundation
import CoreGraphics
import ImageIO
import Testing
import zlib
@testable import DeployZapCore

private func makeValidTestVpnURI(host: String = "185.203.112.44") -> String {
    let json = "{\"containers\":[{\"container\":\"amnezia-awg\"}],\"defaultContainer\":\"amnezia-awg\",\"description\":\"DeployZap VPN\",\"hostName\":\"\(host)\"}"
    let raw = Data(json.utf8)
    var destLen = compressBound(uLong(raw.count))
    var compressed = Data(count: Int(destLen))
    let rc = raw.withUnsafeBytes { srcPtr in
        compressed.withUnsafeMutableBytes { dstPtr in
            compress2(
                dstPtr.baseAddress!.assumingMemoryBound(to: Bytef.self),
                &destLen,
                srcPtr.baseAddress!.assumingMemoryBound(to: Bytef.self),
                uLong(raw.count),
                Z_BEST_COMPRESSION
            )
        }
    }
    precondition(rc == Z_OK)
    compressed.count = Int(destLen)
    let len = UInt32(raw.count)
    var payload = Data([
        UInt8((len >> 24) & 0xFF),
        UInt8((len >> 16) & 0xFF),
        UInt8((len >> 8) & 0xFF),
        UInt8(len & 0xFF)
    ])
    payload.append(compressed)
    let b64url = payload.base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
    return "vpn://\(b64url)"
}

private func makeValidTestPNG(width: Int = 2, height: Int = 2) -> Data {
    let cs = CGColorSpaceCreateDeviceRGB()
    let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.setFillColor(red: 0.2, green: 0.5, blue: 0.9, alpha: 1.0)
    ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
    let cgImage = ctx.makeImage()!
    let out = NSMutableData()
    let dest = CGImageDestinationCreateWithData(out, "public.png" as CFString, 1, nil)!
    CGImageDestinationAddImage(dest, cgImage, nil)
    CGImageDestinationFinalize(dest)
    return out as Data
}

@Suite("DeployZapCore Tests")
struct DeployZapCoreTests {

    // MARK: - CIDR & SSH_CLIENT Parsing

    @Test("Normalize host CIDRs to canonical network CIDRs")
    func normalizeToNetworkCIDR() {
        #expect(HardeningScripts.normalizeToNetworkCIDR("10.9.9.1/24") == "10.9.9.0/24")
        #expect(HardeningScripts.normalizeToNetworkCIDR("10.66.66.1/16") == "10.66.0.0/16")
        #expect(HardeningScripts.normalizeToNetworkCIDR("192.168.50.5/30") == "192.168.50.4/30")
        #expect(HardeningScripts.normalizeToNetworkCIDR("172.16.42.1/22") == "172.16.40.0/22")
    }

    @Test("Extract IPv4 cleanly from SSH_CLIENT including IPv4-mapped IPv6")
    func extractIPv4FromSSHClient() {
        #expect(HardeningScripts.extractIPv4FromSSHClient("91.198.174.192 54122 22") == "91.198.174.192")
        #expect(HardeningScripts.extractIPv4FromSSHClient("::ffff:203.0.113.45 48999 48291") == "203.0.113.45")
        #expect(HardeningScripts.extractIPv4FromSSHClient("2001:db8::1 54122 22") == "")
        #expect(HardeningScripts.extractIPv4FromSSHClient("") == "")
    }

    @Test("Parse VPS inspection output for Ubuntu 24.04 & 26.04")
    func parseInspectionOutput() {
        let sample = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_SSH_CLIENT=91.198.174.192 51234 22
        """
        let info = HardeningScripts.parseInspectionOutput(sample)
        #expect(info.osID == "ubuntu")
        #expect(info.osVersion == "24.04")
        #expect(info.isSupportedOS == true)
        #expect(info.clientPublicIPv4 == "91.198.174.192")

        let ubuntu26 = ServerInspection(
            osID: "ubuntu",
            osVersion: "26.04",
            osPrettyName: "Ubuntu 26.04 LTS",
            kernel: "7.0.0-12-generic",
            arch: "aarch64",
            clientPublicIPv4: "198.51.100.10"
        )
        #expect(ubuntu26.isSupportedOS == true)
    }

    // MARK: - Hardening Scripts (Ubuntu ssh.socket, UFW, Fail2ban jail.local)

    @Test("SSH port change script supports Ubuntu 24.04/26.04 systemd ssh.socket (IPv4-only)")
    func sshPortChangeScriptHandlesSystemdSocket() throws {
        let dualScript = HardeningScripts.buildSSHPortDualListenScript(oldPort: 22, newPort: 48291)
        let probeScript = HardeningScripts.buildSSHPortDualListenProbeScript(oldPort: 22)
        let finalizeScript = HardeningScripts.buildSSHPortFinalizeScript(newPort: 48291, oldPort: 22)
        let confirmScript = HardeningScripts.buildSSHPortConfirmScript(newPort: 48291, oldPort: 22)
        let rollbackScript = HardeningScripts.buildSSHPortRollbackScript(oldPort: 22, newPort: 48291)

        #expect(finalizeScript.contains("NEW_PORT=48291"))
        #expect(finalizeScript.contains("/etc/ssh/sshd_config.d/99-deployzap-port.conf"))
        #expect(finalizeScript.contains("AddressFamily inet"))
        #expect(finalizeScript.contains("mkdir -p /run/sshd && chmod 0755 /run/sshd"))
        #expect(finalizeScript.contains("sshd -t"))
        #expect(finalizeScript.contains("ssh.socket"))
        #expect(finalizeScript.contains("/etc/systemd/system/ssh.socket.d/override.conf"))
        #expect(finalizeScript.contains("ListenStream=0.0.0.0:${NEW_PORT}"))
        #expect(!finalizeScript.contains("BindIPv6Only"))
        #expect(!finalizeScript.contains("ListenStream=[::]:"))
        #expect(!finalizeScript.contains("if_inet6"))
        #expect(finalizeScript.contains("systemctl stop ssh.socket ssh.service"))
        #expect(finalizeScript.contains("systemctl reset-failed ssh.socket ssh.service"))
        #expect(finalizeScript.contains("systemctl start ssh.socket"))

        #expect(dualScript.contains("AddressFamily inet"))
        #expect(dualScript.contains("ListenStream=0.0.0.0:${OLD_PORT}"))
        #expect(dualScript.contains("ListenStream=0.0.0.0:${NEW_PORT}"))
        #expect(!dualScript.contains("BindIPv6Only"))
        #expect(!dualScript.contains("ListenStream=[::]:"))
        #expect(!dualScript.contains("if_inet6"))
        #expect(dualScript.contains("mkdir -p /run/sshd && chmod 0755 /run/sshd"))
        #expect(dualScript.contains("systemctl stop ssh.socket ssh.service"))
        #expect(dualScript.contains("systemctl reset-failed ssh.socket ssh.service"))
        #expect(dualScript.contains("systemctl start ssh.socket"))

        #expect(confirmScript.contains("DZ_SSH_PORT_CONFIRMED=${NEW_PORT}"))
        #expect(confirmScript.contains("dz_disarm_ssh_watchdog"))

        #expect(rollbackScript.contains("AddressFamily inet"))
        #expect(rollbackScript.contains("ListenStream=0.0.0.0:${OLD_PORT}"))
        #expect(!rollbackScript.contains("BindIPv6Only"))
        #expect(!rollbackScript.contains("ListenStream=[::]:"))
        #expect(!rollbackScript.contains("if_inet6"))
        #expect(rollbackScript.contains("mkdir -p /run/sshd && chmod 0755 /run/sshd"))
        #expect(rollbackScript.contains("systemctl stop ssh.socket ssh.service"))
        #expect(rollbackScript.contains("systemctl start ssh.socket"))

        for script in [dualScript, probeScript, finalizeScript, confirmScript, rollbackScript] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }
    }

    @Test("UFW cleanup script purges port 22 and preserves custom SSH + AWG ports")
    func ufwCleanupScriptPurgesPort22() {
        let script = HardeningScripts.buildUFWCleanupScript(activeSSHPort: 48291, awgPort: 39743)
        #expect(script.contains("SSH_PORT=48291"))
        #expect(script.contains("AWG_PORT=39743"))
        #expect(script.contains("ufw --force delete limit 22/tcp"))
        #expect(script.contains("ufw --force delete allow 22/tcp"))
        #expect(script.contains("ufw limit \"${SSH_PORT}/tcp\""))
        #expect(script.contains("ufw allow \"${AWG_PORT}/udp\""))
    }

    @Test("Fail2ban jail.local implements 1y ban, 2 retries in 2h, UFW action, and exclusions")
    func fail2banJailLocalMatchesSpec() {
        let jail = HardeningScripts.buildFail2banJailLocal(
            sshPort: 48291,
            awgSubnetCIDR: "10.9.9.1/24",
            clientIPv4: "91.198.174.192",
            banTime: "1y",
            findTime: "2h",
            maxRetry: 2,
            extraIgnoreIPs: "198.51.100.5"
        )
        #expect(jail.contains("banaction = ufw"))
        #expect(jail.contains("bantime = 1y"))
        #expect(jail.contains("findtime = 2h"))
        #expect(jail.contains("maxretry = 2"))
        #expect(jail.contains("port = 48291"))
        #expect(jail.contains("ignoreip = 127.0.0.1/8 ::1 10.9.9.0/24 91.198.174.192 198.51.100.5"))

        let applyScript = HardeningScripts.buildFail2banApplyScript(jailLocalContent: jail)
        #expect(applyScript.contains("/etc/fail2ban/jail.d/amneziawg.conf"))
        #expect(applyScript.contains("systemctl restart fail2ban"))
    }

    // MARK: - DeployConfig Validation & Installer CLI Flags

    @Test("Base installer CLI arguments match bivlked/amneziawg-installer unattended flags")
    func buildInstallerArguments() {
        var cfg = DeployConfig()
        cfg.protocolVersion = .v31
        cfg.awgPortMode = .custom
        cfg.customAWGPort = "41234"
        cfg.obfuscationPreset = .mobile
        cfg.routingMode = .amnezia
        cfg.serverName = "EU Prod'1"
        cfg.cleanUbuntuPackages = false
        cfg.tunnelSubnet = "10.88.0.1/24"
        cfg.ipv6Policy = .enableTunnel
        cfg.isolateClients = false
        cfg.disableCPS = true
        cfg.disablePSK = true
        cfg.customEndpoint = "vpn.example.com"

        let args = cfg.buildInstallerArguments(activeSSHPort: 48291)
        #expect(args.contains("--yes"))
        #expect(args.contains("--no-reboot"))
        #expect(args.contains("--no-color"))
        #expect(args.contains("--protocol=3.1"))
        #expect(args.contains("--ssh-port=48291"))
        #expect(args.contains("--preset=mobile"))
        #expect(args.contains("--port=41234"))
        #expect(args.contains("--subnet=10.88.0.1/24"))
        #expect(args.contains("--disallow-ipv6"))
        #expect(!args.contains("--allow-ipv6"))
        #expect(!args.contains("--allow-ipv6-tunnel"))
        #expect(args.contains("--route-amnezia"))
        #expect(args.contains("--keep-packages"))
        #expect(args.contains("--isolation=off"))
        #expect(args.contains("--server-name=EU Prod1"))
        #expect(args.contains("--no-cps"))
        #expect(args.contains("--no-psk"))
        #expect(args.contains("--endpoint=vpn.example.com"))
    }

    @Test("Step 2 hardening defaults are enabled and validate ports/conflicts")
    func step2DefaultsAndPortValidation() {
        var cfg = DeployConfig()
        #expect(cfg.changeRootPassword == true)
        #expect(cfg.changeSSHPort == true)
        #expect(cfg.isStep2Valid == true)
        #expect(DeployConfig.passwordStrengthBits(cfg.newRootPassword) >= 90)

        cfg.newSSHPort = "22"
        #expect(cfg.isNewSSHPortValid == false)
        #expect(cfg.isStep2Valid == false)

        cfg.newSSHPort = "226"
        #expect(cfg.isNewSSHPortValid == true)
        #expect(cfg.isStep2Valid == true)

        cfg.newSSHPort = "0"
        #expect(cfg.isNewSSHPortValid == false)

        cfg.newSSHPort = "70000"
        #expect(cfg.isNewSSHPortValid == false)

        cfg.newSSHPort = "48291"
        cfg.awgPortMode = .custom
        cfg.customAWGPort = "48291"
        #expect(cfg.hasPortConflictWithAWG == true)
        #expect(cfg.isStep3Valid == false)
    }

    @Test("Root password validation enforces English ASCII layout only")
    func rootPasswordASCIIOnly() {
        #expect(DeployConfig.isASCIIPassword("RdI04091982#") == true)
        #expect(DeployConfig.isASCIIPassword("Пароль123!") == false)
        #expect(DeployConfig.isASCIIPassword("QwertyЙ123") == false)
        #expect(DeployConfig.isASCIIPassword("pass word1") == false)
        #expect(DeployConfig.filterASCIIPassword("QwertyЙЦУКЕН123! ") == "Qwerty123!")

        var cfg = DeployConfig()
        cfg.host = "185.203.112.44"
        cfg.currentPassword = "пароль"
        #expect(cfg.isStep1Valid == false)
        cfg.currentPassword = "ValidPass1!"
        #expect(cfg.isStep1Valid == true)

        cfg.newRootPassword = "НовыйПароль123!"
        #expect(cfg.isStep2Valid == false)
        cfg.newRootPassword = "ValidNewPass123!"
        #expect(cfg.isStep2Valid == true)
    }

    @Test("Batched single-SSH client bundle parser decodes multiple clients and strips ANSI")
    func clientBundleFetchAndANSIStripping() {
        let confB64 = Data("[Interface]\nPrivateKey = ABC\n".utf8).base64EncodedString()
        let pngBytes = makeValidTestPNG()
        let pngB64 = pngBytes.base64EncodedString()
        let uriB64 = Data("vpn://KEENETIC_URI\n".utf8).base64EncodedString()

        let mockOutput = """
        ===DZ_BEGIN:poco:conf===
        \(confB64)
        ===DZ_END:poco:conf===
        ===DZ_BEGIN:keenetic:conf===
        \(confB64)
        ===DZ_END:keenetic:conf===
        ===DZ_BEGIN:keenetic:png===
        \(pngB64)
        ===DZ_END:keenetic:png===
        ===DZ_BEGIN:keenetic:vpnuri===
        \(uriB64)
        ===DZ_END:keenetic:vpnuri===
        """

        let parsed = HardeningScripts.parseClientBundleOutput(mockOutput)
        #expect(parsed["poco"]?["conf"] == Data("[Interface]\nPrivateKey = ABC\n".utf8))
        #expect(parsed["keenetic"]?["conf"] == Data("[Interface]\nPrivateKey = ABC\n".utf8))
        #expect(parsed["keenetic"]?["png"] == pngBytes)
        #expect(parsed["keenetic"]?["vpnuri"] == Data("vpn://KEENETIC_URI\n".utf8))

        let addScript = HardeningScripts.buildAddAndFetchClientsScript(clientNames: ["poco", "keenetic"], disablePSK: false)
        #expect(addScript.contains("'poco' 'keenetic'"))
        #expect(addScript.contains("base64 \"$f\""))

        let verifyScript = HardeningScripts.buildVerifyAndFetchClientsScript(clientNames: ["poco", "keenetic"])
        #expect(verifyScript.contains("DZ_CLIENT_STATUS:"))

        let colored = "\u{001B}[0;32m[2026-11-22 13:12:11] INFO: OK\u{001B}[0m"
        #expect(HardeningScripts.stripANSICodes(colored) == "[2026-11-22 13:12:11] INFO: OK")
    }

    // MARK: - User UI Copy Verification (textEdits.md)

    @Test("Russian L10n strings match user textEdits.md verbatim")
    func l10nMatchesUserTextEdits() {
        let ru = L10n(.ru)
        #expect(ru.welcomeCard2DescPrefix.contains("Ставит AWG-сервер актуальной версии. Автор скрипта bivlked"))
        #expect(L10n.bivlkedURL.absoluteString == "https://bivlked.github.io/amneziawg-installer/")
        #expect(ru.welcomeCard4Desc == "Удаляет комплектные конфиги, создаёт выбранные устройства и сохраняет конфиги + доступы на Mac")
        #expect(ru.p2PortAvailable == "Формат порта корректен")
        #expect(ru.p3F2bChips(banTime: "1y", maxRetry: 2, findTime: "2h").contains("Исключения: подсеть AWG + ваш IPv4"))
        #expect(ru.p4BundledRemovalNote == "Комплектные профили будут автоматически удалены с сервера.")
        #expect(ru.p2AccessSaveNote.contains("server-access.txt"))
        #expect(ru.p2CopyPasswordBeforeRunHint.contains("Скопируйте новый пароль"))
        #expect(ru.p4PasswordSaveDisabledWarning.contains("server-access.txt"))
        #expect(!ru.p4CopyNewPasswordButton.isEmpty)
        let en = L10n(.en)
        #expect(en.p2CopyPasswordBeforeRunHint.contains("Copy the new password"))
        #expect(en.p4PasswordSaveDisabledWarning.contains("server-access.txt"))
        #expect(!en.p4CopyNewPasswordButton.isEmpty)
        // When changeRootPassword is false, access note must NOT mention new password
        #expect(!ru.p2AccessNote(saveServerAccessFile: false, changeRootPassword: false, changeSSHPort: true).contains("парол"))
        #expect(!ru.p2AccessNote(saveServerAccessFile: false, changeRootPassword: false, changeSSHPort: false).contains("парол"))
        #expect(!en.p2AccessNote(saveServerAccessFile: false, changeRootPassword: false, changeSSHPort: true).lowercased().contains("password"))
        #expect(!en.p2AccessNote(saveServerAccessFile: false, changeRootPassword: false, changeSSHPort: false).lowercased().contains("password"))
        #expect(ru.p4SaveAccessToggle == "Сохранить доступы к серверу")
        #expect(ru.p4SaveConfToggle == "Сохранить файлы конфигурации")
        #expect(ClientDeviceType.ios.label(lang: .ru) == "iPhone / iPad")
    }

    @Test("Malformed IPv4 and OpenSSH stderr classify into concise localized errors")
    func dynamicErrorClassificationAndLocalization() {
        #expect(UserFacingError.isMalformedIPv4("123.122.442.11") == true)
        #expect(UserFacingError.isMalformedIPv4("999.1.1.1") == true)
        #expect(UserFacingError.isMalformedIPv4("185.203.112.44") == false)
        #expect(UserFacingError.isMalformedIPv4("vpn.example.com") == false)
        #expect(UserFacingError.isMalformedIPv4("2001:db8::1") == false)

        #expect(UserFacingError.classifySSHStderr("ssh: Could not resolve hostname 123.122.442.11: nodename nor servname provided") == .hostNotFound)
        #expect(UserFacingError.classifySSHStderr("Permission denied (publickey,password).") == .authenticationFailed)
        #expect(UserFacingError.classifySSHStderr("ssh: connect to host 1.2.3.4 port 22: Connection refused") == .connectionRefused)
        #expect(UserFacingError.classifySSHStderr("ssh: connect to host 1.2.3.4 port 22: Operation timed out") == .connectionTimeout)
        #expect(UserFacingError.classifySSHStderr("ssh: connect to host 1.2.3.4 port 22: No route to host") == .networkUnreachable)
        #expect(UserFacingError.classifySSHStderr("kex_exchange_identification: read: Connection reset by peer") == .connectionReset)

        let ru = L10n(.ru)
        let en = L10n(.en)
        #expect(ru.errorMessage(.invalidIPAddress) == "Некорректный IP-адрес")
        #expect(en.errorMessage(.invalidIPAddress) == "Invalid IP address")
        #expect(ru.errorMessage(.hostNotFound) == "Сервер не найден — проверьте IP или домен")
        #expect(en.errorMessage(.hostNotFound) == "Host not found — check IP or domain")
        #expect(ru.errorMessage(.authenticationFailed) == "Неверный логин или пароль")
        #expect(en.errorMessage(.authenticationFailed) == "Invalid username or password")
        #expect(ru.stageDetail(.waitingForReboot(port: 48291, attempt: 3)) == "Ожидаем сервер, попытка подключения #3")
        #expect(en.stageDetail(.waitingForReboot(port: 48291, attempt: 3)) == "Waiting for server, attempt #3")
    }

    @Test("Shortened Step 1 inspection badge omits kernel and architecture and localizes IP label")
    func shortenedInspectionBadgeAndDynamicLogs() {
        let info = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.2 LTS",
            kernel: "6.8.0-55-generic",
            arch: "x86_64",
            clientPublicIPv4: "91.198.174.192"
        )
        let ruBadge = L10n(.ru).inspectionBadgeText(info)
        let enBadge = L10n(.en).inspectionBadgeText(info)
        #expect(ruBadge == "Ubuntu 24.04.2 LTS · Ваш IP: 91.198.174.192")
        #expect(enBadge == "Ubuntu 24.04.2 LTS · Your IP: 91.198.174.192")
        #expect(!ruBadge.contains("6.8.0"))
        #expect(!ruBadge.contains("x86_64"))

        let ruLog = L10n(.ru).logText(.rebootVerified(rebootNumber: 1))
        let enLog = L10n(.en).logText(.rebootVerified(rebootNumber: 1))
        #expect(ruLog != enLog)
        #expect(L10n(.ru).logText(.raw("custom remote line")) == "custom remote line")
    }

    @Test("Inspection detects clean VPS, previous bivlked installs, incomplete installs, and third-party awg0")
    func detectExistingAmneziaWGInstallations() {
        // 1. Clean VPS
        let cleanRaw = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_SSH_CLIENT=91.198.174.192 51234 22
        DZ_AWG_IF=0
        DZ_AWG_CONF=0
        DZ_AWG_SVC=0
        DZ_BIV_INIT=0
        DZ_BIV_MANAGE=0
        DZ_BIV_STATE=
        DZ_BIV_HELPERS=0
        DZ_BIV_VER=
        DZ_BIV_PROTO=
        DZ_BIV_LOCAL_INSTALLER=0
        DZ_AWG_KMOD=0
        DZ_AWG_PKGS=0
        DZ_AWG_DOCKER=0
        """
        let cleanInfo = HardeningScripts.parseInspectionOutput(cleanRaw)
        #expect(cleanInfo.existingInstallation.kind == .clean)
        #expect(cleanInfo.existingInstallation.isClean == true)
        #expect(cleanInfo.existingInstallation.artifacts.isEmpty)

        // 2. Previous bivlked installer (earlier version 5.14.0, AWG 2.0)
        let bivlkedRaw = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_SSH_CLIENT=91.198.174.192 51234 22
        DZ_AWG_IF=1
        DZ_AWG_CONF=1
        DZ_AWG_SVC=1
        DZ_BIV_INIT=1
        DZ_BIV_MANAGE=1
        DZ_BIV_STATE=
        DZ_BIV_HELPERS=1
        DZ_BIV_VER=5.14.0
        DZ_BIV_PROTO=2.0
        DZ_BIV_LOCAL_INSTALLER=1
        DZ_AWG_KMOD=1
        DZ_AWG_PKGS=1
        DZ_AWG_DOCKER=0
        """
        let bivInfo = HardeningScripts.parseInspectionOutput(bivlkedRaw)
        #expect(bivInfo.existingInstallation.kind == .bivlkedInstaller)
        #expect(bivInfo.existingInstallation.supportsBaseUninstall == true)
        #expect(bivInfo.existingInstallation.detectedVersion == "5.14.0")
        #expect(bivInfo.existingInstallation.detectedProtocol == "2.0")
        #expect(bivInfo.existingInstallation.artifacts.contains(.interfaceAwg0))
        #expect(bivInfo.existingInstallation.artifacts.contains(.bivlkedConfig))
        #expect(!L10n(.ru).p1UninstallBaseButton.contains("--uninstall"))
        #expect(!L10n(.en).p1UninstallBaseButton.contains("--uninstall"))
        #expect(L10n(.ru).p1ArtifactLabels(bivInfo.existingInstallation.artifacts).contains("Файлы установщика"))

        // 3. Incomplete bivlked installer (setup_state=2, no awg0 yet)
        let incompleteRaw = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_AWG_IF=0
        DZ_AWG_CONF=0
        DZ_BIV_INIT=1
        DZ_BIV_STATE=2
        """
        let incInfo = HardeningScripts.parseInspectionOutput(incompleteRaw)
        #expect(incInfo.existingInstallation.kind == .bivlkedIncomplete)
        #expect(incInfo.existingInstallation.setupState == 2)
        #expect(incInfo.existingInstallation.supportsBaseUninstall == true)

        // 4. Third-party AmneziaWG (awg0 + Docker container, no bivlked markers)
        let thirdPartyRaw = """
        DZ_OS_ID=ubuntu
        DZ_OS_VERSION=24.04
        DZ_OS_PRETTY=Ubuntu 24.04.2 LTS
        DZ_KERNEL=6.8.0-55-generic
        DZ_ARCH=x86_64
        DZ_AWG_IF=1
        DZ_AWG_CONF=0
        DZ_BIV_INIT=0
        DZ_BIV_MANAGE=0
        DZ_BIV_HELPERS=0
        DZ_AWG_DOCKER=1
        """
        let tpInfo = HardeningScripts.parseInspectionOutput(thirdPartyRaw)
        #expect(tpInfo.existingInstallation.kind == .thirdPartyAWG)
        #expect(tpInfo.existingInstallation.supportsBaseUninstall == false)
        #expect(tpInfo.existingInstallation.artifacts.contains(.interfaceAwg0))
        #expect(tpInfo.existingInstallation.artifacts.contains(.dockerContainer))
    }

    @Test("Cleanup scripts generate bivlked --uninstall and tailored SSH-safe third-party cleanup")
    func cleanupScriptsGeneration() {
        // 1. Official bivlked --uninstall script (strictly runs locally verified script without curl)
        let bivScript = HardeningScripts.buildBivlkedUninstallScript()
        #expect(bivScript.contains("test -x \"$SCRIPT\""))
        #expect(!bivScript.contains("curl"))
        #expect(bivScript.contains("--uninstall --yes --no-color"))
        #expect(bivScript.contains("ip link delete dev awg0"))
        #expect(bivScript.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
        #expect(!bivScript.contains("DZ_CLEANUP_OK=1"))

        // 2. Docker-only third-party cleanup should NOT include apt purge
        let dockerReport = ExistingInstallationReport(
            kind: .thirdPartyAWG,
            artifacts: [.dockerContainer]
        )
        let dockerScript = HardeningScripts.buildThirdPartyAWGCleanupScript(report: dockerReport)
        #expect(dockerScript.contains("docker rm -f"))
        #expect(!dockerScript.contains("purge -y amneziawg"))
        #expect(!dockerScript.contains("autoremove"))
        #expect(dockerScript.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
        #expect(!dockerScript.contains("DZ_CLEANUP_OK=1"))

        // 3. Full native third-party cleanup includes systemd, UFW, awg0, kmod, packages — NEVER apt autoremove
        let nativeReport = ExistingInstallationReport(
            kind: .thirdPartyAWG,
            artifacts: [.interfaceAwg0, .serverConf, .systemdService, .kernelModule, .amneziaPackages]
        )
        let nativeScript = HardeningScripts.buildThirdPartyAWGCleanupScript(report: nativeReport)
        #expect(nativeScript.contains("systemctl stop awg-quick@awg0"))
        #expect(nativeScript.contains("ip link delete dev awg0"))
        #expect(nativeScript.contains("modprobe -r amneziawg"))
        #expect(nativeScript.contains("apt-get -o DPkg::Lock::Timeout=300 purge -y amneziawg"))
        #expect(nativeScript.contains("dkms remove -m amneziawg"))
        #expect(!nativeScript.contains("docker rm -f"))
        #expect(!nativeScript.contains("autoremove"))
        #expect(nativeScript.contains("DZ_CLEANUP_SCRIPT_DONE=1"))
        #expect(!nativeScript.contains("DZ_CLEANUP_OK=1"))
    }

    @Test("APT prepare script supports resilient defaults + dpkg state repair without apt-get autoremove")
    func aptPrepareOrphanAutoremoveSafety() {
        let script = HardeningScripts.buildAptPrepareScript(
            refreshLists: false,
            repairDpkgState: true
        )
        #expect(script.contains("DEBIAN_FRONTEND=noninteractive"))
        #expect(script.contains("/etc/apt/apt.conf.d/99-deployzap-resilience.conf"))
        #expect(script.contains("dpkg --configure -a"))
        #expect(!script.contains("autoremove"))
        #expect(!script.contains("update --error-on=any"))
        #expect(!script.contains("full-upgrade"))
        #expect(script.contains("DZ_APT_READY=1"))
    }

    @Test("ServerHistoryStore caps at 5 servers, deduplicates hosts, and saves with chmod 600")
    func serverHistoryStoreCapAndPersistence() throws {
        let tempFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapHistoryTest-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempFile) }

        let store = ServerHistoryStore(fileURL: tempFile)
        for i in 1...7 {
            var cfg = DeployConfig()
            cfg.host = "10.0.0.\(i)"
            cfg.newSSHPort = "\(2200 + i)"
            let entry = ServerHistoryEntry(
                updatedAt: Date().addingTimeInterval(Double(i) * 10),
                status: i == 7 ? .failed(stageRaw: 6) : .completed,
                hardeningCompleted: true,
                config: cfg
            )
            _ = try store.upsertPersisting(entry)
        }

        let loaded = store.load()
        #expect(loaded.count == 5)
        #expect(loaded.first?.displayHost == "10.0.0.7")
        #expect(loaded.first?.status.resumeStage == .clientsAndExport)
        #expect(loaded.last?.displayHost == "10.0.0.3")

        // Updating an existing host moves it to top without creating a duplicate
        var dupCfg = DeployConfig()
        dupCfg.host = "10.0.0.4"
        let updated = try store.upsertPersisting(
            ServerHistoryEntry(updatedAt: Date().addingTimeInterval(200), status: .completed, hardeningCompleted: true, config: dupCfg)
        )
        #expect(updated.count == 5)
        #expect(updated.first?.displayHost == "10.0.0.4")

        let attrs = try FileManager.default.attributesOfItem(atPath: tempFile.path)
        let perms = attrs[.posixPermissions] as? Int
        #expect(perms == 0o600)
    }

    // MARK: - LocalExporter

    @Test("LocalExporter saves client files and chmod-600 server-access.txt")
    func localExporterWritesFilesAndAccessSummary() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("DeployZapExporterTest-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        var cfg = DeployConfig()
        cfg.host = "185.203.112.44"
        cfg.newRootPassword = "SuperStrongPassword!23"
        cfg.newSSHPort = "48291"
        cfg.exportFolderPath = tempDir.path
        cfg.clients = [ClientDevice(name: "iphone_1", type: .ios)]

        let validPNG = makeValidTestPNG()
        let expectedURI = makeValidTestVpnURI(host: "185.203.112.44")
        let mockDownloaded = DownloadedClientFiles(
            device: cfg.clients[0],
            confData: Data("[Interface]\nPrivateKey = TEST\nAddress = 10.9.9.2/32\n[Peer]\nPublicKey = SRVPUB\nEndpoint = 185.203.112.44:39743\n".utf8),
            confQRData: validPNG,
            vpnURIData: Data("\(expectedURI)\n".utf8),
            vpnURIQRData: validPNG
        )

        let result = try LocalExporter.exportAll(
            config: cfg,
            language: .ru,
            finalSSHPort: 48291,
            awgProtocol: "3.1",
            awgPort: 39743,
            awgSubnetCIDR: "10.9.9.0/24",
            clientIPv4Whitelisted: "91.198.174.192",
            ufwCleanedPort22: true,
            fail2banActive: true,
            downloadedClients: [mockDownloaded]
        )

        #expect(result.exportedClients.count == 1)
        #expect(result.exportedClients[0].vpnURIContent == expectedURI)
        let accessPath = try #require(result.serverAccessFilePath)
        let accessText = try String(contentsOfFile: accessPath, encoding: .utf8)
        #expect(accessText.contains("ssh -p 48291 root@185.203.112.44"))
        #expect(accessText.contains("SuperStrongPassword!23"))
        #expect(accessText.contains("10.9.9.0/24"))
        #expect(accessText.contains("91.198.174.192"))

        let attrs = try FileManager.default.attributesOfItem(atPath: accessPath)
        let perms = attrs[.posixPermissions] as? Int
        #expect(perms == 0o600)
    }

    @Test("Pass 2 APT pre-warm guards apt-get update behind apt-cache check and downloads PPA packages to cache")
    func aptPreparePrewarmScriptIncludesCacheDownloadAndSyntaxCheck() throws {
        let script = HardeningScripts.buildAptPrepareScript(
            refreshLists: true,
            repairDpkgState: false,
            prewarmAmneziaPackages: true
        )
        #expect(script.contains("if ! apt-cache show amneziawg-dkms >/dev/null 2>&1; then"))
        #expect(script.contains("for pkg in amneziawg-dkms amneziawg-tools amneziawg; do"))
        #expect(script.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true install -y -d --fix-missing $PREWARM_PKGS"))
        #expect(script.contains("DZ_APT_READY=1"))

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = ["-n"]
        let pipe = Pipe()
        proc.standardInput = pipe
        try proc.run()
        pipe.fileHandleForWriting.write(Data(script.utf8))
        pipe.fileHandleForWriting.closeFile()
        proc.waitUntilExit()
        #expect(proc.terminationStatus == 0)
    }

    @Test("CVE-2026-109518: upgradeAptSafely writes resilience drop-in BEFORE update/upgrade and preserves it on failure")
    func aptPrepareSafeAptUpgradeAndControlledRebootScriptSyntax() throws {
        let safeScript = HardeningScripts.buildAptPrepareScript(
            refreshLists: false,
            upgradeAptSafely: true
        )
        #expect(safeScript.contains("-o Acquire::Retries=0"))
        #expect(safeScript.contains("DZ_APT_OPTS+=(-o Acquire::ForceIPv4=true)"))
        #expect(safeScript.contains("update --error-on=any"))
        #expect(safeScript.contains("install -y --only-upgrade apt"))
        #expect(safeScript.contains("dpkg --compare-versions"))
        #expect(!safeScript.contains("rm -f /etc/apt/apt.conf.d/99-deployzap-resilience.conf"))
        #expect(safeScript.contains("Acquire::Retries \"0\";"))
        #expect(safeScript.contains("Acquire::ForceIPv4 \"true\";"))
        #expect(!safeScript.contains("Acquire::Retries \"5\""))
        #expect(!safeScript.contains("attempt\" -ge 2"))

        let confCallRange = try #require(safeScript.range(of: "\ndz_write_apt_resilience_dropin\n"))
        let upgradeRange = try #require(safeScript.range(of: "install -y --only-upgrade apt"))
        let compareCallRange = try #require(safeScript.range(of: "if ! dz_is_apt_patched"))
        #expect(confCallRange.lowerBound < upgradeRange.lowerBound)
        #expect(upgradeRange.lowerBound < compareCallRange.lowerBound)

        let f2bScript = HardeningScripts.buildFail2banApplyScript(jailLocalContent: "[DEFAULT]\nbantime = 31557600\n")
        #expect(f2bScript.contains("rm -f /etc/apt/apt.conf.d/99-deployzap-resilience.conf"))
        #expect(f2bScript.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true update -qq"))
        #expect(f2bScript.contains("apt-get -o DPkg::Lock::Timeout=300 -o Acquire::Retries=0 -o Acquire::ForceIPv4=true install -y -qq fail2ban"))

        let downloadScript = HardeningScripts.buildInstallerDownloadAndHashScript()
        #expect(downloadScript.contains("curl -4 --retry 4"))

        let finalizeScript = HardeningScripts.buildFinalizeBaseArtifactsScript(dnsCmd: nil)
        #expect(finalizeScript.contains("DZ_FINALIZE_STATE_PRESENT="))
        #expect(finalizeScript.contains("DZ_FINALIZE_INCOMPLETE=1"))
        #expect(finalizeScript.contains("test ! -e /etc/apt/apt.conf.d/99-deployzap-resilience.conf"))

        let rebootScript = HardeningScripts.buildControlledRebootScript()
        #expect(rebootScript.contains("DZ_REBOOT_TRIGGERED=1"))
        #expect(rebootScript.contains("systemctl reboot"))
        #expect(rebootScript.contains("reboot"))

        for script in [safeScript, f2bScript, downloadScript, finalizeScript, rebootScript] {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/bin/bash")
            proc.arguments = ["-n"]
            let pipe = Pipe()
            proc.standardInput = pipe
            try proc.run()
            pipe.fileHandleForWriting.write(Data(script.utf8))
            pipe.fileHandleForWriting.closeFile()
            proc.waitUntilExit()
            #expect(proc.terminationStatus == 0)
        }
    }

    @Test("Step 1 verification gate requires successful server inspection and drives unified bottom bar action")
    func step1VerificationGateRequiresSuccessfulInspectionAndDrivesBottomBarAction() {
        let cleanUbuntu24 = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: .clean
        )
        let nonRootUbuntu = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: false,
            existingInstallation: .clean
        )
        let unsupportedOS = ServerInspection(
            osID: "debian",
            osVersion: "12",
            osPrettyName: "Debian 12",
            kernel: "6.1.0",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: .clean
        )
        let thirdPartyAWG = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: ExistingInstallationReport(
                kind: .thirdPartyAWG,
                artifacts: [.serverConf]
            )
        )
        let bivlkedInstalled = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: ExistingInstallationReport(
                kind: .bivlkedInstaller,
                artifacts: [.bivlkedConfig]
            )
        )
        let manualIncomplete = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: ExistingInstallationReport(
                kind: .bivlkedIncomplete,
                artifacts: [.bivlkedSetupState],
                hasDeployZapInstaller: false
            )
        )
        let deployZapIncomplete = ServerInspection(
            osID: "ubuntu",
            osVersion: "24.04",
            osPrettyName: "Ubuntu 24.04.1 LTS",
            kernel: "6.8.0-48-generic",
            arch: "x86_64",
            clientPublicIPv4: "203.0.113.10",
            isRootUser: true,
            existingInstallation: ExistingInstallationReport(
                kind: .bivlkedIncomplete,
                artifacts: [.bivlkedSetupState],
                hasDeployZapInstaller: true
            )
        )

        // 1. Invalid credentials before test -> .testConnection, disabled
        #expect(!Step1VerificationGate.canProceed(
            isStep1Valid: false, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil
        ))
        let invalidAction = Step1VerificationGate.primaryAction(
            isStep1Valid: false, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil
        )
        #expect(invalidAction == .testConnection)
        #expect(!Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: false, isStep1Busy: false, action: invalidAction
        ))

        // 2. Valid credentials before test -> cannot proceed until Test Connection succeeds
        #expect(!Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil
        ))
        let untestedAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil
        )
        #expect(untestedAction == .testConnection)
        #expect(Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: false, action: untestedAction
        ))

        // 3. Testing in progress -> .testing, disabled
        let testingAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: true, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil
        )
        #expect(testingAction == .testing)
        #expect(!Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: true, action: testingAction
        ))

        // 4. Host key mismatch -> .trustChangedHostKey, enabled, blocks proceeding
        let mismatchErr = UserFacingError.hostKeyMismatch(host: "203.0.113.10", port: 22)
        #expect(!Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: mismatchErr, serverInspection: nil
        ))
        let mismatchAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: mismatchErr, serverInspection: nil
        )
        #expect(mismatchAction == .trustChangedHostKey)
        #expect(Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: false, action: mismatchAction
        ))

        // 5. Other SSH error (e.g. authenticationFailed) -> .testConnection, enabled, blocks proceeding
        let authErrAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: .authenticationFailed, serverInspection: nil
        )
        #expect(authErrAction == .testConnection)
        #expect(Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: false, action: authErrAction
        ))

        // 6. Clean root Ubuntu 24.04 inspection -> .proceedNext, enabled, canProceed == true
        #expect(Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: cleanUbuntu24
        ))
        let verifiedAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: cleanUbuntu24
        )
        #expect(verifiedAction == .proceedNext)
        #expect(Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: false, action: verifiedAction
        ))

        // 7. Non-root, unsupported OS, thirdPartyAWG, bivlkedInstaller, manual incomplete -> blocked
        for blocked in [nonRootUbuntu, unsupportedOS, thirdPartyAWG, bivlkedInstalled, manualIncomplete] {
            #expect(!Step1VerificationGate.canProceed(
                isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
                sshTestError: nil, serverInspection: blocked
            ))
            #expect(Step1VerificationGate.primaryAction(
                isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
                sshTestError: nil, serverInspection: blocked
            ) == .testConnection)
        }

        // 8. DeployZap-owned incomplete installation -> allowed to proceed
        #expect(Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: deployZapIncomplete
        ))
        #expect(Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: deployZapIncomplete
        ) == .proceedNext)

        // 9. Server cleanup running -> blocked and CTA disabled
        #expect(!Step1VerificationGate.canProceed(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: true,
            sshTestError: nil, serverInspection: cleanUbuntu24
        ))
        let busyCleanAction = Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: true,
            sshTestError: nil, serverInspection: cleanUbuntu24
        )
        #expect(!Step1VerificationGate.isPrimaryActionEnabled(
            isStep1Valid: true, isStep1Busy: true, action: busyCleanAction
        ))

        // 10. Pending Resume requires valid verified SSH inspection (closes Step 1 resume bypass),
        // permits late-stage bivlked/deployZap artifacts, blocks thirdPartyAWG / hostKeyMismatch,
        // and disables default Return shortcut on trustChangedHostKey / testing.
        #expect(!Step1VerificationGate.canResumePending(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: nil, serverInspection: nil, hasPendingResume: true
        ))
        #expect(!Step1VerificationGate.canResumePending(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: mismatchErr, serverInspection: cleanUbuntu24, hasPendingResume: true
        ))
        #expect(Step1VerificationGate.primaryAction(
            isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
            sshTestError: mismatchErr, serverInspection: nil, hasPendingResume: true
        ) == .trustChangedHostKey)
        for blockedResume in [nonRootUbuntu, unsupportedOS, thirdPartyAWG] {
            #expect(!Step1VerificationGate.canResumePending(
                isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
                sshTestError: nil, serverInspection: blockedResume, hasPendingResume: true
            ))
        }
        for validResume in [cleanUbuntu24, bivlkedInstalled, manualIncomplete, deployZapIncomplete] {
            #expect(Step1VerificationGate.canResumePending(
                isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
                sshTestError: nil, serverInspection: validResume, hasPendingResume: true
            ))
            #expect(Step1VerificationGate.primaryAction(
                isStep1Valid: true, isTestingSSH: false, isCleaningServer: false,
                sshTestError: nil, serverInspection: validResume, hasPendingResume: true
            ) == .resumeDeployment)
        }
        #expect(!Step1VerificationGate.allowsDefaultKeyboardShortcut(for: .trustChangedHostKey))
        #expect(!Step1VerificationGate.allowsDefaultKeyboardShortcut(for: .testing))
        #expect(Step1VerificationGate.allowsDefaultKeyboardShortcut(for: .testConnection))
        #expect(Step1VerificationGate.allowsDefaultKeyboardShortcut(for: .resumeDeployment))
        #expect(Step1VerificationGate.allowsDefaultKeyboardShortcut(for: .proceedNext))
    }

    @Test("Wizard steps use 1-based display numbering (1-7) and step-name cross-references")
    func wizardStepDisplayNumberingAndL10nReferences() {
        #expect(WizardStep.allCases.map(\.displayNumber) == [1, 2, 3, 4, 5, 6, 7])
        let ru = L10n(.ru)
        let en = L10n(.en)
        #expect(ru.stepProgress(.welcome) == "Шаг 1 из 7")
        #expect(en.stepProgress(.welcome) == "Step 1 of 7")
        #expect(ru.stepProgress(.summary) == "Шаг 7 из 7")
        #expect(en.stepProgress(.summary) == "Step 7 of 7")
        #expect(ru.p2AccessSaveDisabledNote.contains("шаге «Устройства»"))
        #expect(!ru.p2AccessSaveDisabledNote.contains("Шаге 4"))
        #expect(en.errorMessage(.thirdPartyAWGBlocked).contains("Server step"))
        #expect(!en.errorMessage(.thirdPartyAWGBlocked).contains("Step 1"))
    }
}
