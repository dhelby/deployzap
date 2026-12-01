import SwiftUI
import DeployZapCore

struct Step4ClientsExportView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }
    private var primaryColor: Color { DZTheme.textPrimary(for: scheme, contrast: contrast) }
    private var secondaryColor: Color { DZTheme.textSecondary(for: scheme, contrast: contrast) }
    private var subtleTextColor: Color { DZTheme.textSubtle(for: scheme, contrast: contrast) }
    private var dividerColor: Color { DZTheme.border(for: scheme, highContrast: contrast == .increased) }

    private var duplicateClientNames: Set<String> {
        var counts: [String: Int] = [:]
        for client in vm.config.clients {
            let key = client.name.lowercased()
            counts[key, default: 0] += 1
        }
        return Set(counts.filter { $0.value > 1 }.keys)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            devicesCard

            HStack(alignment: .top, spacing: 14) {
                exportCard
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                launchSummaryCard
                    .frame(width: 290)
                    .frame(maxHeight: .infinity, alignment: .top)
            }
            .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: - Card 1: Client Devices

    private var devicesCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    DZSectionLabel("\(l10n.p4DevicesCardTitle) (\(vm.config.clients.count))")
                    Spacer()
                    Menu {
                        ForEach(ClientDeviceType.allCases) { type in
                            Button {
                                vm.addClient(type: type)
                            } label: {
                                Label(type.label(lang: vm.language), systemImage: type.sfSymbol)
                            }
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "plus")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p4AddDevice)
                                .font(DZFont.controlSemibold)
                                .lineLimit(1)
                        }
                        .foregroundStyle(primaryColor)
                        .padding(.horizontal, 11)
                        .frame(minHeight: 26)
                        .dzLiquidGlass(
                            .interactive,
                            fallbackFill: DZTheme.chromeOpaqueBackground(for: scheme),
                            in: Capsule(style: .continuous)
                        )
                    }
                    .menuStyle(.borderlessButton)
                    .fixedSize()
                }

                VStack(spacing: 8) {
                    ForEach($vm.config.clients) { $client in
                        clientRow(client: $client)
                    }
                }

                if vm.config.clients.count > vm.config.maxClientsForTunnelSubnet {
                    DZBadge(
                        l10n.p4TooManyClientsWarn(
                            maxClients: vm.config.maxClientsForTunnelSubnet,
                            subnet: vm.config.tunnelSubnet
                        ),
                        icon: "exclamationmark.triangle.fill",
                        tone: .error,
                        lineLimit: 2
                    )
                }

                HStack(spacing: 6) {
                    Image(systemName: "sparkles")
                        .font(.system(size: 12, weight: .medium))
                    Text(l10n.p4BundledRemovalNote)
                        .font(DZFont.caption)
                }
                .foregroundStyle(secondaryColor)
                .padding(.top, 2)
            }
        }
    }

    private func clientRow(client: Binding<ClientDevice>) -> some View {
        let current = client.wrappedValue
        let isDuplicate = !current.name.isEmpty && duplicateClientNames.contains(current.name.lowercased())
        let hasNameError = !current.isValidName || isDuplicate
        let tip = current.type.compatibilityTip(lang: vm.language, protocolVersion: vm.config.protocolVersion)
        let isQuietMacTip = (current.type == .macos && vm.config.disableCPS)
        let effectiveFormats = current.type.effectiveFormatSummary(
            saveConf: vm.config.saveConfFiles,
            saveQRAndVpnURI: vm.config.saveQRAndVpnURI
        )
        let typeBinding = Binding<ClientDeviceType>(
            get: { current.type },
            set: { vm.updateClientType(id: current.id, newType: $0) }
        )

        return DZSubtleCard(padding: 12) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .center, spacing: 8) {
                    DZIconTile(
                        size: 30,
                        cornerRadius: 8,
                        icon: current.type.sfSymbol,
                        iconSize: 13,
                        tint: DZTheme.accent(for: scheme, contrast: contrast)
                    )

                    TextField("", text: client.name)
                        .dzInputField()
                        .frame(minWidth: 112, maxWidth: .infinity)
                        .accessibilityLabel("\(l10n.p4DeviceNameAccessibility): \(current.name)")

                    Picker("", selection: typeBinding) {
                        ForEach(ClientDeviceType.allCases) { type in
                            Text(type.shortLabel(lang: vm.language))
                                .tag(type)
                        }
                    }
                    .labelsHidden()
                    .pickerStyle(.menu)
                    .controlSize(.regular)
                    .frame(width: 142)
                    .accessibilityLabel("\(l10n.p4DeviceTypeAccessibility): \(current.name)")

                    DZBadge(effectiveFormats, tone: .neutral, monospaced: true, fixedWidth: 174)

                    Button {
                        vm.removeClient(id: current.id)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .buttonStyle(DZIconButtonStyle(compact: true))
                    .disabled(vm.config.clients.count <= 1)
                    .help(l10n.p4RemoveDeviceAccessibility)
                    .accessibilityLabel("\(l10n.p4RemoveDeviceAccessibility): \(current.name)")
                }

                if hasNameError {
                    VStack(alignment: .leading, spacing: 4) {
                        if !current.isValidName {
                            HStack(spacing: 5) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.system(size: 12, weight: .semibold))
                                Text(l10n.p4InvalidNameWarn)
                                    .font(DZFont.captionMedium)
                            }
                            .foregroundStyle(DZTheme.errColor(for: scheme))
                        }

                        if isDuplicate {
                            HStack(spacing: 5) {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .font(.system(size: 12, weight: .semibold))
                                Text(l10n.p4DuplicateNameWarn)
                                    .font(DZFont.captionMedium)
                            }
                            .foregroundStyle(DZTheme.errColor(for: scheme))
                        }
                    }
                    .padding(.leading, 38)
                }

                if let tip {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "info.circle.fill")
                            .font(.system(size: 12, weight: .medium))
                            .padding(.top, 2)
                        Text(tip)
                            .font(DZFont.caption)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .foregroundStyle(isQuietMacTip ? subtleTextColor : DZTheme.accent(for: scheme, contrast: contrast))
                    .padding(.leading, 38)
                }
            }
        }
    }

    // MARK: - Card 2: Local Export on Mac

    private var exportCard: some View {
        let isFolderEmpty = vm.config.exportFolderPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let noExportSelected = !vm.config.saveServerAccessFile && !vm.config.saveConfFiles && !vm.config.saveQRAndVpnURI

        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                DZSectionLabel(l10n.p4ExportCardTitle)

                VStack(alignment: .leading, spacing: 6) {
                    Text(l10n.p4FolderLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)

                    HStack(spacing: 8) {
                        TextField("", text: $vm.config.exportFolderPath)
                            .dzInputField()
                            .accessibilityLabel(l10n.p4FolderLabel)
                            .onChange(of: vm.config.exportFolderPath) { _, _ in
                                vm.markExportFolderEdited()
                            }

                        Button(l10n.chooseFolder) {
                            vm.chooseExportFolder()
                        }
                        .buttonStyle(DZSecondaryButtonStyle())
                        .fixedSize()
                    }

                    if isFolderEmpty {
                        DZBadge(
                            l10n.p4ExportEmptyFolderWarn,
                            icon: "exclamationmark.triangle.fill",
                            tone: .error
                        )
                    } else if !vm.isExportFolderWritable {
                        DZBadge(
                            l10n.p4ExportFolderNotWritableWarn,
                            icon: "exclamationmark.triangle.fill",
                            tone: .error,
                            lineLimit: 2
                        )
                    }
                }

                DZSubtleCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        DZToggleRow(
                            title: l10n.p4SaveAccessToggle,
                            isOn: $vm.config.saveServerAccessFile
                        )
                        if !vm.config.saveServerAccessFile && vm.config.changeRootPassword {
                            DZStatusBanner(tone: .warning) {
                                VStack(alignment: .leading, spacing: 8) {
                                    HStack(alignment: .top, spacing: 8) {
                                        Image(systemName: "exclamationmark.triangle.fill")
                                            .font(.system(size: 13, weight: .semibold))
                                            .foregroundStyle(DZTheme.warnColor(for: scheme))
                                            .padding(.top, 1)
                                        Text(l10n.p4PasswordSaveDisabledWarning)
                                            .font(DZFont.captionMedium)
                                            .foregroundStyle(DZTheme.warnColor(for: scheme))
                                            .fixedSize(horizontal: false, vertical: true)
                                    }
                                    Button {
                                        vm.copyToClipboard(vm.config.newRootPassword, toast: .copiedPassword)
                                    } label: {
                                        HStack(spacing: 5) {
                                            Image(systemName: "doc.on.doc")
                                                .font(.system(size: 12, weight: .semibold))
                                            Text(l10n.p4CopyNewPasswordButton)
                                                .lineLimit(1)
                                        }
                                    }
                                    .buttonStyle(DZSecondaryButtonStyle())
                                    .disabled(vm.config.newRootPassword.isEmpty)
                                    .fixedSize()
                                }
                            }
                        }
                        Divider()
                            .overlay(dividerColor)
                        DZToggleRow(
                            title: l10n.p4SaveConfToggle,
                            isOn: $vm.config.saveConfFiles
                        )
                        Divider()
                            .overlay(dividerColor)
                        DZToggleRow(
                            title: l10n.p4SaveQRVpnToggle,
                            isOn: $vm.config.saveQRAndVpnURI
                        )
                    }
                }

                if noExportSelected {
                    DZBadge(
                        l10n.p4ExportNothingSelectedWarn,
                        icon: "exclamationmark.triangle.fill",
                        tone: .error
                    )
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
    }

    // MARK: - Card 3: Compact Pre-Launch Summary

    private var launchSummaryCard: some View {
        let initialPort = vm.effectiveStep1SSHPort ?? vm.config.initialSSHPortNumber ?? 22
        let targetPort = vm.config.targetSSHPortNumber ?? initialPort
        let sshPortText = (vm.config.changeSSHPort && targetPort != initialPort)
            ? ":\(initialPort) → :\(targetPort)"
            : ":\(initialPort)"
        let passText = vm.config.changeRootPassword
            ? l10n.p4LaunchSummaryPasswordRotated
            : l10n.p4LaunchSummaryPasswordUnchanged

        let udpText: String = {
            switch vm.config.awgPortMode {
            case .random: return l10n.p4LaunchSummaryPortRandom
            case .port443: return "UDP :443"
            case .custom: return "UDP :\(vm.config.customAWGPort)"
            }
        }()

        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                DZSectionLabel(l10n.p4LaunchSummaryTitle)

                VStack(alignment: .leading, spacing: 7) {
                    summaryRow(
                        label: l10n.p4LaunchSummaryServer,
                        value: vm.config.trimmedHost.isEmpty ? "—" : vm.config.trimmedHost,
                        mono: true
                    )
                    Divider()
                        .overlay(dividerColor)
                    summaryRow(
                        label: l10n.p4LaunchSummarySSH,
                        value: "\(sshPortText) · \(passText)",
                        mono: false
                    )
                    Divider()
                        .overlay(dividerColor)
                    summaryRow(
                        label: l10n.p4LaunchSummaryProtocol,
                        value: "AmneziaWG \(vm.config.protocolVersion.rawValue) · \(udpText)",
                        mono: false
                    )
                }

                Spacer(minLength: 6)

                DZSubtleCard(padding: 10) {
                    Text(l10n.p4LaunchSummaryCleanupNote)
                        .font(DZFont.caption)
                        .foregroundStyle(subtleTextColor)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private func summaryRow(label: String, value: String, mono: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label)
                .font(DZFont.fieldLabel)
                .foregroundStyle(secondaryColor)
                .fixedSize()
            Spacer(minLength: 6)
            Text(verbatim: value)
                .font(mono ? DZFont.metaMono : DZFont.captionMedium)
                .foregroundStyle(primaryColor)
                .multilineTextAlignment(.trailing)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}
