import SwiftUI
import DeployZapCore

struct Step6SummaryView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }
    private var primaryColor: Color { DZTheme.textPrimary(for: scheme, contrast: contrast) }
    private var secondaryColor: Color { DZTheme.textSecondary(for: scheme, contrast: contrast) }

    var body: some View {
        if let res = vm.deploymentResult {
            VStack(alignment: .leading, spacing: 14) {
                celebrationCard(res)

                HStack(alignment: .top, spacing: 12) {
                    accessCard(res)
                    securityCard(res)
                }
                .fixedSize(horizontal: false, vertical: true)

                clientsGridCard(res)
            }
            .sheet(item: $vm.selectedQRArtifact, onDismiss: {
                vm.closeQRModal()
            }) { artifact in
                qrModalSheet(for: artifact)
            }
        } else {
            missingResultFallbackCard
        }
    }

    private var missingResultFallbackCard: some View {
        DZCard(padding: 20) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 12) {
                    DZIconTile(
                        size: 40,
                        cornerRadius: 10,
                        icon: "exclamationmark.triangle.fill",
                        iconSize: 18,
                        tint: DZTheme.warnColor(for: scheme),
                        bordered: true
                    )
                    VStack(alignment: .leading, spacing: 3) {
                        Text(l10n.p6NoResultTitle)
                            .font(DZFont.heroTitle)
                            .foregroundStyle(primaryColor)
                        Text(l10n.p6NoResultSubtitle)
                            .font(DZFont.caption)
                            .foregroundStyle(secondaryColor)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }

                Button(l10n.p6NoResultAction) {
                    vm.currentStep = .serverAccess
                }
                .buttonStyle(DZSecondaryButtonStyle())
            }
        }
    }

    // MARK: - Top Celebration Card

    private func celebrationCard(_ res: DeploymentResult) -> some View {
        DZCard(padding: 16) {
            HStack(spacing: 14) {
                DZIconTile(
                    size: 44,
                    cornerRadius: 12,
                    icon: "checkmark.seal.fill",
                    iconSize: 20,
                    tint: DZTheme.okColor(for: scheme),
                    bordered: true
                )

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 8) {
                        Text(verbatim: res.serverName)
                            .font(DZFont.heroTitle)
                            .foregroundStyle(primaryColor)
                            .lineLimit(1)
                        Text(verbatim: res.host)
                            .font(DZFont.metaMonoMedium)
                            .foregroundStyle(secondaryColor)
                            .lineLimit(1)
                    }

                    Button {
                        vm.openExportFolderInFinder()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "folder")
                                .font(.system(size: 12, weight: .medium))
                            Text(verbatim: res.exportDirectory)
                                .font(DZFont.metaMono)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        .foregroundStyle(DZTheme.accent(for: scheme, contrast: contrast))
                    }
                    .buttonStyle(.plain)
                    .help(l10n.openInFinder)
                }

                Spacer(minLength: 8)

                HStack(spacing: 8) {
                    Button {
                        vm.saveFullLogToTxt()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "square.and.arrow.down")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p5SaveLogTxtButton)
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(DZSecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .disabled(vm.logs.isEmpty)

                    DZBadge(l10n.p6StatusBadge, icon: "checkmark.shield.fill", tone: .ok)
                        .fixedSize()
                }
            }
        }
    }

    // MARK: - Two-Column Details

    private func accessCard(_ res: DeploymentResult) -> some View {
        let sshTarget = "\(res.rootUser)@\(res.host):\(res.finalSSHPort)"
        let sshCommand = "ssh -p \(res.finalSSHPort) \(res.rootUser)@\(res.host)"
        let maskedPassword = String(repeating: "•", count: min(16, max(10, res.finalRootPassword.count)))

        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    DZSectionLabel(l10n.p6AccessCardTitle)
                    Spacer(minLength: 4)
                    if res.serverAccessFilePath != nil {
                        HStack(spacing: 4) {
                            Image(systemName: "checkmark")
                                .font(.system(size: 12, weight: .bold))
                            Text(verbatim: l10n.p6AccessFileCompact)
                                .lineLimit(1)
                        }
                        .font(DZFont.microSemibold)
                        .foregroundStyle(DZTheme.okColor(for: scheme))
                    }
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(l10n.p6SSHLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)
                    Text(verbatim: sshTarget)
                        .font(DZFont.valueMono)
                        .foregroundStyle(primaryColor)
                        .textSelection(.enabled)
                }

                VStack(alignment: .leading, spacing: 5) {
                    Text(l10n.p6PasswordLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)

                    HStack(spacing: 6) {
                        Text(verbatim: vm.showSummaryPassword ? res.finalRootPassword : maskedPassword)
                            .font(DZFont.valueMono)
                            .foregroundStyle(primaryColor)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)

                        Spacer(minLength: 4)

                        Button {
                            vm.showSummaryPassword.toggle()
                        } label: {
                            Image(systemName: vm.showSummaryPassword ? "eye.slash" : "eye")
                                .font(.system(size: 12, weight: .medium))
                        }
                        .buttonStyle(DZIconButtonStyle(compact: true))
                        .help(vm.showSummaryPassword ? l10n.hide : l10n.show)
                        .accessibilityLabel(vm.showSummaryPassword ? l10n.hide : l10n.show)

                        Button {
                            vm.copyToClipboard(res.finalRootPassword, toast: .copiedPassword)
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 12, weight: .medium))
                        }
                        .buttonStyle(DZIconButtonStyle(compact: true))
                        .help(l10n.copy)
                        .accessibilityLabel(l10n.copy)
                    }
                }

                Spacer(minLength: 0)

                Button {
                    vm.copyToClipboard(sshCommand, toast: .copiedSSH)
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: "terminal")
                            .font(.system(size: 12, weight: .semibold))
                        Text(l10n.p6CopySSHCommand)
                            .lineLimit(1)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(DZSecondaryButtonStyle())
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private func securityCard(_ res: DeploymentResult) -> some View {
        let f2bSummary = l10n.p6Fail2banSummary(
            banTime: res.fail2banBanTime,
            maxRetry: res.fail2banMaxRetry,
            findTime: res.fail2banFindTime
        )
        let exclusions = HardeningScripts.formatFail2banExclusions(
            awgSubnetCIDR: res.awgSubnetCIDR,
            clientIPv4: res.clientIPv4Whitelisted,
            extraIgnoreIPs: res.fail2banExtraIgnoreIPs
        )

        let ufwUnconfirmed = res.finalSSHPort != 22 && !res.ufwCleanedPort22
        let ufwStatusText = res.ufwCleanedPort22
            ? l10n.p6UFWPort22Removed
            : (ufwUnconfirmed ? l10n.p6UFWPort22Unconfirmed : l10n.p6UFWPort22Kept)
        let ufwStatusIcon = ufwUnconfirmed ? "exclamationmark.triangle.fill" : "checkmark"
        let ufwStatusColor = res.ufwCleanedPort22
            ? DZTheme.okColor(for: scheme)
            : (ufwUnconfirmed ? DZTheme.warnColor(for: scheme) : DZTheme.accent(for: scheme, contrast: contrast))

        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 8) {
                    DZSectionLabel(l10n.p6SecurityCardTitle)
                    Spacer(minLength: 4)
                    HStack(spacing: 4) {
                        Image(systemName: ufwStatusIcon)
                            .font(.system(size: 12, weight: .bold))
                        Text(ufwStatusText)
                            .lineLimit(1)
                    }
                    .font(DZFont.microSemibold)
                    .foregroundStyle(ufwStatusColor)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(l10n.p6ProtocolPortLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)
                    Text(verbatim: "AmneziaWG \(res.awgProtocol)")
                        .font(DZFont.bodySemibold)
                        .foregroundStyle(primaryColor)
                    Text(verbatim: "UDP :\(res.awgPort) · \(res.awgSubnetCIDR)")
                        .font(DZFont.metaMono)
                        .foregroundStyle(secondaryColor)
                        .textSelection(.enabled)
                }

                VStack(alignment: .leading, spacing: 4) {
                    HStack(spacing: 6) {
                        Text(l10n.p6Fail2banLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        if res.fail2banActive {
                            Circle()
                                .fill(DZTheme.okColor(for: scheme))
                                .frame(width: 6, height: 6)
                        }
                    }
                    Text(f2bSummary)
                        .font(DZFont.bodyMedium)
                        .foregroundStyle(primaryColor)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 4) {
                    Text(l10n.p6ExclusionsLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)
                    Text(verbatim: exclusions)
                        .font(DZFont.metaMono)
                        .foregroundStyle(primaryColor)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 0)
            }
            .frame(maxHeight: .infinity, alignment: .topLeading)
        }
    }

    // MARK: - Bottom Exported Clients (Unified Full-Width Aligned List)

    private func clientsGridCard(_ res: DeploymentResult) -> some View {
        let clients = res.exportedClients
        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                DZSectionLabel("\(l10n.p6ClientsCardTitle) (\(clients.count))")

                VStack(spacing: 8) {
                    ForEach(clients) { client in
                        exportedClientRow(client, res: res)
                    }
                }
            }
        }
    }

    private func exportedClientRow(_ client: ExportedClientArtifact, res: DeploymentResult) -> some View {
        let canShowQR = (client.confQRPath ?? client.confPath ?? client.vpnURIQRPath) != nil || client.vpnURIContent != nil
        let effectiveFormats = client.deviceType.effectiveFormatSummary(
            saveConf: res.savedConfFiles,
            saveQRAndVpnURI: res.savedQRAndVpnURI
        )

        return DZSubtleCard(padding: 12) {
            HStack(alignment: .center, spacing: 10) {
                DZIconTile(
                    size: 30,
                    cornerRadius: 8,
                    icon: client.deviceType.sfSymbol,
                    iconSize: 13,
                    tint: DZTheme.accent(for: scheme, contrast: contrast)
                )

                Text(verbatim: client.name)
                    .font(DZFont.valueMono)
                    .foregroundStyle(primaryColor)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(minWidth: 140, alignment: .leading)

                DZBadge(effectiveFormats, tone: .neutral, monospaced: true)
                    .fixedSize()
                    .frame(maxWidth: .infinity, alignment: .leading)

                HStack(spacing: 6) {
                    Button {
                        vm.openQRModal(for: client)
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "qrcode")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p6QRButton)
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(DZSecondaryButtonStyle(compact: true))
                    .frame(width: 98)
                    .disabled(!canShowQR)

                    if let vpnURI = client.vpnURIContent, !vpnURI.isEmpty {
                        Button {
                            vm.copyToClipboard(vpnURI, toast: .copiedVpn)
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "link")
                                    .font(.system(size: 12, weight: .semibold))
                                Text(verbatim: "vpn://")
                                    .lineLimit(1)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(DZSecondaryButtonStyle(compact: true))
                        .frame(width: 96)
                        .help(l10n.p6CopyVpnButton)
                    } else {
                        Color.clear
                            .frame(width: 96, height: 26)
                    }
                }
            }
        }
    }

    // MARK: - QR Modal Sheet

    private func qrModalSheet(for artifact: ExportedClientArtifact) -> some View {
        let qrImage = vm.selectedQRImage
        let isVpnURI = vm.qrModalShowsVpnURI
        let subtleText = DZTheme.textSubtle(for: scheme, contrast: contrast)

        return ZStack {
            DZAmbientCanvasBackground()

            VStack(spacing: 16) {
                VStack(spacing: 6) {
                    HStack(spacing: 8) {
                        Image(systemName: artifact.deviceType.sfSymbol)
                            .font(.system(size: 14, weight: .semibold))
                            .foregroundStyle(DZTheme.accent(for: scheme, contrast: contrast))
                        Text(verbatim: artifact.name)
                            .font(DZFont.heroMono)
                            .foregroundStyle(primaryColor)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }

                    Text(isVpnURI ? l10n.p6QRModalSubtitle : l10n.p6QRModalConfSubtitle)
                        .font(DZFont.body)
                        .foregroundStyle(secondaryColor)
                        .multilineTextAlignment(.center)
                }

                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(Color.white)
                        .overlay(
                            RoundedRectangle(cornerRadius: 12, style: .continuous)
                                .strokeBorder(DZTheme.border(for: scheme, highContrast: contrast == .increased), lineWidth: 1)
                        )
                        .shadow(color: .black.opacity(0.08), radius: 12, y: 4)

                    if let qrImage {
                        Image(nsImage: qrImage)
                            .interpolation(.none)
                            .resizable()
                            .scaledToFit()
                            .frame(width: 204, height: 204)
                            .padding(16)
                    } else {
                        let lightSubtle = DZTheme.textSecondary(for: .light, contrast: contrast)
                        VStack(spacing: 10) {
                            Image(systemName: "qrcode")
                                .font(.system(size: 52))
                                .foregroundStyle(lightSubtle)
                            Text(l10n.p6QRUnavailable)
                                .font(DZFont.caption)
                                .foregroundStyle(lightSubtle)
                                .multilineTextAlignment(.center)
                        }
                        .padding(24)
                    }
                }
                .frame(width: 236, height: 236)

                if let vpnURI = artifact.vpnURIContent, !vpnURI.isEmpty {
                    DZSubtleCard(padding: 12) {
                        HStack(spacing: 8) {
                            Text(verbatim: vpnURI)
                                .font(DZFont.metaMono)
                                .foregroundStyle(subtleText)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)

                            Spacer(minLength: 4)

                            Button {
                                vm.copyFromQRModal(vpnURI)
                            } label: {
                                HStack(spacing: 4) {
                                    if vm.qrModalCopied {
                                        Image(systemName: "checkmark")
                                            .font(.system(size: 12, weight: .bold))
                                            .foregroundStyle(DZTheme.okColor(for: scheme))
                                    }
                                    Text(vm.qrModalCopied ? l10n.p6CopiedInline : l10n.copy)
                                        .lineLimit(1)
                                }
                            }
                            .buttonStyle(DZSecondaryButtonStyle(compact: true))
                            .fixedSize()
                        }
                    }
                }

                Button {
                    vm.selectedQRArtifact = nil
                } label: {
                    Text(l10n.close)
                        .frame(minWidth: 100)
                }
                .buttonStyle(DZSecondaryButtonStyle())
                .keyboardShortcut(.cancelAction)
            }
            .padding(24)
        }
        .foregroundStyle(primaryColor)
        .frame(width: 364)
    }
}
