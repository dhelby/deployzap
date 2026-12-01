import SwiftUI
import DeployZapCore

struct Step3VPNConfigView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }
    private var secondaryColor: Color { DZTheme.textSecondary(for: scheme, contrast: contrast) }
    private var subtleTextColor: Color { DZTheme.textSubtle(for: scheme, contrast: contrast) }
    private var dividerColor: Color { DZTheme.border(for: scheme, highContrast: contrast == .increased) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            baseSettingsCard
            fail2banSummaryCard
            advancedSettingsCard
        }
    }

    // MARK: - Card 1: Base AmneziaWG Configuration

    private var baseSettingsCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                DZSectionLabel(l10n.p3BaseCardTitle)

                // Row 1: Protocol Version (50%) + Obfuscation Preset (50%)
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3ProtocolLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        DZSegmentedControl(
                            options: AWGProtocolVersion.allCases,
                            selection: $vm.config.protocolVersion
                        ) { $0 == .v31 ? "AWG 3.1" : "AWG 2.0" }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3PresetLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        DZSegmentedControl(
                            options: AWGPreset.allCases,
                            selection: $vm.config.obfuscationPreset
                        ) { $0 == .default ? l10n.p3PresetDefault : l10n.p3PresetMobile }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // Row 2: Server UDP Port (50%) + Server Name (50%) — shares exact vertical axis with Row 1
                HStack(alignment: .top, spacing: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3UDPPortLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)

                        DZSegmentedControl(
                            options: AWGPortMode.allCases,
                            selection: $vm.config.awgPortMode
                        ) { mode in
                            switch mode {
                            case .random: return l10n.p3PortAuto
                            case .port443: return "443"
                            case .custom: return l10n.p3PortCustom
                            }
                        }

                        if vm.config.awgPortMode == .custom {
                            TextField("39743", text: $vm.config.customAWGPort)
                                .dzInputField()
                                .padding(.top, 2)
                            if vm.config.customAWGPortNumber == nil {
                                DZBadge(
                                    l10n.p3InvalidPortWarn,
                                    icon: "exclamationmark.triangle.fill",
                                    tone: .error
                                )
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3ServerNameLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        TextField("DeployZap VPN", text: $vm.config.serverName)
                            .dzInputField(monospaced: false)
                        if vm.config.serverName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                            DZBadge(
                                l10n.p3EmptyServerNameWarn,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error
                            )
                        } else if !DeployConfig.isValidServerName(vm.config.serverName) {
                            DZBadge(
                                l10n.p3ServerNameTooLongWarn,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error
                            )
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                // Row 3: Traffic Routing + Custom CIDRs
                VStack(alignment: .leading, spacing: 6) {
                    Text(l10n.p3RoutingLabel)
                        .font(DZFont.fieldLabel)
                        .foregroundStyle(secondaryColor)

                    DZSegmentedControl(
                        options: AWGRoutingMode.allCases,
                        selection: $vm.config.routingMode
                    ) { mode in
                        switch mode {
                        case .all: return l10n.p3RouteAll
                        case .amnezia: return l10n.p3RouteAmnezia
                        case .custom: return l10n.p3RouteCustom
                        }
                    }

                    if vm.config.routingMode == .custom {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p3CustomCIDRsLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField(l10n.p3CustomCIDRsPlaceholder, text: $vm.config.customRouteCIDRs)
                                .dzInputField()
                            if !DeployConfig.isValidCustomRouteCIDRs(vm.config.customRouteCIDRs) {
                                DZBadge(
                                    l10n.p3InvalidRoutesWarn,
                                    icon: "exclamationmark.triangle.fill",
                                    tone: .error
                                )
                            }
                        }
                        .padding(.top, 4)
                    }
                }

                if vm.config.hasPortConflictWithAWG {
                    DZBadge(
                        l10n.p3PortConflictError,
                        icon: "xmark.octagon.fill",
                        tone: .error
                    )
                }

                Divider()
                    .overlay(dividerColor)

                DZToggleRow(
                    title: l10n.p3CleanPackagesLabel,
                    isOn: $vm.config.cleanUbuntuPackages
                )
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: vm.config.awgPortMode)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: vm.config.routingMode)
    }

    // MARK: - Card 2: Fail2ban Overview Chips

    private var fail2banSummaryCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    DZSectionLabel(l10n.p3F2bCardTitle)
                    DZBadge(l10n.p3F2bAutoBadge, tone: .ok)
                    Spacer()
                }

                let chips = l10n.p3F2bChips(
                    banTime: vm.config.fail2banBanTime,
                    maxRetry: vm.config.fail2banMaxRetry,
                    findTime: vm.config.fail2banFindTime
                )
                DZFlowLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                    ForEach(chips, id: \.self) { chip in
                        DZBadge(chip, tone: .neutral)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                }
            }
        }
    }

    // MARK: - Card 3: Collapsible Advanced Settings

    private var advancedSettingsCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                Button {
                    withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) {
                        vm.showAdvancedSettings.toggle()
                    }
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: "chevron.right")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(secondaryColor)
                            .rotationEffect(.degrees(vm.showAdvancedSettings ? 90 : 0))
                        Text(l10n.p3AdvancedToggle)
                            .font(DZFont.cardTitle)
                            .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
                        if !vm.showAdvancedSettings && vm.hasAdvancedStep3Error {
                            DZBadge(
                                l10n.p3AdvancedErrorBadge,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error
                            )
                        }
                        Spacer()
                        if !vm.showAdvancedSettings {
                            Text(verbatim: "DNS · CPS · Fail2ban")
                                .font(DZFont.caption)
                                .foregroundStyle(subtleTextColor)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                if vm.showAdvancedSettings {
                    Divider()
                        .overlay(dividerColor)

                    DZSectionLabel(l10n.p3SubNetwork)

                    // Tunnel Subnet + Client DNS
                    HStack(alignment: .top, spacing: 12) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p3SubnetLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField("10.9.9.1/24", text: $vm.config.tunnelSubnet)
                                .dzInputField()
                            if !DeployConfig.isValidTunnelCIDR(vm.config.tunnelSubnet, protocolVersion: vm.config.protocolVersion) {
                                DZBadge(
                                    l10n.p3InvalidSubnetWarn,
                                    icon: "exclamationmark.triangle.fill",
                                    tone: .error,
                                    lineLimit: 2
                                )
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p3DNSLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField("1.1.1.1, 1.0.0.1", text: $vm.config.clientDNS)
                                .dzInputField()
                            if !DeployConfig.isValidDNSList(vm.config.clientDNS) {
                                DZBadge(
                                    l10n.p3InvalidDNSWarn,
                                    icon: "exclamationmark.triangle.fill",
                                    tone: .error,
                                    lineLimit: 2
                                )
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    DZSectionLabel(l10n.p3SubProtocol)
                        .padding(.top, 2)

                    // Protocol & Isolation Switches (macOS Settings alignment)
                    DZSubtleCard(padding: 12) {
                        VStack(alignment: .leading, spacing: 10) {
                            DZToggleRow(title: l10n.p3IsolateLabel, isOn: $vm.config.isolateClients)
                            Divider().overlay(dividerColor)
                            DZToggleRow(title: l10n.p3NoCPSLabel, isOn: $vm.config.disableCPS)
                            Divider().overlay(dividerColor)
                            DZToggleRow(title: l10n.p3NoPSKLabel, isOn: $vm.config.disablePSK)
                        }
                    }

                    // Custom Endpoint
                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3EndpointLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        TextField(l10n.p3EndpointPlaceholder, text: $vm.config.customEndpoint)
                            .dzInputField()
                        if !DeployConfig.isValidCustomEndpoint(vm.config.customEndpoint) {
                            DZBadge(
                                l10n.p3InvalidEndpointWarn,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error,
                                lineLimit: 2
                            )
                        }
                    }

                    Divider()
                        .overlay(dividerColor)

                    DZSectionLabel(l10n.p3SubFail2ban)

                    // Fail2ban Fine-Tuning
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text(l10n.p3F2bBanTimeLabel)
                                    .font(DZFont.fieldLabel)
                                    .foregroundStyle(secondaryColor)
                                TextField("1y", text: $vm.config.fail2banBanTime)
                                    .dzInputField()
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            VStack(alignment: .leading, spacing: 6) {
                                Text(l10n.p3F2bFindTimeLabel)
                                    .font(DZFont.fieldLabel)
                                    .foregroundStyle(secondaryColor)
                                TextField("2h", text: $vm.config.fail2banFindTime)
                                    .dzInputField()
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            VStack(alignment: .leading, spacing: 6) {
                                Text(l10n.p3F2bMaxRetryLabel)
                                    .font(DZFont.fieldLabel)
                                    .foregroundStyle(secondaryColor)
                                DZStepperField(value: $vm.config.fail2banMaxRetry, range: 1...10)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }

                        if !DeployConfig.isValidFail2banDuration(vm.config.fail2banBanTime)
                            || !DeployConfig.isValidFail2banDuration(vm.config.fail2banFindTime, allowPermanent: false) {
                            DZBadge(
                                l10n.p3InvalidFail2banDurationWarn,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error,
                                lineLimit: 2
                            )
                        }
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text(l10n.p3F2bExtraIgnoreLabel)
                            .font(DZFont.fieldLabel)
                            .foregroundStyle(secondaryColor)
                        TextField(l10n.p3F2bExtraIgnorePlaceholder, text: $vm.config.fail2banExtraIgnoreIPs)
                            .dzInputField()
                        if !DeployConfig.isValidFail2banIgnoreList(vm.config.fail2banExtraIgnoreIPs) {
                            DZBadge(
                                l10n.p3InvalidExtraIgnoreWarn,
                                icon: "exclamationmark.triangle.fill",
                                tone: .error,
                                lineLimit: 2
                            )
                        }
                    }
                }
            }
        }
    }
}
