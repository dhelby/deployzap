import SwiftUI
import DeployZapCore

struct RootWizardView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }

    var body: some View {
        ZStack {
            DZAmbientCanvasBackground()

            HStack(spacing: 0) {
                sidebar
                    .frame(width: 232)
                    .padding(.vertical, 12)
                    .padding(.leading, 12)

                mainWorkspace
            }
        }
        .overlay(alignment: .topTrailing) {
            if let toastKind = vm.toastKind {
                HStack(spacing: 7) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(DZTheme.okColor(for: scheme))
                    Text(l10n.toastText(toastKind))
                        .font(DZFont.control)
                        .foregroundStyle(.primary)
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 7)
                .glassEffect(.regular, in: Capsule(style: .continuous))
                .shadow(color: .black.opacity(scheme == .dark ? 0.28 : 0.10), radius: 12, y: 4)
                .padding(.top, 14)
                .padding(.trailing, 24)
                .transition(.move(edge: .top).combined(with: .opacity))
            }
        }
        .animation(reduceMotion ? nil : .spring(duration: 0.26), value: vm.toastKind)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.2), value: vm.currentStep)
        .onChange(of: vm.shouldExpandWindowForTerminalLog) { _, expanded in
            vm.onWindowLogExpansionChanged?(expanded, !reduceMotion)
        }
    }

    // MARK: - Left Floating Liquid Glass Sidebar (macOS 27 Pure Tahoe Glass)

    private var sidebar: some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        return VStack(alignment: .leading, spacing: 0) {
            // Clearance for macOS traffic lights under hiddenTitleBar (+12pt outer top padding = 36pt total)
            Spacer().frame(height: 24)

            // Brand Header
            HStack(spacing: 10) {
                DZBrandMark(size: 34)
                VStack(alignment: .leading, spacing: 1) {
                    Text("DeployZap")
                        .font(DZFont.heroTitle)
                    Text(verbatim: "AWG \(vm.displayedAWGProtocolVersion)")
                        .font(DZFont.microMonoSemibold)
                        .foregroundStyle(DZTheme.accent(for: scheme))
                }
                Spacer()
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 16)

            // Vertical Stepper (Steps 0-6)
            VStack(spacing: 3) {
                ForEach(WizardStep.allCases) { step in
                    sidebarStepRow(step)
                }
            }
            .padding(.horizontal, 10)

            Spacer(minLength: 10)

            // Live Target Server Mini-Card (only reveals data once confirmed by advancing past each step)
            if vm.isStepConfirmed(.serverAccess) {
                DZSubtleCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            DZSectionLabel(l10n.sidebarTargetVPS)
                            Spacer()
                            Circle()
                                .fill(vm.serverInspection != nil ? DZTheme.okColor(for: scheme) : DZTheme.accent(for: scheme).opacity(0.65))
                                .frame(width: 7, height: 7)
                        }
                        Text(verbatim: vm.config.trimmedHost)
                            .font(DZFont.valueMono)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        HStack {
                            let initialPort = vm.config.initialSSHPortNumber.map(String.init) ?? vm.config.currentSSHPort
                            let sshPortDisplay: String = {
                                if vm.isStepConfirmed(.hardening), vm.config.isStep2Valid, vm.config.changeSSHPort, let target = vm.config.targetSSHPortNumber {
                                    if vm.currentStep.rawValue < WizardStep.deployment.rawValue && String(target) != initialPort {
                                        return "\(initialPort) → :\(target)"
                                    }
                                    return String(target)
                                }
                                return initialPort
                            }()
                            Text(verbatim: "SSH :\(sshPortDisplay)")
                                .font(DZFont.metaMono)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            if vm.isStepConfirmed(.clientsExport) {
                                Text(l10n.sidebarDevicesCount(vm.config.clients.count))
                                    .font(DZFont.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                    }
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 10)
                .transition(.opacity.combined(with: .move(edge: .bottom)))
            }

            // Bottom Liquid Glass Capsule Controls: Theme [System | Dark | Light] + Language [RU | EN]
            HStack(spacing: 8) {
                DZGlassPillSegmentedControl(
                    options: AppAppearance.allCases,
                    selection: $vm.appearance
                ) { option, isSelected in
                    Image(systemName: appearanceSymbol(option))
                        .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                        .help(appearanceHelp(option))
                        .accessibilityLabel(appearanceHelp(option))
                }
                .frame(maxWidth: .infinity)

                DZGlassPillSegmentedControl(
                    options: AppLanguage.allCases,
                    selection: $vm.language
                ) { lang, isSelected in
                    Text(lang == .ru ? "RU" : "EN")
                        .font(isSelected ? DZFont.microSemibold : DZFont.micro)
                        .foregroundStyle(isSelected ? Color.primary : Color.secondary)
                }
                .frame(width: 84)
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 10)
        }
        .glassEffect(.regular, in: shape)
        .overlay(shape.strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.75))
        .shadow(color: .black.opacity(scheme == .dark ? 0.26 : 0.07), radius: 16, y: 6)
    }

    private func appearanceSymbol(_ mode: AppAppearance) -> String {
        switch mode {
        case .system: return "circle.lefthalf.filled"
        case .dark: return "moon.fill"
        case .light: return "sun.max.fill"
        }
    }

    private func appearanceHelp(_ mode: AppAppearance) -> String {
        switch mode {
        case .system: return l10n.themeSystemLabel
        case .dark: return l10n.themeDarkLabel
        case .light: return l10n.themeLightLabel
        }
    }

    private func sidebarStepRow(_ step: WizardStep) -> some View {
        let isActive = vm.currentStep == step
        let isDone = step.rawValue < vm.currentStep.rawValue
        let isClickable = vm.canJumpToStep(step)

        return Button {
            vm.jumpToStep(step)
        } label: {
            HStack(spacing: 10) {
                ZStack {
                    if isDone {
                        Circle()
                            .fill(DZTheme.okColor(for: scheme).opacity(0.18))
                            .overlay(Circle().strokeBorder(DZTheme.okColor(for: scheme).opacity(0.38), lineWidth: 1))
                        Image(systemName: "checkmark")
                            .font(.system(size: 11, weight: .bold))
                            .foregroundStyle(DZTheme.okColor(for: scheme))
                    } else if isActive {
                        Circle()
                            .fill(DZTheme.accentGradient(for: scheme))
                        if step == .welcome {
                            Image(systemName: "sparkles")
                                .font(.system(size: 11, weight: .bold))
                                .foregroundStyle(.white)
                        } else {
                            Text(verbatim: "\(step.rawValue)")
                                .font(DZFont.microMonoBold)
                                .foregroundStyle(.white)
                        }
                    } else {
                        Circle()
                            .strokeBorder(DZTheme.strongBorder(for: scheme), lineWidth: 1)
                        if step == .welcome {
                            Image(systemName: "sparkles")
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(.secondary)
                        } else {
                            Text(verbatim: "\(step.rawValue)")
                                .font(DZFont.microMonoMedium)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(width: 22, height: 22)

                Text(l10n.stepShortTitle(step))
                    .font(isActive ? DZFont.bodySemibold : DZFont.bodyMedium)
                    .foregroundStyle(isActive ? Color.primary : Color.secondary)
                    .lineLimit(1)

                Spacer()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7.5)
            .contentShape(Capsule(style: .continuous))
            .background {
                if isActive {
                    Capsule(style: .continuous)
                        .fill(DZTheme.accent(for: scheme).opacity(scheme == .dark ? 0.18 : 0.12))
                        .overlay(
                            Capsule(style: .continuous)
                                .strokeBorder(DZTheme.accent(for: scheme).opacity(scheme == .dark ? 0.34 : 0.24), lineWidth: 1)
                        )
                }
            }
        }
        .buttonStyle(.plain)
        .opacity(isClickable || isActive ? 1.0 : 0.48)
        .disabled(!isClickable && !isActive)
    }

    // MARK: - Right Main Content Workspace

    private var mainWorkspace: some View {
        ZStack(alignment: .bottom) {
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    // Header
                    VStack(alignment: .leading, spacing: 4) {
                        Text(l10n.stepTitle(vm.currentStep))
                            .font(DZFont.pageTitle)
                            .tracking(-0.2)
                        Text(l10n.stepSubtitle(vm.currentStep))
                            .font(DZFont.body)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.top, 24)

                    // Active Step Screen
                    Group {
                        switch vm.currentStep {
                        case .welcome:
                            Step0WelcomeView(vm: vm)
                        case .serverAccess:
                            Step1ServerAccessView(vm: vm)
                        case .hardening:
                            Step2HardeningView(vm: vm)
                        case .vpnConfig:
                            Step3VPNConfigView(vm: vm)
                        case .clientsExport:
                            Step4ClientsExportView(vm: vm)
                        case .deployment:
                            Step5DeploymentView(vm: vm)
                        case .summary:
                            Step6SummaryView(vm: vm)
                        }
                    }
                }
                .padding(.horizontal, 24)
                .padding(.bottom, 84)
            }
            .scrollEdgeEffectStyle(.soft, for: [.top, .bottom])

            floatingBottomBar
                .padding(.horizontal, 24)
                .padding(.bottom, 12)
        }
    }

    // MARK: - Floating Liquid Glass Bottom Action Bar

    private var floatingBottomBar: some View {
        HStack(spacing: 10) {
            if vm.currentStep.rawValue > 0 && vm.currentStep != .summary {
                Button {
                    vm.goBack()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 11, weight: .semibold))
                        Text(l10n.back)
                    }
                }
                .buttonStyle(DZSecondaryButtonStyle())
                .disabled(vm.isDeploying)
            }

            if vm.currentStep == .summary {
                Button {
                    vm.resetForNewServer()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "plus.circle")
                            .font(.system(size: 12, weight: .semibold))
                        Text(l10n.configureAnotherVPS)
                    }
                }
                .buttonStyle(DZSecondaryButtonStyle())
            }

            Text(l10n.stepProgress(vm.currentStep))
                .font(DZFont.microMonoMedium)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 6)

            Spacer(minLength: 8)

            if vm.currentStep != .deployment || vm.deploymentResult != nil {
                Button {
                    vm.goNext()
                } label: {
                    HStack(spacing: 6) {
                        if vm.currentStep == .clientsExport {
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 11, weight: .semibold))
                        } else if vm.currentStep == .summary {
                            Image(systemName: "folder.fill")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        Text(primaryCTALabel)
                        if vm.currentStep != .clientsExport && vm.currentStep != .summary {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 11, weight: .bold))
                        }
                    }
                }
                .buttonStyle(DZPrimaryButtonStyle())
                .disabled(!vm.canProceedCurrentStep)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .glassEffect(.regular, in: Capsule(style: .continuous))
        .overlay(
            Capsule(style: .continuous)
                .strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.75)
        )
        .shadow(color: .black.opacity(scheme == .dark ? 0.30 : 0.10), radius: 18, y: 6)
    }

    private var primaryCTALabel: String {
        switch vm.currentStep {
        case .welcome: return l10n.startSetup
        case .clientsExport: return l10n.startDeployment
        case .summary: return l10n.openInFinder
        default: return l10n.next
        }
    }
}
