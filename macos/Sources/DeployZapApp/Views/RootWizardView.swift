import SwiftUI
import DeployZapCore

struct RootWizardView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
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
        .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
        .overlay(alignment: .topTrailing) {
            if let toastKind = vm.toastKind {
                HStack(spacing: 7) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(DZTheme.okColor(for: scheme))
                    Text(l10n.toastText(toastKind))
                        .font(DZFont.controlSemibold)
                        .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
                }
                .padding(.horizontal, 13)
                .padding(.vertical, 7)
                .dzLiquidGlass(.regular, in: Capsule(style: .continuous))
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

    // MARK: - Left Floating Liquid Glass Sidebar (macOS 26 Pure Tahoe Glass + APCA)

    private var sidebar: some View {
        let shape = RoundedRectangle(cornerRadius: 18, style: .continuous)
        let isOpaque = reduceTransparency || contrast == .increased
        return VStack(alignment: .leading, spacing: 0) {
            // Clearance for macOS traffic lights under hiddenTitleBar (+12pt outer top padding = 36pt total)
            Spacer().frame(height: 24)

            // Brand Header (centered on step circle axis x=32pt, title aligned with step labels x=54pt)
            HStack(alignment: .center, spacing: 5) {
                DZBrandMark(size: 34)
                Text("DeployZap")
                    .font(DZFont.brandTitle)
                    .foregroundStyle(DZTheme.textHeading(for: scheme, contrast: contrast))
                    .tracking(-0.2)
                    .lineLimit(1)
                Spacer()
            }
            .padding(.leading, 15)
            .padding(.trailing, 10)
            .padding(.bottom, 16)

            // Vertical Stepper (Steps 1-7)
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
                                .fill(vm.serverInspection != nil ? DZTheme.okColor(for: scheme) : DZTheme.accent(for: scheme, contrast: contrast).opacity(0.78))
                                .frame(width: 7, height: 7)
                        }
                        Text(verbatim: vm.config.trimmedHost)
                            .font(DZFont.valueMono)
                            .foregroundStyle(DZTheme.textPrimary(for: scheme, contrast: contrast))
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
                                .foregroundStyle(DZTheme.textSubtle(for: scheme, contrast: contrast))
                                .lineLimit(1)
                            Spacer(minLength: 4)
                            if vm.isStepConfirmed(.clientsExport) {
                                Text(l10n.sidebarDevicesCount(vm.config.clients.count))
                                    .font(DZFont.caption)
                                    .foregroundStyle(DZTheme.textSubtle(for: scheme, contrast: contrast))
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
                        .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(
                            isSelected
                                ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                                : DZTheme.textSubtle(for: scheme, contrast: contrast)
                        )
                        .help(appearanceHelp(option))
                        .accessibilityLabel(appearanceHelp(option))
                }
                .frame(maxWidth: .infinity)

                DZGlassPillSegmentedControl(
                    options: AppLanguage.allCases,
                    selection: $vm.language
                ) { lang, isSelected in
                    Text(lang == .ru ? "RU" : "EN")
                        .font(isSelected ? DZFont.controlSemibold : DZFont.control)
                        .foregroundStyle(
                            isSelected
                                ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                                : DZTheme.textSubtle(for: scheme, contrast: contrast)
                        )
                }
                .frame(width: 84)
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 10)
        }
        .dzLiquidGlass(.regular, in: shape)
        .overlay {
            if !isOpaque {
                shape.strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.75)
            }
        }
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
        let isClickable = !vm.isStep1Busy && vm.canJumpToStep(step)
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

        return Button {
            vm.jumpToStep(step)
        } label: {
            HStack(spacing: 10) {
                ZStack {
                    if isDone {
                        Circle()
                            .fill(DZTheme.toneSurface(for: .ok, scheme: scheme, opaque: isOpaque))
                            .overlay(
                                Circle().strokeBorder(
                                    DZTheme.toneBorder(for: .ok, scheme: scheme, highContrast: isHighContrast),
                                    lineWidth: 1
                                )
                            )
                        Image(systemName: "checkmark")
                            .font(.system(size: 12, weight: .bold))
                            .foregroundStyle(DZTheme.okColor(for: scheme))
                    } else if isActive {
                        Circle()
                            .fill(DZTheme.accentGradient(for: scheme, contrast: contrast))
                        Text(verbatim: "\(step.displayNumber)")
                            .font(DZFont.microMonoBold)
                            .foregroundStyle(DZTheme.buttonPrimaryForeground(for: scheme))
                    } else {
                        Circle()
                            .strokeBorder(
                                DZTheme.strongBorder(for: scheme, highContrast: isHighContrast),
                                lineWidth: 1
                            )
                        Text(verbatim: "\(step.displayNumber)")
                            .font(DZFont.microMonoMedium)
                            .foregroundStyle(DZTheme.textSecondary(for: scheme, contrast: contrast))
                    }
                }
                .frame(width: 24, height: 24)

                Text(l10n.stepShortTitle(step))
                    .font(isActive ? DZFont.bodySemibold : DZFont.bodyMedium)
                    .foregroundStyle(
                        isActive
                            ? DZTheme.textPrimary(for: scheme, contrast: contrast)
                            : DZTheme.textSecondary(for: scheme, contrast: contrast)
                    )
                    .lineLimit(1)

                Spacer()
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7.5)
            .contentShape(Capsule(style: .continuous))
            .background {
                if isActive {
                    Capsule(style: .continuous)
                        .fill(DZTheme.toneSurface(for: .accent, scheme: scheme, opaque: isOpaque))
                        .overlay(
                            Capsule(style: .continuous)
                                .strokeBorder(
                                    DZTheme.toneBorder(for: .accent, scheme: scheme, highContrast: isHighContrast),
                                    lineWidth: isHighContrast ? 1.25 : 1
                                )
                        )
                }
            }
        }
        .buttonStyle(.plain)
        .opacity(isClickable || isActive ? 1.0 : 0.68)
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
                            .foregroundStyle(DZTheme.textHeading(for: scheme, contrast: contrast))
                            .tracking(-0.2)
                        Text(l10n.stepSubtitle(vm.currentStep))
                            .font(DZFont.bodyMedium)
                            .foregroundStyle(DZTheme.textSecondary(for: scheme, contrast: contrast))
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
        let isOpaque = reduceTransparency || contrast == .increased
        return HStack(spacing: 10) {
            if vm.currentStep.rawValue > 0 && vm.currentStep != .summary {
                Button {
                    vm.goBack()
                } label: {
                    HStack(spacing: 5) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 12, weight: .semibold))
                        Text(l10n.back)
                    }
                }
                .buttonStyle(DZSecondaryButtonStyle())
                .disabled(vm.isDeploying || (vm.currentStep == .serverAccess && vm.isStep1Busy))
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
                .foregroundStyle(DZTheme.textSecondary(for: scheme, contrast: contrast))
                .padding(.horizontal, 6)

            Spacer(minLength: 8)

            if vm.currentStep == .serverAccess {
                Button {
                    vm.performStep1PrimaryAction()
                } label: {
                    HStack(spacing: 6) {
                        switch vm.step1PrimaryAction {
                        case .testing:
                            ProgressView()
                                .controlSize(.small)
                                .tint(DZTheme.buttonPrimaryForeground(for: scheme))
                            Text(l10n.p1Testing)
                        case .testConnection:
                            Image(systemName: "network")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p1TestButton)
                        case .trustChangedHostKey:
                            Image(systemName: "key.fill")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p1TrustChangedHostKeyButton)
                        case .resumeDeployment:
                            Image(systemName: "arrow.clockwise.circle.fill")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p1ResumeNowButton)
                        case .proceedNext:
                            Text(l10n.next)
                            Image(systemName: "chevron.right")
                                .font(.system(size: 12, weight: .bold))
                        }
                    }
                }
                .buttonStyle(DZPrimaryButtonStyle())
                .disabled(!vm.isStep1PrimaryActionEnabled)
                .keyboardShortcut(
                    Step1VerificationGate.allowsDefaultKeyboardShortcut(for: vm.step1PrimaryAction)
                        ? KeyboardShortcut.defaultAction
                        : nil
                )
            } else if vm.currentStep != .deployment || vm.deploymentResult != nil {
                Button {
                    vm.goNext()
                } label: {
                    HStack(spacing: 6) {
                        if vm.currentStep == .clientsExport {
                            Image(systemName: "bolt.fill")
                                .font(.system(size: 12, weight: .semibold))
                        } else if vm.currentStep == .summary {
                            Image(systemName: "folder.fill")
                                .font(.system(size: 12, weight: .semibold))
                        }
                        Text(primaryCTALabel)
                        if vm.currentStep != .clientsExport && vm.currentStep != .summary {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 12, weight: .bold))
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
        .dzLiquidGlass(.regular, in: Capsule(style: .continuous))
        .overlay {
            if !isOpaque {
                Capsule(style: .continuous)
                    .strokeBorder(DZTheme.specularHighlight(for: scheme), lineWidth: 0.75)
            }
        }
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
