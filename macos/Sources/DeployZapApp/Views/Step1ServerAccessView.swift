import SwiftUI
import DeployZapCore

struct Step1ServerAccessView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }
    private var primaryColor: Color { DZTheme.textPrimary(for: scheme, contrast: contrast) }
    private var secondaryColor: Color { DZTheme.textSecondary(for: scheme, contrast: contrast) }
    private var subtleTextColor: Color { DZTheme.textSubtle(for: scheme, contrast: contrast) }
    private var dividerColor: Color { DZTheme.border(for: scheme, highContrast: contrast == .increased) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            credentialsCard
            if !vm.historyEntries.isEmpty {
                historyCard
            } else if let histWarn = vm.historyPersistenceWarning {
                historyPersistenceBanner(histWarn)
            }
            hintCard
        }
        .alert(l10n.p1CleanupConfirmTitle, isPresented: $vm.showCleanupConfirm) {
            Button(l10n.cancel, role: .cancel) {}
            Button(l10n.p1CleanupConfirmAction, role: .destructive) {
                vm.runServerCleanup()
            }
        } message: {
            if let report = vm.serverInspection?.existingInstallation {
                Text(l10n.p1CleanupConfirmMessage(report))
            }
        }
    }

    // MARK: - Credentials & Connection Check Card

    private var credentialsCard: some View {
        let hostBinding = Binding<String>(
            get: { vm.config.host },
            set: { newValue in
                guard newValue != vm.config.host else { return }
                vm.config.host = newValue
                vm.handleHostChanged()
            }
        )
        let portBinding = Binding<String>(
            get: {
                vm.isResumingAfterSSHPortMigration
                    ? (vm.effectiveStep1SSHPort.map(String.init) ?? vm.config.currentSSHPort)
                    : vm.config.currentSSHPort
            },
            set: { newValue in
                guard !vm.isResumingAfterSSHPortMigration, newValue != vm.config.currentSSHPort else { return }
                vm.config.currentSSHPort = newValue
                vm.clearSSHCheckResult()
            }
        )
        let passwordBinding = Binding<String>(
            get: { vm.config.currentPassword },
            set: { newValue in
                guard newValue != vm.config.currentPassword else { return }
                vm.config.currentPassword = newValue
                vm.clearSSHCheckResult()
            }
        )
        let userBinding = Binding<String>(
            get: { vm.config.sshUser },
            set: { newValue in
                guard newValue != vm.config.sshUser else { return }
                vm.config.sshUser = newValue
                vm.clearSSHCheckResult()
            }
        )

        return DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 14) {
                DZSectionLabel(l10n.p1CardTitle)

                // Row 1 & Row 2: Harmonious 2:1 grid aligned on a single vertical axis, uniform 30pt control height
                VStack(alignment: .leading, spacing: 14) {
                    // Row 1: Host / IP (2fr) + Current SSH Port (1fr)
                    ProportionalHStack(weights: [2, 1], spacing: 12) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p1HostLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField(l10n.p1HostPlaceholder, text: hostBinding)
                                .dzInputField()
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p1PortLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField("22", text: portBinding)
                                .dzInputField()
                                .disabled(vm.isResumingAfterSSHPortMigration)
                                .opacity(vm.isResumingAfterSSHPortMigration ? 0.78 : 1.0)
                        }
                    }

                    // Row 2: Current Root Password + Eye (2fr) + Username (1fr) — mirrors Row 1 axis exactly
                    ProportionalHStack(weights: [2, 1], spacing: 12) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p1PassLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)

                            HStack(spacing: 8) {
                                DZASCIIPasswordField(
                                    text: passwordBinding,
                                    isRevealed: vm.showCurrentPassword,
                                    isDisabled: vm.isStep1Busy,
                                    placeholder: "••••••••••••",
                                    accessibilityLabel: l10n.p1PassLabel,
                                    onNonASCIIAttempt: {
                                        vm.notifyPasswordNonASCII(step: 1)
                                    }
                                )
                                .frame(height: 30)

                                Button {
                                    vm.showCurrentPassword.toggle()
                                } label: {
                                    Image(systemName: vm.showCurrentPassword ? "eye.slash" : "eye")
                                        .font(.system(size: 13, weight: .medium))
                                }
                                .buttonStyle(DZIconButtonStyle())
                                .help(vm.showCurrentPassword ? l10n.hide : l10n.show)
                                .accessibilityLabel(vm.showCurrentPassword ? l10n.hide : l10n.show)
                            }

                            if vm.step1PasswordNonASCIIWarning || !DeployConfig.isASCIIPassword(vm.config.currentPassword) {
                                DZBadge(
                                    l10n.passwordEnglishOnlyWarning,
                                    icon: "keyboard",
                                    tone: .warning
                                )
                            }
                        }

                        VStack(alignment: .leading, spacing: 6) {
                            Text(l10n.p1UserLabel)
                                .font(DZFont.fieldLabel)
                                .foregroundStyle(secondaryColor)
                            TextField("root", text: userBinding)
                                .dzInputField()
                        }
                    }
                }
                .disabled(vm.isStep1Busy)
                .opacity(vm.isStep1Busy ? 0.68 : 1.0)

                if let info = vm.serverInspection {
                    Divider()
                        .overlay(dividerColor)

                    HStack(alignment: .center, spacing: 10) {
                        DZBadge(
                            l10n.inspectionBadgeText(info),
                            icon: (info.isSupportedOS && info.isRootUser) ? "checkmark.circle.fill" : "exclamationmark.triangle.fill",
                            tone: (info.isSupportedOS && info.isRootUser) ? .ok : .warning,
                            monospaced: true
                        )
                        Spacer(minLength: 0)
                    }
                }

                if let error = vm.sshTestError {
                    statusBanner(
                        tone: .error,
                        icon: "xmark.octagon.fill",
                        iconColor: DZTheme.errColor(for: scheme),
                        text: l10n.errorMessage(error)
                    )
                }

                if vm.pendingResumeStage != nil {
                    DZStatusBanner(tone: .accent) {
                        HStack(spacing: 10) {
                            Image(systemName: "arrow.clockwise.circle.fill")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(DZTheme.accent(for: scheme, contrast: contrast))
                            Text(l10n.p1ResumePasswordPrompt)
                                .font(DZFont.caption)
                                .foregroundStyle(primaryColor)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 8)
                            Button {
                                vm.resumePendingDeployment()
                            } label: {
                                Text(l10n.p1ResumeNowButton)
                            }
                            .buttonStyle(DZTintedButtonStyle())
                            .disabled(!vm.isStep1ResumeVerified || vm.isStep1Busy)
                        }
                    }
                }

                if let info = vm.serverInspection {
                    if !info.isRootUser {
                        statusBanner(
                            tone: .error,
                            icon: "xmark.octagon.fill",
                            iconColor: DZTheme.errColor(for: scheme),
                            text: l10n.p1NotRootWarn
                        )
                    } else if !info.isSupportedOS {
                        statusBanner(
                            tone: .warning,
                            icon: "exclamationmark.triangle.fill",
                            iconColor: DZTheme.warnColor(for: scheme),
                            text: l10n.p1UnsupportedOSWarn
                        )
                    } else {
                        existingInstallationBanner(info.existingInstallation)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func existingInstallationBanner(_ report: ExistingInstallationReport) -> some View {
        if report.isClean {
            statusBanner(
                tone: .ok,
                icon: "checkmark.shield.fill",
                iconColor: DZTheme.okColor(for: scheme),
                text: l10n.p1CleanVPSBadge,
                font: DZFont.bodySemibold
            )
        } else {
            let tint = report.kind == .thirdPartyAWG ? DZTheme.errColor(for: scheme) : DZTheme.warnColor(for: scheme)
            let tone: DZBadgeTone = report.kind == .thirdPartyAWG ? .error : .warning

            DZStatusBanner(tone: tone) {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .center, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(tint)

                        Text(l10n.p1ExistingTitle(report))
                            .font(DZFont.bodySemibold)
                            .foregroundStyle(tint)

                        if let ver = report.detectedVersion {
                            DZBadge("v\(ver)", tone: tone, monospaced: true)
                        }
                        if let proto = report.detectedProtocol {
                            DZBadge("AWG \(proto)", tone: tone, monospaced: true)
                        }

                        Spacer(minLength: 0)
                    }

                    let artifactChips = l10n.p1ArtifactLabels(report.artifacts)
                    if !artifactChips.isEmpty || report.hasAdditionalTunnels || report.detectedTunnels.count > 1 {
                        DZFlowLayout(horizontalSpacing: 6, verticalSpacing: 6) {
                            if report.hasAdditionalTunnels || report.detectedTunnels.count > 1 {
                                DZBadge(l10n.p1DetectedTunnelsChip(report.detectedTunnels), tone: .warning, monospaced: true)
                            }
                            ForEach(artifactChips, id: \.self) { label in
                                DZBadge(label, tone: .neutral)
                            }
                        }
                    }

                    Text(l10n.p1ExistingSubtitle(report))
                        .font(DZFont.caption)
                        .foregroundStyle(secondaryColor)
                        .fixedSize(horizontal: false, vertical: true)

                    // Action Row: Remove previous setup / Clean up server
                    HStack(spacing: 8) {
                        if vm.isCleaningServer {
                            HStack(spacing: 7) {
                                ProgressView()
                                    .controlSize(.small)
                                Text(l10n.p1CleaningInProgress)
                                    .font(DZFont.captionMedium)
                                    .foregroundStyle(primaryColor)
                            }
                        } else {
                            Button {
                                vm.showCleanupConfirm = true
                            } label: {
                                HStack(spacing: 5) {
                                    Image(systemName: "trash.fill")
                                        .font(.system(size: 12, weight: .semibold))
                                    Text(report.supportsBaseUninstall ? l10n.p1UninstallBaseButton : l10n.p1CleanThirdPartyButton)
                                        .lineLimit(1)
                                }
                            }
                            .buttonStyle(DZTintedButtonStyle(compact: true, tone: .error))
                            .fixedSize()
                        }

                        Spacer(minLength: 0)
                    }
                    .padding(.top, 2)

                    if let cleanErr = vm.cleanupError {
                        DZBadge(l10n.errorMessage(cleanErr), icon: "xmark.octagon.fill", tone: .error, lineLimit: 2)
                    }

                    if !vm.cleanupLogs.isEmpty {
                        DZMiniLogView(lines: vm.cleanupLogs)
                    }
                }
            }
        }
    }

    // MARK: - Recent Server History Card (max 5)

    private var historyCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        DZSectionLabel(l10n.historyCardTitle)
                        Text(l10n.historySubtitle)
                            .font(DZFont.caption)
                            .foregroundStyle(secondaryColor)
                    }
                    Spacer()
                    Button(l10n.historyClearAll) {
                        vm.clearHistory()
                    }
                    .buttonStyle(.plain)
                    .font(DZFont.controlSemibold)
                    .foregroundStyle(secondaryColor)
                    .disabled(vm.isStep1Busy)
                }

                if let histWarn = vm.historyPersistenceWarning {
                    historyPersistenceBanner(histWarn)
                }

                VStack(spacing: 8) {
                    ForEach(vm.historyEntries) { entry in
                        historyRow(entry)
                    }
                }
            }
        }
    }

    private func historyRow(_ entry: ServerHistoryEntry) -> some View {
        let tone: DZBadgeTone = {
            switch entry.status {
            case .completed: return .ok
            case .failed: return .error
            case .inProgress: return .warning
            }
        }()
        let hasLog = vm.cachedHistoryLogURL(for: entry) != nil

        return DZSubtleCard(padding: 12) {
            HStack(alignment: .center, spacing: 10) {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 8) {
                        Text(verbatim: entry.displayHost)
                            .font(DZFont.valueMono)
                            .foregroundStyle(primaryColor)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        DZBadge(l10n.historyStatusLabel(entry.status), tone: tone)
                            .fixedSize()
                    }
                    Text(verbatim: "SSH :\(entry.activeSSHPortDisplay) · \(entry.config.serverName) · \(l10n.sidebarDevicesCount(entry.config.clients.count))")
                        .font(DZFont.caption)
                        .foregroundStyle(subtleTextColor)
                        .lineLimit(1)
                }

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    if entry.status.resumeStage != nil {
                        Button {
                            vm.resumeFromHistoryEntry(entry)
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "play.fill")
                                    .font(.system(size: 12))
                                Text(l10n.historyResumeButton)
                                    .lineLimit(1)
                            }
                        }
                        .buttonStyle(DZTintedButtonStyle(compact: true))
                        .fixedSize()
                        .disabled(vm.isStep1Busy)
                    }

                    Button {
                        vm.saveHistoryLog(for: entry)
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: "doc.text")
                                .font(.system(size: 12))
                            Text(l10n.historyLogButton)
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(DZSecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .help(l10n.historyLogHelp)
                    .disabled(vm.isStep1Busy || !hasLog)

                    Button {
                        vm.deleteHistoryEntry(id: entry.id)
                    } label: {
                        Image(systemName: "xmark")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    .buttonStyle(DZIconButtonStyle(compact: true))
                    .help(l10n.historyRemoveEntry)
                    .accessibilityLabel(l10n.historyRemoveEntry)
                    .disabled(vm.isStep1Busy)
                }
            }
        }
    }

    private func historyPersistenceBanner(_ message: String) -> some View {
        statusBanner(
            tone: .warning,
            icon: "externaldrive.badge.exclamationmark",
            iconColor: DZTheme.warnColor(for: scheme),
            text: message,
            textColor: primaryColor
        )
    }

    private func statusBanner(
        tone: DZBadgeTone,
        icon: String,
        iconColor: Color,
        text: String,
        textColor: Color? = nil,
        font: Font = DZFont.captionMedium
    ) -> some View {
        DZStatusBanner(tone: tone) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: icon)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(iconColor)
                Text(text)
                    .font(font)
                    .foregroundStyle(textColor ?? iconColor)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
        }
    }

    // MARK: - Info Footnote

    private var hintCard: some View {
        DZFootnoteNote(icon: "lock.fill", text: l10n.p1Hint)
    }
}

// MARK: - Proportional Horizontal Layout (2/3 + 1/3, etc.)

private struct ProportionalHStack: Layout {
    let weights: [CGFloat]
    let spacing: CGFloat

    init(weights: [CGFloat], spacing: CGFloat = 12) {
        self.weights = weights
        self.spacing = spacing
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard !subviews.isEmpty else { return .zero }
        let totalSpacing = spacing * CGFloat(max(0, subviews.count - 1))
        let totalWeight = max(0.001, weights.prefix(subviews.count).reduce(0, +))
        let availableWidth = proposal.width

        var maxHeight: CGFloat = 0
        var computedWidth: CGFloat = 0

        for (index, subview) in subviews.enumerated() {
            let weight = index < weights.count ? weights[index] : 1
            let subProposal: ProposedViewSize
            if let availableWidth {
                let w = max(0, (availableWidth - totalSpacing) * (weight / totalWeight))
                subProposal = ProposedViewSize(width: w, height: proposal.height)
            } else {
                subProposal = ProposedViewSize(width: nil, height: proposal.height)
            }
            let size = subview.sizeThatFits(subProposal)
            maxHeight = max(maxHeight, size.height)
            computedWidth += size.width
        }

        return CGSize(
            width: availableWidth ?? (computedWidth + totalSpacing),
            height: maxHeight
        )
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        guard !subviews.isEmpty else { return }
        let totalSpacing = spacing * CGFloat(max(0, subviews.count - 1))
        let totalWeight = max(0.001, weights.prefix(subviews.count).reduce(0, +))

        var x = bounds.minX
        for (index, subview) in subviews.enumerated() {
            let weight = index < weights.count ? weights[index] : 1
            let itemWidth = max(0, (bounds.width - totalSpacing) * (weight / totalWeight))
            subview.place(
                at: CGPoint(x: x, y: bounds.minY),
                anchor: .topLeading,
                proposal: ProposedViewSize(width: itemWidth, height: bounds.height)
            )
            x += itemWidth + spacing
        }
    }
}
