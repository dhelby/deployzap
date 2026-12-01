import SwiftUI
import DeployZapCore

struct Step5DeploymentView: View {
    @Environment(\.colorScheme) private var scheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Bindable var vm: AppViewModel

    private var l10n: L10n { L10n(vm.language) }
    private var primaryColor: Color { DZTheme.textPrimary(for: scheme, contrast: contrast) }
    private var secondaryColor: Color { DZTheme.textSecondary(for: scheme, contrast: contrast) }
    private var dividerColor: Color { DZTheme.border(for: scheme, highContrast: contrast == .increased) }

    private var activeStageIndex: Int {
        if let running = vm.stages.first(where: {
            if case .running = $0.status { return true }
            return false
        }) {
            return running.id.rawValue + 1
        }
        if let failed = vm.failedStage {
            return failed.rawValue + 1
        }
        if vm.completedStagesCount >= PipelineStageID.allCases.count {
            return PipelineStageID.allCases.count
        }
        return max(1, vm.completedStagesCount + 1)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            progressHeaderCard
            pipelineStagesCard
            consoleLogCard
        }
        .alert(l10n.p5CancelConfirm, isPresented: $vm.showCancelDeploymentConfirm) {
            Button(l10n.cancel, role: .cancel) {}
            Button(l10n.p5CancelConfirmAction, role: .destructive) {
                vm.cancelDeployment()
            }
        } message: {
            Text(l10n.p5CancelConfirmMessage)
        }
    }

    // MARK: - Card 1: Progress Header & Error Recovery

    private var progressHeaderCard: some View {
        DZCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 10) {
                    statusDot

                    Text(
                        vm.failedStage != nil
                            ? l10n.p5FailedHeader(activeStageIndex, total: PipelineStageID.allCases.count)
                            : l10n.p5ProgressHeader(activeStageIndex, total: PipelineStageID.allCases.count)
                    )
                    .font(DZFont.cardTitle)
                    .foregroundStyle(primaryColor)
                    .lineLimit(1)

                    Spacer()

                    HStack(spacing: 8) {
                        Text(verbatim: vm.formattedElapsedTime)
                            .font(DZFont.metaMono)
                            .foregroundStyle(secondaryColor)

                        Text(verbatim: "\(Int(vm.deploymentProgress * 100))%")
                            .font(DZFont.metaMonoBold)
                            .monospacedDigit()
                            .frame(minWidth: 38, alignment: .trailing)
                            .foregroundStyle(
                                vm.failedStage != nil
                                    ? DZTheme.errColor(for: scheme)
                                    : DZTheme.accent(for: scheme, contrast: contrast)
                            )
                    }

                    if vm.isDeploying {
                        Button(l10n.cancel) {
                            vm.showCancelDeploymentConfirm = true
                        }
                        .buttonStyle(DZSecondaryButtonStyle(compact: true))
                        .fixedSize()
                    }
                }

                progressBar

                if let failedStage = vm.failedStage {
                    errorBanner(for: failedStage)
                }
            }
        }
    }

    private var progressBar: some View {
        let clamped = min(1.0, max(0.0, vm.deploymentProgress))
        let glowColor: Color = {
            if vm.failedStage != nil { return DZTheme.errColor(for: scheme) }
            if vm.deploymentResult != nil { return DZTheme.okColor(for: scheme) }
            return DZTheme.accentFill(for: scheme)
        }()

        return GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule(style: .continuous)
                    .fill(DZTheme.subtleCardBackground(for: scheme))
                    .overlay(
                        Capsule(style: .continuous)
                            .strokeBorder(dividerColor, lineWidth: 0.75)
                    )

                if clamped > 0 {
                    Capsule(style: .continuous)
                        .fill(progressFillStyle)
                        .frame(width: max(8, geo.size.width * clamped))
                        .shadow(
                            color: glowColor.opacity(scheme == .dark ? 0.45 : 0.26),
                            radius: 6,
                            y: 1
                        )
                }
            }
        }
        .frame(height: 8)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.25), value: clamped)
    }

    private var progressFillStyle: AnyShapeStyle {
        if vm.failedStage != nil {
            return AnyShapeStyle(DZTheme.errColor(for: scheme))
        }
        if vm.deploymentResult != nil {
            return AnyShapeStyle(DZTheme.okColor(for: scheme))
        }
        return AnyShapeStyle(DZTheme.accentGradient(for: scheme, contrast: contrast))
    }

    private var statusDot: some View {
        let color: Color = {
            if vm.failedStage != nil { return DZTheme.errColor(for: scheme) }
            if vm.deploymentResult != nil { return DZTheme.okColor(for: scheme) }
            return DZTheme.accent(for: scheme, contrast: contrast)
        }()

        return ZStack {
            if vm.isDeploying && vm.failedStage == nil {
                if reduceMotion {
                    Circle()
                        .fill(color.opacity(0.28))
                        .frame(width: 16, height: 16)
                } else {
                    Circle()
                        .fill(color.opacity(0.32))
                        .frame(width: 16, height: 16)
                        .phaseAnimator([false, true]) { content, phase in
                            content
                                .scaleEffect(phase ? 1.25 : 0.75)
                                .opacity(phase ? 0.25 : 0.85)
                        } animation: { _ in
                            .easeInOut(duration: 1.0)
                        }
                }
            }
            Circle()
                .fill(color)
                .frame(width: 9, height: 9)
        }
        .frame(width: 16, height: 16)
    }

    private func errorBanner(for stage: PipelineStageID) -> some View {
        DZStatusBanner(tone: .error) {
            VStack(alignment: .leading, spacing: 10) {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.octagon.fill")
                        .font(.system(size: 14, weight: .semibold))
                        .foregroundStyle(DZTheme.errColor(for: scheme))
                        .padding(.top, 1)

                    VStack(alignment: .leading, spacing: 4) {
                        Text("\(l10n.p5ErrorPrefix) \(l10n.pipelineStageTitle(stage))")
                            .font(DZFont.bodySemibold)
                            .foregroundStyle(DZTheme.errColor(for: scheme))

                        if let err = vm.deploymentError {
                            Text(l10n.errorMessage(err))
                                .font(DZFont.captionMedium)
                                .foregroundStyle(primaryColor)
                                .textSelection(.enabled)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }

                    Spacer(minLength: 0)
                }

                HStack(spacing: 8) {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) {
                            vm.showTerminalLog = true
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "terminal")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p5ShowLog)
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(DZSecondaryButtonStyle())
                    .fixedSize()
                    .disabled(vm.logs.isEmpty)

                    Spacer()

                    Button {
                        vm.retryFromFailedStage()
                    } label: {
                        HStack(spacing: 6) {
                            Image(systemName: "arrow.clockwise")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.retryFromCurrentStep)
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(DZPrimaryButtonStyle())
                    .fixedSize()
                    .disabled(vm.isCancellingDeployment)
                }
            }
        }
    }

    // MARK: - Card 2: 7-Stage Pipeline with Timeline Connectors

    private var pipelineStagesCard: some View {
        DZCard(padding: 16) {
            VStack(spacing: 0) {
                ForEach(Array(vm.stages.enumerated()), id: \.element.id) { index, stage in
                    stageRow(stage, index: index)
                }
            }
        }
    }

    private func stageRow(_ stage: PipelineStageState, index: Int) -> some View {
        let isRunning: Bool = {
            if case .running = stage.status { return true }
            return false
        }()
        let isFailed: Bool = {
            if case .failed = stage.status { return true }
            return false
        }()
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast

        let topConnectorColor: Color = {
            guard index > 0 else { return .clear }
            if case .completed = vm.stages[index - 1].status {
                return DZTheme.okColor(for: scheme).opacity(0.65)
            }
            return dividerColor
        }()

        let bottomConnectorColor: Color = {
            guard index < vm.stages.count - 1 else { return .clear }
            if case .completed = stage.status {
                return DZTheme.okColor(for: scheme).opacity(0.65)
            }
            return dividerColor
        }()

        return HStack(alignment: .center, spacing: 12) {
            VStack(spacing: 0) {
                Rectangle()
                    .fill(topConnectorColor)
                    .frame(width: 2)
                    .frame(minHeight: 9, maxHeight: .infinity)
                stageIcon(for: stage)
                    .padding(.vertical, 2)
                Rectangle()
                    .fill(bottomConnectorColor)
                    .frame(width: 2)
                    .frame(minHeight: 9, maxHeight: .infinity)
            }
            .frame(width: 24)

            VStack(alignment: .leading, spacing: 3) {
                Text(l10n.pipelineStageTitle(stage.id))
                    .font(isRunning ? DZFont.bodySemibold : DZFont.bodyMedium)
                    .foregroundStyle(stageTitleColor(for: stage.status))
                    .lineLimit(1)

                if case .running(let detail) = stage.status, let detail {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.system(size: 12, weight: .medium))
                        Text(l10n.stageDetail(detail))
                            .font(DZFont.caption)
                    }
                    .foregroundStyle(DZTheme.accent(for: scheme, contrast: contrast))
                }
            }
            .padding(.vertical, 8)

            Spacer(minLength: 8)

            if case .completed(let seconds) = stage.status {
                Text(verbatim: formatDuration(seconds))
                    .font(DZFont.microMonoMedium)
                    .foregroundStyle(secondaryColor)
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .background {
            if isRunning || isFailed {
                let rowTone: DZBadgeTone = isFailed ? .error : .accent
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(DZTheme.toneSurface(for: rowTone, scheme: scheme, opaque: isOpaque))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(
                                DZTheme.toneBorder(for: rowTone, scheme: scheme, highContrast: isHighContrast),
                                lineWidth: isHighContrast ? 1.25 : 1
                            )
                    )
                    .padding(.horizontal, -8)
                    .padding(.vertical, 2)
            }
        }
    }

    @ViewBuilder
    private func stageIcon(for stage: PipelineStageState) -> some View {
        let isHighContrast = contrast == .increased
        let isOpaque = reduceTransparency || isHighContrast
        switch stage.status {
        case .completed:
            ZStack {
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
            }
            .frame(width: 24, height: 24)

        case .running:
            let accent = DZTheme.accent(for: scheme, contrast: contrast)
            ZStack {
                Circle()
                    .fill(DZTheme.toneSurface(for: .accent, scheme: scheme, opaque: isOpaque))
                ProgressView()
                    .controlSize(.small)
                    .tint(accent)
            }
            .frame(width: 24, height: 24)

        case .failed:
            ZStack {
                Circle()
                    .fill(DZTheme.toneSurface(for: .error, scheme: scheme, opaque: isOpaque))
                    .overlay(
                        Circle().strokeBorder(
                            DZTheme.toneBorder(for: .error, scheme: scheme, highContrast: isHighContrast),
                            lineWidth: 1
                        )
                    )
                Image(systemName: "exclamationmark")
                    .font(.system(size: 12, weight: .bold))
                    .foregroundStyle(DZTheme.errColor(for: scheme))
            }
            .frame(width: 24, height: 24)

        case .pending:
            ZStack {
                Circle()
                    .strokeBorder(DZTheme.strongBorder(for: scheme, highContrast: isHighContrast), lineWidth: 1)
                Text(verbatim: "\(stage.id.rawValue + 1)")
                    .font(DZFont.microMonoMedium)
                    .foregroundStyle(secondaryColor)
            }
            .frame(width: 24, height: 24)
        }
    }

    private func stageTitleColor(for status: StageStatus) -> Color {
        switch status {
        case .pending: return secondaryColor
        case .running: return primaryColor
        case .completed: return primaryColor
        case .failed: return DZTheme.errColor(for: scheme)
        }
    }

    private func formatDuration(_ totalSeconds: Int) -> String {
        let m = totalSeconds / 60
        let s = totalSeconds % 60
        return String(format: "%02d:%02d", m, s)
    }

    // MARK: - Card 3: Collapsible Console Log

    private var consoleLogCard: some View {
        DZCard(padding: 0) {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.18)) {
                            vm.showTerminalLog.toggle()
                        }
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "chevron.right")
                                .font(.system(size: 12, weight: .bold))
                                .foregroundStyle(secondaryColor)
                                .rotationEffect(.degrees(vm.showTerminalLog ? 90 : 0))

                            Image(systemName: "terminal.fill")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(DZTheme.accent(for: scheme, contrast: contrast))

                            Text(l10n.p5LogTitle)
                                .font(DZFont.cardTitle)
                                .foregroundStyle(primaryColor)

                            Text(verbatim: "(\(vm.totalLogLineCount))")
                                .font(DZFont.microMono)
                                .foregroundStyle(secondaryColor)

                            Spacer(minLength: 8)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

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
                    .disabled(vm.totalLogLineCount == 0 && vm.logs.isEmpty)

                    Button {
                        vm.copyFullLog()
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 12, weight: .semibold))
                            Text(l10n.p5CopyLog)
                                .lineLimit(1)
                        }
                    }
                    .buttonStyle(DZSecondaryButtonStyle(compact: true))
                    .fixedSize()
                    .disabled(vm.totalLogLineCount == 0 && vm.logs.isEmpty)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                if vm.showTerminalLog {
                    Divider()
                        .overlay(dividerColor)

                    ScrollViewReader { proxy in
                        ScrollView {
                            LazyVStack(alignment: .leading, spacing: 3) {
                                ForEach(vm.logs) { entry in
                                    logLine(entry)
                                        .id(entry.id)
                                }
                            }
                            .textSelection(.enabled)
                            .padding(16)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(height: 220)
                        .background(DZTheme.terminalBackground(for: scheme))
                        .onAppear {
                            if let lastID = vm.logs.last?.id {
                                proxy.scrollTo(lastID, anchor: .bottom)
                            }
                        }
                        .onChange(of: vm.logs.last?.id) { _, lastID in
                            if let lastID {
                                withAnimation(reduceMotion ? nil : .easeOut(duration: 0.15)) {
                                    proxy.scrollTo(lastID, anchor: .bottom)
                                }
                            }
                        }
                    }
                    .clipShape(
                        UnevenRoundedRectangle(
                            topLeadingRadius: 0,
                            bottomLeadingRadius: 18,
                            bottomTrailingRadius: 18,
                            topTrailingRadius: 0,
                            style: .continuous
                        )
                    )
                }
            }
        }
    }

    private func logLine(_ entry: LogEntry) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(Self.timeFormatter.string(from: entry.timestamp))
                .foregroundStyle(DZTheme.terminalTimestamp)
            Text(l10n.logText(entry.message))
                .foregroundStyle(logColor(for: entry.level))
                .fixedSize(horizontal: false, vertical: true)
        }
        .font(DZFont.metaMono)
    }

    private func logColor(for level: LogLevel) -> Color {
        switch level {
        case .info:
            return DZTheme.terminalInfo
        case .command:
            return DZTheme.terminalCommand
        case .success:
            return DZTheme.terminalSuccess
        case .warning:
            return DZTheme.terminalWarning
        case .error:
            return DZTheme.terminalError
        }
    }

    private static let timeFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return df
    }()
}
