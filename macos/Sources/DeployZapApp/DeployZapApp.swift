import SwiftUI
import AppKit
import DeployZapCore

@main
struct DeployZapApp: App {
    @NSApplicationDelegateAdaptor(DeployZapAppDelegate.self) private var appDelegate
    private let viewModel = AppViewModel()

    var body: some Scene {
        WindowGroup {
            RootWizardView(vm: viewModel)
                .frame(minWidth: 1020, idealWidth: 1020, minHeight: 640, idealHeight: 800)
                .onAppear {
                    viewModel.applyWindowAppearance()
                    appDelegate.bind(viewModel: viewModel)
                }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1020, height: 800)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

@MainActor
final class DeployZapAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private static let logExpansionDelta: CGFloat = 220

    private weak var viewModel: AppViewModel?
    private weak var mainWindow: NSWindow?
    private var didClampInitialWindowSize = false
    private var isLogExpanded = false
    private var heightBeforeLogExpansion: CGFloat?
    private var userManuallyResizedDuringLogExpansion = false
    private var isProgrammaticResize = false
    private var lastProgrammaticTargetHeight: CGFloat?

    func bind(viewModel: AppViewModel) {
        self.viewModel = viewModel
        viewModel.onWindowLogExpansionChanged = { [weak self] expanded, animate in
            self?.setTerminalLogExpanded(expanded, animate: animate)
        }
        attachWindowDelegates()
        clampInitialWindowHeightIfNeeded()
    }

    private func attachWindowDelegates() {
        for window in NSApp.windows where window.canBecomeMain && !(window is NSPanel) {
            if window.delegate !== self {
                window.delegate = self
            }
            mainWindow = window
        }
    }

    private func primaryWindow() -> NSWindow? {
        if let mainWindow {
            return mainWindow
        }
        return NSApp.mainWindow ?? NSApp.keyWindow
    }

    private func applyWindowHeight(_ targetHeight: CGFloat, to win: NSWindow, visible: NSRect?, animate: Bool) {
        let minY = visible?.minY ?? 0
        let newY = max(minY, win.frame.maxY - targetHeight)
        isProgrammaticResize = true
        defer { isProgrammaticResize = false }
        win.setFrame(
            NSRect(x: win.frame.origin.x, y: newY, width: win.frame.width, height: targetHeight),
            display: true,
            animate: animate
        )
    }

    private func clampInitialWindowHeightIfNeeded() {
        guard !didClampInitialWindowSize,
              let win = primaryWindow(),
              let visible = (win.screen ?? NSScreen.main)?.visibleFrame else {
            return
        }
        didClampInitialWindowSize = true
        if win.frame.height > visible.height {
            let clampedH = max(win.minSize.height, visible.height)
            applyWindowHeight(clampedH, to: win, visible: visible, animate: false)
        }
    }

    func windowDidResize(_ notification: Notification) {
        guard !isProgrammaticResize,
              isLogExpanded,
              let win = notification.object as? NSWindow else {
            return
        }
        if let expected = lastProgrammaticTargetHeight, abs(win.frame.height - expected) <= 2 {
            return
        }
        userManuallyResizedDuringLogExpansion = true
    }

    func setTerminalLogExpanded(_ expanded: Bool, animate: Bool) {
        guard let win = primaryWindow() else { return }
        let shouldAnimate = animate && !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
        let visible = (win.screen ?? NSScreen.main)?.visibleFrame

        if expanded {
            guard !isLogExpanded else { return }
            heightBeforeLogExpansion = win.frame.height
            userManuallyResizedDuringLogExpansion = false
            isLogExpanded = true

            let maxH = visible?.height ?? (win.frame.height + Self.logExpansionDelta)
            let targetH = min(win.frame.height + Self.logExpansionDelta, maxH)
            lastProgrammaticTargetHeight = targetH
            applyWindowHeight(targetH, to: win, visible: visible, animate: shouldAnimate)
        } else {
            guard isLogExpanded else { return }
            isLogExpanded = false
            defer {
                heightBeforeLogExpansion = nil
                lastProgrammaticTargetHeight = nil
            }
            guard !userManuallyResizedDuringLogExpansion,
                  let savedH = heightBeforeLogExpansion else {
                return
            }

            let targetH = min(savedH, visible?.height ?? savedH)
            lastProgrammaticTargetHeight = targetH
            applyWindowHeight(targetH, to: win, visible: visible, animate: shouldAnimate)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let iconImage = NSImage(contentsOf: iconURL) {
            NSApp.applicationIconImage = iconImage
        }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
        attachWindowDelegates()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        confirmTerminationIfBusy() ? .terminateNow : .terminateCancel
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        confirmTerminationIfBusy()
    }

    private func confirmTerminationIfBusy() -> Bool {
        guard let vm = viewModel,
              TerminationGuardPolicy.shouldPromptBeforeExit(
                isDeploying: vm.isDeploying,
                isCleaningServer: vm.isCleaningServer
              ) else {
            return true
        }
        let l10n = L10n(vm.language)
        let stageTitle = vm.activeRunningStage.map { l10n.pipelineStageTitle($0) }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = l10n.quitDuringDeploymentTitle
        alert.informativeText = l10n.quitDuringDeploymentMessage(stageTitle: stageTitle)
        alert.addButton(withTitle: l10n.quitStayAction)
        let quitBtn = alert.addButton(withTitle: l10n.quitStopAndExitAction)
        quitBtn.hasDestructiveAction = true

        let response = alert.runModal()
        if response == .alertSecondButtonReturn {
            vm.prepareForForcedTermination()
            return true
        }
        return false
    }
}
