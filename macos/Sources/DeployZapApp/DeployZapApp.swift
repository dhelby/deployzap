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
                .frame(minWidth: 1020, idealWidth: 1020, minHeight: 640, idealHeight: 700)
                .onAppear {
                    viewModel.applyWindowAppearance()
                    appDelegate.bind(viewModel: viewModel)
                }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1020, height: 700)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }
    }
}

@MainActor
final class DeployZapAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    private weak var viewModel: AppViewModel?

    func bind(viewModel: AppViewModel) {
        self.viewModel = viewModel
        attachWindowDelegates()
    }

    private func attachWindowDelegates() {
        for window in NSApp.windows where window.isVisible || window.contentView != nil {
            if window.delegate !== self {
                window.delegate = self
            }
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
