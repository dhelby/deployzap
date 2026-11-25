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
final class DeployZapAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        if let iconURL = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let iconImage = NSImage(contentsOf: iconURL) {
            NSApp.applicationIconImage = iconImage
        }
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}
