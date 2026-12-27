import SwiftUI
import AppKit

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let manager = NetworkManager()
    let telemetry = MenuBarTelemetry()
    private var statusItem: NSStatusItem?
    private var popover: NSPopover?
    private weak var mainWindow: NSWindow?
    private var launchAtLoginItem: NSMenuItem?
    private let launchedInBackground = CommandLine.arguments.contains("--background")

    private static let launchAgentLabel = "com.local.wifibypass"
    private static var launchAgentURL: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(launchAgentLabel).plist")
    }

    func applicationWillFinishLaunching(_ notification: Notification) {
        if launchedInBackground {
            NSApp.setActivationPolicy(.accessory)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupStatusBarItem()
        // Wait briefly for SwiftUI to create its main window, then attach delegate (and hide if started in background)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [weak self] in
            guard let self = self else { return }
            self.attachWindowDelegate()
            if self.launchedInBackground {
                for window in NSApp.windows where window.canBecomeMain && !(window is NSPanel) {
                    window.orderOut(nil)
                }
                NSApp.setActivationPolicy(.accessory)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { [weak self] in
            self?.manager.checkForUpdates(silent: true)
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if sender.title == "Rabbit Network Splitter" {
            sender.orderOut(nil)
            NSApp.setActivationPolicy(.accessory)
            return false
        }
        return true
    }

    private func attachWindowDelegate() {
        if let window = NSApp.windows.first(where: { $0.title == "Rabbit Network Splitter" && !($0 is NSPanel) }) {
            mainWindow = window
            window.delegate = self
            window.isReleasedWhenClosed = false
        }
    }

    private func isLaunchAtLoginEnabled() -> Bool {
        FileManager.default.fileExists(atPath: Self.launchAgentURL.path)
    }

    private func setLaunchAtLogin(_ enabled: Bool) {
        let dir = Self.launchAgentURL.deletingLastPathComponent()
        if enabled {
            let execPath = "/Applications/Rabbit Network Splitter.app/Contents/MacOS/RabbitNetworkSplitter"
            let plist: [String: Any] = [
                "Label": Self.launchAgentLabel,
                "ProgramArguments": [execPath, "--background"],
                "RunAtLoad": true,
                "KeepAlive": false
            ]
            do {
                try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
                try data.write(to: Self.launchAgentURL, options: .atomic)
                manager.log("Enabled Launch at Login (background menu bar mode).")
            } catch {
                manager.log("Failed to enable Launch at Login: \(error.localizedDescription)")
            }
        } else {
            do {
                if FileManager.default.fileExists(atPath: Self.launchAgentURL.path) {
                    try FileManager.default.removeItem(at: Self.launchAgentURL)
                }
                manager.log("Disabled Launch at Login.")
            } catch {
                manager.log("Failed to disable Launch at Login: \(error.localizedDescription)")
            }
        }
        launchAtLoginItem?.state = isLaunchAtLoginEnabled() ? .on : .off
    }

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let button = item.button {
            if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "png"),
               let icon = NSImage(contentsOf: url) {
                icon.size = NSSize(width: 18, height: 18)
                icon.isTemplate = false
                button.image = icon
            } else {
                button.image = NSImage(systemSymbolName: "hare.fill", accessibilityDescription: "Rabbit Network Splitter")
            }
            button.toolTip = "Rabbit Network Splitter"
            button.action = #selector(togglePopover)
            button.target = self
        }

        let pop = NSPopover()
        pop.behavior = .transient
        pop.animates = true
        pop.contentViewController = NSHostingController(
            rootView: MenuBarPopoverView(
                manager: manager,
                telemetry: telemetry,
                onOpenMain: { [weak self] in
                    self?.popover?.performClose(nil)
                    self?.showMainWindow()
                },
                onOpenLeakCheck: { [weak self] in
                    self?.popover?.performClose(nil)
                    self?.showMainWindow()
                    self?.manager.showLeakCheckSheet = true
                },
                onQuit: {
                    NSApp.terminate(nil)
                }
            )
        )
        self.popover = pop
        statusItem = item
    }

    @objc private func togglePopover() {
        guard let pop = popover, let button = statusItem?.button else { return }
        if pop.isShown {
            pop.performClose(nil)
        } else {
            pop.show(relativeTo: button.bounds, of: button, preferredEdge: .minY)
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    @objc func showMainWindow() {
        NSApp.setActivationPolicy(.regular)
        attachWindowDelegate()
        if let window = mainWindow ?? NSApp.windows.first(where: { $0.canBecomeMain && !($0 is NSPanel) }) {
            mainWindow = window
            window.delegate = self
            window.makeKeyAndOrderFront(nil)
            window.deminiaturize(nil)
        }
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc private func checkUpdatesAction() {
        showMainWindow()
        manager.checkForUpdates(silent: false)
    }

    @objc private func toggleLaunchAtLogin() {
        setLaunchAtLogin(!isLaunchAtLoginEnabled())
    }

    @objc private func applyRoutesAction() {
        manager.applyRoutes()
    }

    @objc private func removeRulesAction() {
        manager.removeRuleRoutes()
    }

    @objc private func refreshAction() {
        manager.refreshNetworkAndStatus()
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }
}

@main
struct WiFiBypassApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var body: some Scene {
        Window("Rabbit Network Splitter", id: "main") {
            ContentView(manager: appDelegate.manager)
        }
        .windowResizability(.contentMinSize)
        .commands {
            CommandGroup(replacing: .newItem) {}
        }

        Window("Certificate Finder", id: "cert-finder") {
            CertFinderSheet(vm: appDelegate.manager.certFinderVM)
                .preferredColorScheme(appDelegate.manager.themeMode.colorScheme)
        }
        .defaultSize(width: 960, height: 740)
        .windowResizability(.contentMinSize)

        Window("Traffic & Logs", id: "traffic-logs") {
            LogsWindowView(manager: appDelegate.manager, vm: appDelegate.manager.trafficLogVM)
                .preferredColorScheme(appDelegate.manager.themeMode.colorScheme)
        }
        .defaultSize(width: 1020, height: 680)
        .windowResizability(.contentMinSize)
    }
}
