import AppKit

private enum HostStatus: Equatable, Sendable {
    case checking
    case running([String])
    case offline
    case unavailable

    var title: String {
        switch self {
        case .checking: "Checking Remora Host…"
        case .running: "Remora Host is running"
        case .offline: "Remora Host is offline"
        case .unavailable: "Remora Host status unavailable"
        }
    }

    static func read() -> Self {
        // Query listening sockets without opening an RDP connection.
        let result = CommandOutput.run("/usr/sbin/lsof", [
            "-nP", "-w", "-a", "-u", String(getuid()), "-c", "/^remora-host$/",
            "-iTCP", "-sTCP:LISTEN", "-Fn",
        ])
        if result.status == 1 && result.text.isEmpty { return .offline }
        guard result.status == 0 else { return .unavailable }

        let addresses = result.text.split(separator: "\n")
            .filter { $0.first == "n" }
            .map { String($0.dropFirst()) }
        guard !addresses.isEmpty else { return .unavailable }
        return .running(Set(addresses).sorted())
    }
}

@MainActor
private final class MenuBar: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    private let menu = NSMenu(title: "Remora Host")
    private let logs = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/Remora Host", isDirectory: true)
    private var timer: Timer?
    private var refreshTask: Task<Void, Never>?
    private var status = HostStatus.checking
    private var services: HostServices?
    private var action: ServerAction?

    func applicationDidFinishLaunching(_ notification: Notification) {
        menu.delegate = self
        menu.autoenablesItems = false
        item.menu = menu
        render()
        refresh()
        let timer = Timer(timeInterval: 4, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    func applicationWillTerminate(_ notification: Notification) {
        timer?.invalidate()
        refreshTask?.cancel()
        NSStatusBar.system.removeStatusItem(item)
    }

    func menuWillOpen(_ menu: NSMenu) { refresh() }

    private func refresh() {
        guard refreshTask == nil, action == nil else { return }
        refreshTask = Task { [weak self] in
            let (next, jobs) = await Task.detached(priority: .utility) {
                (HostStatus.read(), HostServices.read())
            }.value
            guard !Task.isCancelled, let self else { return }
            refreshTask = nil
            menu.item(withTitle: "Show Server Logs")?.isEnabled =
                FileManager.default.fileExists(atPath: logs.path)
            guard next != status || jobs != services else { return }
            status = next
            services = jobs
            render()
        }
    }

    private func render() {
        menu.removeAllItems()
        let title = action?.progress ?? status.title
        addInfo(title)
        let running: Bool
        if case .running(let addresses) = status {
            running = true
            for address in addresses {
                addInfo(address)
            }
        } else {
            running = false
        }
        menu.addItem(.separator())
        if let services, services.isConfigured {
            addAction(.start, #selector(startServer), enabled: services.canStart)
            addAction(.stop, #selector(stopServer), enabled: services.canStop)
            addAction(.restart, #selector(restartServer), enabled: services.canRestart)
            menu.addItem(.separator())
        } else if services != nil {
            addInfo("Server controls require a Remora Host LaunchAgent")
            menu.addItem(.separator())
        }
        addItem("Show Server Logs", #selector(openLogs),
                enabled: FileManager.default.fileExists(atPath: logs.path))
        let quit = NSMenuItem(title: "Quit Menu Bar Item", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        quit.target = NSApp
        menu.addItem(quit)

        item.button?.image = icon(running: running)
        item.button?.toolTip = title
        item.button?.setAccessibilityLabel(title)
    }

    private func addInfo(_ title: String) {
        let line = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        line.isEnabled = false
        menu.addItem(line)
    }

    private func addAction(_ action: ServerAction, _ selector: Selector, enabled: Bool) {
        addItem(action.title, selector, enabled: self.action == nil && enabled)
    }

    private func addItem(_ title: String, _ selector: Selector, enabled: Bool) {
        let line = NSMenuItem(title: title, action: selector, keyEquivalent: "")
        line.target = self
        line.isEnabled = enabled
        menu.addItem(line)
    }

    @objc private func startServer() { perform(.start) }
    @objc private func restartServer() { perform(.restart) }

    @objc private func stopServer() {
        let confirmation = NSAlert()
        confirmation.messageText = "Stop Remora Host?"
        confirmation.informativeText = "Active Remora sessions will disconnect. You can start the server again from this menu on the Mac."
        confirmation.addButton(withTitle: "Stop Server")
        confirmation.addButton(withTitle: "Cancel")
        activate()
        if confirmation.runModal() == .alertFirstButtonReturn { perform(.stop) }
    }

    private func perform(_ operation: ServerAction) {
        guard action == nil, let services else { return }
        refreshTask?.cancel()
        refreshTask = nil
        action = operation
        render()
        Task { [weak self] in
            let failures = await Task.detached(priority: .utility) { services.perform(operation) }.value
            guard let self else { return }
            action = nil
            render()
            refresh()
            if !failures.isEmpty {
                let alert = NSAlert()
                alert.messageText = "Could not complete \(operation.title)"
                alert.informativeText = failures.joined(separator: "\n\n")
                activate()
                alert.runModal()
            }
        }
    }

    private func activate() {
        if #available(macOS 14, *) {
            NSApp.activate()
        } else {
            NSApp.activate(ignoringOtherApps: true)
        }
    }

    private func icon(running: Bool) -> NSImage {
        let size = NSSize(width: 19, height: 17)
        let image = NSImage(size: size, flipped: false) { _ in
            NSColor.black.setStroke()
            NSColor.black.setFill()
            let screen = NSBezierPath(roundedRect: NSRect(x: 1.5, y: 5, width: 16, height: 10),
                                      xRadius: 2, yRadius: 2)
            screen.lineWidth = 1.4
            screen.stroke()
            NSRect(x: 9, y: 2.5, width: 1.4, height: 2.5).fill()
            NSBezierPath(roundedRect: NSRect(x: 5.5, y: 1.5, width: 8, height: 1.4),
                         xRadius: 0.7, yRadius: 0.7).fill()
            let light = NSBezierPath(ovalIn: NSRect(x: 11.5, y: 8, width: 3.5, height: 3.5))
            if running {
                light.fill()
            } else {
                light.lineWidth = 1
                light.stroke()
            }
            return true
        }
        image.isTemplate = true
        return image
    }

    @objc private func openLogs() { NSWorkspace.shared.open(logs) }
}

@main
@MainActor
private struct Main {
    static func main() {
        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)
        let menuBar = MenuBar()
        app.delegate = menuBar
        withExtendedLifetime(menuBar) { app.run() }
    }
}
