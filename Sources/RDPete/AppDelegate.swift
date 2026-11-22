import AppKit
import SwiftUI
import ServiceManagement
import RDPServer

/// Shared state between the menu bar item and the settings window.
final class AppModel: ObservableObject {
    @Published var config: ServerConfig
    @Published var status = ServerStatus()
    @Published var passwordIsSet = false
    @Published var screenRecording = Permissions.screenRecording
    @Published var accessibility = Permissions.accessibility
    @Published var launchAtLogin = SMAppService.mainApp.status == .enabled
    @Published var lastError: String?

    let credentials: CredentialStore
    let server: RDPServer

    init(config: ServerConfig, credentials: CredentialStore) {
        self.config = config
        self.credentials = credentials
        server = RDPServer(config: config, credentials: credentials)
        passwordIsSet = credentials.ntHash(for: config.username) != nil
        server.onStatusChange = { [weak self] s in self?.status = s }
    }

    var isRunning: Bool { if case .listening = status.state { return true }; return false }

    func start() {
        do {
            try server.update(config: config)
            if !isRunning { try server.start() }
            lastError = nil
        } catch {
            lastError = "\(error)"
            Log.error("start failed: \(error)")
        }
    }

    func stop() { server.stop() }

    func apply(_ newConfig: ServerConfig) {
        let restart = isRunning
        config = newConfig
        config.save()
        passwordIsSet = credentials.ntHash(for: config.username) != nil
        Log.minimumLevel = config.verboseLogging ? .debug : .info
        if restart { start() }
    }

    func setPassword(_ password: String) throws {
        try credentials.setPassword(password, for: config.username)
        passwordIsSet = true
    }

    /// The .rdp signing certificate, generated the first time it is needed.
    @Published var publisher: RDPPublisher?

    @discardableResult
    func loadPublisher() -> RDPPublisher? {
        if let publisher { return publisher }
        do {
            publisher = try RDPPublisher.loadOrCreate(directory: config.dataDirectory)
        } catch {
            lastError = "Publisher certificate: \(error)"
        }
        return publisher
    }

    func resetPublisher() {
        RDPPublisher.reset(directory: config.dataDirectory)
        publisher = nil
        loadPublisher()
    }

    func refreshPermissions() {
        screenRecording = Permissions.screenRecording
        accessibility = Permissions.accessibility
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    func setLaunchAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
        } catch {
            lastError = "Launch at login: \(error.localizedDescription)"
        }
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private let options: CommandLineOptions
    private var model: AppModel!
    private var statusItem: NSStatusItem!
    private var settingsWindow: NSWindow?
    private var statusLine = NSMenuItem()
    private var detailLine = NSMenuItem()
    private var toggleItem = NSMenuItem()
    private var disconnectItem = NSMenuItem()
    private var portalItem = NSMenuItem()

    init(options: CommandLineOptions) { self.options = options }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Log.configureFile()
        let cfg = options.config()
        model = AppModel(config: cfg, credentials: options.credentialStore(for: cfg))
        model.server.onStatusChange = { [weak self] s in
            self?.model.status = s
            self?.refreshMenu()
        }
        buildMenu()
        if cfg.startOnLaunch {
            if model.passwordIsSet || !cfg.requireNLA { model.start() }
        }
        if !model.passwordIsSet || !Permissions.screenRecording || !Permissions.accessibility {
            showSettings()
        }
        refreshMenu()
    }

    func applicationWillTerminate(_ notification: Notification) {
        model.stop()
    }

    // MARK: Menu

    private func buildMenu() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        statusItem.button?.image = NSImage(systemSymbolName: "display", accessibilityDescription: "RDPete")
        let menu = NSMenu()
        menu.delegate = self
        statusLine.isEnabled = false
        detailLine.isEnabled = false
        menu.addItem(statusLine)
        menu.addItem(detailLine)
        menu.addItem(.separator())
        toggleItem = NSMenuItem(title: "Start Server", action: #selector(toggleServer), keyEquivalent: "")
        toggleItem.target = self
        menu.addItem(toggleItem)
        disconnectItem = NSMenuItem(title: "Disconnect Session", action: #selector(disconnect), keyEquivalent: "")
        disconnectItem.target = self
        menu.addItem(disconnectItem)
        let copy = NSMenuItem(title: "Copy Address", action: #selector(copyAddress), keyEquivalent: "")
        copy.target = self
        menu.addItem(copy)
        portalItem = NSMenuItem(title: "Open Web Page", action: #selector(openPortal), keyEquivalent: "")
        portalItem.target = self
        menu.addItem(portalItem)
        menu.addItem(.separator())
        let settings = NSMenuItem(title: "Settings…", action: #selector(openSettings), keyEquivalent: ",")
        settings.target = self
        menu.addItem(settings)
        let log = NSMenuItem(title: "Show Log File", action: #selector(showLog), keyEquivalent: "")
        log.target = self
        menu.addItem(log)
        menu.addItem(.separator())
        menu.addItem(NSMenuItem(title: "Quit RDPete", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        statusItem.menu = menu
    }

    func menuWillOpen(_ menu: NSMenu) { refreshMenu() }

    private func refreshMenu() {
        let s = model.status
        switch s.state {
        case .stopped: statusLine.title = "Server stopped"
        case .listening(let port): statusLine.title = "Listening on port \(String(port))"
        case .failed(let msg): statusLine.title = "Error: \(msg)"
        }
        if let session = s.session {
            let what = session.app.isEmpty ? session.resolution : "\(session.app) · \(session.resolution)"
            detailLine.title = "Connected: \(session.user)@\(session.clientName.isEmpty ? session.address : session.clientName) · \(what) · \(session.codec)"
            detailLine.isHidden = false
            statusItem.button?.image = NSImage(systemSymbolName: "display.and.arrow.down", accessibilityDescription: "RDPete (connected)")
        } else {
            detailLine.title = model.lastError ?? ""
            detailLine.isHidden = model.lastError == nil
            statusItem.button?.image = NSImage(systemSymbolName: model.isRunning ? "display" : "display.trianglebadge.exclamationmark",
                                               accessibilityDescription: "RDPete")
        }
        toggleItem.title = model.isRunning ? "Stop Server" : "Start Server"
        disconnectItem.isEnabled = s.session != nil
        portalItem.isHidden = s.webPortalURL.isEmpty
    }

    @objc private func toggleServer() {
        if model.isRunning { model.stop() } else { model.start() }
        refreshMenu()
    }

    @objc private func disconnect() { model.server.disconnectSession() }

    @objc private func copyAddress() {
        let host = ProcessInfo.processInfo.hostName
        let addr = model.config.port == 3389 ? host : "\(host):\(model.config.port)"
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(addr, forType: .string)
    }

    @objc private func openPortal() {
        if let url = URL(string: model.status.webPortalURL) { NSWorkspace.shared.open(url) }
    }

    @objc private func showLog() {
        NSWorkspace.shared.activateFileViewerSelecting([Log.logFileURL])
    }

    @objc private func openSettings() { showSettings() }

    private func showSettings() {
        if settingsWindow == nil {
            let view = SettingsView().environmentObject(model)
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 820, height: 580),
                             styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
                             backing: .buffered, defer: false)
            w.titlebarAppearsTransparent = true
            w.toolbarStyle = .unified
            w.setFrameAutosaveName("RDPeteSettings")
            w.title = "RDPete Settings"
            w.contentView = NSHostingView(rootView: view)
            w.isReleasedWhenClosed = false
            w.center()
            settingsWindow = w
        }
        model.refreshPermissions()
        NSApp.activate(ignoringOtherApps: true)
        settingsWindow?.makeKeyAndOrderFront(nil)
    }
}
