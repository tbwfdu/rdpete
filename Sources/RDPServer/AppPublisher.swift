import Foundation
import AppKit
import ApplicationServices

/// Publishes a single app: launches it, keeps it frontmost and maximized on the session display,
/// hides every other app, and reports when the user quits it.
final class AppPublisher {
    let bundleID: String
    private(set) var appName: String
    private(set) var app: NSRunningApplication?
    var onTerminated: (() -> Void)?
    /// Other processes that must not be hidden (RemoteApp sessions can publish several apps).
    var exempt: (() -> Set<pid_t>)?
    /// Full-desktop published app: maximize windows. RemoteApp: leave window sizes alone.
    let maximize: Bool

    private var displayID: CGDirectDisplayID
    private var timer: Timer?
    private var hiddenByUs: [NSRunningApplication] = []
    private var maximized = Set<CFHashCode>()
    private var noWindowSince: Date?
    private let ready = DispatchSemaphore(value: 0)
    private var stopped = false

    init(bundleID: String, displayID: CGDirectDisplayID, maximize: Bool = true) {
        self.maximize = maximize
        self.bundleID = bundleID
        self.displayID = displayID
        appName = bundleID
    }

    // MARK: Resolving what a client or the settings asked for

    /// Maps a bundle ID, an app name ("Safari", "Safari.app") or a path to a bundle ID.
    static func bundleID(for spec: String) -> String? {
        let s = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.contains("."), !s.hasSuffix(".app"), !s.contains("/"),
           NSWorkspace.shared.urlForApplication(withBundleIdentifier: s) != nil {
            return s
        }
        if s.hasPrefix("/"), let b = Bundle(url: URL(fileURLWithPath: s))?.bundleIdentifier { return b }
        let name = s.hasSuffix(".app") ? String(s.dropLast(4)) : s
        let roots = ["/Applications", "/System/Applications", "/System/Applications/Utilities",
                     "/Applications/Utilities", NSHomeDirectory() + "/Applications"]
        for root in roots {
            let url = URL(fileURLWithPath: root).appendingPathComponent(name + ".app")
            if let b = Bundle(url: url)?.bundleIdentifier { return b }
        }
        // Case-insensitive match on installed app names in /Applications.
        if let items = try? FileManager.default.contentsOfDirectory(atPath: "/Applications"),
           let hit = items.first(where: { $0.lowercased() == name.lowercased() + ".app" }) {
            return Bundle(url: URL(fileURLWithPath: "/Applications").appendingPathComponent(hit))?.bundleIdentifier
        }
        return nil
    }

    /// Decides which app (if any) a session publishes.
    /// - Returns: `.desktop`, `.app(bundleID)`, or `.refused(reason)` when the client asked for an app it may not use.
    enum Choice: Equatable { case desktop, app(String), refused(String) }

    static func choose(clientRequest: String, config: ServerConfig) -> Choice {
        let req = clientRequest.trimmingCharacters(in: .whitespacesAndNewlines)
        // Windows clients sometimes send a Windows shell path; that is not a request for a Mac app.
        let isWindowsShell = req.lowercased().hasSuffix(".exe") || req.contains("\\")
        if !req.isEmpty && !isWindowsShell {
            guard let id = bundleID(for: req) else { return .refused("app \"\(req)\" is not installed") }
            let allowed = Set(config.allowedClientApps.compactMap { bundleID(for: $0) }.map { $0.lowercased() })
            guard allowed.contains(id.lowercased()) else { return .refused("app \"\(req)\" is not in the allowed list") }
            return .app(id)
        }
        if let id = bundleID(for: config.publishedApp) { return .app(id) }
        return .desktop
    }

    // MARK: Lifecycle

    /// Launches (or activates) the app. Call from a background thread; returns once it is running.
    func launch(timeout: TimeInterval = 15) -> Bool {
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) else {
            Log.error("published app \(bundleID) is not installed")
            ready.signal()
            return false
        }
        appName = FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.activates = true
        let sem = DispatchSemaphore(value: 0)
        var launched: NSRunningApplication?
        NSWorkspace.shared.openApplication(at: url, configuration: cfg) { app, err in
            if let err { Log.error("cannot launch \(self.appName): \(err.localizedDescription)") }
            launched = app
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + timeout)
        app = launched ?? NSRunningApplication.runningApplications(withBundleIdentifier: bundleID).first
        ready.signal()
        guard app != nil else { return false }
        Log.info("published app \(appName) (\(bundleID)) running, pid \(app!.processIdentifier)")
        DispatchQueue.main.async { self.startEnforcing() }
        return true
    }

    /// Waits until `launch` finished (used before starting capture with an app-only filter).
    func waitUntilReady(timeout: TimeInterval = 15) {
        if ready.wait(timeout: .now() + timeout) == .success { ready.signal() }
    }

    func displayChanged(_ id: CGDirectDisplayID) {
        DispatchQueue.main.async {
            self.displayID = id
            self.maximized.removeAll()
            self.enforce()
        }
    }

    func stop() {
        DispatchQueue.main.async {
            self.stopped = true
            self.timer?.invalidate()
            self.timer = nil
            for a in self.hiddenByUs where !a.isTerminated { a.unhide() }
            self.hiddenByUs.removeAll()
        }
    }

    private func startEnforcing() {
        guard !stopped else { return }
        enforce()
        timer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in self?.enforce() }
    }

    private func enforce() {
        guard !stopped, let app else { return }
        if app.isTerminated {
            timer?.invalidate()
            timer = nil
            Log.info("published app \(appName) quit; ending the session")
            onTerminated?()
            return
        }
        // Hide every other regular app so nothing else can be reached behind the published one.
        let keep = exempt?() ?? []
        for other in NSWorkspace.shared.runningApplications
        where other.activationPolicy == .regular && other != app && other.processIdentifier != getpid() && !other.isHidden
            && !keep.contains(other.processIdentifier) {
            if other.hide() { hiddenByUs.append(other) }
        }
        let front = NSWorkspace.shared.frontmostApplication
        if front != app && !(front.map { keep.contains($0.processIdentifier) } ?? false) {
            app.unhide()
            app.activate()
        }
        if maximize { maximizeWindows(of: app) } else { reopenIfWindowless(app) }
    }

    /// RemoteApp: an app with no windows left would leave the client with nothing; reopen one.
    private func reopenIfWindowless(_ app: NSRunningApplication) {
        let ax = AXUIElementCreateApplication(app.processIdentifier)
        var value: CFTypeRef?
        let count = AXUIElementCopyAttributeValue(ax, kAXWindowsAttribute as CFString, &value) == .success ? (value as? [AXUIElement])?.count ?? 0 : 0
        if count > 0 { noWindowSince = nil; return }
        if noWindowSince == nil { noWindowSince = Date() }
        if let since = noWindowSince, Date().timeIntervalSince(since) > 1.5,
           let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) {
            noWindowSince = nil
            NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
        }
    }

    private func maximizeWindows(of app: NSRunningApplication) {
        let ax = AXUIElementCreateApplication(app.processIdentifier)
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(ax, kAXWindowsAttribute as CFString, &value) == .success,
              let windows = value as? [AXUIElement] else { return }
        let standard = windows.filter { w in
            var sub: CFTypeRef?
            AXUIElementCopyAttributeValue(w, kAXSubroleAttribute as CFString, &sub)
            return (sub as? String) == kAXStandardWindowSubrole as String
        }
        if standard.isEmpty {
            // The user closed the last window: reopen one, as clicking the Dock icon would.
            if noWindowSince == nil { noWindowSince = Date() }
            if let since = noWindowSince, Date().timeIntervalSince(since) > 1.5,
               let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: bundleID) {
                noWindowSince = nil
                NSWorkspace.shared.openApplication(at: url, configuration: NSWorkspace.OpenConfiguration())
            }
            return
        }
        noWindowSince = nil
        let target = usableFrame()
        for w in standard {
            let key = CFHash(w)
            guard !maximized.contains(key) else { continue }
            maximized.insert(key)
            var origin = target.origin
            var size = target.size
            if let pos = AXValueCreate(.cgPoint, &origin) { AXUIElementSetAttributeValue(w, kAXPositionAttribute as CFString, pos) }
            if let sz = AXValueCreate(.cgSize, &size) { AXUIElementSetAttributeValue(w, kAXSizeAttribute as CFString, sz) }
        }
    }

    /// The session display's area below the menu bar and clear of the Dock, in global (top-left) coordinates.
    private func usableFrame() -> CGRect {
        let bounds = CGDisplayBounds(displayID)
        guard let screen = NSScreen.screens.first(where: {
            ($0.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)?.uint32Value == displayID
        }) else { return bounds.insetBy(dx: 0, dy: 0).offsetBy(dx: 0, dy: 25) }
        let f = screen.frame, v = screen.visibleFrame
        let top = f.maxY - v.maxY, bottom = v.minY - f.minY, left = v.minX - f.minX, right = f.maxX - v.maxX
        return CGRect(x: bounds.minX + left, y: bounds.minY + top,
                      width: bounds.width - left - right, height: bounds.height - top - bottom)
    }
}

/// Helpers the settings UI uses to describe app entries.
public enum AppPublisherNames {
    public static func status(_ spec: String) -> String {
        guard let id = AppPublisher.bundleID(for: spec) else { return "not found" }
        guard let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) else { return id }
        return FileManager.default.displayName(atPath: url.path).replacingOccurrences(of: ".app", with: "")
    }

    public static func choose(clientRequest: String, config: ServerConfig) -> String {
        switch AppPublisher.choose(clientRequest: clientRequest, config: config) {
        case .desktop: return "desktop"
        case .app(let id): return id
        case .refused(let why): return "refused: \(why)"
        }
    }
}
