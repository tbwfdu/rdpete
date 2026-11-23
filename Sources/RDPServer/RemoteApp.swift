import Foundation
import AppKit
import ApplicationServices
import RDPCore

/// What the RemoteApp session needs from the connection.
protocol RemoteAppOutput: AnyObject {
    var config: ServerConfig { get }
    func sendRail(_ message: [UInt8])
    func sendWindowOrders(_ orders: [[UInt8]])
    func railWindowsChanged(_ windows: [EGFXGraphics.RailWindow])
    func railAppsChanged(bundleIDs: [String])
    func railAllAppsQuit()
    /// Keep the client's window images as they are (a window is closing) or resume updating them.
    func railFreezeContent(_ frozen: Bool)
    /// Show the frozen window images blurred, with "<title>" and a spinner, until the session ends.
    func railShowClosing(title: String)
}

/// Maps a window's AXUIElement to its CGWindowID (private but long-standing HIServices call).
@_silgen_name("_AXUIElementGetWindow")
private func _AXUIElementGetWindow(_ element: AXUIElement, _ id: UnsafeMutablePointer<CGWindowID>) -> AXError

/// A RemoteApp (RAIL) session: each window of the published apps becomes a native client window.
final class RemoteAppSession {
    private weak var output: RemoteAppOutput?
    private let testMode: Bool
    private let queue = DispatchQueue(label: "rdpete.rail", qos: .userInteractive)
    private var displayID: CGDirectDisplayID
    private var geometry: SessionGeometry
    private var publishers: [String: AppPublisher] = [:]   // bundle ID -> publisher
    private var known: [UInt32: WindowOrders.Window] = [:]
    private var lastZ: [UInt32] = []
    private var lastActive: UInt32 = 0
    private var synced = false
    /// Consecutive polls with no windows at all after the app had some: the user closed the last one.
    private var emptyPolls = 0
    /// Content is frozen because the last window looks like it is closing (see `freezeForClose`).
    private var frozenForClose = false
    private var frozenAt = Date.distantPast
    /// Name of the last app that quit, for the closing overlay.
    private var lastAppName = ""
    /// Windows the client asked to minimize, until they leave the screen.
    private var minimizing = Set<UInt32>()
    /// Last on-screen geometry seen for each window, to tell when an animation has settled.
    private var lastRaw: [UInt32: WindowOrders.Window] = [:]
    private var timer: DispatchSourceTimer?
    private var iconSent = Set<UInt32>()
    private let firstApp = DispatchSemaphore(value: 0)
    private var stopped = false
    private var menuStrip: (width: Int, height: Int, pid: pid_t, title: String)?
    /// The client's work area (logged; a Mac client's starts below its own menu bar). The menu
    /// strip still sits at 0,0: a RemoteApp window shows the screen at its own position, and the
    /// Mac menu bar is at the top.
    private var workArea: (left: Int, top: Int, right: Int, bottom: Int)?
    private var lastMenuScan = Date.distantPast
    private var pendingIcons: [[UInt8]] = []
    var iconCaches = 0
    var iconCacheEntries = 0
    private var iconSlot = 0
    /// Windows are sent once the client has reported its work area (as xrdp does), or after a short wait.
    private var clientReady = false

    static let menuStripID: UInt32 = 0x7FFF_0001
    static let testWindowID: UInt32 = 0x0000_1000

    /// Optional extras beyond what xrdp sends, switched on with
    /// `defaults write com.rdpete.server RemoteAppDebug "execresult,sysparams,no-popup,desktop"` (any subset).
    let debug = RemoteAppDebug.flags

    init(output: RemoteAppOutput, displayID: CGDirectDisplayID, geometry: SessionGeometry, testMode: Bool) {
        self.output = output
        self.displayID = displayID
        self.geometry = geometry
        self.testMode = testMode
    }

    /// Send the Mac menu bar as a strip window. Off for macOS clients: Windows App centres it
    /// over the app like a dialog (and blocks the app when it has an owner), and a Mac
    /// already has a menu bar of its own.
    var showMenuStrip = true

    /// Client desktop size over session size. Windows App on a Retina Mac works in its full pixel
    /// size (7680x2160, say) even when the session is capped smaller, so window positions go out
    /// multiplied by this and client coordinates (mouse, window moves) come back divided by it.
    /// Set before `begin()`.
    var clientScale = (x: 1.0, y: 1.0)

    private func cx(_ v: Int) -> Int { Int((Double(v) * clientScale.x).rounded()) }
    private func cy(_ v: Int) -> Int { Int((Double(v) * clientScale.y).rounded()) }
    private func sx(_ v: Int) -> Int { Int((Double(v) / clientScale.x).rounded()) }
    private func sy(_ v: Int) -> Int { Int((Double(v) / clientScale.y).rounded()) }

    /// Changes the scale after windows may have been sent (the graphics pipeline reports later
    /// whether the client can stretch windows); known windows are re-sent at the new scale.
    func setClientScale(x: Double, y: Double) {
        queue.async {
            guard self.clientScale != (x, y) else { return }
            self.clientScale = (x, y)
            for (id, var w) in self.known { w.width = -1; self.known[id] = w }
        }
    }

    /// A window in client coordinates.
    private func forClient(_ w: WindowOrders.Window) -> WindowOrders.Window {
        var c = w
        c.x = cx(w.x); c.y = cy(w.y); c.width = cx(w.width); c.height = cy(w.height)
        return c
    }

    var bundleIDs: [String] { queue.sync { Array(publishers.keys) } }

    /// Blocks until the client's first program is running (or the timeout passes).
    func waitForFirstApp(timeout: TimeInterval = 15) -> [String] {
        if firstApp.wait(timeout: .now() + timeout) == .success { firstApp.signal() }
        return bundleIDs
    }

    func begin() {
        output?.sendRail(RAIL.handshake())
        if debug.contains("sysparams") { for p in RAIL.serverSysparams() { output?.sendRail(p) } }
        Log.info("RemoteApp: handshake sent\(debug.isEmpty ? "" : " (debug: \(debug.sorted().joined(separator: ",")))")")
    }

    func displayChanged(_ id: CGDirectDisplayID, geometry g: SessionGeometry) {
        queue.async {
            self.displayID = id
            self.geometry = g
            for p in self.publishers.values { p.displayChanged(id) }
            self.known.removeAll()          // resend everything at the new coordinates
            self.synced = false
            self.poll()
        }
    }

    func stop() {
        queue.sync {
            stopped = true
            timer?.cancel()
            timer = nil
            for p in publishers.values { p.stop() }
        }
    }

    // MARK: Client messages

    func handle(_ message: [UInt8]) {
        guard let msg = try? RAIL.parse(message) else { Log.warning("RemoteApp: unreadable rail PDU"); return }
        switch msg {
        case .handshake(let build): Log.info("RemoteApp: client handshake (build \(build))")
        case .handshakeEx(let build, _): Log.info("RemoteApp: client extended handshake (build \(build))")
        case let .workArea(l, t, r, b):
            Log.info("RemoteApp: client work area \(l),\(t) to \(r),\(b)")
            queue.async { self.workArea = (l, t, r, b); self.clientReady = true }
        case .sysparam:
            break
        case .clientStatus, .cloak, .other: break
        case let .exec(program, _, args):
            exec(program: program, arguments: args)
        case let .activate(id, enabled):
            if enabled {
                queue.async { self.minimizing.remove(id) }
                DispatchQueue.main.async { self.raise(windowID: id) }
            }
        case let .syscommand(id, command):
            queue.async {
                if command == RAIL.scMinimize { self.minimizing.insert(id) } else { self.minimizing.remove(id) }
                if command == RAIL.scClose { self.freezeForClose(windowID: id) }
            }
            DispatchQueue.main.async { self.sysCommand(id, command) }
        case let .windowMove(id, l, t, r, b):
            // Ends a local move if one is running (keyboard moves end this way).
            moveLock.lock()
            let ending = localMove?.id == id ? localMove : nil
            if ending != nil { localMove = nil }
            moveLock.unlock()
            let (ml, mt, mr, mb) = (sx(l), sy(t), sx(r), sy(b))
            DispatchQueue.main.async { self.move(windowID: id, left: ml, top: mt, right: mr, bottom: mb) }
            if let m = ending { output?.sendRail(RAIL.localMoveSize(windowID: id, start: false, type: m.type, x: l, y: t)) }
        case .sysmenu:
            break
        case .getAppID(let id):
            let app = queue.sync { known[id] != nil ? publishers.keys.first ?? "RDPete" : "RDPete" }
            output?.sendRail(RAIL.getAppIDResponse(windowID: id, appID: app))
        }
    }

    private func exec(program: String, arguments: String) {
        let name = RAIL.programName(program)
        guard let config = output?.config else { return }
        var choice = AppPublisher.choose(clientRequest: name, config: config)
        if case .desktop = choice {
            // An empty or Windows-shell request gets the server's published app, if one is set.
            choice = AppPublisher.bundleID(for: config.publishedApp).map { .app($0) } ?? .refused("no app was requested")
        }
        switch choice {
        case .refused(let why):
            Log.warning("RemoteApp: refused \"\(name)\": \(why)")
            let code: RAIL.ExecResult = why.contains("not installed") ? .fileNotFound : .notInAllowList
            output?.sendRail(RAIL.execResult(code, program: program))
        case .desktop:
            break
        case .app(let id):
            Log.info("RemoteApp: client asked for \(name) -> \(id)")
            queue.async { self.launch(bundleID: id, program: program) }
        }
    }

    private func launch(bundleID: String, program: String) {
        if testMode {
            publishers[bundleID] = AppPublisher(bundleID: bundleID, displayID: displayID, maximize: false)
            if debug.contains("execresult") { output?.sendRail(RAIL.execResult(.ok, program: program)) }
            firstApp.signal()
            startTracking()
            return
        }
        let pub = publishers[bundleID] ?? AppPublisher(bundleID: bundleID, displayID: displayID, maximize: false)
        pub.exempt = { [weak self] in self?.publishedPIDs() ?? [] }
        pub.onTerminated = { [weak self] in self?.appQuit(bundleID) }
        publishers[bundleID] = pub
        DispatchQueue.global(qos: .userInitiated).async {
            let ok = pub.launch()
            self.queue.async {
                // xrdp reports only failures; mstsc needs nothing on success.
                if !ok || self.debug.contains("execresult") { self.output?.sendRail(RAIL.execResult(ok ? .ok : .fail, program: program)) }
                if ok {
                    self.output?.railAppsChanged(bundleIDs: Array(self.publishers.keys))
                    self.startTracking()
                } else {
                    self.publishers[bundleID] = nil
                }
                self.firstApp.signal()
            }
        }
    }

    private func appQuit(_ bundleID: String) {
        queue.async {
            if let name = self.publishers[bundleID]?.appName { self.lastAppName = name }
            self.publishers[bundleID] = nil
            // The last app quitting ends the session without removing its windows first (see poll).
            if !self.publishers.isEmpty { self.poll() }
            if self.publishers.isEmpty {
                Log.info("RemoteApp: the last published app quit")
                if !self.frozenForClose { self.frozenForClose = true; self.output?.railFreezeContent(true) }
                self.output?.railShowClosing(title: self.closingTitle)
                self.queue.asyncAfter(deadline: .now() + 0.8) { self.output?.railAllAppsQuit() }
            } else {
                self.output?.railAppsChanged(bundleIDs: Array(self.publishers.keys))
            }
        }
    }

    private func publishedPIDs() -> Set<pid_t> {
        Set(publishers.values.compactMap { $0.app?.processIdentifier })
    }

    // MARK: Window tracking

    private func startTracking() {
        guard timer == nil, !stopped else { return }
        queue.asyncAfter(deadline: .now() + 2) { self.clientReady = true }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 0.05, repeating: 0.1, leeway: .milliseconds(20))
        t.setEventHandler { [weak self] in self?.poll() }
        t.resume()
        timer = t
    }

    /// Current windows of the published apps, front to back, in session-display pixels.
    private func currentWindows() -> [WindowOrders.Window] {
        if testMode {
            return publishers.isEmpty ? [] : [WindowOrders.Window(id: RemoteAppSession.testWindowID, title: "Test Window",
                                                                   x: 100, y: 100, width: 640, height: 480, isPopup: false)]
        }
        let pids = publishedPIDs()
        guard !pids.isEmpty,
              let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]]
        else { return [] }
        let db = CGDisplayBounds(displayID)
        let sx = CGFloat(geometry.pixelWidth) / max(1, db.width), sy = CGFloat(geometry.pixelHeight) / max(1, db.height)
        var out: [WindowOrders.Window] = []
        var mainByPID: [pid_t: UInt32] = [:]
        // First pass: normal windows, so popups can name an owner.
        let entries = list.compactMap { info -> (UInt32, pid_t, Int, CGRect, String)? in
            guard let pid = (info[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value, pids.contains(pid),
                  let id = (info[kCGWindowNumber as String] as? NSNumber)?.uint32Value,
                  let bd = info[kCGWindowBounds as String] as? NSDictionary,
                  let rect = CGRect(dictionaryRepresentation: bd),
                  (info[kCGWindowAlpha as String] as? NSNumber)?.doubleValue ?? 1 > 0.01,
                  rect.width >= 4, rect.height >= 4, rect.intersects(db) else { return nil }
            let layer = (info[kCGWindowLayer as String] as? NSNumber)?.intValue ?? 0
            let title = info[kCGWindowName as String] as? String ?? ""
            return (id, pid, layer, rect, title)
        }
        for e in entries where e.2 == 0 && mainByPID[e.1] == nil { mainByPID[e.1] = e.0 }
        for (id, pid, layer, rect, title) in entries {
            let x = Int(((rect.minX - db.minX) * sx).rounded()), y = Int(((rect.minY - db.minY) * sy).rounded())
            let w = Int((rect.width * sx).rounded()), h = Int((rect.height * sy).rounded())
            let popup = layer != 0
            let appName = publishers.values.first { $0.app?.processIdentifier == pid }?.appName ?? ""
            out.append(WindowOrders.Window(id: id, owner: popup ? (mainByPID[pid] ?? 0) : 0,
                                           title: title.isEmpty ? appName : title,
                                           x: x, y: y, width: w, height: h, isPopup: popup))
        }
        let frontPID = list.lazy.compactMap { ($0[kCGWindowOwnerPID as String] as? NSNumber)?.int32Value }.first { pids.contains($0) }
        if showMenuStrip, !debug.contains("no-popup"), let strip = menuStripWindow(frontPID: frontPID) {
            out.insert(strip, at: 0)
        }
        return out
    }

    /// The Mac menu bar, cropped to the frontmost published app's menus, as a slim popup window.
    private func menuStripWindow(frontPID: pid_t?) -> WindowOrders.Window? {
        guard let pid = frontPID else { return nil }
        if Date().timeIntervalSince(lastMenuScan) > 1 || menuStrip?.pid != pid {
            lastMenuScan = Date()
            menuStrip = scanMenuBar(pid: pid)
        }
        guard let m = menuStrip else { return nil }
        return WindowOrders.Window(id: RemoteAppSession.menuStripID, title: m.title, x: 0,
                                   y: 0, width: m.width, height: m.height, isPopup: true)
    }

    private func scanMenuBar(pid: pid_t) -> (width: Int, height: Int, pid: pid_t, title: String)? {
        let ax = AXUIElementCreateApplication(pid)
        var bar: CFTypeRef?
        guard AXUIElementCopyAttributeValue(ax, kAXMenuBarAttribute as CFString, &bar) == .success, let barEl = bar else { return nil }
        var kids: CFTypeRef?
        AXUIElementCopyAttributeValue(barEl as! AXUIElement, kAXChildrenAttribute as CFString, &kids)
        let db = CGDisplayBounds(displayID)
        var maxX: CGFloat = 0, height: CGFloat = 24
        for item in (kids as? [AXUIElement]) ?? [] {
            var posV: CFTypeRef?, sizeV: CFTypeRef?
            AXUIElementCopyAttributeValue(item, kAXPositionAttribute as CFString, &posV)
            AXUIElementCopyAttributeValue(item, kAXSizeAttribute as CFString, &sizeV)
            var p = CGPoint.zero, s = CGSize.zero
            if let posV { AXValueGetValue(posV as! AXValue, .cgPoint, &p) }
            if let sizeV { AXValueGetValue(sizeV as! AXValue, .cgSize, &s) }
            // Menu bar items are reported on the main display; offsets apply to the session display too.
            maxX = max(maxX, p.x + s.width - CGDisplayBounds(CGMainDisplayID()).minX)
            height = max(height, s.height)
        }
        guard maxX > 0 else { return nil }
        let sx = CGFloat(geometry.pixelWidth) / max(1, db.width)
        let name = publishers.values.first { $0.app?.processIdentifier == pid }?.appName ?? "Menus"
        return (Int(((maxX + 8) * sx).rounded()), Int((height * sx).rounded()), pid, "\(name) menus")
    }

    private func poll() {
        guard !stopped, output != nil, clientReady else { return }
        if !pendingIcons.isEmpty {
            let icons = pendingIcons
            pendingIcons = []
            Log.info("RemoteApp: sending \(icons.count / 2) window icon(s)")
            output?.sendWindowOrders(icons)
        }
        var windows = currentWindows()
        // A window that left the screen but still exists was minimized (or its app hidden): keep it
        // listed as minimized, as Windows does, so mstsc keeps its taskbar button.
        let onScreen = Set(windows.map(\.id))
        let vanished = known.values.filter { !onScreen.contains($0.id) && !$0.isPopup }
        if !vanished.isEmpty {
            let alive = existingWindowIDs(Set(vanished.map(\.id)))
            for var w in vanished where alive.contains(w.id) { w.minimized = true; windows.append(w) }
        }
        // Closing the last window ends the session, as closing a Windows RemoteApp does. The client
        // is never told the last window went away: with no windows mstsc shows its "Starting your
        // app" dialog. A short grace period covers an app replacing one window with another.
        if synced && windows.allSatisfy(\.isPopup) && !testMode {
            if !frozenForClose { frozenForClose = true; frozenAt = Date(); output?.railFreezeContent(true) }
            emptyPolls += 1
            if emptyPolls == 1 { output?.railShowClosing(title: closingTitle) }
            if emptyPolls == 9 {
                Log.info("RemoteApp: the app's last window closed; ending the session")
                output?.railAllAppsQuit()
            }
            return
        }
        emptyPolls = 0
        // Windows are back (or a close never happened): resume updating them.
        if frozenForClose && Date().timeIntervalSince(frozenAt) > 1 {
            frozenForClose = false
            output?.railFreezeContent(false)
        }
        var orders: [[UInt8]] = []
        if debug.contains("desktop") && !synced && !windows.isEmpty { orders.append(WindowOrders.desktop(arcBegan: true)) }
        let ids = Set(windows.map(\.id))
        for (id, _) in known where !ids.contains(id) {
            orders.append(WindowOrders.deleteWindow(id))
            known[id] = nil
            iconSent.remove(id)
        }
        // The Mac animates minimize and restore by resizing the window over several frames; the
        // client animates on its own (as with a Windows server), so hide those frames from it.
        let pids = publishedPIDs()
        windows = windows.map { w in
            guard !w.isPopup, !w.minimized, let old = known[w.id] else { return w }
            let prev = lastRaw[w.id]
            lastRaw[w.id] = w
            let sizeChanged = old.width != w.width || old.height != w.height
            if !old.minimized {
                // Minimizing: report it at once and ignore the shrinking frames.
                if minimizing.contains(w.id) || (sizeChanged && axIsMinimized(w.id, pids: pids)) {
                    var m = old; m.minimized = true; return m
                }
                return w
            }
            // Restoring: stay minimized on the client until the window has stopped moving.
            let settled = prev.map { $0.x == w.x && $0.y == w.y && $0.width == w.width && $0.height == w.height } ?? false
            if !settled || minimizing.contains(w.id) || axIsMinimized(w.id, pids: pids) { return old }
            return w
        }
        for id in Array(lastRaw.keys) where !onScreen.contains(id) { lastRaw[id] = nil; minimizing.remove(id) }
        for w in windows {
            if let old = known[w.id] {
                if old != w {
                    orders.append(WindowOrders.window(forClient(w), isNew: false))
                    if old.x != w.x || old.y != w.y || old.width != w.width || old.height != w.height {
                        Log.debug("RemoteApp: window \(w.id) now \(w.width)x\(w.height) at \(w.x),\(w.y)")
                    }
                }
            } else {
                orders.append(WindowOrders.window(forClient(w), isNew: true))
                if !w.isPopup, !iconSent.contains(w.id), iconCaches > 0, iconCacheEntries > 0, let icon = iconOrders(for: w.id) {
                    pendingIcons += icon          // sent in their own batch on the next tick
                    iconSent.insert(w.id)
                }
            }
            known[w.id] = w
        }
        let shown = windows.filter { !$0.minimized }
        let z = shown.map(\.id)
        let active = shown.first { !$0.isPopup }?.id ?? 0
        // No monitored-desktop orders for now: xrdp works with mstsc without them.
        if !synced && !windows.isEmpty {
            if debug.contains("desktop") { orders.append(WindowOrders.desktop(arcCompleted: true, active: active, zOrder: z)) }
            synced = true
            Log.info("RemoteApp: \(windows.count) window(s) synced to the client: " +
                     windows.map { "\($0.isPopup ? "popup" : "window") \($0.width)x\($0.height) at \($0.x),\($0.y)" }.joined(separator: "; "))
        }
        lastZ = z
        lastActive = active
        guard !orders.isEmpty else { return }
        if Log.minimumLevel <= .debug, let first = orders.first(where: { $0.count > 20 }) {
            Log.debug("RemoteApp: \(orders.count) window order(s); first: \(first.prefix(96).map { String(format: "%02x", $0) }.joined())")
        }
        output?.sendWindowOrders(orders)
        output?.railWindowsChanged(shown.map { EGFXGraphics.RailWindow(id: $0.id, x: $0.x, y: $0.y, width: $0.width, height: $0.height, isPopup: $0.isPopup) })
    }

    private func iconOrders(for windowID: UInt32) -> [[UInt8]]? {
        let image: NSImage
        if testMode {
            image = NSImage(size: NSSize(width: 32, height: 32))
        } else {
            guard let pid = publishedPIDs().first, let app = NSRunningApplication(processIdentifier: pid), let icon = app.icon else { return nil }
            image = icon
        }
        var orders: [[UInt8]] = []
        for (size, big) in [(16, false), (32, true)] {
            var px = [UInt8](repeating: 0, count: size * size * 4)
            let ok = px.withUnsafeMutableBytes { buf -> Bool in
                guard let ctx = CGContext(data: buf.baseAddress, width: size, height: size, bitsPerComponent: 8, bytesPerRow: size * 4,
                                          space: CGColorSpaceCreateDeviceRGB(),
                                          bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
                      let cg = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return false }
                ctx.draw(cg, in: CGRect(x: 0, y: 0, width: size, height: size))
                return true
            }
            if ok || testMode {
                let entry = UInt16(iconSlot % max(1, iconCacheEntries))
                iconSlot += 1
                orders.append(WindowOrders.windowIcon(windowID, big: big, cacheEntry: entry, width: size, height: size, bgra: px))
            }
        }
        return orders
    }

    // MARK: Window commands (main thread)

    private func axWindow(_ id: UInt32) -> (AXUIElement, NSRunningApplication)? {
        for pid in queue.sync(execute: { publishedPIDs() }) {
            let ax = AXUIElementCreateApplication(pid)
            var v: CFTypeRef?
            guard AXUIElementCopyAttributeValue(ax, kAXWindowsAttribute as CFString, &v) == .success,
                  let windows = v as? [AXUIElement] else { continue }
            for w in windows {
                var wid: CGWindowID = 0
                if _AXUIElementGetWindow(w, &wid) == .success, wid == id, let app = NSRunningApplication(processIdentifier: pid) {
                    return (w, app)
                }
            }
        }
        return nil
    }

    /// Whether the Mac considers a window minimized (true from the start of the minimize animation).
    /// Runs on `queue`, so it takes the PIDs rather than reading `publishers`.
    private func axIsMinimized(_ id: UInt32, pids: Set<pid_t>) -> Bool {
        for pid in pids {
            var v: CFTypeRef?
            guard AXUIElementCopyAttributeValue(AXUIElementCreateApplication(pid), kAXWindowsAttribute as CFString, &v) == .success,
                  let windows = v as? [AXUIElement] else { continue }
            for w in windows {
                var wid: CGWindowID = 0
                guard _AXUIElementGetWindow(w, &wid) == .success, wid == id else { continue }
                var m: CFTypeRef?
                return AXUIElementCopyAttributeValue(w, kAXMinimizedAttribute as CFString, &m) == .success && (m as? Bool) == true
            }
        }
        return false
    }

    // MARK: Local move (MS-RDPERP 1.3.2.5)

    /// A title-bar drag handed to the client: it moves its window locally at full speed and sends
    /// the button-up when done, so the Mac window moves once instead of in 10 Hz steps.
    /// A title-bar drag (type RAIL_WMSZ_MOVE) or an edge/corner resize (RAIL_WMSZ_LEFT...BOTTOMRIGHT).
    private struct LocalMove {
        var id: UInt32; var type: UInt16
        var offsetX: Int; var offsetY: Int; var x: Int; var y: Int; var width: Int; var height: Int
        var isResize: Bool { type != RAIL.moveSizeMove }
    }
    /// Width of the invisible resize band inside each window edge, in pixels.
    private static let resizeBand = 6
    private let moveLock = NSLock()
    private var localMove: LocalMove?

    /// Runs on the reader thread for every input batch. Returns the events the Mac should receive.
    func filterInput(_ events: [InputEvent]) -> [InputEvent] {
        var events = events
        if clientScale.x != 1 || clientScale.y != 1 {
            events = events.map { e in
                switch e {
                case let .mouse(f, x, y): return .mouse(flags: f, x: UInt16(clamping: sx(Int(x))), y: UInt16(clamping: sy(Int(y))))
                case let .mouseX(f, x, y): return .mouseX(flags: f, x: UInt16(clamping: sx(Int(x))), y: UInt16(clamping: sy(Int(y))))
                default: return e
                }
            }
        }
        if Log.minimumLevel <= .debug {
            for case let .mouse(f, x, y) in events where f & InputEvent.ptrDown != 0 { logHit(x: Int(x), y: Int(y)) }
        }
        guard !debug.contains("no-localmove") else { return events }
        var out: [InputEvent] = []
        for e in events {
            guard case let .mouse(flags, x, y) = e, flags & InputEvent.ptrButton1 != 0 else { out.append(e); continue }
            let down = flags & InputEvent.ptrDown != 0
            moveLock.lock(); let current = localMove; moveLock.unlock()
            if let m = current {
                if !down {
                    if m.isResize {
                        // The client follows the button-up with a Client Window Move PDU giving the new
                        // size; end the resize then, or with the old frame if it never arrives.
                        queue.asyncAfter(deadline: .now() + 1) { self.abandonLocalMove(m) }
                    } else {
                        endLocalMove(m, upX: Int(x), upY: Int(y))
                    }
                }
                continue                                    // the client owns the drag
            }
            if down, beginLocalMove(x: Int(x), y: Int(y)) { continue }
            if down, let id = closeButtonWindow(x: Int(x), y: Int(y)) { queue.async { self.freezeForClose(windowID: id) } }
            out.append(e)
        }
        return out
    }

    /// Debug: which window a click landed in, by the server's idea of the layout.
    private func logHit(x: Int, y: Int) {
        let (windows, z) = queue.sync { (known, lastZ) }
        let hit = z.compactMap { windows[$0] }.first { w in
            !w.minimized && x >= w.x && x < w.x + w.width && y >= w.y && y < w.y + w.height
        }
        let layout = z.compactMap { windows[$0] }.filter { !$0.minimized }
            .map { "\($0.id) \($0.width)x\($0.height) at \($0.x),\($0.y)" }.joined(separator: "; ")
        if let w = hit {
            Log.debug("RemoteApp: click at \(x),\(y) is in window \(w.id) at offset \(x - w.x),\(y - w.y)")
        } else {
            Log.debug("RemoteApp: click at \(x),\(y) is in no window; windows front to back: \(layout)")
        }
    }

    /// Starts a local move if (x, y) is on a draggable part of a published window's title bar.
    private func beginLocalMove(x: Int, y: Int) -> Bool {
        let (target, g, display, pids) = queue.sync { () -> (WindowOrders.Window?, SessionGeometry, CGDirectDisplayID, Set<pid_t>) in
            let front = lastZ.compactMap { known[$0] }.first { w in
                !w.isPopup && !w.minimized && x >= w.x && x < w.x + w.width && y >= w.y && y < w.y + w.height
            }
            return (front, geometry, displayID, publishedPIDs())
        }
        guard let w = target else { return false }
        let db = CGDisplayBounds(display)
        let sx = db.width / CGFloat(max(1, g.pixelWidth)), sy = db.height / CGFloat(max(1, g.pixelHeight))
        let point = CGPoint(x: db.minX + CGFloat(x) * sx, y: db.minY + CGFloat(y) * sy)
        let fromTop = CGFloat(y - w.y) * sy
        var m = LocalMove(id: w.id, type: RAIL.moveSizeMove, offsetX: x - w.x, offsetY: y - w.y,
                          x: w.x, y: w.y, width: w.width, height: w.height)
        if let edge = resizeEdge(w, x: x, y: y), isResizable(w.id, pids: pids) {
            m.type = edge
        } else if !isTitleBarDragArea(at: point, pointsFromTop: fromTop, pids: pids) {
            return false
        }
        moveLock.lock(); localMove = m; moveLock.unlock()
        output?.sendRail(RAIL.minMaxInfo(windowID: w.id, maxWidth: cx(g.pixelWidth), maxHeight: cy(g.pixelHeight)))
        // A move gives the grab offset; a resize gives the button-down position.
        output?.sendRail(RAIL.localMoveSize(windowID: w.id, start: true, type: m.type,
                                            x: cx(m.isResize ? x : m.offsetX), y: cy(m.isResize ? y : m.offsetY)))
        Log.debug("RemoteApp: local \(m.isResize ? "resize (\(m.type))" : "move") of window \(w.id) handed to the client")
        return true
    }

    /// RAIL_WMSZ_* for a press in the resize band, corners first.
    private func resizeEdge(_ w: WindowOrders.Window, x: Int, y: Int) -> UInt16? {
        let b = RemoteAppSession.resizeBand, corner = b * 3
        let left = x - w.x < b, right = w.x + w.width - x <= b
        let top = y - w.y < b, bottom = w.y + w.height - y <= b
        let nearLeft = x - w.x < corner, nearRight = w.x + w.width - x <= corner
        let nearTop = y - w.y < corner, nearBottom = w.y + w.height - y <= corner
        switch true {
        case (top && nearLeft) || (left && nearTop): return 4          // TOPLEFT
        case (top && nearRight) || (right && nearTop): return 5        // TOPRIGHT
        case (bottom && nearLeft) || (left && nearBottom): return 7    // BOTTOMLEFT
        case (bottom && nearRight) || (right && nearBottom): return 8  // BOTTOMRIGHT
        case left: return 1
        case right: return 2
        case top: return 3
        case bottom: return 6
        default: return nil
        }
    }

    /// Whether the Mac lets this window be resized (its size attribute is settable).
    private func isResizable(_ id: UInt32, pids: Set<pid_t>) -> Bool {
        for pid in pids {
            var v: CFTypeRef?
            guard AXUIElementCopyAttributeValue(AXUIElementCreateApplication(pid), kAXWindowsAttribute as CFString, &v) == .success,
                  let windows = v as? [AXUIElement] else { continue }
            for w in windows {
                var wid: CGWindowID = 0
                guard _AXUIElementGetWindow(w, &wid) == .success, wid == id else { continue }
                var settable: DarwinBoolean = false
                return AXUIElementIsAttributeSettable(w, kAXSizeAttribute as CFString, &settable) == .success && settable.boolValue
            }
        }
        return false
    }

    /// A resize whose Client Window Move PDU never came: end it with the window's old frame.
    private func abandonLocalMove(_ m: LocalMove) {
        moveLock.lock()
        guard localMove?.id == m.id, localMove?.type == m.type else { moveLock.unlock(); return }
        localMove = nil
        moveLock.unlock()
        output?.sendRail(RAIL.localMoveSize(windowID: m.id, start: false, type: m.type, x: cx(m.x), y: cy(m.y)))
    }

    /// The button-up after a local move gives the final position (cursor minus the grab offset).
    private func endLocalMove(_ m: LocalMove, upX: Int, upY: Int) {
        moveLock.lock()
        guard localMove?.id == m.id else { moveLock.unlock(); return }
        localMove = nil
        moveLock.unlock()
        let left = upX - m.offsetX, top = upY - m.offsetY
        DispatchQueue.main.async {
            self.move(windowID: m.id, left: left, top: top, right: left + m.width, bottom: top + m.height)
            self.raise(windowID: m.id)
        }
        output?.sendRail(RAIL.localMoveSize(windowID: m.id, start: false, x: cx(left), y: cy(top)))
    }

    /// Title bars, empty toolbar space and Safari-style unified toolbars, but not their controls.
    private func isTitleBarDragArea(at point: CGPoint, pointsFromTop: CGFloat, pids: Set<pid_t>) -> Bool {
        var hit: AXUIElement?
        guard AXUIElementCopyElementAtPosition(AXUIElementCreateSystemWide(), Float(point.x), Float(point.y), &hit) == .success,
              let el = hit else { return false }
        var pid: pid_t = 0
        guard AXUIElementGetPid(el, &pid) == .success, pids.contains(pid) else { return false }
        func role(_ e: AXUIElement) -> String {
            var v: CFTypeRef?
            AXUIElementCopyAttributeValue(e, kAXRoleAttribute as CFString, &v)
            return v as? String ?? ""
        }
        let hitRole = role(el)
        if hitRole == kAXWindowRole as String { return pointsFromTop < 32 }
        guard [kAXToolbarRole as String, kAXGroupRole as String, "AXTabGroup"].contains(hitRole) else { return false }
        var e: AXUIElement = el
        for _ in 0..<6 {
            if role(e) == kAXToolbarRole as String { return true }
            var parent: CFTypeRef?
            guard AXUIElementCopyAttributeValue(e, kAXParentAttribute as CFString, &parent) == .success, let p = parent else { break }
            e = p as! AXUIElement
        }
        return false
    }

    /// "Safari is closing…" for the overlay shown while the session ends.
    private var closingTitle: String {
        let name = publishers.values.first?.appName ?? lastAppName
        return "\(name.isEmpty ? "The app" : name) is closing\u{2026}"
    }

    /// Freezes window content when the last app window is about to close, so the client keeps
    /// showing it (rather than the black left behind) until the session ends. Runs on `queue`.
    private func freezeForClose(windowID: UInt32) {
        let open = known.values.filter { !$0.isPopup && !$0.minimized }
        guard open.count == 1, open[0].id == windowID, !frozenForClose else { return }
        frozenForClose = true
        frozenAt = Date()
        output?.railFreezeContent(true)
        // If the close does not happen (a "close all tabs?" sheet, for example), the next poll more
        // than a second later finds the window still open and resumes updates.
    }

    /// The window whose close button is at (x, y), if any.
    private func closeButtonWindow(x: Int, y: Int) -> UInt32? {
        let (target, g, display) = queue.sync { () -> (WindowOrders.Window?, SessionGeometry, CGDirectDisplayID) in
            (lastZ.compactMap { known[$0] }.first { w in
                !w.isPopup && !w.minimized && x >= w.x && x < w.x + w.width && y >= w.y && y < w.y + w.height
            }, geometry, displayID)
        }
        guard let w = target else { return nil }
        let db = CGDisplayBounds(display)
        let px = db.minX + CGFloat(x) * db.width / CGFloat(max(1, g.pixelWidth))
        let py = db.minY + CGFloat(y) * db.height / CGFloat(max(1, g.pixelHeight))
        var hit: AXUIElement?
        guard AXUIElementCopyElementAtPosition(AXUIElementCreateSystemWide(), Float(px), Float(py), &hit) == .success,
              let el = hit else { return nil }
        var sub: CFTypeRef?
        AXUIElementCopyAttributeValue(el, kAXSubroleAttribute as CFString, &sub)
        return (sub as? String) == (kAXCloseButtonSubrole as String) ? w.id : nil
    }

    /// Window server IDs that still exist, on screen or not.
    private func existingWindowIDs(_ ids: Set<UInt32>) -> Set<UInt32> {
        guard let list = CGWindowListCopyWindowInfo([.optionAll], kCGNullWindowID) as? [[String: Any]] else { return [] }
        return Set(list.compactMap { ($0[kCGWindowNumber as String] as? NSNumber)?.uint32Value }.filter { ids.contains($0) })
    }

    private func raise(windowID: UInt32) {
        guard let (w, app) = axWindow(windowID) else { return }
        AXUIElementSetAttributeValue(w, kAXMinimizedAttribute as CFString, kCFBooleanFalse)
        AXUIElementPerformAction(w, kAXRaiseAction as CFString)
        app.activate()
    }

    private func pressButton(_ w: AXUIElement, _ attribute: String) {
        var b: CFTypeRef?
        if AXUIElementCopyAttributeValue(w, attribute as CFString, &b) == .success, let button = b {
            AXUIElementPerformAction(button as! AXUIElement, kAXPressAction as CFString)
        }
    }

    private func sysCommand(_ id: UInt32, _ cmd: UInt16) {
        guard let (w, app) = axWindow(id) else { return }
        switch cmd {
        case RAIL.scClose: pressButton(w, kAXCloseButtonAttribute as String)
        case RAIL.scMinimize: AXUIElementSetAttributeValue(w, kAXMinimizedAttribute as CFString, kCFBooleanTrue)
        case RAIL.scMaximize: pressButton(w, kAXZoomButtonAttribute as String)
        case RAIL.scRestore:
            AXUIElementSetAttributeValue(w, kAXMinimizedAttribute as CFString, kCFBooleanFalse)
            app.activate()
        default: break
        }
    }

    private func move(windowID: UInt32, left: Int, top: Int, right: Int, bottom: Int) {
        guard let (w, _) = axWindow(windowID) else {
            Log.debug("RemoteApp: client moved unknown window \(windowID) to \(left),\(top) to \(right),\(bottom)")
            return
        }
        defer {
            var pv: CFTypeRef?, sv: CFTypeRef?
            var p = CGPoint.zero, s = CGSize.zero
            AXUIElementCopyAttributeValue(w, kAXPositionAttribute as CFString, &pv)
            AXUIElementCopyAttributeValue(w, kAXSizeAttribute as CFString, &sv)
            if let pv { AXValueGetValue(pv as! AXValue, .cgPoint, &p) }
            if let sv { AXValueGetValue(sv as! AXValue, .cgSize, &s) }
            Log.debug("RemoteApp: client moved window \(windowID) to \(left),\(top) to \(right),\(bottom); " +
                      "Mac window now at \(Int(p.x)),\(Int(p.y)) size \(Int(s.width))x\(Int(s.height)) points")
        }
        let db = CGDisplayBounds(displayID)
        let sx = db.width / CGFloat(max(1, geometry.pixelWidth)), sy = db.height / CGFloat(max(1, geometry.pixelHeight))
        var origin = CGPoint(x: db.minX + CGFloat(left) * sx, y: db.minY + CGFloat(top) * sy)
        var size = CGSize(width: CGFloat(right - left) * sx, height: CGFloat(bottom - top) * sy)
        if let p = AXValueCreate(.cgPoint, &origin) { AXUIElementSetAttributeValue(w, kAXPositionAttribute as CFString, p) }
        if let s = AXValueCreate(.cgSize, &size) { AXUIElementSetAttributeValue(w, kAXSizeAttribute as CFString, s) }
    }
}

/// Diagnostic switches for RemoteApp, read from the app's preferences at the start of each session.
enum RemoteAppDebug {
    static var flags: Set<String> {
        let v = CFPreferencesCopyAppValue("RemoteAppDebug" as CFString, "com.rdpete.server" as CFString) as? String ?? ""
        return Set(v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty })
    }
}
