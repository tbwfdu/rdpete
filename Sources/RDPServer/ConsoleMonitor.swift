import Foundation
import CoreGraphics
import SystemConfiguration
import notify

/// Whether this user's session owns the Mac's screen, and whether it is locked.
public enum ConsoleState: Equatable, Sendable, CustomStringConvertible {
    case unlocked
    /// This session is on the console with the lock screen up.
    case locked
    /// Another user, or the login window, has the screen.
    case offConsole

    public var description: String {
        switch self {
        case .unlocked: return "unlocked"
        case .locked: return "locked"
        case .offConsole: return "another user has the screen"
        }
    }
}

/// Watches the console state using several independent signals; any one reporting "locked" wins.
public final class ConsoleMonitor {
    public static let shared = ConsoleMonitor()

    private let queue = DispatchQueue(label: "rdpete.console", qos: .userInitiated)
    private let lock = NSLock()
    private var current: ConsoleState = .unlocked
    private var observers: [UUID: (ConsoleState) -> Void] = [:]
    private var timer: DispatchSourceTimer?
    private var notifyToken: Int32 = 0
    private var notifyOK = false
    private var started = false

    static let screenLockNotifyName = "com.apple.sessionagent.screenIsLocked"

    public var state: ConsoleState { lock.lock(); defer { lock.unlock() }; return current }

    public func start() {
        lock.lock()
        if started { lock.unlock(); return }
        started = true
        lock.unlock()
        queue.sync {
            var token: Int32 = 0
            notifyOK = notify_register_dispatch(ConsoleMonitor.screenLockNotifyName, &token, queue) { [weak self] _ in self?.refresh() } == NOTIFY_STATUS_OK
            if notifyOK { notifyToken = token }
            refresh()
        }
        let dnc = DistributedNotificationCenter.default()
        for name in ["com.apple.screenIsLocked", "com.apple.screenIsUnlocked",
                     "com.apple.sessionDidMoveOffConsole", "com.apple.sessionDidMoveOnConsole"] {
            dnc.addObserver(forName: Notification.Name(name), object: nil, queue: nil) { [weak self] _ in
                self?.queue.async { self?.refresh() }
            }
        }
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 1, repeating: 1, leeway: .milliseconds(200))
        t.setEventHandler { [weak self] in self?.refresh() }
        t.resume()
        timer = t
    }

    @discardableResult
    public func observe(_ handler: @escaping (ConsoleState) -> Void) -> UUID {
        let id = UUID()
        lock.lock(); observers[id] = handler; lock.unlock()
        return id
    }

    public func removeObserver(_ id: UUID) { lock.lock(); observers[id] = nil; lock.unlock() }

    /// Reads all signals now (blocking briefly) and returns the state.
    public func readNow() -> ConsoleState {
        queue.sync { refresh() }
        return state
    }

    private func refresh() {
        let new = ConsoleMonitor.read(notifyToken: notifyOK ? notifyToken : nil)
        lock.lock()
        let changed = new != current
        current = new
        let handlers = Array(observers.values)
        lock.unlock()
        if changed {
            Log.info("console: \(new)")
            for h in handlers { h(new) }
        }
    }

    static func read(notifyToken: Int32?) -> ConsoleState {
        // 1. Who owns the console (top-level user, not per-session info).
        var uid: uid_t = 0
        if let user = SCDynamicStoreCopyConsoleUser(nil, &uid, nil) as String? {
            if user == "loginwindow" || uid != getuid() { return .offConsole }
        } else {
            return .offConsole
        }
        // 2. The session dictionary.
        let dict = CGSessionCopyCurrentDictionary() as? [String: Any] ?? [:]
        let parsed = parse(sessionDictionary: dict)
        if parsed != .unlocked { return parsed }
        // 3. loginwindow's lock-state notification value.
        if let token = notifyToken {
            var value: UInt64 = 0
            if notify_get_state(token, &value) == NOTIFY_STATUS_OK, value != 0 { return .locked }
        }
        return .unlocked
    }

    /// Pure interpretation of CGSessionCopyCurrentDictionary (unit-testable).
    public static func parse(sessionDictionary d: [String: Any]) -> ConsoleState {
        guard let onConsole = d["kCGSSessionOnConsoleKey"] as? NSNumber, onConsole.boolValue else { return .offConsole }
        if let locked = d["CGSSessionScreenIsLocked"] as? NSNumber, locked.boolValue { return .locked }
        return .unlocked
    }
}
