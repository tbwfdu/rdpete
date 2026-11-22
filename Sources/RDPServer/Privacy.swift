import Foundation
import CoreGraphics
import AppKit
import IOKit.pwr_mgt
import Darwin

/// Blacks out the Mac's physical screens without affecting what is captured.
///
/// It sets each physical display's gamma table to zero: the display hardware scans out black,
/// while the framebuffer that ScreenCaptureKit reads is unchanged. macOS restores gamma when
/// RDPete exits, so a crash cannot leave the screens dark.
final class Curtain {
    private var timer: DispatchSourceTimer?
    private var excluded: Set<CGDirectDisplayID> = []
    private let queue = DispatchQueue(label: "rdpete.curtain")
    private(set) var isRaised = false

    func raise(excluding: Set<CGDirectDisplayID>) {
        queue.sync {
            excluded = excluding
            isRaised = true
            apply()
            if timer == nil {
                // Night Shift, ColorSync and display reconfiguration can reset gamma; keep it black.
                let t = DispatchSource.makeTimerSource(queue: queue)
                t.schedule(deadline: .now() + 1, repeating: 1)
                t.setEventHandler { [weak self] in self?.apply() }
                t.resume()
                timer = t
            }
        }
        Log.info("privacy curtain raised: this Mac's screens are dark")
    }

    func lower() {
        queue.sync {
            guard isRaised else { return }
            isRaised = false
            timer?.cancel()
            timer = nil
            CGDisplayRestoreColorSyncSettings()
        }
        Log.info("privacy curtain lowered")
    }

    private func apply() {
        guard isRaised else { return }
        let zeros = [CGGammaValue](repeating: 0, count: 256)
        for id in DisplayManager.onlineDisplays() where !excluded.contains(id) {
            let err = CGSetDisplayTransferByTable(id, UInt32(zeros.count), zeros, zeros, zeros)
            if err != .success { Log.debug("curtain: display \(id) gamma error \(err.rawValue)") }
        }
    }
}

/// Notices keyboard and mouse use at the Mac itself (as opposed to RDPete's own injected events).
final class LocalInputWatcher {
    private var tap: CFMachPort?
    private var source: CFRunLoopSource?
    private let onInput: () -> Void
    private var fired = false

    init(onInput: @escaping () -> Void) { self.onInput = onInput }

    func start() {
        DispatchQueue.main.async { self.install() }
    }

    func stop() {
        DispatchQueue.main.async {
            if let source = self.source { CFRunLoopRemoveSource(CFRunLoopGetMain(), source, .commonModes) }
            if let tap = self.tap { CGEvent.tapEnable(tap: tap, enable: false); CFMachPortInvalidate(tap) }
            self.tap = nil
            self.source = nil
        }
    }

    private func install() {
        guard tap == nil else { return }
        let types: [CGEventType] = [.keyDown, .leftMouseDown, .rightMouseDown, .otherMouseDown, .scrollWheel]
        let mask = types.reduce(CGEventMask(0)) { $0 | (1 << CGEventMask($1.rawValue)) }
        let me = Unmanaged.passUnretained(self).toOpaque()
        guard let t = CGEvent.tapCreate(tap: .cghidEventTap, place: .headInsertEventTap, options: .listenOnly,
                                        eventsOfInterest: mask, callback: localInputCallback, userInfo: me) else {
            Log.warning("cannot watch local input (Accessibility permission?); lock-on-local-input is off")
            return
        }
        tap = t
        source = CFMachPortCreateRunLoopSource(nil, t, 0)
        CFRunLoopAddSource(CFRunLoopGetMain(), source, .commonModes)
        CGEvent.tapEnable(tap: t, enable: true)
    }

    fileprivate func handle(_ type: CGEventType, _ event: CGEvent) {
        if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            if let tap { CGEvent.tapEnable(tap: tap, enable: true) }
            return
        }
        // Events RDPete posts carry its own PID; hardware events carry 0.
        let pid = event.getIntegerValueField(.eventSourceUnixProcessID)
        guard pid != Int64(getpid()), !fired else { return }
        fired = true
        Log.warning("local keyboard or mouse used during a remote session")
        onInput()
    }
}

private func localInputCallback(proxy: CGEventTapProxy, type: CGEventType, event: CGEvent, refcon: UnsafeMutableRawPointer?) -> Unmanaged<CGEvent>? {
    if let refcon {
        Unmanaged<LocalInputWatcher>.fromOpaque(refcon).takeUnretainedValue().handle(type, event)
    }
    return Unmanaged.passUnretained(event)
}

enum ScreenLocker {
    private typealias LockFn = @convention(c) () -> Void
    private static let lockScreenImmediate: LockFn? = {
        for path in ["/System/Library/PrivateFrameworks/login.framework/Versions/Current/login",
                     "/System/Library/PrivateFrameworks/login.framework/login"] {
            if let h = dlopen(path, RTLD_NOW | RTLD_LOCAL), let sym = dlsym(h, "SACLockScreenImmediate") {
                return unsafeBitCast(sym, to: LockFn.self)
            }
        }
        return nil
    }()

    /// Locks the screen now (same as Control-Command-Q) and puts the displays to sleep.
    static func lockNow(reason: String) {
        guard ConsoleMonitor.shared.readNow() == .unlocked else { return }
        if let fn = lockScreenImmediate {
            fn()
            Log.info("locked this Mac (\(reason))")
        } else {
            Log.error("cannot lock this Mac: SACLockScreenImmediate unavailable")
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
        p.arguments = ["displaysleepnow"]
        try? p.run()
    }
}

/// Wakes the display (and keeps it awake while a client is active).
final class DisplayWaker {
    private var last = Date.distantPast
    private let lock = NSLock()

    /// Declares user activity, at most every 5 seconds unless `force`.
    func poke(force: Bool = false) {
        lock.lock()
        let now = Date()
        guard force || now.timeIntervalSince(last) >= 5 else { lock.unlock(); return }
        last = now
        lock.unlock()
        var id: IOPMAssertionID = 0
        IOPMAssertionDeclareUserActivity("RDPete remote session" as CFString, kIOPMUserActiveLocal, &id)
    }
}

/// Types the user's password into the macOS lock screen.
enum LockScreenUnlocker {
    /// Unlocks if the Mac is locked and `password` is this account's login password. Blocks up to ~8 s.
    static func unlock(password: String) -> Bool {
        guard ConsoleMonitor.shared.readNow() == .locked else { return false }
        guard MacAccount.verify(user: NSUserName(), password: password) else {
            Log.warning("auto-unlock skipped: the session password is not this Mac's login password")
            return false
        }
        let src = CGEventSource(stateID: .hidSystemState)
        let waker = DisplayWaker()
        waker.poke(force: true)
        Thread.sleep(forTimeInterval: 0.8)
        func post(_ vk: CGKeyCode, _ down: Bool, flags: CGEventFlags = []) {
            guard let e = CGEvent(keyboardEventSource: src, virtualKey: vk, keyDown: down) else { return }
            e.flags = flags
            e.post(tap: .cghidEventTap)
        }
        // A modifier tap brings up the password field without typing anything.
        post(0x38, true, flags: .maskShift); post(0x38, false)
        Thread.sleep(forTimeInterval: 0.6)
        for unit in password.utf16 {
            var u = unit
            for down in [true, false] {
                guard let e = CGEvent(keyboardEventSource: src, virtualKey: 0x6C, keyDown: down) else { continue }
                e.keyboardSetUnicodeString(stringLength: 1, unicodeString: &u)
                e.post(tap: .cghidEventTap)
            }
            Thread.sleep(forTimeInterval: 0.012)
        }
        post(0x24, true); post(0x24, false) // Return
        let deadline = Date().addingTimeInterval(6)
        while Date() < deadline {
            if ConsoleMonitor.shared.readNow() == .unlocked {
                Log.info("unlocked this Mac for the remote session")
                return true
            }
            Thread.sleep(forTimeInterval: 0.25)
        }
        Log.warning("auto-unlock did not unlock the Mac")
        return false
    }
}


/// Server-wide privacy state: one curtain and one pending lock, shared by consecutive sessions.
final class PrivacyManager {
    private let curtain = Curtain()
    private var watcher: LocalInputWatcher?
    private var pendingLock: DispatchWorkItem?
    private let lock = NSLock()

    func sessionStarted(config: ServerConfig, excluding: Set<CGDirectDisplayID>) {
        cancelPendingLock()
        if config.privacyCurtain { curtain.raise(excluding: excluding) }
        rearmLocalInputLock(config: config)
    }

    /// (Re)starts the local-input watcher, e.g. after the Mac was unlocked again.
    func rearmLocalInputLock(config: ServerConfig) {
        lock.lock()
        let old = watcher
        watcher = nil
        if config.lockOnLocalInput {
            let w = LocalInputWatcher { ScreenLocker.lockNow(reason: "someone used this Mac's keyboard or mouse") }
            watcher = w
            w.start()
        }
        lock.unlock()
        old?.stop()
    }

    func sessionEnded(config: ServerConfig) {
        lock.lock()
        let w = watcher
        watcher = nil
        lock.unlock()
        w?.stop()
        curtain.lower()
        let seconds = config.lockAfterDisconnectSeconds
        guard seconds > 0 else { return }
        let work = DispatchWorkItem { ScreenLocker.lockNow(reason: "the remote session ended \(seconds) s ago") }
        lock.lock(); pendingLock = work; lock.unlock()
        DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(seconds), execute: work)
        Log.info("this Mac will lock in \(seconds) s unless a client reconnects")
    }

    func cancelPendingLock() {
        lock.lock()
        let w = pendingLock
        pendingLock = nil
        lock.unlock()
        if let w { w.cancel(); Log.info("pending lock cancelled: a client reconnected") }
    }

    func shutdown() {
        lock.lock(); let w = watcher; watcher = nil; lock.unlock()
        w?.stop()
        curtain.lower()
    }
}
