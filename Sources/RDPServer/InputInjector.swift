import Foundation
import CoreGraphics
import AppKit
import Carbon.HIToolbox
import RDPCore

/// Turns RDP input events into macOS CGEvents aimed at the session's display.
final class InputInjector {
    struct Target {
        var displayID: CGDirectDisplayID
        var pixelWidth: Int
        var pixelHeight: Int
    }

    private let lock = NSLock()
    private var target: Target
    private let source: CGEventSource?
    private let swapCtrlCmd: Bool
    private var pressedKeys = Set<Int>()
    private var capsLock = false
    private var buttons: (left: Bool, right: Bool, middle: Bool, x1: Bool, x2: Bool) = (false, false, false, false, false)
    private var lastPoint = CGPoint.zero
    private var lastClick: [CGMouseButton: (time: TimeInterval, point: CGPoint, count: Int64)] = [:]
    private let doubleClickInterval = NSEvent.doubleClickInterval
    private var wheelRemainder: (v: Double, h: Double) = (0, 0)
    private var skipPausePart = false
    /// Published-app sessions: swallow shortcuts that reach other apps or Spaces.
    var blockAppSwitching = false
    /// Locked Mac: only keystrokes (for the password field) get through.
    var keyboardOnly = false
    private var highSurrogate: UInt16?
    /// Keycode with no key assigned on Apple keyboards, so Unicode events aren't read as a real key.
    private static let unicodeKeyCode: CGKeyCode = 0x6C
    private static let modifierMask: CGEventFlags = [.maskShift, .maskControl, .maskAlternate, .maskCommand, .maskAlphaShift]

    init(target: Target, swapCtrlCmd: Bool) {
        self.target = target
        self.swapCtrlCmd = swapCtrlCmd
        source = CGEventSource(stateID: .hidSystemState)
        source?.localEventsSuppressionInterval = 0
    }

    func updateTarget(_ t: Target) { lock.lock(); target = t; lock.unlock() }

    func setModes(keyboardOnly k: Bool, blockAppSwitching b: Bool) {
        lock.lock(); keyboardOnly = k; blockAppSwitching = b; lock.unlock()
    }

    static var hasPermission: Bool { AXIsProcessTrusted() }

    func handle(_ events: [InputEvent]) {
        lock.lock(); defer { lock.unlock() }
        for e in events {
            switch e {
            case let .scancode(code, ext, ext1, release):
                // Pause/Break arrives as (EXTENDED1, 0x1D) followed by a plain 0x45: drop both.
                if ext1 { skipPausePart = code == 0x1D; continue }
                if skipPausePart && code == 0x45 && !ext { skipPausePart = false; continue }
                skipPausePart = false
                if ext, let aux = InputInjector.mediaKeys[code] {
                    postMediaKey(aux, down: !release)
                    continue
                }
                guard var vk = KeyMap.virtualKey(scancode: code, extended: ext) else {
                    Log.debug(String(format: "unmapped scancode 0x%02X%@", code, ext ? " (ext)" : ""))
                    continue
                }
                vk = mapModifier(vk)
                if !release && blockAppSwitching && isAppSwitchShortcut(vk) {
                    Log.debug("blocked app-switching shortcut (published app session)")
                    continue
                }
                key(vk, down: !release)
            case let .unicode(ch, release):
                unicode(ch, down: !release)
            case let .mouse(flags, x, y):
                if keyboardOnly { continue }
                mouse(flags: flags, x: x, y: y)
            case let .mouseX(flags, x, y):
                if keyboardOnly { continue }
                mouseX(flags: flags, x: x, y: y)
            case let .relativeMouse(flags, dx, dy):
                if keyboardOnly { continue }
                if flags & (InputEvent.ptrWheel | InputEvent.ptrHWheel) != 0 {
                    Log.debug(String(format: "input: relative pointer event with wheel flags 0x%04X (not handled)", flags))
                }
                let p = CGPoint(x: lastPoint.x + CGFloat(dx), y: lastPoint.y + CGFloat(dy))
                moveTo(p)
                if flags & (InputEvent.ptrButton1 | InputEvent.ptrButton2 | InputEvent.ptrButton3) != 0 {
                    mouse(flags: flags & ~InputEvent.ptrMove, at: p)
                }
            case let .sync(toggles):
                capsLock = toggles & InputEvent.syncCapsLock != 0
            }
        }
    }

    /// Releases anything still held (called on disconnect so keys don't stick).
    func releaseAll() {
        lock.lock(); defer { lock.unlock() }
        for vk in pressedKeys { post(keyboard: vk, down: false) }
        pressedKeys.removeAll()
        if buttons.left { postMouse(.leftMouseUp, .left, at: lastPoint, clicks: 1) }
        if buttons.right { postMouse(.rightMouseUp, .right, at: lastPoint, clicks: 1) }
        if buttons.middle { postMouse(.otherMouseUp, .center, at: lastPoint, clicks: 1) }
        buttons = (false, false, false, false, false)
    }

    // MARK: Keyboard

    private func mapModifier(_ vk: Int) -> Int {
        guard swapCtrlCmd else { return vk }
        switch vk {
        case kVK_Control: return kVK_Command
        case kVK_RightControl: return kVK_RightCommand
        case kVK_Command: return kVK_Control
        case kVK_RightCommand: return kVK_RightControl
        default: return vk
        }
    }

    private var flags: CGEventFlags {
        var f: CGEventFlags = []
        if pressedKeys.contains(kVK_Shift) || pressedKeys.contains(kVK_RightShift) { f.insert(.maskShift) }
        if pressedKeys.contains(kVK_Control) || pressedKeys.contains(kVK_RightControl) { f.insert(.maskControl) }
        if pressedKeys.contains(kVK_Option) || pressedKeys.contains(kVK_RightOption) { f.insert(.maskAlternate) }
        if pressedKeys.contains(kVK_Command) || pressedKeys.contains(kVK_RightCommand) { f.insert(.maskCommand) }
        if capsLock { f.insert(.maskAlphaShift) }
        return f
    }

    /// Cmd-Tab, Cmd-Space (Spotlight), Ctrl-arrows (Spaces), Mission Control and Launchpad keys.
    private func isAppSwitchShortcut(_ vk: Int) -> Bool {
        let f = flags
        if f.contains(.maskCommand) && (vk == kVK_Tab || vk == kVK_Space || vk == kVK_ANSI_Grave) { return true }
        if f.contains(.maskControl) && [kVK_LeftArrow, kVK_RightArrow, kVK_UpArrow, kVK_DownArrow].contains(vk) { return true }
        if f.contains(.maskCommand) && f.contains(.maskAlternate) && vk == kVK_Escape { return false } // keep Force Quit
        return vk == kVK_F3 || vk == kVK_F4 || vk == 0xA0 /* Mission Control */ || vk == 0x83 /* Launchpad */
    }

    /// Keeps the bits CGEvent set itself (numeric pad, fn) and replaces only the modifiers.
    private func merged(_ existing: CGEventFlags) -> CGEventFlags {
        existing.subtracting(InputInjector.modifierMask).union(flags)
    }

    // NX_KEYTYPE_* for the volume keys, sent as system-defined events like a real keyboard.
    private static let mediaKeys: [UInt8: Int32] = [0x30: 0, 0x2E: 1, 0x20: 7]

    private func postMediaKey(_ key: Int32, down: Bool) {
        let data1 = Int((key << 16) | ((down ? 0xA : 0xB) << 8))
        let ev = NSEvent.otherEvent(with: .systemDefined, location: .zero, modifierFlags: NSEvent.ModifierFlags(rawValue: down ? 0xA00 : 0xB00),
                                    timestamp: 0, windowNumber: 0, context: nil, subtype: 8, data1: data1, data2: -1)
        ev?.cgEvent?.post(tap: .cghidEventTap)
    }

    private func key(_ vk: Int, down: Bool) {
        if vk == kVK_CapsLock {
            if down { capsLock.toggle() }
            return
        }
        let repeatKey = down && pressedKeys.contains(vk)
        if down { pressedKeys.insert(vk) } else { pressedKeys.remove(vk) }
        post(keyboard: vk, down: down, autorepeat: repeatKey)
    }

    private func post(keyboard vk: Int, down: Bool, autorepeat: Bool = false) {
        guard let ev = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(vk), keyDown: down) else { return }
        ev.flags = merged(ev.flags)
        if autorepeat { ev.setIntegerValueField(.keyboardEventAutorepeat, value: 1) }
        ev.post(tap: .cghidEventTap)
    }

    private func unicode(_ ch: UInt16, down: Bool) {
        // Characters outside the BMP arrive as two events (surrogate pair); send them together.
        if (0xD800...0xDBFF).contains(ch) { if down { highSurrogate = ch }; return }
        var units: [UniChar] = [ch]
        if (0xDC00...0xDFFF).contains(ch) {
            guard let hi = highSurrogate else { return }
            units = [hi, ch]
            if !down { highSurrogate = nil }
        }
        guard let ev = CGEvent(keyboardEventSource: source, virtualKey: InputInjector.unicodeKeyCode, keyDown: down) else { return }
        ev.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        ev.flags = merged(ev.flags).subtracting([.maskShift, .maskAlphaShift])
        ev.post(tap: .cghidEventTap)
    }

    // MARK: Mouse

    private func point(x: UInt16, y: UInt16) -> CGPoint {
        let b = CGDisplayBounds(target.displayID)
        let px = min(max(Int(x), 0), target.pixelWidth - 1)
        let py = min(max(Int(y), 0), target.pixelHeight - 1)
        return CGPoint(x: b.minX + CGFloat(px) * b.width / CGFloat(target.pixelWidth),
                       y: b.minY + CGFloat(py) * b.height / CGFloat(target.pixelHeight))
    }

    private func mouse(flags: UInt16, x: UInt16, y: UInt16) {
        // Wheel events scroll where the pointer is: their coordinates are not reliable
        // (Windows App on macOS sends 0,0, which scrolled the top-left corner instead).
        if flags & InputEvent.ptrWheel != 0 {
            scroll(vertical: InputEvent.wheelDelta(flags), horizontal: 0, at: lastPoint)
            return
        }
        if flags & InputEvent.ptrHWheel != 0 {
            scroll(vertical: 0, horizontal: -InputEvent.wheelDelta(flags), at: lastPoint)
            return
        }
        let p = point(x: x, y: y)
        if flags & InputEvent.ptrMove != 0 || flags & 0xF000 == 0 { moveTo(p) }
        if flags & InputEvent.ptrDown != 0 {
            Log.debug("input: button down at client \(x),\(y) of \(target.pixelWidth)x\(target.pixelHeight) " +
                      "-> display point \(Int(p.x)),\(Int(p.y))")
        }
        mouse(flags: flags, at: p)
    }

    private func mouse(flags: UInt16, at p: CGPoint) {
        let down = flags & InputEvent.ptrDown != 0
        if flags & InputEvent.ptrButton1 != 0 {
            buttons.left = down
            postMouse(down ? .leftMouseDown : .leftMouseUp, .left, at: p, clicks: clickCount(.left, p, down))
        }
        if flags & InputEvent.ptrButton2 != 0 {
            buttons.right = down
            postMouse(down ? .rightMouseDown : .rightMouseUp, .right, at: p, clicks: clickCount(.right, p, down))
        }
        if flags & InputEvent.ptrButton3 != 0 {
            buttons.middle = down
            postMouse(down ? .otherMouseDown : .otherMouseUp, .center, at: p, clicks: clickCount(.center, p, down))
        }
    }

    private func mouseX(flags: UInt16, x: UInt16, y: UInt16) {
        let p = point(x: x, y: y)
        let down = flags & InputEvent.ptrXDown != 0
        for (bit, number) in [(InputEvent.ptrXButton1, Int64(3)), (InputEvent.ptrXButton2, Int64(4))] where flags & bit != 0 {
            if bit == InputEvent.ptrXButton1 { buttons.x1 = down } else { buttons.x2 = down }
            guard let ev = CGEvent(mouseEventSource: source, mouseType: down ? .otherMouseDown : .otherMouseUp,
                                   mouseCursorPosition: p, mouseButton: .center) else { continue }
            ev.setIntegerValueField(.mouseEventButtonNumber, value: number)
            ev.flags = merged(ev.flags)
            ev.post(tap: .cghidEventTap)
        }
    }

    private func moveTo(_ p: CGPoint) {
        lastPoint = p
        let type: CGEventType
        let button: CGMouseButton
        if buttons.left { type = .leftMouseDragged; button = .left }
        else if buttons.right { type = .rightMouseDragged; button = .right }
        else if buttons.middle { type = .otherMouseDragged; button = .center }
        else { type = .mouseMoved; button = .left }
        guard let ev = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: p, mouseButton: button) else { return }
        ev.flags = merged(ev.flags)
        ev.post(tap: .cghidEventTap)
    }

    private func clickCount(_ button: CGMouseButton, _ p: CGPoint, _ down: Bool) -> Int64 {
        let now = ProcessInfo.processInfo.systemUptime
        if !down { return lastClick[button]?.count ?? 1 }
        var count: Int64 = 1
        if let last = lastClick[button], now - last.time <= doubleClickInterval,
           abs(last.point.x - p.x) < 5, abs(last.point.y - p.y) < 5 {
            count = last.count + 1
        }
        lastClick[button] = (now, p, count)
        return count
    }

    private func postMouse(_ type: CGEventType, _ button: CGMouseButton, at p: CGPoint, clicks: Int64) {
        guard let ev = CGEvent(mouseEventSource: source, mouseType: type, mouseCursorPosition: p, mouseButton: button) else { return }
        ev.setIntegerValueField(.mouseEventClickState, value: clicks)
        ev.flags = merged(ev.flags)
        ev.post(tap: .cghidEventTap)
    }

    private func scroll(vertical: Int, horizontal: Int, at p: CGPoint) {
        // 120 units = one notch. Convert to pixels for smooth, proportional scrolling.
        let scale = 40.0 / 120.0
        wheelRemainder.v += Double(vertical) * scale
        wheelRemainder.h += Double(horizontal) * scale
        let v = Int32(wheelRemainder.v.rounded(.towardZero))
        let h = Int32(wheelRemainder.h.rounded(.towardZero))
        wheelRemainder.v -= Double(v)
        wheelRemainder.h -= Double(h)
        if Log.minimumLevel <= .debug {
            Log.debug("input: wheel \(vertical != 0 ? "vertical \(vertical)" : "horizontal \(horizontal)") at display point " +
                      "\(Int(p.x)),\(Int(p.y)) -> scroll \(v),\(h) px\(v == 0 && h == 0 ? " (held until it adds up)" : "")")
        }
        guard v != 0 || h != 0,
              let ev = CGEvent(scrollWheelEvent2Source: source, units: .pixel, wheelCount: 2, wheel1: v, wheel2: h, wheel3: 0) else {
            if v != 0 || h != 0 { Log.warning("input: could not create a scroll event") }
            return
        }
        ev.location = p
        ev.flags = merged(ev.flags)
        ev.post(tap: .cghidEventTap)
    }
}
