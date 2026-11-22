import Foundation

/// Client input, normalised from fast-path (2.2.8.1.2) and slow-path (2.2.8.1.1.3) encodings.
public enum InputEvent: Equatable {
    case scancode(code: UInt8, extended: Bool, extended1: Bool, release: Bool)
    case unicode(UInt16, release: Bool)
    case mouse(flags: UInt16, x: UInt16, y: UInt16)
    case mouseX(flags: UInt16, x: UInt16, y: UInt16)
    case relativeMouse(flags: UInt16, dx: Int16, dy: Int16)
    case sync(toggles: UInt32)

    // Pointer flags.
    public static let ptrHWheel: UInt16 = 0x0400
    public static let ptrWheel: UInt16 = 0x0200
    public static let ptrWheelNegative: UInt16 = 0x0100
    public static let ptrMove: UInt16 = 0x0800
    public static let ptrDown: UInt16 = 0x8000
    public static let ptrButton1: UInt16 = 0x1000
    public static let ptrButton2: UInt16 = 0x2000
    public static let ptrButton3: UInt16 = 0x4000
    public static let ptrXDown: UInt16 = 0x8000
    public static let ptrXButton1: UInt16 = 0x0001
    public static let ptrXButton2: UInt16 = 0x0002

    // Sync toggle flags.
    public static let syncScrollLock: UInt32 = 0x1
    public static let syncNumLock: UInt32 = 0x2
    public static let syncCapsLock: UInt32 = 0x4
    public static let syncKanaLock: UInt32 = 0x8

    /// Signed wheel rotation from pointer flags (positive = away from the user / right).
    public static func wheelDelta(_ flags: UInt16) -> Int {
        let v = Int(flags & 0x00FF)
        return flags & ptrWheelNegative != 0 ? v - 256 : v
    }
}

public enum FastPathInput {
    /// Parses a complete fast-path input PDU (first byte action == 0).
    public static func parse(_ pdu: [UInt8]) throws -> [InputEvent] {
        var r = ByteReader(pdu)
        let header = try r.u8()
        guard header & 0x03 == 0 else { throw ProtocolError.malformed("fast-path action") }
        if header & 0xC0 != 0 { throw ProtocolError.unsupported("encrypted fast-path input") }
        var numEvents = Int((header >> 2) & 0x0F)
        let l1 = try r.u8()
        if l1 & 0x80 != 0 { _ = try r.u8() }
        if numEvents == 0 { numEvents = Int(try r.u8()) }
        var events: [InputEvent] = []
        events.reserveCapacity(numEvents)
        for _ in 0..<numEvents {
            let eh = try r.u8()
            let flags = eh & 0x1F
            switch eh >> 5 {
            case 0:
                let code = try r.u8()
                events.append(.scancode(code: code, extended: flags & 0x02 != 0, extended1: flags & 0x04 != 0, release: flags & 0x01 != 0))
            case 1:
                let f = try r.u16le(), x = try r.u16le(), y = try r.u16le()
                events.append(.mouse(flags: f, x: x, y: y))
            case 2:
                let f = try r.u16le(), x = try r.u16le(), y = try r.u16le()
                events.append(.mouseX(flags: f, x: x, y: y))
            case 3:
                events.append(.sync(toggles: UInt32(flags)))
            case 4:
                let u = try r.u16le()
                events.append(.unicode(u, release: flags & 0x01 != 0))
            case 6:
                _ = try r.u32le() // QoE timestamp
            case 7:
                let f = try r.u16le(), dx = try r.i16le(), dy = try r.i16le()
                events.append(.relativeMouse(flags: f, dx: dx, dy: dy))
            default:
                throw ProtocolError.unsupported("fast-path input event \(eh >> 5)")
            }
        }
        return events
    }

    /// Total length of a fast-path PDU from its first bytes (nil if more bytes are needed).
    public static func pduLength(_ head: [UInt8]) -> Int? {
        guard head.count >= 2 else { return nil }
        if head[1] & 0x80 != 0 {
            guard head.count >= 3 else { return nil }
            return Int(head[1] & 0x7F) << 8 | Int(head[2])
        }
        return Int(head[1])
    }
}

public enum SlowPathInput {
    public static func parse(_ body: [UInt8]) throws -> [InputEvent] {
        var r = ByteReader(body)
        let n = Int(try r.u16le())
        _ = try r.u16le()
        var events: [InputEvent] = []
        for _ in 0..<n {
            _ = try r.u32le() // eventTime
            let type = try r.u16le()
            switch type {
            case 0x0000:
                _ = try r.u16le()
                events.append(.sync(toggles: try r.u32le()))
            case 0x0004:
                let f = try r.u16le(), code = try r.u16le(); _ = try r.u16le()
                events.append(.scancode(code: UInt8(code & 0xff), extended: f & 0x0100 != 0, extended1: f & 0x0200 != 0, release: f & 0x8000 != 0))
            case 0x0005:
                let f = try r.u16le(), u = try r.u16le(); _ = try r.u16le()
                events.append(.unicode(u, release: f & 0x8000 != 0))
            case 0x8001:
                let f = try r.u16le(), x = try r.u16le(), y = try r.u16le()
                events.append(.mouse(flags: f, x: x, y: y))
            case 0x8002:
                let f = try r.u16le(), x = try r.u16le(), y = try r.u16le()
                events.append(.mouseX(flags: f, x: x, y: y))
            case 0x8004:
                let f = try r.u16le(), dx = try r.i16le(), dy = try r.i16le()
                events.append(.relativeMouse(flags: f, dx: dx, dy: dy))
            default:
                try r.skip(6)
            }
        }
        return events
    }
}

/// Pointer shape updates (2.2.9.1.1.4).
public struct PointerShape: Equatable {
    public var width: Int
    public var height: Int
    public var hotX: Int
    public var hotY: Int
    /// Top-down BGRA, premultiplication not required.
    public var bgra: [UInt8]

    public init(width: Int, height: Int, hotX: Int, hotY: Int, bgra: [UInt8]) {
        self.width = width; self.height = height; self.hotX = hotX; self.hotY = hotY; self.bgra = bgra
    }

    /// 32bpp XOR mask (bottom-up) and an all-zero AND mask (bottom-up, rows padded to 2 bytes).
    func masks() -> (xor: [UInt8], and: [UInt8]) {
        var xor = [UInt8](repeating: 0, count: width * height * 4)
        let row = width * 4
        for y in 0..<height {
            let src = (height - 1 - y) * row
            xor.replaceSubrange(y * row..<(y + 1) * row, with: bgra[src..<src + row])
        }
        let andRow = ((width + 15) / 16) * 2
        return (xor, [UInt8](repeating: 0, count: andRow * height))
    }

    /// New Pointer update payload, or Large Pointer when the shape exceeds 96x96.
    public func update(cacheIndex: UInt16) -> (FastPathOutput.UpdateCode, [UInt8]) {
        let (xor, and) = masks()
        var w = ByteWriter(capacity: xor.count + and.count + 24)
        if width <= 96 && height <= 96 {
            w.u16le(32)                     // xorBpp
            w.u16le(cacheIndex)
            w.u16le(UInt16(hotX)); w.u16le(UInt16(hotY))
            w.u16le(UInt16(width)); w.u16le(UInt16(height))
            w.u16le(UInt16(and.count)); w.u16le(UInt16(xor.count))
            w.append(xor); w.append(and)
            w.u8(0)
            return (.newPointer, w.bytes)
        }
        w.u16le(32)
        w.u16le(cacheIndex)
        w.u16le(UInt16(hotX)); w.u16le(UInt16(hotY))
        w.u16le(UInt16(width)); w.u16le(UInt16(height))
        w.u32le(UInt32(and.count)); w.u32le(UInt32(xor.count))
        w.append(xor); w.append(and)
        return (.largePointer, w.bytes)
    }

    public static func cached(index: UInt16) -> [UInt8] {
        var w = ByteWriter(); w.u16le(index); return w.bytes
    }
}
