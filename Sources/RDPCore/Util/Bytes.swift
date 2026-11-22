import Foundation

public enum ProtocolError: Error, CustomStringConvertible, Equatable {
    case truncated(String)
    case malformed(String)
    case unsupported(String)
    case authenticationFailed(String)

    public var description: String {
        switch self {
        case .truncated(let s): return "truncated: \(s)"
        case .malformed(let s): return "malformed: \(s)"
        case .unsupported(let s): return "unsupported: \(s)"
        case .authenticationFailed(let s): return "authentication failed: \(s)"
        }
    }
}

/// Sequential little/big-endian reader over a byte buffer.
public struct ByteReader {
    public let bytes: [UInt8]
    public private(set) var offset: Int
    public let end: Int

    public init(_ data: Data) { self.init(Array(data)) }
    public init(_ bytes: [UInt8], offset: Int = 0, end: Int? = nil) {
        self.bytes = bytes
        self.offset = offset
        self.end = end ?? bytes.count
    }

    public var remaining: Int { end - offset }
    public var isAtEnd: Bool { offset >= end }

    @inline(__always)
    private func need(_ n: Int, _ what: String) throws {
        if n < 0 || offset + n > end { throw ProtocolError.truncated(what) }
    }

    public mutating func u8(_ what: String = "u8") throws -> UInt8 {
        try need(1, what); defer { offset += 1 }; return bytes[offset]
    }
    public mutating func u16le(_ what: String = "u16") throws -> UInt16 {
        try need(2, what); defer { offset += 2 }
        return UInt16(bytes[offset]) | UInt16(bytes[offset + 1]) << 8
    }
    public mutating func u16be(_ what: String = "u16be") throws -> UInt16 {
        try need(2, what); defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }
    public mutating func u32le(_ what: String = "u32") throws -> UInt32 {
        try need(4, what); defer { offset += 4 }
        return UInt32(bytes[offset]) | UInt32(bytes[offset + 1]) << 8 | UInt32(bytes[offset + 2]) << 16 | UInt32(bytes[offset + 3]) << 24
    }
    public mutating func i32le(_ what: String = "i32") throws -> Int32 { Int32(bitPattern: try u32le(what)) }
    public mutating func i16le(_ what: String = "i16") throws -> Int16 { Int16(bitPattern: try u16le(what)) }
    public mutating func u64le(_ what: String = "u64") throws -> UInt64 {
        let lo = UInt64(try u32le(what)); let hi = UInt64(try u32le(what)); return lo | hi << 32
    }
    public mutating func bytes(_ n: Int, _ what: String = "bytes") throws -> [UInt8] {
        try need(n, what); defer { offset += n }
        return Array(bytes[offset..<offset + n])
    }
    public mutating func skip(_ n: Int, _ what: String = "skip") throws {
        try need(n, what); offset += n
    }
    public mutating func rest() -> [UInt8] {
        defer { offset = end }
        return offset < end ? Array(bytes[offset..<end]) : []
    }
    public func peekU8() -> UInt8? { offset < end ? bytes[offset] : nil }

    /// Returns a reader limited to the next `n` bytes and advances past them.
    public mutating func sub(_ n: Int, _ what: String = "sub") throws -> ByteReader {
        try need(n, what)
        let r = ByteReader(bytes, offset: offset, end: offset + n)
        offset += n
        return r
    }
}

/// Growable little/big-endian writer.
public struct ByteWriter {
    public private(set) var bytes: [UInt8]

    public init(capacity: Int = 64) {
        bytes = []
        bytes.reserveCapacity(capacity)
    }

    public var count: Int { bytes.count }
    public var data: Data { Data(bytes) }

    public mutating func u8(_ v: UInt8) { bytes.append(v) }
    public mutating func u16le(_ v: UInt16) { bytes.append(UInt8(v & 0xff)); bytes.append(UInt8(v >> 8)) }
    public mutating func u16be(_ v: UInt16) { bytes.append(UInt8(v >> 8)); bytes.append(UInt8(v & 0xff)) }
    public mutating func u32le(_ v: UInt32) {
        bytes.append(UInt8(v & 0xff)); bytes.append(UInt8((v >> 8) & 0xff))
        bytes.append(UInt8((v >> 16) & 0xff)); bytes.append(UInt8(v >> 24))
    }
    public mutating func u32be(_ v: UInt32) {
        bytes.append(UInt8(v >> 24)); bytes.append(UInt8((v >> 16) & 0xff))
        bytes.append(UInt8((v >> 8) & 0xff)); bytes.append(UInt8(v & 0xff))
    }
    public mutating func i32le(_ v: Int32) { u32le(UInt32(bitPattern: v)) }
    public mutating func i16le(_ v: Int16) { u16le(UInt16(bitPattern: v)) }
    public mutating func u64le(_ v: UInt64) { u32le(UInt32(v & 0xffff_ffff)); u32le(UInt32(v >> 32)) }
    public mutating func append(_ b: [UInt8]) { bytes.append(contentsOf: b) }
    public mutating func append(_ d: Data) { bytes.append(contentsOf: d) }
    public mutating func append<S: Sequence>(contentsOf s: S) where S.Element == UInt8 { bytes.append(contentsOf: s) }
    public mutating func zeros(_ n: Int) { if n > 0 { bytes.append(contentsOf: repeatElement(0, count: n)) } }

    public mutating func setU16le(_ v: UInt16, at i: Int) { bytes[i] = UInt8(v & 0xff); bytes[i + 1] = UInt8(v >> 8) }
    public mutating func setU16be(_ v: UInt16, at i: Int) { bytes[i] = UInt8(v >> 8); bytes[i + 1] = UInt8(v & 0xff) }
    public mutating func setU32le(_ v: UInt32, at i: Int) {
        bytes[i] = UInt8(v & 0xff); bytes[i + 1] = UInt8((v >> 8) & 0xff)
        bytes[i + 2] = UInt8((v >> 16) & 0xff); bytes[i + 3] = UInt8(v >> 24)
    }
}

public extension String {
    /// UTF-16LE encoding without terminator.
    var utf16leBytes: [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(utf16.count * 2)
        for u in utf16 { out.append(UInt8(u & 0xff)); out.append(UInt8(u >> 8)) }
        return out
    }

    /// Decodes UTF-16LE bytes, stopping at the first NUL code unit.
    init(utf16le bytes: [UInt8]) {
        var units: [UInt16] = []
        units.reserveCapacity(bytes.count / 2)
        var i = 0
        while i + 1 < bytes.count {
            let u = UInt16(bytes[i]) | UInt16(bytes[i + 1]) << 8
            if u == 0 { break }
            units.append(u)
            i += 2
        }
        self = String(decoding: units, as: UTF16.self)
    }
}

public extension Array where Element == UInt8 {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        let chars: [Character] = hex.filter { !$0.isWhitespace }.map { $0 }
        guard chars.count % 2 == 0 else { return nil }
        var out: [UInt8] = []
        var i = 0
        while i < chars.count {
            guard let b = UInt8(String(chars[i...i + 1]), radix: 16) else { return nil }
            out.append(b)
            i += 2
        }
        self = out
    }
}

/// Constant-time comparison for authentication material.
public func constantTimeEqual(_ a: [UInt8], _ b: [UInt8]) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count { diff |= a[i] ^ b[i] }
    return diff == 0
}
