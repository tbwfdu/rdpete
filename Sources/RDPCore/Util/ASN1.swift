import Foundation

/// Minimal BER/DER TLV support, sufficient for MCS (T.125), CredSSP and SPNEGO.
public enum ASN1 {
    public struct Node {
        public let tag: UInt8          // single-byte tags only (all we need)
        public let content: [UInt8]
        public let raw: [UInt8]        // full encoding (tag + length + content)

        public var isConstructed: Bool { tag & 0x20 != 0 }

        public func children() throws -> [Node] {
            var r = ByteReader(content)
            var out: [Node] = []
            while !r.isAtEnd { out.append(try ASN1.read(&r)) }
            return out
        }

        /// Child with a given context-specific constructed tag [n] (0xA0 | n).
        public func context(_ n: UInt8) throws -> Node? {
            try children().first { $0.tag == 0xA0 | n }
        }

        public func integer() throws -> Int64 {
            guard !content.isEmpty, content.count <= 8 else { throw ProtocolError.malformed("ASN.1 integer") }
            var v: Int64 = (content[0] & 0x80) != 0 ? -1 : 0
            for b in content { v = (v << 8) | Int64(b) }
            return v
        }
    }

    public static func readLength(_ r: inout ByteReader) throws -> Int {
        let first = try r.u8("ASN.1 length")
        if first & 0x80 == 0 { return Int(first) }
        let n = Int(first & 0x7f)
        guard n >= 1, n <= 4 else { throw ProtocolError.malformed("ASN.1 length form \(n)") }
        var len = 0
        for _ in 0..<n { len = (len << 8) | Int(try r.u8("ASN.1 length")) }
        return len
    }

    public static func read(_ r: inout ByteReader) throws -> Node {
        let start = r.offset
        let tag = try r.u8("ASN.1 tag")
        if tag & 0x1f == 0x1f { throw ProtocolError.unsupported("multi-byte ASN.1 tag") }
        let len = try readLength(&r)
        let content = try r.bytes(len, "ASN.1 content")
        return Node(tag: tag, content: content, raw: Array(r.bytes[start..<r.offset]))
    }

    public static func parse(_ bytes: [UInt8]) throws -> Node {
        var r = ByteReader(bytes)
        return try read(&r)
    }

    // MARK: Encoding

    public static func length(_ n: Int) -> [UInt8] {
        if n < 0x80 { return [UInt8(n)] }
        if n <= 0xff { return [0x81, UInt8(n)] }
        if n <= 0xffff { return [0x82, UInt8(n >> 8), UInt8(n & 0xff)] }
        return [0x83, UInt8(n >> 16), UInt8((n >> 8) & 0xff), UInt8(n & 0xff)]
    }

    public static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] {
        [tag] + length(content.count) + content
    }

    public static func sequence(_ items: [[UInt8]]) -> [UInt8] { tlv(0x30, items.flatMap { $0 }) }
    public static func context(_ n: UInt8, _ content: [UInt8]) -> [UInt8] { tlv(0xA0 | n, content) }
    public static func octetString(_ b: [UInt8]) -> [UInt8] { tlv(0x04, b) }
    public static func boolean(_ v: Bool) -> [UInt8] { tlv(0x01, [v ? 0xff : 0x00]) }
    public static func enumerated(_ v: Int) -> [UInt8] { tlv(0x0A, integerContent(Int64(v))) }
    public static func integer(_ v: Int64) -> [UInt8] { tlv(0x02, integerContent(v)) }

    public static func integerContent(_ v: Int64) -> [UInt8] {
        var bytes = withUnsafeBytes(of: v.bigEndian) { Array($0) }
        while bytes.count > 1,
              (bytes[0] == 0x00 && bytes[1] & 0x80 == 0) || (bytes[0] == 0xff && bytes[1] & 0x80 != 0) {
            bytes.removeFirst()
        }
        return bytes
    }

    /// Encodes an unsigned 32-bit value (e.g. NTSTATUS) as a DER INTEGER, sign-correct.
    public static func integerU32(_ v: UInt32) -> [UInt8] { integer(Int64(Int32(bitPattern: v))) }

    public static func oid(_ components: [UInt]) -> [UInt8] {
        var body: [UInt8] = [UInt8(components[0] * 40 + components[1])]
        for c in components.dropFirst(2) {
            var stack: [UInt8] = [UInt8(c & 0x7f)]
            var v = c >> 7
            while v > 0 { stack.insert(UInt8(v & 0x7f) | 0x80, at: 0); v >>= 7 }
            body += stack
        }
        return tlv(0x06, body)
    }
}

/// ITU-T X.691 aligned PER helpers for the handful of GCC / MCS domain PDUs RDP uses.
public enum PER {
    public static func readLength(_ r: inout ByteReader) throws -> Int {
        let b = try r.u8("PER length")
        if b & 0x80 != 0 { return Int(b & 0x7f) << 8 | Int(try r.u8("PER length")) }
        return Int(b)
    }

    public static func writeLength(_ w: inout ByteWriter, _ n: Int) {
        if n < 0x80 { w.u8(UInt8(n)) } else { w.u16be(UInt16(n) | 0x8000) }
    }

    public static func lengthBytes(_ n: Int) -> [UInt8] {
        var w = ByteWriter(); writeLength(&w, n); return w.bytes
    }
}
