import Foundation

/// TPKT (RFC 1006) + X.224 (ISO 8073 class 0) framing and RDP negotiation (MS-RDPBCGR 2.2.1.1/2.2.1.2).
public enum X224 {
    public struct SecurityProtocols: OptionSet, CustomStringConvertible {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let rdp: SecurityProtocols = []
        public static let ssl = SecurityProtocols(rawValue: 0x01)
        public static let hybrid = SecurityProtocols(rawValue: 0x02)
        public static let rdstls = SecurityProtocols(rawValue: 0x04)
        public static let hybridEx = SecurityProtocols(rawValue: 0x08)
        public static let rdsaad = SecurityProtocols(rawValue: 0x10)

        public var description: String {
            var parts: [String] = []
            if contains(.ssl) { parts.append("TLS") }
            if contains(.hybrid) { parts.append("CredSSP") }
            if contains(.hybridEx) { parts.append("CredSSP-EX") }
            if contains(.rdstls) { parts.append("RDSTLS") }
            if contains(.rdsaad) { parts.append("RDSAAD") }
            return parts.isEmpty ? "standard RDP" : parts.joined(separator: "+")
        }
    }

    public enum FailureCode: UInt32 {
        case sslRequiredByServer = 1
        case sslNotAllowedByServer = 2
        case sslCertNotOnServer = 3
        case inconsistentFlags = 4
        case hybridRequiredByServer = 5
        case sslWithUserAuthRequiredByServer = 6
    }

    public struct ConnectionRequest {
        public var cookie: String?
        public var requestedProtocols: SecurityProtocols = .rdp
        public var flags: UInt8 = 0
        public var hasNegotiation = false
    }

    public static let tpktHeaderSize = 4

    /// Wraps a payload in TPKT + X.224 Data TPDU.
    public static func data(_ payload: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: payload.count + 7)
        let total = payload.count + 7
        w.u8(3); w.u8(0); w.u16be(UInt16(total))
        w.u8(2); w.u8(0xF0); w.u8(0x80)
        w.append(payload)
        return w.bytes
    }

    /// Writes TPKT + X.224 Data header directly before an MCS payload of known length.
    public static func writeDataHeader(_ w: inout ByteWriter, payloadLength: Int) {
        w.u16be(0x0300); w.u16be(UInt16(payloadLength + 7))
        w.u8(2); w.u8(0xF0); w.u8(0x80)
    }

    /// Parses a full TPKT frame containing an X.224 Connection Request.
    public static func parseConnectionRequest(_ frame: [UInt8]) throws -> ConnectionRequest {
        var r = ByteReader(frame)
        guard try r.u8() == 3 else { throw ProtocolError.malformed("TPKT version") }
        try r.skip(3)
        let li = Int(try r.u8())
        let code = try r.u8()
        guard code & 0xF0 == 0xE0 else { throw ProtocolError.malformed("expected X.224 Connection Request") }
        try r.skip(5) // dst-ref, src-ref, class
        var req = ConnectionRequest()
        let endOfTPDU = 5 + li
        var body = ByteReader(frame, offset: r.offset, end: min(endOfTPDU, frame.count))

        // Optional routing token / cookie terminated by CRLF.
        let rest = body.rest()
        var idx = 0
        if rest.count >= 2, let crlf = (0..<(rest.count - 1)).first(where: { rest[$0] == 0x0D && rest[$0 + 1] == 0x0A }),
           rest.starts(with: Array("Cookie:".utf8)) || rest.starts(with: Array("Cookie: ".utf8)) {
            req.cookie = String(decoding: rest[0..<crlf], as: UTF8.self)
            idx = crlf + 2
        }
        if rest.count - idx >= 8, rest[idx] == 0x01 {
            var n = ByteReader(rest, offset: idx)
            _ = try n.u8()
            req.flags = try n.u8()
            _ = try n.u16le()
            req.requestedProtocols = SecurityProtocols(rawValue: try n.u32le())
            req.hasNegotiation = true
        }
        return req
    }

    public static func connectionConfirm(selected: SecurityProtocols, flags: UInt8) -> [UInt8] {
        var w = ByteWriter()
        w.u8(3); w.u8(0); w.u16be(19)
        w.u8(14); w.u8(0xD0); w.u16be(0); w.u16be(0x1234); w.u8(0)
        w.u8(0x02); w.u8(flags); w.u16le(8); w.u32le(selected.rawValue)
        return w.bytes
    }

    public static func connectionFailure(_ code: FailureCode) -> [UInt8] {
        var w = ByteWriter()
        w.u8(3); w.u8(0); w.u16be(19)
        w.u8(14); w.u8(0xD0); w.u16be(0); w.u16be(0x1234); w.u8(0)
        w.u8(0x03); w.u8(0); w.u16le(8); w.u32le(code.rawValue)
        return w.bytes
    }

    /// Strips TPKT + X.224 Data headers. Returns nil for a Disconnect Request TPDU.
    public static func payload(ofDataFrame frame: [UInt8]) throws -> [UInt8]? {
        guard frame.count >= 7, frame[0] == 3 else { throw ProtocolError.malformed("TPKT") }
        let li = Int(frame[4])
        let code = frame[5] & 0xF0
        if code == 0x80 { return nil } // DR
        guard code == 0xF0 else { throw ProtocolError.malformed(String(format: "X.224 TPDU 0x%02X", frame[5])) }
        let start = 5 + li
        guard start <= frame.count else { throw ProtocolError.truncated("X.224 data") }
        return Array(frame[start...])
    }
}

/// Server-to-client data PDUs that RDP clients understand once the session is active.
public enum FastPathOutput {
    public enum UpdateCode: UInt8 {
        case orders = 0, bitmap = 1, palette = 2, synchronize = 3, surfaceCommands = 4
        case pointerHidden = 5, pointerDefault = 6, pointerPosition = 8, colorPointer = 9
        case cachedPointer = 10, newPointer = 11, largePointer = 12
    }

    /// Builds one or more fast-path PDUs carrying a single update, fragmenting if needed.
    /// Clients cap a fast-path PDU at 16383 bytes (FASTPATH_MAX_PACKET_SIZE), so fragments never exceed that.
    public static func update(_ code: UpdateCode, _ data: [UInt8], maxFragment: Int = 16_000) -> [UInt8] {
        let maxFragment = min(maxFragment, 16_383 - 6)
        var out = ByteWriter(capacity: data.count + 16)
        if data.count <= maxFragment {
            append(&out, code: code, fragmentation: 0, data[...])
        } else {
            var off = 0
            while off < data.count {
                let n = min(maxFragment, data.count - off)
                let frag: UInt8 = off == 0 ? 2 : (off + n >= data.count ? 1 : 3) // FIRST, LAST, NEXT
                append(&out, code: code, fragmentation: frag, data[off..<off + n])
                off += n
            }
        }
        return out.bytes
    }

    private static func append(_ w: inout ByteWriter, code: UpdateCode, fragmentation: UInt8, _ data: ArraySlice<UInt8>) {
        let total = 3 + 3 + data.count // header(1)+length(2) + updateHeader(1)+size(2) + data
        w.u8(0)                           // action = fastpath, no encryption
        w.u16be(UInt16(total) | 0x8000)   // two-byte length form
        w.u8(code.rawValue | fragmentation << 4)
        w.u16le(UInt16(data.count))
        w.append(contentsOf: data)
    }
}
