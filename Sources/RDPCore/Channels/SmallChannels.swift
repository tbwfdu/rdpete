import Foundation

/// Display Control dynamic channel (MS-RDPEDISP).
public enum DisplayControl {
    public static let channelName = "Microsoft::Windows::RDS::DisplayControl"

    public struct Monitor {
        public var primary: Bool
        public var left: Int, top: Int, width: Int, height: Int
        public var desktopScale: UInt32, deviceScale: UInt32
    }

    public static func caps(maxMonitors: UInt32 = 1, maxArea: UInt32 = 8192) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(0x0000_0005); w.u32le(20)
        w.u32le(maxMonitors); w.u32le(maxArea); w.u32le(maxArea)
        return w.bytes
    }

    public static func parseLayout(_ msg: [UInt8]) throws -> [Monitor]? {
        var r = ByteReader(msg)
        let type = try r.u32le()
        _ = try r.u32le()
        guard type == 0x0000_0002 else { return nil }
        let size = Int(try r.u32le())
        let count = Int(try r.u32le())
        var out: [Monitor] = []
        for _ in 0..<min(count, 16) {
            var m = try r.sub(max(size, 40))
            let flags = try m.u32le()
            let left = Int(try m.i32le()), top = Int(try m.i32le())
            let width = Int(try m.u32le()), height = Int(try m.u32le())
            _ = try m.u32le(); _ = try m.u32le(); _ = try m.u32le()
            let ds = try m.u32le(), dv = try m.u32le()
            out.append(Monitor(primary: flags & 1 != 0, left: left, top: top, width: width, height: height,
                               desktopScale: ds, deviceScale: dv))
        }
        return out
    }
}

/// Audio output virtual channel "rdpsnd" (MS-RDPEA).
public enum RDPSND {
    public static let channelName = "rdpsnd"

    public enum MsgType: UInt8 {
        case close = 0x01, wave = 0x02, setVolume = 0x03, setPitch = 0x04, waveConfirm = 0x05
        case training = 0x06, formats = 0x07, cryptKey = 0x08, waveEncrypt = 0x09, udpWave = 0x0A
        case udpWaveLast = 0x0B, qualityMode = 0x0C, wave2 = 0x0D
    }

    public struct Format: Equatable {
        public var tag: UInt16, channels: UInt16, sampleRate: UInt32, bitsPerSample: UInt16
        public var extra: [UInt8] = []
        public var blockAlign: UInt16 { channels * bitsPerSample / 8 }
        public static let pcm48kStereo = Format(tag: 1, channels: 2, sampleRate: 48_000, bitsPerSample: 16)
        public static let pcm44kStereo = Format(tag: 1, channels: 2, sampleRate: 44_100, bitsPerSample: 16)
    }

    static func header(_ type: MsgType, bodySize: Int) -> [UInt8] {
        var w = ByteWriter(); w.u8(type.rawValue); w.u8(0); w.u16le(UInt16(bodySize)); return w.bytes
    }

    public static func serverFormats(_ formats: [Format]) -> [UInt8] {
        var b = ByteWriter()
        b.u32le(0); b.u32le(0); b.u32le(0); b.u16le(0)
        b.u16le(UInt16(formats.count))
        b.u8(0)
        b.u16le(8)          // version 8: Wave2 supported
        b.u8(0)
        for f in formats {
            b.u16le(f.tag); b.u16le(f.channels); b.u32le(f.sampleRate)
            b.u32le(f.sampleRate * UInt32(f.blockAlign)); b.u16le(f.blockAlign); b.u16le(f.bitsPerSample)
            b.u16le(UInt16(f.extra.count)); b.append(f.extra)
        }
        return header(.formats, bodySize: b.count) + b.bytes
    }

    public static func training(timestamp: UInt16) -> [UInt8] {
        var b = ByteWriter(); b.u16le(timestamp); b.u16le(0)
        return header(.training, bodySize: b.count) + b.bytes
    }

    public static func wave2(timestamp: UInt16, formatIndex: UInt16, block: UInt8, audioTimestamp: UInt32, data: [UInt8]) -> [UInt8] {
        var b = ByteWriter(capacity: data.count + 16)
        b.u16le(timestamp); b.u16le(formatIndex); b.u8(block); b.zeros(3); b.u32le(audioTimestamp)
        b.append(data)
        return header(.wave2, bodySize: b.count) + b.bytes
    }

    public static func closeMessage() -> [UInt8] { header(.close, bodySize: 0) }

    public enum Incoming {
        case formats(flags: UInt32, version: UInt16, formats: [Format])
        case trainingConfirm
        case waveConfirm(timestamp: UInt16, block: UInt8)
        case qualityMode
        case other(UInt8)
    }

    public static func parse(_ msg: [UInt8]) throws -> Incoming {
        var r = ByteReader(msg)
        let type = try r.u8(); _ = try r.u8(); _ = try r.u16le()
        switch MsgType(rawValue: type) {
        case .formats:
            let flags = try r.u32le()
            _ = try r.u32le(); _ = try r.u32le(); _ = try r.u16le()
            let n = Int(try r.u16le())
            _ = try r.u8()
            let version = try r.u16le()
            _ = try r.u8()
            var formats: [Format] = []
            for _ in 0..<n {
                let tag = try r.u16le(), ch = try r.u16le(), rate = try r.u32le()
                _ = try r.u32le(); _ = try r.u16le()
                let bits = try r.u16le()
                let cb = Int(try r.u16le())
                formats.append(Format(tag: tag, channels: ch, sampleRate: rate, bitsPerSample: bits, extra: try r.bytes(cb)))
            }
            return .formats(flags: flags, version: version, formats: formats)
        case .training: return .trainingConfirm
        case .waveConfirm:
            let ts = try r.u16le(); let block = try r.u8()
            return .waveConfirm(timestamp: ts, block: block)
        case .qualityMode: return .qualityMode
        default: return .other(type)
        }
    }
}

/// Clipboard virtual channel "cliprdr" (MS-RDPECLIP).
public enum CLIPRDR {
    public static let channelName = "cliprdr"

    public enum MsgType: UInt16 {
        case monitorReady = 1, formatList = 2, formatListResponse = 3, formatDataRequest = 4
        case formatDataResponse = 5, tempDirectory = 6, clipCaps = 7, fileContentsRequest = 8
        case fileContentsResponse = 9, lockClipData = 10, unlockClipData = 11
    }

    public static let responseOK: UInt16 = 0x0001
    public static let responseFail: UInt16 = 0x0002
    public static let useLongFormatNames: UInt32 = 0x0002

    public static let cfText: UInt32 = 1
    public static let cfDIB: UInt32 = 8
    public static let cfUnicodeText: UInt32 = 13
    public static let cfDIBV5: UInt32 = 17
    /// Private format ID we use for "HTML Format".
    public static let htmlFormatID: UInt32 = 0xC0A0

    public struct Format: Equatable {
        public var id: UInt32
        public var name: String
        public init(id: UInt32, name: String = "") { self.id = id; self.name = name }
    }

    static func pdu(_ type: MsgType, flags: UInt16 = 0, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 8)
        w.u16le(type.rawValue); w.u16le(flags); w.u32le(UInt32(body.count)); w.append(body)
        return w.bytes
    }

    public static func capabilities() -> [UInt8] {
        var b = ByteWriter()
        b.u16le(1); b.u16le(0)
        b.u16le(1); b.u16le(12); b.u32le(2); b.u32le(useLongFormatNames)
        return pdu(.clipCaps, b.bytes)
    }

    public static func monitorReady() -> [UInt8] { pdu(.monitorReady, []) }

    public static func formatList(_ formats: [Format], longNames: Bool) -> [UInt8] {
        var b = ByteWriter()
        for f in formats {
            b.u32le(f.id)
            if longNames {
                b.append(f.name.utf16leBytes); b.u16le(0)
            } else {
                var name = Array(f.name.utf16leBytes.prefix(30))
                name += [UInt8](repeating: 0, count: 32 - name.count)
                b.append(name)
            }
        }
        return pdu(.formatList, b.bytes)
    }

    public static func formatListResponse(ok: Bool) -> [UInt8] { pdu(.formatListResponse, flags: ok ? responseOK : responseFail, []) }

    public static func formatDataRequest(_ id: UInt32) -> [UInt8] {
        var b = ByteWriter(); b.u32le(id); return pdu(.formatDataRequest, b.bytes)
    }

    public static func formatDataResponse(_ data: [UInt8]?) -> [UInt8] {
        guard let data else { return pdu(.formatDataResponse, flags: responseFail, []) }
        return pdu(.formatDataResponse, flags: responseOK, data)
    }

    public enum Incoming {
        case capabilities(generalFlags: UInt32)
        case formatList([Format])
        case formatListResponse(ok: Bool)
        case formatDataRequest(UInt32)
        case formatDataResponse(ok: Bool, data: [UInt8])
        case other(UInt16)
    }

    public static func parse(_ msg: [UInt8], longNames: Bool) throws -> Incoming {
        var r = ByteReader(msg)
        let type = try r.u16le(), flags = try r.u16le(), len = Int(try r.u32le())
        var b = try r.sub(min(len, r.remaining))
        switch MsgType(rawValue: type) {
        case .clipCaps:
            let n = Int(try b.u16le()); _ = try b.u16le()
            var general: UInt32 = 0
            for _ in 0..<n {
                let t = try b.u16le(), l = Int(try b.u16le())
                var s = try b.sub(max(l - 4, 0))
                if t == 1 { _ = try s.u32le(); general = try s.u32le() }
            }
            return .capabilities(generalFlags: general)
        case .formatList:
            var formats: [Format] = []
            let asciiNames = flags & 0x0004 != 0
            while b.remaining >= 4 {
                let id = try b.u32le()
                var name = ""
                if longNames {
                    var units: [UInt8] = []
                    while b.remaining >= 2 {
                        let lo = try b.u8(), hi = try b.u8()
                        if lo == 0 && hi == 0 { break }
                        units += [lo, hi]
                    }
                    name = String(utf16le: units)
                } else {
                    let raw = try b.bytes(min(32, b.remaining))
                    name = asciiNames ? String(decoding: raw.prefix { $0 != 0 }, as: UTF8.self) : String(utf16le: raw)
                }
                formats.append(Format(id: id, name: name))
            }
            return .formatList(formats)
        case .formatListResponse: return .formatListResponse(ok: flags & responseOK != 0)
        case .formatDataRequest: return .formatDataRequest(try b.u32le())
        case .formatDataResponse: return .formatDataResponse(ok: flags & responseOK != 0, data: b.rest())
        default: return .other(type)
        }
    }

    /// Text to CF_UNICODETEXT (CRLF line endings, NUL-terminated).
    public static func unicodeText(_ s: String) -> [UInt8] {
        let normalized = s.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\n", with: "\r\n")
        return normalized.utf16leBytes + [0, 0]
    }

    public static func string(fromUnicodeText b: [UInt8]) -> String {
        String(utf16le: b).replacingOccurrences(of: "\r\n", with: "\n")
    }
}

/// Device redirection "rdpdr" (MS-RDPEFS): just enough handshake to satisfy clients
/// (Windows clients gate audio on this channel being initialised). All devices are declined.
public enum RDPDR {
    public static let channelName = "rdpdr"
    static let core: UInt16 = 0x4472 // "rD"

    public enum PacketID: UInt16 {
        case serverAnnounce = 0x496E, clientIDConfirm = 0x4343, clientName = 0x434E
        case deviceListAnnounce = 0x4441, deviceReply = 0x6472, serverCapability = 0x5350
        case clientCapability = 0x4350, userLoggedOn = 0x554C
    }

    static func header(_ id: PacketID) -> ByteWriter {
        var w = ByteWriter(); w.u16le(core); w.u16le(id.rawValue); return w
    }

    public static func serverAnnounce(clientID: UInt32) -> [UInt8] {
        var w = header(.serverAnnounce); w.u16le(1); w.u16le(0x000C); w.u32le(clientID); return w.bytes
    }

    public static func serverCapabilities() -> [UInt8] {
        var w = header(.serverCapability)
        w.u16le(1); w.u16le(0)
        // CAP_GENERAL_TYPE
        w.u16le(1); w.u16le(44); w.u32le(2)
        w.u32le(0); w.u32le(0); w.u16le(1); w.u16le(0x000C)
        w.u32le(0x0000_FFFF)   // ioCode1
        w.u32le(0)             // ioCode2
        w.u32le(0x0000_0007)   // extendedPDU: device remove, client display name, user logged on
        w.u32le(0)             // extraFlags1
        w.u32le(0)             // extraFlags2
        w.u32le(0)             // SpecialTypeDeviceCap
        return w.bytes
    }

    public static func clientIDConfirm(clientID: UInt32) -> [UInt8] {
        var w = header(.clientIDConfirm); w.u16le(1); w.u16le(0x000C); w.u32le(clientID); return w.bytes
    }

    public static func userLoggedOn() -> [UInt8] { header(.userLoggedOn).bytes }

    public static func deviceReply(deviceID: UInt32, status: UInt32 = 0xC000_0001) -> [UInt8] {
        var w = header(.deviceReply); w.u32le(deviceID); w.u32le(status); return w.bytes
    }

    public enum Incoming {
        case clientAnnounceReply
        case clientName
        case clientCapability
        case deviceListAnnounce(deviceIDs: [UInt32])
        case other(UInt16)
    }

    public static func parse(_ msg: [UInt8]) throws -> Incoming {
        var r = ByteReader(msg)
        guard try r.u16le() == core else { return .other(0) }
        let id = try r.u16le()
        switch PacketID(rawValue: id) {
        case .clientIDConfirm: return .clientAnnounceReply
        case .clientName: return .clientName
        case .clientCapability: return .clientCapability
        case .deviceListAnnounce:
            let n = Int(try r.u32le())
            var ids: [UInt32] = []
            for _ in 0..<n {
                _ = try r.u32le()
                ids.append(try r.u32le())
                try r.skip(8)
                let len = Int(try r.u32le())
                try r.skip(len)
            }
            return .deviceListAnnounce(deviceIDs: ids)
        default: return .other(id)
        }
    }
}
