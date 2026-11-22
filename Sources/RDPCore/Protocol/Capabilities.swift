import Foundation

/// Capability sets exchanged in Demand Active / Confirm Active (MS-RDPBCGR 2.2.7).
public enum Capabilities {
    public enum SetType: UInt16 {
        case general = 1, bitmap = 2, order = 3, bitmapCache = 4, control = 5, activation = 7
        case pointer = 8, share = 9, colorCache = 10, sound = 12, input = 13, font = 14
        case brush = 15, glyphCache = 16, offscreenCache = 17, bitmapCacheHostSupport = 18
        case bitmapCacheV2 = 19, virtualChannel = 20, drawNineGrid = 21, drawGDIPlus = 22
        case rail = 23, window = 24, compDesk = 25, multifragmentUpdate = 26, largePointer = 27
        case surfaceCommands = 28, bitmapCodecs = 29, frameAcknowledge = 30
    }

    public struct ClientCapabilities {
        public var osMajorType: UInt16 = 0
        public var extraFlags: UInt16 = 0
        public var desktopWidth: Int = 0
        public var desktopHeight: Int = 0
        public var preferredBpp: UInt16 = 32
        public var inputFlags: UInt16 = 0
        public var keyboardLayout: UInt32 = 0
        public var vcChunkSize: UInt32 = 1600
        public var multifragmentMaxRequestSize: UInt32 = 0
        public var largePointerFlags: UInt16 = 0
        public var colorPointerCacheSize: UInt16 = 0
        public var pointerCacheSize: UInt16 = 0
        public var surfaceCommandFlags: UInt32 = 0
        public var frameAckCount: UInt32 = 0
        public var refreshRect = false
        public var suppressOutput = false
        public var railSupportLevel: UInt32 = 0
        public var windowSupportLevel: UInt32 = 0
        public var iconCaches: Int = 0
        public var iconCacheEntries: Int = 0
        public var supportsRemoteApp: Bool { railSupportLevel & 0x1 != 0 && windowSupportLevel != 0 }

        public init() {}
        public var fastPathOutput: Bool { extraFlags & 0x0001 != 0 }
        public var isMac: Bool { osMajorType == 6 }
        public var isApple: Bool { osMajorType == 6 || osMajorType == 8 }
        public var isWindows: Bool { osMajorType == 1 }
        public var pointerCache: Int { Int(max(pointerCacheSize, colorPointerCacheSize)) }
    }

    public static func parseConfirmActive(_ r: inout ByteReader) throws -> ClientCapabilities {
        _ = try r.u32le()                    // shareId
        _ = try r.u16le()                    // originatorId
        let lenSource = Int(try r.u16le())
        _ = try r.u16le()                    // lengthCombinedCapabilities
        try r.skip(lenSource)
        let count = Int(try r.u16le())
        _ = try r.u16le()
        var caps = ClientCapabilities()
        for _ in 0..<count {
            guard r.remaining >= 4 else { break }
            let type = try r.u16le()
            let len = Int(try r.u16le())
            guard len >= 4 else { throw ProtocolError.malformed("capability length") }
            var b = try r.sub(min(len - 4, r.remaining))
            switch SetType(rawValue: type) {
            case .general:
                caps.osMajorType = try b.u16le()
                _ = try b.u16le(); _ = try b.u16le(); _ = try b.u16le(); _ = try b.u16le()
                caps.extraFlags = try b.u16le()
                if b.remaining >= 8 {
                    try b.skip(6)
                    caps.refreshRect = try b.u8() != 0
                    caps.suppressOutput = try b.u8() != 0
                }
            case .bitmap:
                caps.preferredBpp = try b.u16le()
                try b.skip(6)
                caps.desktopWidth = Int(try b.u16le())
                caps.desktopHeight = Int(try b.u16le())
            case .pointer:
                _ = try b.u16le()
                caps.colorPointerCacheSize = try b.u16le()
                if b.remaining >= 2 { caps.pointerCacheSize = try b.u16le() }
            case .input:
                caps.inputFlags = try b.u16le()
                _ = try b.u16le()
                if b.remaining >= 4 { caps.keyboardLayout = try b.u32le() }
            case .virtualChannel:
                _ = try b.u32le()
                if b.remaining >= 4 { caps.vcChunkSize = try b.u32le() }
            case .multifragmentUpdate:
                caps.multifragmentMaxRequestSize = try b.u32le()
            case .largePointer:
                caps.largePointerFlags = try b.u16le()
            case .surfaceCommands:
                caps.surfaceCommandFlags = try b.u32le()
            case .frameAcknowledge:
                caps.frameAckCount = try b.u32le()
            case .rail:
                caps.railSupportLevel = try b.u32le()
            case .window:
                caps.windowSupportLevel = try b.u32le()
                if b.remaining >= 3 { caps.iconCaches = Int(try b.u8()); caps.iconCacheEntries = Int(try b.u16le()) }
            default:
                break
            }
        }
        return caps
    }

    /// Server Demand Active PDU (complete Share Control PDU).
    /// - Parameter remoteApp: advertise drawing-order support the way xrdp does. mstsc treats windowing
    ///   orders as drawing orders and drops a RemoteApp session whose server claims to support none.
    public static func demandActive(width: Int, height: Int, keyboardLayout: UInt32, remoteApp: Bool = false) -> [UInt8] {
        var sets: [[UInt8]] = []
        func set(_ type: SetType, _ body: (inout ByteWriter) -> Void) {
            var w = ByteWriter()
            body(&w)
            var h = ByteWriter(); h.u16le(type.rawValue); h.u16le(UInt16(w.count + 4)); h.append(w.bytes)
            sets.append(h.bytes)
        }
        set(.general) { w in
            w.u16le(1); w.u16le(3)              // Windows NT (server side)
            w.u16le(0x0200); w.u16le(0); w.u16le(0)
            w.u16le(0x0001 | 0x0004 | 0x0400)    // FASTPATH_OUTPUT | LONG_CREDENTIALS | NO_BITMAP_COMPRESSION_HDR
            w.u16le(0); w.u16le(0); w.u16le(0)
            w.u8(1); w.u8(1)                    // refreshRect, suppressOutput
        }
        set(.bitmap) { w in
            w.u16le(32); w.u16le(1); w.u16le(1); w.u16le(1)
            w.u16le(UInt16(width)); w.u16le(UInt16(height))
            w.u16le(0); w.u16le(1)              // desktopResizeFlag
            w.u16le(1)                          // bitmapCompressionFlag
            w.u8(0); w.u8(0x08)                 // highColorFlags, drawingFlags (ALLOW_SKIP_ALPHA)
            w.u16le(1); w.u16le(0)
        }
        set(.order) { w in
            w.zeros(16); w.u32le(0)
            if remoteApp {
                w.u16le(1); w.u16le(20); w.u16le(0); w.u16le(1); w.u16le(0x2F)
                w.u16le(0x0002 | 0x0020)         // NEGOTIATEORDERSUPPORT | COLORINDEXSUPPORT
                // DSTBLT PATBLT SCRBLT MEMBLT, LINETO, OPAQUERECT, MULTIOPAQUERECT, GLYPHINDEX (as xrdp)
                var support = [UInt8](repeating: 0, count: 32)
                for i in [0, 1, 2, 3, 8, 10, 18, 27] { support[i] = 1 }
                w.append(support)
            } else {
                w.u16le(1); w.u16le(20); w.u16le(0); w.u16le(1); w.u16le(0)
                w.u16le(0x0002 | 0x0008 | 0x0020)
                w.zeros(32)                      // no drawing orders
            }
            w.u16le(0x06A1); w.u16le(0); w.u32le(0)
            w.u32le(230_400); w.u16le(0); w.u16le(0); w.u16le(0); w.u16le(0)
        }
        set(.pointer) { w in w.u16le(1); w.u16le(25); w.u16le(25) }
        set(.input) { w in
            // SCANCODES | MOUSEX | FASTPATH_INPUT | UNICODE | FASTPATH_INPUT2 | MOUSE_HWHEEL
            w.u16le(0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020 | 0x0100)
            w.u16le(0)
            w.u32le(keyboardLayout); w.u32le(4); w.u32le(0); w.u32le(12)
            w.zeros(64)
        }
        set(.share) { w in w.u16le(MCS.serverChannelID); w.u16le(0) }
        set(.font) { w in w.u16le(1); w.u16le(0) }
        set(.virtualChannel) { w in w.u32le(0); w.u32le(1600) }
        set(.multifragmentUpdate) { w in w.u32le(0x0040_0000) }
        set(.largePointer) { w in w.u16le(0x0001 | 0x0002) }
        set(.surfaceCommands) { w in w.u32le(0x0002 | 0x0010 | 0x0040); w.u32le(0) }
        set(.rail) { w in w.u32le(0x0000_0001) }                       // TS_RAIL_LEVEL_SUPPORTED
        set(.window) { w in w.u32le(2); w.u8(3); w.u16le(12) }          // window list supported (EX), 3x12 icon caches

        let source: [UInt8] = Array("RDP".utf8) + [0]
        let combined = sets.reduce(0) { $0 + $1.count } + 4
        var w = ByteWriter()
        w.u32le(ShareControl.shareID)
        w.u16le(UInt16(source.count))
        w.u16le(UInt16(combined))
        w.append(source)
        w.u16le(UInt16(sets.count))
        w.u16le(0)
        for s in sets { w.append(s) }
        w.u32le(0)                               // sessionId
        return ShareControl.control(.demandActive, w.bytes)
    }
}
