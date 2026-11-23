import Foundation

/// Graphics Pipeline Extension (MS-RDPEGFX), server side.
public enum EGFX {
    public static let channelName = "Microsoft::Windows::RDS::Graphics"

    public enum Cmd: UInt16 {
        case wireToSurface1 = 0x0001, wireToSurface2 = 0x0002, deleteEncodingContext = 0x0003
        case solidFill = 0x0004, surfaceToSurface = 0x0005, surfaceToCache = 0x0006
        case cacheToSurface = 0x0007, evictCacheEntry = 0x0008, createSurface = 0x0009
        case deleteSurface = 0x000A, startFrame = 0x000B, endFrame = 0x000C
        case frameAcknowledge = 0x000D, resetGraphics = 0x000E, mapSurfaceToOutput = 0x000F
        case cacheImportOffer = 0x0010, cacheImportReply = 0x0011, capsAdvertise = 0x0012
        case capsConfirm = 0x0013, mapSurfaceToWindow = 0x0015, qoeFrameAcknowledge = 0x0016
        case mapSurfaceToScaledWindow = 0x0018
    }

    public enum Codec: UInt16 {
        case uncompressed = 0x0000, planar = 0x000A, avc420 = 0x000B, avc444 = 0x000E
    }

    public static let pixelFormatXRGB: UInt8 = 0x20

    // Capability versions (2.2.3).
    public static let version8: UInt32 = 0x0008_0004
    public static let version81: UInt32 = 0x0008_0105
    public static let version10: UInt32 = 0x000A_0002
    public static let version101: UInt32 = 0x000A_0100
    public static let version102: UInt32 = 0x000A_0200
    public static let version103: UInt32 = 0x000A_0301
    public static let version104: UInt32 = 0x000A_0400
    public static let version105: UInt32 = 0x000A_0502
    public static let version106: UInt32 = 0x000A_0600
    public static let version106err: UInt32 = 0x000A_0601
    public static let version107: UInt32 = 0x000A_0701

    public static let flagThinClient: UInt32 = 0x01
    public static let flagSmallCache: UInt32 = 0x02
    public static let flagAVC420Enabled: UInt32 = 0x10
    public static let flagAVCDisabled: UInt32 = 0x20
    /// 10.7: the client does not support MapSurfaceToScaledOutput/Window (Windows App on macOS sets it).
    public static let flagScaledMapDisable: UInt32 = 0x80

    public struct CapSet {
        public var version: UInt32
        public var data: [UInt8]
        public var flags: UInt32 {
            data.count >= 4 ? UInt32(data[0]) | UInt32(data[1]) << 8 | UInt32(data[2]) << 16 | UInt32(data[3]) << 24 : 0
        }
    }

    public struct Selection {
        public var capSet: CapSet
        public var avc420: Bool
    }

    /// Picks the best capability set the client advertised.
    public static func select(_ sets: [CapSet], allowAVC: Bool) -> Selection? {
        let order: [UInt32] = [version107, version106, version106err, version105, version104, version103,
                               version102, version101, version10, version81, version8]
        for v in order {
            guard let s = sets.first(where: { $0.version == v }) else { continue }
            let avc: Bool
            switch v {
            case version8: avc = false
            case version81: avc = s.flags & flagAVC420Enabled != 0
            case version101: avc = true
            default: avc = s.flags & flagAVCDisabled == 0
            }
            return Selection(capSet: s, avc420: avc && allowAVC)
        }
        return nil
    }

    // MARK: Client -> server

    public enum Incoming {
        case capsAdvertise([CapSet])
        case frameAcknowledge(queueDepth: UInt32, frameID: UInt32, decoded: UInt32)
        case qoeFrameAcknowledge(frameID: UInt32)
        case cacheImportOffer(count: Int)
        case other(UInt16)
    }

    public static func parse(_ message: [UInt8]) throws -> [Incoming] {
        var r = ByteReader(message)
        var out: [Incoming] = []
        while r.remaining >= 8 {
            let cmd = try r.u16le()
            _ = try r.u16le()
            let len = Int(try r.u32le())
            guard len >= 8 else { throw ProtocolError.malformed("EGFX pduLength") }
            var b = try r.sub(min(len - 8, r.remaining))
            switch Cmd(rawValue: cmd) {
            case .capsAdvertise:
                let n = Int(try b.u16le())
                var sets: [CapSet] = []
                for _ in 0..<n {
                    let v = try b.u32le()
                    let l = Int(try b.u32le())
                    sets.append(CapSet(version: v, data: try b.bytes(l)))
                }
                out.append(.capsAdvertise(sets))
            case .frameAcknowledge:
                let q = try b.u32le(), f = try b.u32le(), d = try b.u32le()
                out.append(.frameAcknowledge(queueDepth: q, frameID: f, decoded: d))
            case .qoeFrameAcknowledge:
                out.append(.qoeFrameAcknowledge(frameID: try b.u32le()))
            case .cacheImportOffer:
                out.append(.cacheImportOffer(count: Int(try b.u16le())))
            default:
                out.append(.other(cmd))
            }
        }
        return out
    }

    // MARK: Server -> client

    static func pdu(_ cmd: Cmd, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 8)
        w.u16le(cmd.rawValue); w.u16le(0); w.u32le(UInt32(body.count + 8))
        w.append(body)
        return w.bytes
    }

    public static func capsConfirm(_ set: CapSet) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(set.version); w.u32le(UInt32(set.data.count)); w.append(set.data)
        return pdu(.capsConfirm, w.bytes)
    }

    public static func cacheImportReply() -> [UInt8] {
        var w = ByteWriter(); w.u16le(0)
        return pdu(.cacheImportReply, w.bytes)
    }

    public static func resetGraphics(width: Int, height: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(UInt32(width)); w.u32le(UInt32(height))
        w.u32le(1)
        w.i32le(0); w.i32le(0); w.i32le(Int32(width - 1)); w.i32le(Int32(height - 1)); w.u32le(1)
        w.zeros(340 - 8 - w.count)          // pduLength is fixed at 340 bytes
        return pdu(.resetGraphics, w.bytes)
    }

    public static func createSurface(id: UInt16, width: Int, height: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(id); w.u16le(UInt16(width)); w.u16le(UInt16(height)); w.u8(pixelFormatXRGB)
        return pdu(.createSurface, w.bytes)
    }

    public static func deleteSurface(id: UInt16) -> [UInt8] {
        var w = ByteWriter(); w.u16le(id)
        return pdu(.deleteSurface, w.bytes)
    }

    public static func mapSurfaceToOutput(id: UInt16, x: Int = 0, y: Int = 0) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(id); w.u16le(0); w.u32le(UInt32(x)); w.u32le(UInt32(y))
        return pdu(.mapSurfaceToOutput, w.bytes)
    }

    public static func startFrame(id: UInt32, date: Date = Date()) -> [UInt8] {
        let cal = Calendar(identifier: .gregorian)
        let c = cal.dateComponents(in: TimeZone(identifier: "UTC")!, from: date)
        let ms = UInt32((c.nanosecond ?? 0) / 1_000_000)
        let ts = UInt32(c.hour ?? 0) << 22 | UInt32(c.minute ?? 0) << 16 | UInt32(c.second ?? 0) << 10 | ms
        var w = ByteWriter(); w.u32le(ts); w.u32le(id)
        return pdu(.startFrame, w.bytes)
    }

    public static func endFrame(id: UInt32) -> [UInt8] {
        var w = ByteWriter(); w.u32le(id)
        return pdu(.endFrame, w.bytes)
    }

    public struct Rect {
        public var left: Int, top: Int, right: Int, bottom: Int   // right/bottom exclusive
        public init(left: Int, top: Int, right: Int, bottom: Int) {
            self.left = left; self.top = top; self.right = right; self.bottom = bottom
        }
        public var width: Int { right - left }
        public var height: Int { bottom - top }
    }

    public static func wireToSurface1(surface: UInt16, codec: Codec, rect: Rect, bitmap: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: bitmap.count + 25)
        w.u16le(surface); w.u16le(codec.rawValue); w.u8(pixelFormatXRGB)
        w.u16le(UInt16(rect.left)); w.u16le(UInt16(rect.top)); w.u16le(UInt16(rect.right)); w.u16le(UInt16(rect.bottom))
        w.u32le(UInt32(bitmap.count))
        w.append(bitmap)
        return pdu(.wireToSurface1, w.bytes)
    }

    /// RFX_AVC420_BITMAP_STREAM: metablock describing updated regions followed by Annex B H.264.
    public static func avc420Bitmap(regions: [Rect], qp: UInt8 = 22, quality: UInt8 = 100, h264 annexB: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: annexB.count + 4 + regions.count * 10)
        w.u32le(UInt32(regions.count))
        for r in regions {
            w.u16le(UInt16(r.left)); w.u16le(UInt16(r.top)); w.u16le(UInt16(r.right)); w.u16le(UInt16(r.bottom))
        }
        for _ in regions { w.u8(qp); w.u8(quality) }
        w.append(annexB)
        return w.bytes
    }

    /// Solid fill used to clear a fresh surface.
    public static func solidFill(surface: UInt16, rect: Rect, b: UInt8 = 0, g: UInt8 = 0, r: UInt8 = 0) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(surface); w.u8(b); w.u8(g); w.u8(r); w.u8(0xFF)
        w.u16le(1)
        w.u16le(UInt16(rect.left)); w.u16le(UInt16(rect.top)); w.u16le(UInt16(rect.right)); w.u16le(UInt16(rect.bottom))
        return pdu(.solidFill, w.bytes)
    }

    public static let suspendFrameAcknowledgement: UInt32 = 0xFFFF_FFFF

    /// RemoteApp: shows a surface as the content of a RAIL window.
    public static func mapSurfaceToWindow(id: UInt16, windowID: UInt64, width: Int, height: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(id); w.u64le(windowID); w.u32le(UInt32(width)); w.u32le(UInt32(height))
        return pdu(.mapSurfaceToWindow, w.bytes)
    }

    /// Maps a surface to a RemoteApp window, stretched to `targetWidth` x `targetHeight` (10.7 and later).
    public static func mapSurfaceToScaledWindow(id: UInt16, windowID: UInt64, width: Int, height: Int,
                                                targetWidth: Int, targetHeight: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(id); w.u64le(windowID)
        w.u32le(UInt32(width)); w.u32le(UInt32(height)); w.u32le(UInt32(targetWidth)); w.u32le(UInt32(targetHeight))
        return pdu(.mapSurfaceToScaledWindow, w.bytes)
    }

    /// Client-side copy of a rectangle between surfaces.
    public static func surfaceToSurface(from src: UInt16, to dst: UInt16, rect: Rect, destX: Int, destY: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(src); w.u16le(dst)
        w.u16le(UInt16(rect.left)); w.u16le(UInt16(rect.top)); w.u16le(UInt16(rect.right)); w.u16le(UInt16(rect.bottom))
        w.u16le(1)
        w.u16le(UInt16(destX)); w.u16le(UInt16(destY))
        return pdu(.surfaceToSurface, w.bytes)
    }
}
