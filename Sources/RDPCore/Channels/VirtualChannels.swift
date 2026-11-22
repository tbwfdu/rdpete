import Foundation

/// Static virtual channel chunking (MS-RDPBCGR 2.2.6.1 / 3.1.5.2).
public enum StaticChannel {
    public static let chunkSize = 1600
    public static let flagFirst: UInt32 = 0x01
    public static let flagLast: UInt32 = 0x02
    public static let flagShowProtocol: UInt32 = 0x10

    /// Splits a channel message into chunk payloads (each = CHANNEL_PDU_HEADER + data).
    public static func chunks(_ message: [UInt8], showProtocol: Bool = false) -> [[UInt8]] {
        var out: [[UInt8]] = []
        var off = 0
        repeat {
            let n = min(chunkSize, message.count - off)
            var flags: UInt32 = showProtocol ? flagShowProtocol : 0
            if off == 0 { flags |= flagFirst }
            if off + n >= message.count { flags |= flagLast }
            var w = ByteWriter(capacity: n + 8)
            w.u32le(UInt32(message.count))
            w.u32le(flags)
            w.append(contentsOf: message[off..<off + n])
            out.append(w.bytes)
            off += n
        } while off < message.count
        return out
    }

    /// Reassembles incoming chunks for one channel.
    public struct Reassembler {
        private var buffer: [UInt8] = []
        private var expected = 0
        public init() {}

        /// Returns a complete message when the last chunk arrives.
        public mutating func add(_ chunk: [UInt8]) throws -> [UInt8]? {
            var r = ByteReader(chunk)
            let total = Int(try r.u32le())
            let flags = try r.u32le()
            let data = r.rest()
            if flags & StaticChannel.flagFirst != 0 {
                buffer = []
                buffer.reserveCapacity(total)
                expected = total
            }
            buffer.append(contentsOf: data)
            if flags & StaticChannel.flagLast != 0 {
                defer { buffer = []; expected = 0 }
                return buffer
            }
            if buffer.count > max(expected, 16 * 1024 * 1024) { throw ProtocolError.malformed("channel message overflow") }
            return nil
        }
    }
}

/// Dynamic virtual channels over the "drdynvc" static channel (MS-RDPEDYC).
public enum DVC {
    public enum Cmd: UInt8 {
        case create = 0x01, dataFirst = 0x02, data = 0x03, close = 0x04, capability = 0x05
        case dataFirstCompressed = 0x06, dataCompressed = 0x07, softSyncRequest = 0x08, softSyncResponse = 0x09
    }

    /// Max size of one DVC PDU so it fits a single static-channel chunk.
    public static let maxPDU = StaticChannel.chunkSize

    public static func capabilitiesRequest(version: UInt16 = 3) -> [UInt8] {
        var w = ByteWriter()
        w.u8(Cmd.capability.rawValue << 4)
        w.u8(0)
        w.u16le(version)
        if version >= 2 {
            w.u16le(936); w.u16le(3276); w.u16le(9362); w.u16le(46_811)
        }
        return w.bytes
    }

    static func idBytes(_ id: UInt32) -> (cb: UInt8, bytes: [UInt8]) {
        if id <= 0xff { return (0, [UInt8(id)]) }
        if id <= 0xffff { return (1, [UInt8(id & 0xff), UInt8(id >> 8)]) }
        var w = ByteWriter(); w.u32le(id); return (2, w.bytes)
    }

    public static func createRequest(channelID: UInt32, name: String) -> [UInt8] {
        let (cb, idb) = idBytes(channelID)
        return [Cmd.create.rawValue << 4 | cb] + idb + Array(name.utf8) + [0]
    }

    public static func close(channelID: UInt32) -> [UInt8] {
        let (cb, idb) = idBytes(channelID)
        return [Cmd.close.rawValue << 4 | cb] + idb
    }

    /// Splits a DVC message into DataFirst/Data PDUs, each <= maxPDU bytes.
    public static func dataPDUs(channelID: UInt32, _ message: [UInt8]) -> [[UInt8]] {
        var out: [[UInt8]] = []
        forEachPDU(channelID: channelID, length: message.count) { header, range in
            out.append(header + message[range])
        }
        return out
    }

    /// Visits each DVC PDU as (header bytes, payload range) without copying the payload.
    public static func forEachPDU(channelID: UInt32, length total: Int, _ body: ([UInt8], Range<Int>) -> Void) {
        let (cb, idb) = idBytes(channelID)
        let dataHeader = [Cmd.data.rawValue << 4 | cb] + idb
        if total + dataHeader.count <= maxPDU {
            body(dataHeader, 0..<total)
            return
        }
        let (lenCode, lenBytes): (UInt8, [UInt8]) = {
            if total <= 0xff { return (0, [UInt8(total)]) }
            if total <= 0xffff { return (1, [UInt8(total & 0xff), UInt8(total >> 8)]) }
            var w = ByteWriter(); w.u32le(UInt32(total)); return (2, w.bytes)
        }()
        let firstHeader = [Cmd.dataFirst.rawValue << 4 | lenCode << 2 | cb] + idb + lenBytes
        var off = min(maxPDU - firstHeader.count, total)
        body(firstHeader, 0..<off)
        while off < total {
            let n = min(maxPDU - dataHeader.count, total - off)
            body(dataHeader, off..<off + n)
            off += n
        }
    }

    public enum Incoming {
        case capabilities(version: UInt16)
        case createResponse(channelID: UInt32, status: Int32)
        case data(channelID: UInt32, message: [UInt8])
        case close(channelID: UInt32)
        case ignored
    }

    /// Stateful parser that reassembles DataFirst/Data sequences per channel.
    public final class Parser {
        private var partial: [UInt32: (total: Int, buffer: [UInt8])] = [:]
        public init() {}

        public func parse(_ pdu: [UInt8]) throws -> Incoming {
            var r = ByteReader(pdu)
            let h = try r.u8()
            let cmd = h >> 4
            let sp = (h >> 2) & 0x03
            let cb = h & 0x03
            func readID() throws -> UInt32 {
                switch cb {
                case 0: return UInt32(try r.u8())
                case 1: return UInt32(try r.u16le())
                default: return try r.u32le()
                }
            }
            switch Cmd(rawValue: cmd) {
            case .capability:
                _ = try r.u8()
                return .capabilities(version: try r.u16le())
            case .create:
                let id = try readID()
                return .createResponse(channelID: id, status: try r.i32le())
            case .dataFirst:
                let id = try readID()
                let total: Int
                switch sp {
                case 0: total = Int(try r.u8())
                case 1: total = Int(try r.u16le())
                default: total = Int(try r.u32le())
                }
                let data = r.rest()
                if data.count >= total { return .data(channelID: id, message: Array(data.prefix(total))) }
                partial[id] = (total, data)
                return .ignored
            case .data:
                let id = try readID()
                let data = r.rest()
                // Take the buffer out of the dictionary first so the append is in place (no COW copy).
                if var p = partial.removeValue(forKey: id) {
                    p.buffer.append(contentsOf: data)
                    if p.buffer.count >= p.total {
                        return .data(channelID: id, message: p.buffer)
                    }
                    partial[id] = p
                    return .ignored
                }
                return .data(channelID: id, message: data)
            case .close:
                let id = try readID()
                partial[id] = nil
                return .close(channelID: id)
            default:
                return .ignored
            }
        }
    }
}

/// RDP8 bulk "compression" wrapper for EGFX (MS-RDPEGFX 2.2.5 / MS-RDPEGDI ZGFX).
/// We send data uncompressed inside the segmented-data envelope, which every client accepts.
public enum ZGFX {
    public static func segment(_ data: [UInt8]) -> [UInt8] {
        let maxSeg = 65_535
        if data.count <= maxSeg {
            var w = ByteWriter(capacity: data.count + 2)
            w.u8(0xE0)          // SINGLE
            w.u8(0x04)          // PACKET_COMPR_TYPE_RDP8, not compressed
            w.append(data)
            return w.bytes
        }
        let segments = (data.count + maxSeg - 1) / maxSeg
        var w = ByteWriter(capacity: data.count + 7 + segments * 5)
        w.u8(0xE1)              // MULTIPART
        w.u16le(UInt16(segments))
        w.u32le(UInt32(data.count))
        var off = 0
        while off < data.count {
            let n = min(maxSeg, data.count - off)
            w.u32le(UInt32(n + 1))
            w.u8(0x04)
            w.append(contentsOf: data[off..<off + n])
            off += n
        }
        return w.bytes
    }
}
