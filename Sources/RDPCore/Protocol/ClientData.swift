import Foundation

/// Client data blocks from the GCC Conference Create Request (MS-RDPBCGR 2.2.1.3.2+).
public struct ClientData {
    public struct Monitor {
        public var left: Int32, top: Int32, right: Int32, bottom: Int32
        public var primary: Bool
        public var width: Int { Int(right - left + 1) }
        public var height: Int { Int(bottom - top + 1) }
    }

    public struct Channel {
        public var name: String
        public var options: UInt32
    }

    public var version: UInt32 = 0
    public var desktopWidth: Int = 1024
    public var desktopHeight: Int = 768
    public var keyboardLayout: UInt32 = 0x409
    public var clientBuild: UInt32 = 0
    public var clientName: String = ""
    public var keyboardType: UInt32 = 4
    public var keyboardSubType: UInt32 = 0
    public var keyboardFunctionKeys: UInt32 = 12
    public var highColorDepth: UInt16 = 24
    public var supportedColorDepths: UInt16 = 0
    public var earlyCapabilityFlags: UInt16 = 0
    public var connectionType: UInt8 = 0
    public var serverSelectedProtocol: UInt32 = 0
    public var desktopScaleFactor: UInt32 = 100
    public var deviceScaleFactor: UInt32 = 100
    public var channels: [Channel] = []
    public var monitors: [Monitor] = []
    public var monitorScale: [(desktop: UInt32, device: UInt32)] = []
    public var requestsMessageChannel = false
    public var multitransportFlags: UInt32 = 0

    public static let supportErrorInfo: UInt16 = 0x0001
    public static let want32bpp: UInt16 = 0x0002
    public static let supportMonitorLayoutPDU: UInt16 = 0x0040
    public static let supportDynvcGFX: UInt16 = 0x0100
    public static let supportHeartbeat: UInt16 = 0x0400

    public var supportsGFX: Bool { earlyCapabilityFlags & ClientData.supportDynvcGFX != 0 }

    public init() {}

    public static func parse(_ blocks: [UInt8]) throws -> ClientData {
        var cd = ClientData()
        var r = ByteReader(blocks)
        while r.remaining >= 4 {
            let type = try r.u16le()
            let len = Int(try r.u16le())
            guard len >= 4 else { throw ProtocolError.malformed("client data block length") }
            var b = try r.sub(min(len - 4, r.remaining), "client data block")
            switch type {
            case 0xC001: try cd.parseCore(&b)
            case 0xC003:
                let count = Int(try b.u32le())
                for _ in 0..<count {
                    let nameBytes = try b.bytes(8)
                    let name = String(decoding: nameBytes.prefix { $0 != 0 }, as: UTF8.self)
                    cd.channels.append(Channel(name: name.lowercased(), options: try b.u32le()))
                }
            case 0xC005:
                _ = try b.u32le()
                let count = Int(try b.u32le())
                for _ in 0..<min(count, 16) {
                    let l = try b.i32le(), t = try b.i32le(), rr = try b.i32le(), bb = try b.i32le()
                    let f = try b.u32le()
                    cd.monitors.append(Monitor(left: l, top: t, right: rr, bottom: bb, primary: f & 1 != 0))
                }
            case 0xC006:
                cd.requestsMessageChannel = true
            case 0xC008:
                _ = try b.u32le()
                let attrSize = Int(try b.u32le())
                let count = Int(try b.u32le())
                for _ in 0..<min(count, 16) {
                    var a = try b.sub(attrSize)
                    _ = try a.u32le(); _ = try a.u32le(); _ = try a.u32le()
                    let ds = try a.u32le(), dv = try a.u32le()
                    cd.monitorScale.append((ds, dv))
                }
            case 0xC00A:
                cd.multitransportFlags = try b.u32le()
            default:
                break
            }
        }
        return cd
    }

    private mutating func parseCore(_ b: inout ByteReader) throws {
        version = try b.u32le()
        desktopWidth = Int(try b.u16le())
        desktopHeight = Int(try b.u16le())
        _ = try b.u16le() // colorDepth
        _ = try b.u16le() // SASSequence
        keyboardLayout = try b.u32le()
        clientBuild = try b.u32le()
        clientName = String(utf16le: try b.bytes(32))
        keyboardType = try b.u32le()
        keyboardSubType = try b.u32le()
        keyboardFunctionKeys = try b.u32le()
        try b.skip(64) // imeFileName
        // Optional trailing fields; each may be absent.
        guard b.remaining >= 2 else { return }; _ = try b.u16le()        // postBeta2ColorDepth
        guard b.remaining >= 2 else { return }; _ = try b.u16le()        // clientProductId
        guard b.remaining >= 4 else { return }; _ = try b.u32le()        // serialNumber
        guard b.remaining >= 2 else { return }; highColorDepth = try b.u16le()
        guard b.remaining >= 2 else { return }; supportedColorDepths = try b.u16le()
        guard b.remaining >= 2 else { return }; earlyCapabilityFlags = try b.u16le()
        guard b.remaining >= 64 else { return }; try b.skip(64)          // clientDigProductId
        guard b.remaining >= 1 else { return }; connectionType = try b.u8()
        guard b.remaining >= 1 else { return }; _ = try b.u8()
        guard b.remaining >= 4 else { return }; serverSelectedProtocol = try b.u32le()
        guard b.remaining >= 4 else { return }; _ = try b.u32le()        // desktopPhysicalWidth
        guard b.remaining >= 4 else { return }; _ = try b.u32le()        // desktopPhysicalHeight
        guard b.remaining >= 2 else { return }; _ = try b.u16le()        // desktopOrientation
        guard b.remaining >= 4 else { return }; desktopScaleFactor = try b.u32le()
        guard b.remaining >= 4 else { return }; deviceScaleFactor = try b.u32le()
    }

    /// The primary monitor (or the whole desktop if the client sent no monitor list).
    public var primaryMonitorSize: (width: Int, height: Int) {
        if let m = monitors.first(where: { $0.primary }) ?? monitors.first { return (m.width, m.height) }
        return (desktopWidth, desktopHeight)
    }

    /// Client desktop scale in percent (100, 125, 150, 200...).
    public var effectiveScaleFactor: UInt32 {
        if let first = monitorScale.first, first.desktop >= 100 { return first.desktop }
        return desktopScaleFactor >= 100 && desktopScaleFactor <= 500 ? desktopScaleFactor : 100
    }
}

public enum ServerData {
    /// Server data blocks for the GCC Conference Create Response.
    public static func build(clientRequestedProtocols: UInt32, channelIDs: [UInt16], messageChannelID: UInt16?) -> [UInt8] {
        var w = ByteWriter()
        // SC_CORE
        w.u16le(0x0C01); w.u16le(16)
        w.u32le(0x0008_0004)            // RDP 5+ (clients treat this as "modern")
        // Must echo the protocols the client *requested* in its X.224 request (not the selected one);
        // clients compare it to detect downgrade attacks and disconnect on mismatch.
        w.u32le(clientRequestedProtocols)
        w.u32le(0)                      // earlyCapabilityFlags
        // SC_SECURITY: no RDP-level encryption; TLS provides it.
        w.u16le(0x0C02); w.u16le(12)
        w.u32le(0); w.u32le(0)
        // SC_NET
        let pad = channelIDs.count % 2 == 1 ? 2 : 0
        w.u16le(0x0C03); w.u16le(UInt16(8 + channelIDs.count * 2 + pad))
        w.u16le(MCS.ioChannelID)
        w.u16le(UInt16(channelIDs.count))
        for id in channelIDs { w.u16le(id) }
        if pad > 0 { w.u16le(0) }
        if let m = messageChannelID {
            w.u16le(0x0C04); w.u16le(6); w.u16le(m)
        }
        return w.bytes
    }
}
