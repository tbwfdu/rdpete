import Foundation

/// Share Control / Share Data PDUs, capability exchange, Client Info and licensing (MS-RDPBCGR).
public enum ShareControl {
    public static let shareID: UInt32 = 0x0001_03EA

    public enum PDUType: UInt16 {
        case demandActive = 1, confirmActive = 3, deactivateAll = 6, data = 7, serverRedirect = 10
    }

    public enum DataType: UInt8 {
        case update = 2, control = 20, pointer = 27, input = 28, synchronize = 31
        case refreshRect = 33, playSound = 34, suppressOutput = 35, shutdownRequest = 36
        case shutdownDenied = 37, saveSessionInfo = 38, fontList = 39, fontMap = 40
        case setKeyboardIndicators = 41, persistentKeyList = 43, bitmapCacheErrorPDU = 44
        case setKeyboardIMEStatus = 45, offscreenCacheError = 46, setErrorInfo = 47
        case drawNineGridError = 48, drawGDIPlusError = 49, arcStatus = 50
        case statusInfo = 54, monitorLayout = 55, frameAcknowledge = 56
    }

    public enum ControlAction: UInt16 { case request = 1, granted = 2, detach = 3, cooperate = 4 }

    public enum Incoming {
        case confirmActive(Capabilities.ClientCapabilities)
        case data(type: UInt8, body: [UInt8])
        case other(UInt16)
    }

    public static func parse(_ pdu: [UInt8]) throws -> Incoming {
        var r = ByteReader(pdu)
        let total = Int(try r.u16le())
        if total == 0x8000 { return .other(0x8000) } // flow control PDU
        let pduType = try r.u16le() & 0x0F
        _ = try r.u16le() // source
        switch PDUType(rawValue: pduType) {
        case .confirmActive:
            return .confirmActive(try Capabilities.parseConfirmActive(&r))
        case .data:
            _ = try r.u32le()       // shareId
            _ = try r.u8()          // pad
            _ = try r.u8()          // streamId
            _ = try r.u16le()       // uncompressedLength
            let type = try r.u8()
            let compressed = try r.u8()
            _ = try r.u16le()
            if compressed & 0x20 != 0 { throw ProtocolError.unsupported("compressed share data PDU") }
            return .data(type: type, body: r.rest())
        default:
            return .other(pduType)
        }
    }

    /// Share Control header + body.
    public static func control(_ type: PDUType, source: UInt16 = MCS.serverChannelID, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 6)
        w.u16le(UInt16(body.count + 6))
        w.u16le(type.rawValue | 0x10)
        w.u16le(source)
        w.append(body)
        return w.bytes
    }

    /// Share Data PDU (control header + share data header + body).
    public static func data(_ type: DataType, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 12)
        w.u32le(shareID)
        w.u8(0)
        w.u8(1)                            // STREAM_LOW
        w.u16le(UInt16(body.count + 4))    // uncompressedLength (MS-RDPBCGR: body + pduType2..compressedLength)
        w.u8(type.rawValue)
        w.u8(0)
        w.u16le(0)
        w.append(body)
        return control(.data, w.bytes)
    }

    public static func synchronize(targetUser: UInt16) -> [UInt8] {
        var w = ByteWriter(); w.u16le(1); w.u16le(targetUser)
        return data(.synchronize, w.bytes)
    }

    public static func control(action: ControlAction, grantID: UInt16 = 0, controlID: UInt32 = 0) -> [UInt8] {
        var w = ByteWriter(); w.u16le(action.rawValue); w.u16le(grantID); w.u32le(controlID)
        return data(.control, w.bytes)
    }

    public static func fontMap() -> [UInt8] {
        var w = ByteWriter(); w.u16le(0); w.u16le(0); w.u16le(3); w.u16le(4)
        return data(.fontMap, w.bytes)
    }

    public static func errorInfo(_ code: UInt32) -> [UInt8] {
        var w = ByteWriter(); w.u32le(code)
        return data(.setErrorInfo, w.bytes)
    }

    public static func shutdownDenied() -> [UInt8] { data(.shutdownDenied, []) }

    public static func deactivateAll() -> [UInt8] {
        var w = ByteWriter()
        w.u32le(shareID); w.u16le(1); w.u8(0)
        return control(.deactivateAll, w.bytes)
    }

    /// Save Session Info with a plain logon notification (INFOTYPE_LOGON_LONG would need a session ID).
    public static func logonNotification(sessionID: UInt32 = 1) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(3)                 // INFOTYPE_LOGON_PLAINNOTIFY
        w.zeros(576)               // pad
        return data(.saveSessionInfo, w.bytes)
    }

    // Error info codes worth surfacing to clients.
    public static let errinfoRPCInitiatedDisconnect: UInt32 = 0x0000_0001
    public static let errinfoDisconnectedByOtherConnection: UInt32 = 0x0000_0005
    public static let errinfoServerInsufficientPrivileges: UInt32 = 0x0000_0009
    public static let errinfoLogoffByUser: UInt32 = 0x0000_000C
    public static let errinfoServerDeniedConnection: UInt32 = 0x0000_0007
}

/// Client Info PDU (TS_INFO_PACKET).
public struct ClientInfo {
    public var codePage: UInt32 = 0
    public var flags: UInt32 = 0
    public var domain = ""
    public var userName = ""
    public var password = ""
    public var alternateShell = ""
    public var workingDir = ""
    public var clientAddress = ""
    public var performanceFlags: UInt32 = 0

    public static let infoAutologon: UInt32 = 0x0000_0008
    public static let infoUnicode: UInt32 = 0x0000_0010
    public static let infoRail: UInt32 = 0x0000_8000

    /// The client runs in RemoteApp mode.
    public var isRemoteApp: Bool { flags & ClientInfo.infoRail != 0 }

    /// Parses the Client Info PDU including its basic security header.
    public static func parse(_ data: [UInt8]) throws -> ClientInfo {
        var r = ByteReader(data)
        let secFlags = try r.u16le()
        _ = try r.u16le()
        guard secFlags & 0x0040 != 0 else { throw ProtocolError.malformed("expected SEC_INFO_PKT") }
        var ci = ClientInfo()
        ci.codePage = try r.u32le()
        ci.flags = try r.u32le()
        let unicode = ci.flags & infoUnicode != 0
        let cbDomain = Int(try r.u16le()), cbUser = Int(try r.u16le()), cbPass = Int(try r.u16le())
        let cbShell = Int(try r.u16le()), cbDir = Int(try r.u16le())
        let term = unicode ? 2 : 1
        func str(_ n: Int) throws -> String {
            let b = try r.bytes(n + term)
            return unicode ? String(utf16le: Array(b.prefix(n))) : String(decoding: b.prefix(n), as: UTF8.self)
        }
        ci.domain = try str(cbDomain)
        ci.userName = try str(cbUser)
        ci.password = try str(cbPass)
        ci.alternateShell = try str(cbShell)
        ci.workingDir = try str(cbDir)
        // Extended info (optional).
        if r.remaining >= 4 {
            _ = try r.u16le()
            let cbAddr = Int(try r.u16le())
            if cbAddr > 0, r.remaining >= cbAddr { ci.clientAddress = String(utf16le: try r.bytes(cbAddr)) }
            if r.remaining >= 2 {
                let cbDir2 = Int(try r.u16le())
                if r.remaining >= cbDir2 { try r.skip(cbDir2) }
                if r.remaining >= 172 + 4 + 4 {
                    try r.skip(172 + 4)
                    ci.performanceFlags = try r.u32le()
                }
            }
        }
        return ci
    }
}

public enum Licensing {
    /// License Error PDU with STATUS_VALID_CLIENT: tells the client no licensing is required.
    public static func validClient() -> [UInt8] {
        var w = ByteWriter()
        w.u16le(0x0080); w.u16le(0)          // SEC_LICENSE_PKT
        w.u8(0xFF)                           // ERROR_ALERT
        w.u8(0x03)                           // PREAMBLE_VERSION_3_0
        w.u16le(16)
        w.u32le(0x0000_0007)                 // STATUS_VALID_CLIENT
        w.u32le(0x0000_0002)                 // ST_NO_TRANSITION
        w.u16le(0x0004); w.u16le(0)          // BB_ERROR_BLOB, empty
        return w.bytes
    }
}

public enum EarlyUserAuthorization {
    public static let success: UInt32 = 0
    public static let accessDenied: UInt32 = 5
    public static func result(_ code: UInt32) -> [UInt8] { var w = ByteWriter(); w.u32le(code); return w.bytes }
}
