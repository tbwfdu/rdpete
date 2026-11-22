import Foundation

/// T.125 MCS + T.124 GCC as used by RDP (MS-RDPBCGR 2.2.1.3 - 2.2.1.9).
public enum MCS {
    public static let baseChannelID: UInt16 = 1001
    public static let serverChannelID: UInt16 = 1002
    public static let ioChannelID: UInt16 = 1003

    public enum DomainPDU: UInt8 {
        case erectDomainRequest = 1
        case disconnectProviderUltimatum = 8
        case attachUserRequest = 10
        case attachUserConfirm = 11
        case channelJoinRequest = 14
        case channelJoinConfirm = 15
        case sendDataRequest = 25
        case sendDataIndication = 26
    }

    // MARK: Connect-Initial / Connect-Response (BER)

    /// Returns the GCC Conference Create Request user data from an MCS Connect-Initial.
    public static func parseConnectInitial(_ payload: [UInt8]) throws -> [UInt8] {
        var r = ByteReader(payload)
        guard try r.u8() == 0x7F, try r.u8() == 0x65 else { throw ProtocolError.malformed("MCS Connect-Initial tag") }
        let len = try ASN1.readLength(&r)
        var body = try r.sub(min(len, r.remaining))
        _ = try ASN1.read(&body)   // callingDomainSelector
        _ = try ASN1.read(&body)   // calledDomainSelector
        _ = try ASN1.read(&body)   // upwardFlag
        _ = try ASN1.read(&body)   // targetParameters
        _ = try ASN1.read(&body)   // minimumParameters
        _ = try ASN1.read(&body)   // maximumParameters
        let userData = try ASN1.read(&body)
        guard userData.tag == 0x04 else { throw ProtocolError.malformed("MCS userData") }
        return try GCC.clientDataBlocks(fromConferenceCreateRequest: userData.content)
    }

    public static func connectResponse(gccUserData: [UInt8]) -> [UInt8] {
        let params = ASN1.sequence([
            ASN1.integer(34), ASN1.integer(3), ASN1.integer(0), ASN1.integer(1),
            ASN1.integer(0), ASN1.integer(1), ASN1.integer(65528), ASN1.integer(2),
        ])
        let body = ASN1.enumerated(0) + ASN1.integer(0) + params + ASN1.octetString(gccUserData)
        return [0x7F, 0x66] + ASN1.length(body.count) + body
    }

    // MARK: Domain PDUs (PER)

    public enum Incoming {
        case erectDomain
        case attachUser
        case channelJoin(initiator: UInt16, channel: UInt16)
        case sendData(initiator: UInt16, channel: UInt16, data: [UInt8])
        case disconnect(reason: UInt8)
    }

    public static func parseDomainPDU(_ payload: [UInt8]) throws -> Incoming {
        var r = ByteReader(payload)
        let choice = try r.u8()
        guard let type = DomainPDU(rawValue: choice >> 2) else {
            throw ProtocolError.unsupported("MCS DomainMCSPDU \(choice >> 2)")
        }
        switch type {
        case .erectDomainRequest: return .erectDomain
        case .attachUserRequest: return .attachUser
        case .channelJoinRequest:
            let initiator = try r.u16be() + baseChannelID
            let channel = try r.u16be()
            return .channelJoin(initiator: initiator, channel: channel)
        case .sendDataRequest:
            let initiator = try r.u16be() + baseChannelID
            let channel = try r.u16be()
            _ = try r.u8() // dataPriority + segmentation
            let len = try PER.readLength(&r)
            let data = try r.bytes(min(len, r.remaining), "MCS send data")
            return .sendData(initiator: initiator, channel: channel, data: data)
        case .disconnectProviderUltimatum:
            let b2 = r.peekU8() ?? 0
            return .disconnect(reason: ((choice & 0x03) << 1) | (b2 >> 7))
        default:
            throw ProtocolError.unsupported("unexpected MCS \(type)")
        }
    }

    public static func attachUserConfirm(userID: UInt16) -> [UInt8] {
        [DomainPDU.attachUserConfirm.rawValue << 2 | 2, 0x00, UInt8((userID - baseChannelID) >> 8), UInt8((userID - baseChannelID) & 0xff)]
    }

    public static func channelJoinConfirm(userID: UInt16, channel: UInt16) -> [UInt8] {
        var w = ByteWriter()
        w.u8(DomainPDU.channelJoinConfirm.rawValue << 2 | 2)
        w.u8(0)
        w.u16be(userID - baseChannelID)
        w.u16be(channel)
        w.u16be(channel)
        return w.bytes
    }

    public static func disconnectProviderUltimatum(reason: UInt8 = 3) -> [UInt8] {
        [DomainPDU.disconnectProviderUltimatum.rawValue << 2 | ((reason >> 1) & 0x03), (reason & 0x01) << 7]
    }

    /// Complete TPKT frame for an MCS Send Data Indication on `channel`.
    public static func sendDataIndicationFrame(userID: UInt16, channel: UInt16, _ data: [UInt8]) -> [UInt8] {
        let lenField = data.count < 0x80 ? 1 : 2
        let mcsLen = 6 + lenField + data.count
        var w = ByteWriter(capacity: mcsLen + 7)
        X224.writeDataHeader(&w, payloadLength: mcsLen)
        w.u8(DomainPDU.sendDataIndication.rawValue << 2)
        w.u16be(userID - baseChannelID)
        w.u16be(channel)
        w.u8(0x70)
        PER.writeLength(&w, data.count)
        w.append(data)
        return w.bytes
    }
}

public enum GCC {
    static let h221ClientKey: [UInt8] = Array("Duca".utf8)
    static let h221ServerKey: [UInt8] = Array("McDn".utf8)

    /// Extracts the concatenated client data blocks from a GCC Conference Create Request.
    static func clientDataBlocks(fromConferenceCreateRequest gcc: [UInt8]) throws -> [UInt8] {
        guard let idx = (0...(max(0, gcc.count - 4))).first(where: { Array(gcc[$0..<min($0 + 4, gcc.count)]) == h221ClientKey }) else {
            throw ProtocolError.malformed("GCC: client H.221 key not found")
        }
        var r = ByteReader(gcc, offset: idx + 4)
        let len = try PER.readLength(&r)
        return try r.bytes(min(len, r.remaining), "GCC user data")
    }

    /// Builds the GCC Conference Create Response wrapping the server data blocks.
    public static func conferenceCreateResponse(serverData: [UInt8]) -> [UInt8] {
        var inner = ByteWriter()
        inner.u8(0x14)              // ConferenceCreateResponse choice
        inner.u16be(0x760A)         // nodeID (0x79F3 - 1001)
        inner.u8(0x01); inner.u8(0x01) // tag = 1
        inner.u8(0x00)              // result = success
        inner.u8(0x01)              // one user data set
        inner.u8(0xC0)              // h221NonStandard choice
        inner.u8(0x00)              // key length - 4
        inner.append(h221ServerKey)
        PER.writeLength(&inner, serverData.count)
        inner.append(serverData)

        var w = ByteWriter()
        w.append([0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01]) // T.124 object identifier
        PER.writeLength(&w, inner.count)
        w.append(inner.bytes)
        return w.bytes
    }
}
