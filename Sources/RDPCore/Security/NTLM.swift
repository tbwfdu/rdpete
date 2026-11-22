import Foundation

/// Server side of NTLMv2 (MS-NLMP) with extended session security, signing and sealing.
public final class NTLMServer {
    public struct Flags: OptionSet {
        public let rawValue: UInt32
        public init(rawValue: UInt32) { self.rawValue = rawValue }
        public static let unicode = Flags(rawValue: 0x0000_0001)
        public static let oem = Flags(rawValue: 0x0000_0002)
        public static let requestTarget = Flags(rawValue: 0x0000_0004)
        public static let sign = Flags(rawValue: 0x0000_0010)
        public static let seal = Flags(rawValue: 0x0000_0020)
        public static let lmKey = Flags(rawValue: 0x0000_0080)
        public static let ntlm = Flags(rawValue: 0x0000_0200)
        public static let anonymous = Flags(rawValue: 0x0000_0800)
        public static let alwaysSign = Flags(rawValue: 0x0000_8000)
        public static let targetTypeDomain = Flags(rawValue: 0x0001_0000)
        public static let targetTypeServer = Flags(rawValue: 0x0002_0000)
        public static let extendedSessionSecurity = Flags(rawValue: 0x0008_0000)
        public static let identify = Flags(rawValue: 0x0010_0000)
        public static let targetInfo = Flags(rawValue: 0x0080_0000)
        public static let version = Flags(rawValue: 0x0200_0000)
        public static let n128 = Flags(rawValue: 0x2000_0000)
        public static let keyExchange = Flags(rawValue: 0x4000_0000)
        public static let n56 = Flags(rawValue: 0x8000_0000)
    }

    public struct Identity {
        public let user: String
        public let domain: String
        public let workstation: String
    }

    static let signature: [UInt8] = Array("NTLMSSP".utf8) + [0]
    static let version: [UInt8] = [0x0A, 0x00, 0x61, 0x4A, 0x00, 0x00, 0x00, 0x0F] // Windows 10.0.19041, NTLMSSP rev 15

    /// Returns the NT hash (MD4 of the UTF-16LE password) for a user, or nil if unknown.
    public typealias CredentialLookup = (_ user: String, _ domain: String) -> [UInt8]?

    private let lookup: CredentialLookup
    private let computerName: String
    private var negotiateMessage: [UInt8] = []
    private var challengeMessage: [UInt8] = []
    private var serverChallenge: [UInt8] = []
    private(set) var flags: Flags = []

    private var clientSigningKey: [UInt8] = []
    private var serverSigningKey: [UInt8] = []
    private var clientSeal: RC4?
    private var serverSeal: RC4?
    private var clientSeq: UInt32 = 0
    private var serverSeq: UInt32 = 0
    public private(set) var identity: Identity?
    public private(set) var exportedSessionKey: [UInt8] = []

    public init(computerName: String, lookup: @escaping CredentialLookup) {
        self.computerName = String(computerName.uppercased().prefix(15))
        self.lookup = lookup
    }

    public static func ntHash(password: String) -> [UInt8] { MD4.hash(password.utf16leBytes) }

    public static func ntowfv2(ntHash: [UInt8], user: String, domain: String) -> [UInt8] {
        Hash.hmacMD5(key: ntHash, (user.uppercased() + domain).utf16leBytes)
    }

    public static func isNTLM(_ token: [UInt8]) -> Bool {
        token.count >= 12 && Array(token[0..<8]) == signature
    }

    // MARK: Negotiate -> Challenge

    public func challenge(forNegotiate msg: [UInt8], now: Date = Date()) throws -> [UInt8] {
        guard NTLMServer.isNTLM(msg) else { throw ProtocolError.malformed("NTLM negotiate signature") }
        var r = ByteReader(msg, offset: 8)
        guard try r.u32le() == 1 else { throw ProtocolError.malformed("expected NTLM NEGOTIATE") }
        let clientFlags = Flags(rawValue: try r.u32le())
        negotiateMessage = msg

        var f: Flags = [.unicode, .requestTarget, .ntlm, .alwaysSign, .targetTypeServer,
                        .extendedSessionSecurity, .targetInfo, .version]
        for opt in [Flags.sign, .seal, .n128, .n56, .keyExchange] where clientFlags.contains(opt) {
            f.insert(opt)
        }
        flags = f
        serverChallenge = Hash.random(8)

        let target = computerName.utf16leBytes
        var info = ByteWriter()
        func av(_ id: UInt16, _ value: [UInt8]) { info.u16le(id); info.u16le(UInt16(value.count)); info.append(value) }
        av(2, computerName.utf16leBytes)            // MsvAvNbDomainName
        av(1, computerName.utf16leBytes)            // MsvAvNbComputerName
        av(4, computerName.lowercased().utf16leBytes) // MsvAvDnsDomainName
        av(3, computerName.lowercased().utf16leBytes) // MsvAvDnsComputerName
        var ts = ByteWriter(); ts.u64le(NTLMServer.fileTime(now)); av(7, ts.bytes) // MsvAvTimestamp
        av(0, [])                                    // MsvAvEOL

        var w = ByteWriter()
        w.append(NTLMServer.signature)
        w.u32le(2)
        let payloadStart = 56
        w.u16le(UInt16(target.count)); w.u16le(UInt16(target.count)); w.u32le(UInt32(payloadStart))
        w.u32le(f.rawValue)
        w.append(serverChallenge)
        w.zeros(8)
        w.u16le(UInt16(info.count)); w.u16le(UInt16(info.count)); w.u32le(UInt32(payloadStart + target.count))
        w.append(NTLMServer.version)
        w.append(target)
        w.append(info.bytes)
        challengeMessage = w.bytes
        return w.bytes
    }

    // MARK: Authenticate

    public func authenticate(_ msg: [UInt8]) throws -> Identity {
        guard NTLMServer.isNTLM(msg) else { throw ProtocolError.malformed("NTLM authenticate signature") }
        var r = ByteReader(msg, offset: 8)
        guard try r.u32le() == 3 else { throw ProtocolError.malformed("expected NTLM AUTHENTICATE") }

        func field(_ r: inout ByteReader) throws -> [UInt8] {
            let len = Int(try r.u16le()); _ = try r.u16le(); let off = Int(try r.u32le())
            guard len == 0 || off + len <= msg.count else { throw ProtocolError.truncated("NTLM field") }
            return len == 0 ? [] : Array(msg[off..<off + len])
        }
        _ = try field(&r)                     // LM response (unused for NTLMv2)
        let nt = try field(&r)
        let domainB = try field(&r)
        let userB = try field(&r)
        let wsB = try field(&r)
        let encKey = try field(&r)
        let authFlags = Flags(rawValue: try r.u32le())

        func str(_ b: [UInt8]) -> String {
            authFlags.contains(.unicode) ? String(utf16le: b) : String(decoding: b, as: UTF8.self)
        }
        let user = str(userB), domain = str(domainB), ws = str(wsB)

        guard nt.count > 24 else {
            throw ProtocolError.authenticationFailed(nt.isEmpty ? "anonymous logon refused" : "NTLMv1 refused")
        }
        guard flags.contains(.extendedSessionSecurity) else {
            throw ProtocolError.unsupported("NTLM without extended session security")
        }
        guard let ntHash = lookup(user, domain) else {
            throw ProtocolError.authenticationFailed("unknown user \(user)")
        }

        let proof = Array(nt[0..<16])
        let temp = Array(nt[16...])
        let ntowf = NTLMServer.ntowfv2(ntHash: ntHash, user: user, domain: domain)
        let expected = Hash.hmacMD5(key: ntowf, serverChallenge + temp)
        guard constantTimeEqual(proof, expected) else {
            throw ProtocolError.authenticationFailed("wrong password for \(user)")
        }

        let sessionBaseKey = Hash.hmacMD5(key: ntowf, proof)
        let keyExchangeKey = sessionBaseKey
        if flags.contains(.keyExchange), encKey.count == 16 {
            exportedSessionKey = RC4.once(key: keyExchangeKey, encKey)
        } else {
            exportedSessionKey = keyExchangeKey
        }

        // MIC: present when the client's AV pairs carry MsvAvFlags with bit 0x2.
        if NTLMServer.avFlags(inTemp: temp) & 0x2 != 0 {
            guard msg.count >= 88 else { throw ProtocolError.truncated("NTLM MIC") }
            let mic = Array(msg[72..<88])
            var zeroed = msg
            for i in 72..<88 { zeroed[i] = 0 }
            let calc = Hash.hmacMD5(key: exportedSessionKey, negotiateMessage + challengeMessage + zeroed)
            guard constantTimeEqual(mic, calc) else { throw ProtocolError.authenticationFailed("NTLM MIC mismatch") }
        }

        deriveKeys()
        let id = Identity(user: user, domain: domain, workstation: ws)
        identity = id
        return id
    }

    static func avFlags(inTemp temp: [UInt8]) -> UInt32 {
        // temp: RespType(1) HiRespType(1) Reserved(6) TimeStamp(8) ClientChallenge(8) Reserved(4) AvPairs...
        guard temp.count > 28 else { return 0 }
        var r = ByteReader(temp, offset: 28)
        while r.remaining >= 4 {
            guard let id = try? r.u16le(), let len = try? r.u16le() else { break }
            if id == 0 { break }
            guard let value = try? r.bytes(Int(len)) else { break }
            if id == 6, value.count == 4 {
                return UInt32(value[0]) | UInt32(value[1]) << 8 | UInt32(value[2]) << 16 | UInt32(value[3]) << 24
            }
        }
        return 0
    }

    private func deriveKeys() {
        let k = exportedSessionKey
        func magic(_ s: String) -> [UInt8] { Array(s.utf8) + [0] }
        clientSigningKey = Hash.md5(k + magic("session key to client-to-server signing key magic constant"))
        serverSigningKey = Hash.md5(k + magic("session key to server-to-client signing key magic constant"))
        var sealBase = k
        if !flags.contains(.n128) { sealBase = Array(k.prefix(flags.contains(.n56) ? 7 : 5)) }
        let clientSealKey = Hash.md5(sealBase + magic("session key to client-to-server sealing key magic constant"))
        let serverSealKey = Hash.md5(sealBase + magic("session key to server-to-client sealing key magic constant"))
        clientSeal = RC4(key: clientSealKey)
        serverSeal = RC4(key: serverSealKey)
        clientSeq = 0
        serverSeq = 0
    }

    static func fileTime(_ date: Date) -> UInt64 {
        UInt64((date.timeIntervalSince1970 + 11_644_473_600) * 10_000_000)
    }

    // MARK: Signing / sealing (GSS_WrapEx / MakeSignature equivalents)

    private static func seqBytes(_ s: UInt32) -> [UInt8] { var w = ByteWriter(); w.u32le(s); return w.bytes }

    private func checksum(key: [UInt8], seq: UInt32, message: [UInt8], rc4: inout RC4) -> [UInt8] {
        let mac = Array(Hash.hmacMD5(key: key, NTLMServer.seqBytes(seq) + message).prefix(8))
        let sum = flags.contains(.keyExchange) ? rc4.process(mac) : mac
        return [1, 0, 0, 0] + sum + NTLMServer.seqBytes(seq)
    }

    /// Server -> client: returns signature (16 bytes) followed by the sealed message.
    public func wrap(_ plaintext: [UInt8]) throws -> [UInt8] {
        guard var rc4 = serverSeal else { throw ProtocolError.malformed("NTLM not established") }
        let sealed = rc4.process(plaintext)
        let sig = checksum(key: serverSigningKey, seq: serverSeq, message: plaintext, rc4: &rc4)
        serverSeal = rc4
        serverSeq &+= 1
        return sig + sealed
    }

    /// Client -> server: verifies and unseals a signature-prefixed token.
    public func unwrap(_ token: [UInt8]) throws -> [UInt8] {
        guard var rc4 = clientSeal else { throw ProtocolError.malformed("NTLM not established") }
        guard token.count >= 16 else { throw ProtocolError.truncated("NTLM sealed message") }
        let sig = Array(token[0..<16])
        let plain = rc4.process(Array(token[16...]))
        let expected = checksum(key: clientSigningKey, seq: clientSeq, message: plain, rc4: &rc4)
        clientSeal = rc4
        clientSeq &+= 1
        guard constantTimeEqual(sig, expected) else { throw ProtocolError.authenticationFailed("NTLM signature mismatch") }
        return plain
    }

    /// Signature only (used for the SPNEGO mechListMIC).
    public func makeSignature(_ message: [UInt8]) throws -> [UInt8] {
        guard var rc4 = serverSeal else { throw ProtocolError.malformed("NTLM not established") }
        let sig = checksum(key: serverSigningKey, seq: serverSeq, message: message, rc4: &rc4)
        serverSeal = rc4
        serverSeq &+= 1
        return sig
    }

    public func verifySignature(_ message: [UInt8], _ signature: [UInt8]) throws {
        guard var rc4 = clientSeal else { throw ProtocolError.malformed("NTLM not established") }
        let expected = checksum(key: clientSigningKey, seq: clientSeq, message: message, rc4: &rc4)
        clientSeal = rc4
        clientSeq &+= 1
        guard constantTimeEqual(signature, expected) else { throw ProtocolError.authenticationFailed("mechListMIC mismatch") }
    }

    /// Re-keys both RC4 handles and zeroes sequence numbers. SPNEGO does this after the
    /// mechListMIC so the first application message starts from fresh state (MS-SPNG 3.3.5.1).
    public func resetCryptoState() { deriveKeys() }

    // Test hook: install known keys (MS-NLMP 4.2.4 vectors).
    func _testInstall(exportedSessionKey: [UInt8], flags: Flags) {
        self.exportedSessionKey = exportedSessionKey
        self.flags = flags
        deriveKeys()
    }
    func _testClientSigningKey() -> [UInt8] { clientSigningKey }
}
