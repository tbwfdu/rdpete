import Foundation

/// NTLMv2 client (used by tests and the rdpete-probe diagnostic tool).
public final class NTLMClient {
    public let user: String, domain: String, password: String
    private var clientSeal: RC4!
    private var serverSeal: RC4!
    private var clientSign: [UInt8] = []
    private var serverSign: [UInt8] = []
    private var cseq: UInt32 = 0
    private var sseq: UInt32 = 0
    public static let flags: UInt32 = 0xE2088235 // unicode|reqtarget|sign|seal|ntlm|alwayssign|ess|version|128|keyx|56

    public init(user: String, domain: String, password: String) { self.user = user; self.domain = domain; self.password = password }

    public func negotiate() -> [UInt8] {
        var w = ByteWriter()
        w.append(Array("NTLMSSP".utf8) + [0]); w.u32le(1); w.u32le(NTLMClient.flags)
        w.zeros(16); w.zeros(8)
        return w.bytes
    }

    public func authenticate(challenge: [UInt8], negotiate: [UInt8]) throws -> [UInt8] {
        var r = ByteReader(challenge, offset: 24)
        let serverChallenge = try r.bytes(8)
        r = ByteReader(challenge, offset: 40)
        let tiLen = Int(try r.u16le()); _ = try r.u16le(); let tiOff = Int(try r.u32le())
        var targetInfo = Array(challenge[tiOff..<tiOff + tiLen])
        // Insert MsvAvFlags (MIC present) before EOL.
        targetInfo.removeLast(4)
        targetInfo += [6, 0, 4, 0, 2, 0, 0, 0, 0, 0, 0, 0]

        let ntowf = NTLMServer.ntowfv2(ntHash: NTLMServer.ntHash(password: password), user: user, domain: domain)
        var temp: [UInt8] = [1, 1, 0, 0, 0, 0, 0, 0]
        temp += [UInt8](repeating: 0, count: 8) + Hash.random(8) + [0, 0, 0, 0] + targetInfo + [0, 0, 0, 0]
        let proof = Hash.hmacMD5(key: ntowf, serverChallenge + temp)
        let nt = proof + temp
        let baseKey = Hash.hmacMD5(key: ntowf, proof)
        let exported = Hash.random(16)
        let encKey = RC4.once(key: baseKey, exported)

        let userB = user.utf16leBytes, domB = domain.utf16leBytes
        let lm = [UInt8](repeating: 0, count: 24)
        let payloadOff = 88
        var w = ByteWriter()
        w.append(Array("NTLMSSP".utf8) + [0]); w.u32le(3)
        var off = payloadOff
        func f(_ b: [UInt8]) { w.u16le(UInt16(b.count)); w.u16le(UInt16(b.count)); w.u32le(UInt32(off)); off += b.count }
        f(lm); f(nt); f(domB); f(userB); f([]); f(encKey)
        w.u32le(NTLMClient.flags)
        w.append(NTLMServer.version)
        w.zeros(16) // MIC
        w.append(lm); w.append(nt); w.append(domB); w.append(userB); w.append(encKey)
        var msg = w.bytes
        let mic = Hash.hmacMD5(key: exported, negotiate + challenge + msg)
        for i in 0..<16 { msg[72 + i] = mic[i] }

        func magic(_ s: String) -> [UInt8] { Array(s.utf8) + [0] }
        self.exported = exported
        clientSign = Hash.md5(exported + magic("session key to client-to-server signing key magic constant"))
        serverSign = Hash.md5(exported + magic("session key to server-to-client signing key magic constant"))
        clientSeal = RC4(key: Hash.md5(exported + magic("session key to client-to-server sealing key magic constant")))
        serverSeal = RC4(key: Hash.md5(exported + magic("session key to server-to-client sealing key magic constant")))
        return msg
    }

    private var exported: [UInt8] = []

    /// Client signature only (SPNEGO mechListMIC).
    public func signature(_ m: [UInt8]) -> [UInt8] {
        let mac = Array(Hash.hmacMD5(key: clientSign, seq(cseq) + m).prefix(8))
        let sig = [1, 0, 0, 0] + clientSeal.process(mac) + seq(cseq)
        cseq += 1
        return sig
    }

    public func verifyServerSignature(_ m: [UInt8], _ sig: [UInt8]) -> Bool {
        let mac = Array(Hash.hmacMD5(key: serverSign, seq(sseq) + m).prefix(8))
        let expected = [1, 0, 0, 0] + serverSeal.process(mac) + seq(sseq)
        sseq += 1
        return expected == sig
    }

    /// Mirrors NTLMServer.resetCryptoState for SPNEGO.
    public func resetCryptoState() {
        func magic(_ s: String) -> [UInt8] { Array(s.utf8) + [0] }
        clientSeal = RC4(key: Hash.md5(exported + magic("session key to client-to-server sealing key magic constant")))
        serverSeal = RC4(key: Hash.md5(exported + magic("session key to server-to-client sealing key magic constant")))
        cseq = 0; sseq = 0
    }

    private func seq(_ s: UInt32) -> [UInt8] { var w = ByteWriter(); w.u32le(s); return w.bytes }

    public func wrap(_ p: [UInt8]) -> [UInt8] {
        let sealed = clientSeal.process(p)
        let mac = Array(Hash.hmacMD5(key: clientSign, seq(cseq) + p).prefix(8))
        let sig = [1, 0, 0, 0] + clientSeal.process(mac) + seq(cseq)
        cseq += 1
        return sig + sealed
    }

    public func unwrap(_ t: [UInt8]) throws -> [UInt8] {
        let plain = serverSeal.process(Array(t[16...]))
        let mac = Array(Hash.hmacMD5(key: serverSign, seq(sseq) + plain).prefix(8))
        let expected = [1, 0, 0, 0] + serverSeal.process(mac) + seq(sseq)
        sseq += 1
        guard expected == Array(t[0..<16]) else { throw ProtocolError.authenticationFailed("server signature") }
        return plain
    }
}
