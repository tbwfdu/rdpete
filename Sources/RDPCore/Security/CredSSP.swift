import Foundation

/// Server side of CredSSP (MS-CSSP) using NTLM, with optional SPNEGO wrapping.
public final class CredSSPServer {
    public struct Credentials {
        public let domain: String
        public let user: String
        public let password: String
    }

    public enum Step {
        case reply([UInt8])
        /// Authentication finished; `reply` (if any) must be sent before continuing.
        case complete(identity: NTLMServer.Identity, credentials: Credentials?)
    }

    enum State { case negotiate, authenticate, credentials, done }

    static let statusLogonFailure: UInt32 = 0xC000_006D
    static let ntlmOID: [UInt] = [1, 3, 6, 1, 4, 1, 311, 2, 2, 10]
    static let spnegoOID: [UInt] = [1, 3, 6, 1, 5, 5, 2]
    public static let clientServerMagic = Array("CredSSP Client-To-Server Binding Hash".utf8) + [0]
    public static let serverClientMagic = Array("CredSSP Server-To-Client Binding Hash".utf8) + [0]
    static let maxVersion: Int64 = 6

    private let ntlm: NTLMServer
    private let publicKey: [UInt8]
    private var state = State.negotiate
    private var version: Int64 = 2
    private var spnego = false
    private var mechTypesDER: [UInt8] = []
    private var sentSupportedMech = false
    public private(set) var identity: NTLMServer.Identity?

    /// `publicKey` is the server certificate's SubjectPublicKey (BIT STRING contents).
    public init(ntlm: NTLMServer, publicKey: [UInt8]) {
        self.ntlm = ntlm
        self.publicKey = publicKey
    }

    public struct TSRequest {
        public var version: Int64 = 2
        public var negoToken: [UInt8]?
        public var authInfo: [UInt8]?
        public var pubKeyAuth: [UInt8]?
        public var errorCode: UInt32?
        public var clientNonce: [UInt8]?
    }

    public static func parse(_ bytes: [UInt8]) throws -> TSRequest {
        let root = try ASN1.parse(bytes)
        guard root.tag == 0x30 else { throw ProtocolError.malformed("TSRequest") }
        var req = TSRequest()
        for child in try root.children() {
            let inner = try child.children().first
            switch child.tag {
            case 0xA0: req.version = try inner?.integer() ?? 2
            case 0xA1:
                // NegoData ::= SEQUENCE OF SEQUENCE { negoToken [0] OCTET STRING }
                if let seq = inner, let first = try seq.children().first,
                   let tok = try first.context(0), let os = try tok.children().first {
                    req.negoToken = os.content
                }
            case 0xA2: req.authInfo = inner?.content
            case 0xA3: req.pubKeyAuth = inner?.content
            case 0xA4: if let v = try inner?.integer() { req.errorCode = UInt32(truncatingIfNeeded: v) }
            case 0xA5: req.clientNonce = inner?.content
            default: break
            }
        }
        return req
    }

    func encode(negoToken: [UInt8]? = nil, pubKeyAuth: [UInt8]? = nil, errorCode: UInt32? = nil) -> [UInt8] {
        var items: [[UInt8]] = [ASN1.context(0, ASN1.integer(version))]
        if let t = negoToken {
            items.append(ASN1.context(1, ASN1.sequence([ASN1.sequence([ASN1.context(0, ASN1.octetString(t))])])))
        }
        if let p = pubKeyAuth { items.append(ASN1.context(3, ASN1.octetString(p))) }
        if let e = errorCode { items.append(ASN1.context(4, ASN1.integerU32(e))) }
        return ASN1.sequence(items)
    }

    /// Builds the TSRequest that reports a logon failure to the client (CredSSP v3+).
    public func failureReply() -> [UInt8]? {
        version >= 3 ? encode(errorCode: CredSSPServer.statusLogonFailure) : nil
    }

    public func process(_ bytes: [UInt8]) throws -> Step {
        let req = try CredSSPServer.parse(bytes)
        if let e = req.errorCode { throw ProtocolError.authenticationFailed(String(format: "client reported CredSSP error 0x%08X", e)) }
        switch state {
        case .negotiate:
            version = min(req.version, CredSSPServer.maxVersion)
            guard let token = req.negoToken else { throw ProtocolError.malformed("CredSSP: missing negotiate token") }
            var ntlmToken = token
            if spnego, token.first == 0xA1 {
                // Second round after asking the client to switch to NTLM.
                guard let t = try parseNegTokenResp(token).0, NTLMServer.isNTLM(t) else {
                    throw ProtocolError.unsupported("client did not switch to NTLM")
                }
                ntlmToken = t
            } else if !NTLMServer.isNTLM(token) {
                spnego = true
                guard let mech = try parseNegTokenInit(token) else {
                    // Client opened with another mechanism (e.g. Kerberos). Ask it to restart with NTLM.
                    sentSupportedMech = true
                    return .reply(encode(negoToken: negTokenResp(state: 1, mech: true, token: nil, mic: nil)))
                }
                ntlmToken = mech
            }
            let challenge = try ntlm.challenge(forNegotiate: ntlmToken)
            state = .authenticate
            let out = spnego ? negTokenResp(state: 1, mech: !sentSupportedMech, token: challenge, mic: nil) : challenge
            sentSupportedMech = true
            return .reply(encode(negoToken: out))

        case .authenticate:
            guard let token = req.negoToken else { throw ProtocolError.malformed("CredSSP: missing authenticate token") }
            var authToken = token
            var clientMIC: [UInt8]?
            if spnego {
                let (t, mic) = try parseNegTokenResp(token)
                guard let t else { throw ProtocolError.malformed("SPNEGO: no response token") }
                authToken = t
                clientMIC = mic
            } else if !NTLMServer.isNTLM(token) {
                throw ProtocolError.malformed("CredSSP: unexpected token")
            }
            let id = try ntlm.authenticate(authToken)
            identity = id

            var serverMIC: [UInt8]?
            if spnego {
                if let mic = clientMIC { try ntlm.verifySignature(mechTypesDER, mic) }
                serverMIC = try ntlm.makeSignature(mechTypesDER)
                ntlm.resetCryptoState()
            }

            guard let encrypted = req.pubKeyAuth else { throw ProtocolError.malformed("CredSSP: missing pubKeyAuth") }
            let plain = try ntlm.unwrap(encrypted)
            let reply: [UInt8]
            if version >= 5, let nonce = req.clientNonce {
                let expected = Hash.sha256(CredSSPServer.clientServerMagic + nonce + publicKey)
                guard constantTimeEqual(plain, expected) else {
                    throw ProtocolError.authenticationFailed("CredSSP public key binding mismatch (possible MITM)")
                }
                reply = Hash.sha256(CredSSPServer.serverClientMagic + nonce + publicKey)
            } else {
                guard constantTimeEqual(plain, publicKey) else {
                    throw ProtocolError.authenticationFailed("CredSSP public key mismatch (possible MITM)")
                }
                var p = publicKey
                p[0] = p[0] &+ 1
                reply = p
            }
            state = .credentials
            let nego = spnego ? negTokenResp(state: 0, mech: false, token: nil, mic: serverMIC) : nil
            return .reply(encode(negoToken: nego, pubKeyAuth: try ntlm.wrap(reply)))

        case .credentials:
            guard let enc = req.authInfo else { throw ProtocolError.malformed("CredSSP: missing authInfo") }
            let plain = try ntlm.unwrap(enc)
            state = .done
            guard let id = identity else { throw ProtocolError.malformed("CredSSP: no identity") }
            return .complete(identity: id, credentials: CredSSPServer.parseCredentials(plain))

        case .done:
            throw ProtocolError.malformed("CredSSP message after completion")
        }
    }

    static func parseCredentials(_ bytes: [UInt8]) -> Credentials? {
        guard let root = try? ASN1.parse(bytes),
              let type = try? root.context(0)?.children().first?.integer(), type == 1,
              let credsOS = try? root.context(1)?.children().first,
              let creds = try? ASN1.parse(credsOS.content) else { return nil }
        func field(_ n: UInt8) -> String {
            guard let os = try? creds.context(n)?.children().first else { return "" }
            return String(utf16le: os.content)
        }
        return Credentials(domain: field(0), user: field(1), password: field(2))
    }

    // MARK: SPNEGO

    /// Returns the embedded NTLM token if the client's optimistic mechanism is NTLM, nil otherwise.
    private func parseNegTokenInit(_ token: [UInt8]) throws -> [UInt8]? {
        var node = try ASN1.parse(token)
        if node.tag == 0x60 {
            // [APPLICATION 0] { OID spnego, [0] NegTokenInit }
            let kids = try node.children()
            guard kids.count >= 2, kids[1].tag == 0xA0 else { throw ProtocolError.malformed("SPNEGO init") }
            node = kids[1]
        }
        guard node.tag == 0xA0, let seq = try node.children().first else { throw ProtocolError.malformed("NegTokenInit") }
        guard let mechTypes = try seq.context(0)?.children().first else { throw ProtocolError.malformed("SPNEGO mechTypes") }
        mechTypesDER = mechTypes.raw
        let ntlmOID = ASN1.oid(CredSSPServer.ntlmOID)
        let mechs = try mechTypes.children().map { $0.raw }
        guard mechs.contains(ntlmOID) else { throw ProtocolError.unsupported("client does not offer NTLM") }
        if let tok = try seq.context(2)?.children().first, NTLMServer.isNTLM(tok.content) {
            return tok.content
        }
        return nil
    }

    private func parseNegTokenResp(_ token: [UInt8]) throws -> ([UInt8]?, [UInt8]?) {
        let node = try ASN1.parse(token)
        guard node.tag == 0xA1, let seq = try node.children().first else {
            if NTLMServer.isNTLM(token) { return (token, nil) }
            throw ProtocolError.malformed("NegTokenResp")
        }
        let tok = try seq.context(2)?.children().first?.content
        let mic = try seq.context(3)?.children().first?.content
        return (tok, mic)
    }

    private func negTokenResp(state: Int, mech: Bool, token: [UInt8]?, mic: [UInt8]?) -> [UInt8] {
        var items: [[UInt8]] = [ASN1.context(0, ASN1.enumerated(state))]
        if mech { items.append(ASN1.context(1, ASN1.oid(CredSSPServer.ntlmOID))) }
        if let token { items.append(ASN1.context(2, ASN1.octetString(token))) }
        if let mic { items.append(ASN1.context(3, ASN1.octetString(mic))) }
        return ASN1.tlv(0xA1, ASN1.sequence(items))
    }
}
