import XCTest
@testable import RDPCore

final class SecurityTests: XCTestCase {
    func testMD4() {
        XCTAssertEqual(MD4.hash([]).hex, "31d6cfe0d16ae931b73c59d7e0c089c0")
        XCTAssertEqual(MD4.hash(Array("abc".utf8)).hex, "a448017aaf21d8525fc10ae87aa6729d")
        XCTAssertEqual(MD4.hash(Array("12345678901234567890123456789012345678901234567890123456789012345678901234567890".utf8)).hex,
                       "e33b4ddc9c38f2199c3e7b164fcc0536")
    }

    func testRC4() {
        // RFC 6229-style sanity: "Key" / "Plaintext" -> BBF316E8D940AF0AD3
        XCTAssertEqual(RC4.once(key: Array("Key".utf8), Array("Plaintext".utf8)).hex, "bbf316e8d940af0ad3")
    }

    // MS-NLMP 4.2.2.1.2 / 4.2.4.1.1
    func testNTLMv2Keys() {
        let ntHash = NTLMServer.ntHash(password: "Password")
        XCTAssertEqual(ntHash.hex, "a4f49c406510bdcab6824ee7c30fd852")
        let ntowf = NTLMServer.ntowfv2(ntHash: ntHash, user: "User", domain: "Domain")
        XCTAssertEqual(ntowf.hex, "0c868a403bfd7a93a3001ef22ef02e3f")

        let serverChallenge = [UInt8](hex: "0123456789abcdef")!
        let temp = [UInt8](hex: """
            01010000000000000000000000000000aaaaaaaaaaaaaaaa00000000
            02000c0044006f006d00610069006e0001000c005300650072007600650072000000000000000000
            """)!
        let proof = Hash.hmacMD5(key: ntowf, serverChallenge + temp)
        XCTAssertEqual(proof.hex, "68cd0ab851e51c96aabc927bebef6a1c")
        XCTAssertEqual(Hash.hmacMD5(key: ntowf, proof).hex, "8de40ccadbc14a82f15cb0ad0de95ca3")
    }

    // MS-NLMP 4.2.4.4: NTLMv2 with extended session security, client-to-server seal.
    func testNTLMv2SealVector() throws {
        let server = NTLMServer(computerName: "SERVER") { _, _ in nil }
        let flags: NTLMServer.Flags = [.keyExchange, .n56, .n128, .version, .targetInfo, .extendedSessionSecurity,
                                       .targetTypeServer, .alwaysSign, .ntlm, .seal, .sign, .oem, .unicode]
        server._testInstall(exportedSessionKey: [UInt8](repeating: 0x55, count: 16), flags: flags)
        XCTAssertEqual(server._testClientSigningKey().hex, "4788dc861b4782f35d43fd98fe1a2d39")
        let sealed = [UInt8](hex: "54e50165bf1936dc996020c1811b0f06fb5f")!
        let signature = [UInt8](hex: "010000007fb38ec5c55d497600000000")!
        let plain = try server.unwrap(signature + sealed)
        XCTAssertEqual(plain, "Plaintext".utf16leBytes)
    }

    func testASN1Integer() throws {
        XCTAssertEqual(ASN1.integer(0), [0x02, 0x01, 0x00])
        XCTAssertEqual(ASN1.integer(128), [0x02, 0x02, 0x00, 0x80])
        XCTAssertEqual(ASN1.integer(-1), [0x02, 0x01, 0xff])
        XCTAssertEqual(ASN1.integerU32(0xC000006D), [0x02, 0x04, 0xC0, 0x00, 0x00, 0x6D])
        XCTAssertEqual(try ASN1.parse(ASN1.integer(6)).integer(), 6)
        XCTAssertEqual(ASN1.oid([1, 3, 6, 1, 4, 1, 311, 2, 2, 10]).hex, "060a2b0601040182370202 0a".replacingOccurrences(of: " ", with: ""))
    }

    /// Full NTLM + CredSSP handshake against a minimal client implemented in the test.
    func testCredSSPRoundTrip() throws {
        let password = "s3cret!"
        let pub = Hash.random(270)
        let ntlm = NTLMServer(computerName: "MACHOST") { user, _ in
            user.lowercased() == "alice" ? NTLMServer.ntHash(password: password) : nil
        }
        let server = CredSSPServer(ntlm: ntlm, publicKey: pub)
        let client = NTLMClient(user: "alice", domain: "", password: password)

        // 1. negotiate
        let neg = client.negotiate()
        guard case .reply(let r1) = try server.process(tsRequest(version: 6, token: neg)) else { return XCTFail() }
        let challenge = try CredSSPServer.parse(r1).negoToken!
        // 2. authenticate + pubKeyAuth
        let nonce = Hash.random(32)
        let auth = try client.authenticate(challenge: challenge, negotiate: neg)
        let binding = Hash.sha256(CredSSPServer.clientServerMagic + nonce + pub)
        let encBinding = client.wrap(binding)
        guard case .reply(let r2) = try server.process(tsRequest(version: 6, token: auth, pubKeyAuth: encBinding, nonce: nonce)) else { return XCTFail() }
        let serverPub = try client.unwrap(CredSSPServer.parse(r2).pubKeyAuth!)
        XCTAssertEqual(serverPub, Hash.sha256(CredSSPServer.serverClientMagic + nonce + pub))
        // 3. credentials
        let creds = ASN1.sequence([
            ASN1.context(0, ASN1.integer(1)),
            ASN1.context(1, ASN1.octetString(ASN1.sequence([
                ASN1.context(0, ASN1.octetString("".utf16leBytes)),
                ASN1.context(1, ASN1.octetString("alice".utf16leBytes)),
                ASN1.context(2, ASN1.octetString(password.utf16leBytes)),
            ]))),
        ])
        let step = try server.process(tsRequest(version: 6, authInfo: client.wrap(creds)))
        guard case .complete(let id, let c) = step else { return XCTFail() }
        XCTAssertEqual(id.user, "alice")
        XCTAssertEqual(c?.password, password)
    }

    /// SPNEGO-wrapped NTLM with mechListMIC and the post-MIC cipher reset.
    func testCredSSPSpnego() throws {
        let pub = Hash.random(270)
        let ntlm = NTLMServer(computerName: "MACHOST") { _, _ in NTLMServer.ntHash(password: "pw") }
        let server = CredSSPServer(ntlm: ntlm, publicKey: pub)
        let client = NTLMClient(user: "carol", domain: "", password: "pw")
        let mechTypes = ASN1.sequence([ASN1.oid([1, 3, 6, 1, 4, 1, 311, 2, 2, 10])])
        let neg = client.negotiate()
        let initTok = ASN1.tlv(0x60, ASN1.oid([1, 3, 6, 1, 5, 5, 2]) + ASN1.context(0, ASN1.sequence([
            ASN1.context(0, mechTypes), ASN1.context(2, ASN1.octetString(neg))])))
        guard case .reply(let r1) = try server.process(tsRequest(version: 6, token: initTok)) else { return XCTFail() }
        // Extract challenge from NegTokenResp [2]
        let resp1 = try ASN1.parse(CredSSPServer.parse(r1).negoToken!)
        let challenge = try resp1.children()[0].context(2)!.children()[0].content
        let auth = try client.authenticate(challenge: challenge, negotiate: neg)
        let mic = client.signature(mechTypes)
        client.resetCryptoState()
        let respTok = ASN1.tlv(0xA1, ASN1.sequence([ASN1.context(2, ASN1.octetString(auth)), ASN1.context(3, ASN1.octetString(mic))]))
        let nonce = Hash.random(32)
        let enc = client.wrap(Hash.sha256(CredSSPServer.clientServerMagic + nonce + pub))
        guard case .reply(let r2) = try server.process(tsRequest(version: 6, token: respTok, pubKeyAuth: enc, nonce: nonce)) else { return XCTFail() }
        let ts2 = try CredSSPServer.parse(r2)
        // Server mechListMIC must verify with pre-reset state; so verify on a fresh client copy is not possible here,
        // but the pubKeyAuth must decrypt with post-reset state.
        _ = ts2.negoToken
        XCTAssertEqual(try client.unwrap(ts2.pubKeyAuth!), Hash.sha256(CredSSPServer.serverClientMagic + nonce + pub))
    }

    func testCredSSPWrongPassword() throws {
        let ntlm = NTLMServer(computerName: "MACHOST") { _, _ in NTLMServer.ntHash(password: "right") }
        let server = CredSSPServer(ntlm: ntlm, publicKey: [1, 2, 3])
        let client = NTLMClient(user: "bob", domain: "", password: "wrong")
        let neg = client.negotiate()
        guard case .reply(let r1) = try server.process(tsRequest(version: 6, token: neg)) else { return XCTFail() }
        let auth = try client.authenticate(challenge: try CredSSPServer.parse(r1).negoToken!, negotiate: neg)
        XCTAssertThrowsError(try server.process(tsRequest(version: 6, token: auth, pubKeyAuth: [0], nonce: [1])))
        XCTAssertNotNil(server.failureReply())
    }

    private func tsRequest(version: Int64, token: [UInt8]? = nil, authInfo: [UInt8]? = nil,
                           pubKeyAuth: [UInt8]? = nil, nonce: [UInt8]? = nil) -> [UInt8] {
        var items = [ASN1.context(0, ASN1.integer(version))]
        if let token { items.append(ASN1.context(1, ASN1.sequence([ASN1.sequence([ASN1.context(0, ASN1.octetString(token))])]))) }
        if let authInfo { items.append(ASN1.context(2, ASN1.octetString(authInfo))) }
        if let pubKeyAuth { items.append(ASN1.context(3, ASN1.octetString(pubKeyAuth))) }
        if let nonce { items.append(ASN1.context(5, ASN1.octetString(nonce))) }
        return ASN1.sequence(items)
    }
}

