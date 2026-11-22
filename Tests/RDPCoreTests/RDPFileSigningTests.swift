import XCTest
@testable import RDPCore

final class RDPFileSigningTests: XCTestCase {
    let rdp = "full address:s:mac.mini\r\nusername:s:you\r\nremoteapplicationmode:i:1\r\n" +
              "remoteapplicationprogram:s:||Safari\r\nsignscope:s:Old\r\nsignature:s:AAAA\r\n"

    func testPrepareMatchesRdpsignLayout() throws {
        let p = try RDPFileSigning.prepare(rdp)
        XCTAssertEqual(p.lines, ["full address:s:mac.mini", "username:s:you", "remoteapplicationmode:i:1",
                                 "remoteapplicationprogram:s:||Safari", "alternate full address:s:mac.mini"])
        // Scope follows rdpsign's order, not the file's; username is not signed.
        XCTAssertEqual(p.scope, "signscope:s:Full Address,Alternate Full Address,RemoteApplicationProgram,RemoteApplicationMode")
        let expected = "full address:s:mac.mini\r\nalternate full address:s:mac.mini\r\nremoteapplicationprogram:s:||Safari\r\n" +
                       "remoteapplicationmode:i:1\r\n" + p.scope + "\r\n\u{0}"
        XCTAssertEqual(p.message, expected.utf16leBytes)
    }

    func testSignedFileLayout() throws {
        // Minimal certificate shape: SEQUENCE { tbs SEQUENCE { [0] version, serial, sigAlg, issuer } }
        let issuer = ASN1.sequence([ASN1.tlv(0x31, ASN1.sequence([ASN1.oid([2, 5, 4, 3]), ASN1.tlv(0x0C, Array("X".utf8))]))])
        let cert = ASN1.sequence([ASN1.sequence([ASN1.context(0, ASN1.integer(2)), ASN1.integer(0x1234),
                                                 CMSSignedData.sha256, issuer])])
        var signedInput: [UInt8] = []
        let out = try RDPFileSigning.sign(rdp, certificate: cert) { signedInput = $0; return [1, 2, 3] }
        XCTAssertEqual(Array(out.prefix(2)), [0xFF, 0xFE])
        let text = String(utf16le: Array(out.dropFirst(2)))
        let sigLine = try XCTUnwrap(text.components(separatedBy: "\r\n").first { $0.hasPrefix("signature:s:") })
        let blob = try XCTUnwrap(Data(base64Encoded: String(sigLine.dropFirst(12))))
        var r = ByteReader(Array(blob))
        XCTAssertEqual(try r.u32le(), 0x0001_0001)
        XCTAssertEqual(try r.u32le(), 1)
        XCTAssertEqual(Int(try r.u32le()), blob.count - 12)

        // ContentInfo { signedData, [0] SignedData { 1, {sha256}, {data} (detached), [0] cert, {SignerInfo} } }
        let ci = try ASN1.parse(Array(blob.dropFirst(12))).children()
        XCTAssertEqual(ci[0].raw, ASN1.oid([1, 2, 840, 113549, 1, 7, 2]))
        let sd = try ci[1].children()[0].children()
        XCTAssertEqual(sd[2].raw, ASN1.sequence([CMSSignedData.dataOID]))
        XCTAssertEqual(sd[3].content, cert)
        let si = try sd[4].children()[0].children()
        XCTAssertEqual(si[1].raw, ASN1.sequence([issuer, ASN1.integer(0x1234)]))
        // The signature covers the signed attributes re-tagged as a SET, which hold the content digest.
        XCTAssertEqual(signedInput, ASN1.tlv(0x31, si[3].content))
        let digest = ASN1.octetString(Hash.sha256(try RDPFileSigning.prepare(rdp).message))
        XCTAssertTrue(si[3].content.windows(ofCount: digest.count).contains { Array($0) == digest })
        XCTAssertEqual(si[5].content, [1, 2, 3])
    }
}

private extension Array where Element == UInt8 {
    func windows(ofCount n: Int) -> [ArraySlice<UInt8>] {
        count < n ? [] : (0...(count - n)).map { self[$0..<($0 + n)] }
    }
}
