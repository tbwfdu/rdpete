import XCTest
@testable import RDPCore

final class ProtocolTests: XCTestCase {
    func testZGFXSingleAndMultipart() throws {
        let small = [UInt8](repeating: 7, count: 100)
        XCTAssertEqual(Array(ZGFX.segment(small).prefix(2)), [0xE0, 0x04])
        let big = (0..<200_000).map { UInt8(truncatingIfNeeded: $0) }
        let seg = ZGFX.segment(big)
        var r = ByteReader(seg)
        XCTAssertEqual(try r.u8(), 0xE1)
        let n = Int(try r.u16le())
        XCTAssertEqual(Int(try r.u32le()), big.count)
        var out: [UInt8] = []
        for _ in 0..<n {
            let size = Int(try r.u32le())
            var s = try r.sub(size)
            XCTAssertEqual(try s.u8(), 0x04)
            out += s.rest()
        }
        XCTAssertEqual(out, big)
    }

    func testDVCFragmentationRoundTrip() throws {
        let msg = (0..<70_000).map { UInt8(truncatingIfNeeded: $0 * 7) }
        let pdus = DVC.dataPDUs(channelID: 3, msg)
        XCTAssertTrue(pdus.allSatisfy { $0.count <= DVC.maxPDU })
        let parser = DVC.Parser()
        var result: [UInt8]?
        for p in pdus {
            if case let .data(id, m) = try parser.parse(p) { XCTAssertEqual(id, 3); result = m }
        }
        XCTAssertEqual(result, msg)
    }

    func testStaticChannelChunks() throws {
        let msg = (0..<5000).map { UInt8(truncatingIfNeeded: $0) }
        var re = StaticChannel.Reassembler()
        var out: [UInt8]?
        for c in StaticChannel.chunks(msg) { out = try re.add(c) ?? out }
        XCTAssertEqual(out, msg)
    }

    func testFastPathInput() throws {
        // two events: mouse move (10,20) and key 'A' release
        let pdu: [UInt8] = [2 << 2, 12, 1 << 5, 0x00, 0x08, 10, 0, 20, 0, 0 << 5 | 1, 0x1E]
        let ev = try FastPathInput.parse(pdu)
        XCTAssertEqual(ev, [.mouse(flags: 0x0800, x: 10, y: 20), .scancode(code: 0x1E, extended: false, extended1: false, release: true)])
        XCTAssertEqual(InputEvent.wheelDelta(0x0200 | 0x0078), 120)
        XCTAssertEqual(InputEvent.wheelDelta(0x0200 | 0x0100 | 0x0088), -120)
    }

    func testX224Negotiation() throws {
        var w = ByteWriter()
        let cookie = Array("Cookie: mstshash=bob\r\n".utf8)
        w.u8(3); w.u8(0); w.u16be(UInt16(4 + 7 + cookie.count + 8))
        w.u8(UInt8(6 + cookie.count + 8)); w.u8(0xE0); w.zeros(5)
        w.append(cookie)
        w.u8(1); w.u8(0); w.u16le(8); w.u32le(0x0B)
        let req = try X224.parseConnectionRequest(w.bytes)
        XCTAssertEqual(req.requestedProtocols, [.ssl, .hybrid, .hybridEx])
        XCTAssertEqual(req.cookie, "Cookie: mstshash=bob")
        XCTAssertEqual(X224.connectionConfirm(selected: .hybridEx, flags: 3).count, 19)
    }

    func testEGFXSelection() {
        let sets = [EGFX.CapSet(version: EGFX.version81, data: [0x10, 0, 0, 0]),
                    EGFX.CapSet(version: EGFX.version105, data: [0x20, 0, 0, 0])]
        let s = EGFX.select(sets, allowAVC: true)!
        XCTAssertEqual(s.capSet.version, EGFX.version105)
        XCTAssertFalse(s.avc420) // AVC_DISABLED set on 10.5
        XCTAssertEqual(EGFX.resetGraphics(width: 100, height: 100).count, 340)
    }

    func testClientDataParse() throws {
        var core = ByteWriter()
        core.u32le(0x0008_0004); core.u16le(1920); core.u16le(1080); core.u16le(0xCA01); core.u16le(0xAA03)
        core.u32le(0x409); core.u32le(1); core.append([UInt8](repeating: 0, count: 32))
        core.u32le(4); core.u32le(0); core.u32le(12); core.zeros(64)
        core.u16le(0xCA01); core.u16le(1); core.u32le(0); core.u16le(24); core.u16le(0xF); core.u16le(0x0102)
        var b = ByteWriter(); b.u16le(0xC001); b.u16le(UInt16(core.count + 4)); b.append(core.bytes)
        b.u16le(0xC003); b.u16le(20); b.u32le(1); b.append(Array("cliprdr".utf8) + [0]); b.u32le(0)
        let cd = try ClientData.parse(b.bytes)
        XCTAssertEqual(cd.desktopWidth, 1920)
        XCTAssertTrue(cd.supportsGFX)
        XCTAssertEqual(cd.channels.map(\.name), ["cliprdr"])
    }
}
