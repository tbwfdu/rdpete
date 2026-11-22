import XCTest
@testable import RDPCore

final class WebFeedTests: XCTestCase {
    func testSchemaNegotiation() {
        XCTAssertEqual(WebFeed.schemaVersion(accept: nil), "1.1")
        XCTAssertEqual(WebFeed.schemaVersion(accept: "text/xml"), "1.1")
        XCTAssertEqual(WebFeed.schemaVersion(accept: "application/x-msts-radc+xml; radc_schema_version=2.0"), "2.0")
        XCTAssertEqual(WebFeed.schemaVersion(accept: "application/x-msts-radc+xml; radc_schema_version=2.1"), "2.0")
        XCTAssertEqual(WebFeed.contentType(schema: "2.0"), "application/x-msts-radc+xml; charset=utf-8")
        XCTAssertEqual(WebFeed.contentType(schema: "1.1"), "text/xml; charset=utf-8")
    }

    func testFeedLayout() throws {
        let r = WebFeed.Resource(id: "abc", alias: "app-abc", title: "A & B", type: "RemoteApp",
                                 iconBase: "/RDWeb/Pages/icons/abc", rdpURL: "/RDWeb/Pages/rdp/abc.rdp")
        let d = Date(timeIntervalSince1970: 0)
        let v2 = WebFeed.xml(schema: "2.0", publisherID: "mac.mini", publisherName: "RDPete", terminalServer: "mac.mini",
                             updated: d, now: d, resources: [r])
        XCTAssertTrue(v2.hasPrefix("<?xml"))
        XCTAssertTrue(v2.contains("SchemaVersion=\"2.0\" SupportsReconnect=\"false\" xmlns=\"\(WebFeed.namespace)\""))
        XCTAssertTrue(v2.contains("PubDate=\"1970-01-01T00:00:00Z\""))
        XCTAssertTrue(v2.contains("Title=\"A &amp; B\""))
        XCTAssertTrue(v2.contains("<IconRaw FileType=\"Ico\" FileURL=\"/RDWeb/Pages/icons/abc.ico\" />"))
        XCTAssertTrue(v2.contains("<Icon32 Dimensions=\"32x32\" FileType=\"Png\" FileURL=\"/RDWeb/Pages/icons/abc_32x32.png\" />"))
        XCTAssertTrue(v2.contains("<Folder Name=\"/\" />"))
        XCTAssertTrue(v2.contains("<TerminalServerRef Ref=\"mac.mini\" />"))
        XCTAssertTrue(v2.contains("<TerminalServer ID=\"mac.mini\" Name=\"mac.mini\""))
        // Schema 1.1 has neither folders nor reconnect support.
        let v1 = WebFeed.xml(schema: "1.1", publisherID: "mac.mini", publisherName: "RDPete", terminalServer: "mac.mini",
                             updated: d, now: d, resources: [r])
        XCTAssertFalse(v1.contains("Folder"))
        XCTAssertFalse(v1.contains("SupportsReconnect"))
    }

    func testICOLayout() throws {
        let ico = ICO.build([(size: 16, png: [1, 2, 3]), (size: 256, png: [4, 5])])
        var r = ByteReader(ico)
        XCTAssertEqual(try r.u16le(), 0); XCTAssertEqual(try r.u16le(), 1); XCTAssertEqual(try r.u16le(), 2)
        XCTAssertEqual(try r.u8(), 16); XCTAssertEqual(try r.u8(), 16); try r.skip(2)
        XCTAssertEqual(try r.u16le(), 1); XCTAssertEqual(try r.u16le(), 32)
        XCTAssertEqual(try r.u32le(), 3); XCTAssertEqual(try r.u32le(), 38)
        XCTAssertEqual(try r.u8(), 0)                      // 256 is stored as 0
        try r.skip(7)
        XCTAssertEqual(try r.u32le(), 2); XCTAssertEqual(try r.u32le(), 41)
        XCTAssertEqual(Array(ico.suffix(5)), [1, 2, 3, 4, 5])
    }
}
