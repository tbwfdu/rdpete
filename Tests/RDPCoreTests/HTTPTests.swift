import XCTest
@testable import RDPCore

final class HTTPTests: XCTestCase {
    func testParseRequest() throws {
        let head = "GET /rdp?kind=remoteApp&app=com.apple.Safari%20X+Y HTTP/1.1\r\nHost: mac.mini:8443\r\n" +
                   "Authorization: Basic \(Data("MAC\\pete:a:b".utf8).base64EncodedString())\r\n"
        let r = try HTTPRequest.parse(Array(head.utf8))
        XCTAssertEqual(r.method, "GET")
        XCTAssertEqual(r.path, "/rdp")
        XCTAssertEqual(r.query["kind"], "remoteApp")
        XCTAssertEqual(r.query["app"], "com.apple.Safari X Y")
        XCTAssertEqual(r.hostName, "mac.mini")
        XCTAssertEqual(r.basicCredentials?.user, "MAC\\pete")
        XCTAssertEqual(r.basicCredentials?.password, "a:b")
    }

    func testHostHeaderIsSanitised() throws {
        func host(_ h: String) throws -> String? {
            try HTTPRequest.parse(Array("GET / HTTP/1.1\r\nHost: \(h)\r\n".utf8)).hostName
        }
        XCTAssertEqual(try host("[fe80::1]:8443"), "[fe80::1]")
        XCTAssertEqual(try host("10.0.0.5"), "10.0.0.5")
        XCTAssertNil(try host("evil\"host"))
        XCTAssertNil(try host("a b"))
    }

    func testRejectsMalformed() {
        XCTAssertThrowsError(try HTTPRequest.parse(Array("GARBAGE\r\n".utf8)))
        XCTAssertThrowsError(try HTTPRequest.parse(Array("GET relative HTTP/1.1\r\n".utf8)))
    }

    func testEscaping() {
        XCTAssertEqual(HTML.escape("<a href=\"x\">'&'</a>"), "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;")
        XCTAssertEqual(HTML.queryValue("a b&c=é"), "a%20b%26c%3D%C3%A9")
    }
}
