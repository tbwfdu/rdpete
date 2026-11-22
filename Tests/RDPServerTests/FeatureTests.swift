import XCTest
@testable import RDPServer

final class FeatureTests: XCTestCase {
    func testConsoleStateParsing() {
        XCTAssertEqual(ConsoleMonitor.parse(sessionDictionary: [:]), .offConsole)
        XCTAssertEqual(ConsoleMonitor.parse(sessionDictionary: ["kCGSSessionOnConsoleKey": NSNumber(value: false)]), .offConsole)
        XCTAssertEqual(ConsoleMonitor.parse(sessionDictionary: ["kCGSSessionOnConsoleKey": NSNumber(value: true)]), .unlocked)
        XCTAssertEqual(ConsoleMonitor.parse(sessionDictionary: ["kCGSSessionOnConsoleKey": NSNumber(value: true),
                                                                "CGSSessionScreenIsLocked": NSNumber(value: true)]), .locked)
    }

    func testAppResolution() {
        XCTAssertEqual(AppPublisher.bundleID(for: "Calculator"), "com.apple.calculator")
        XCTAssertEqual(AppPublisher.bundleID(for: "calculator.app"), "com.apple.calculator")
        XCTAssertEqual(AppPublisher.bundleID(for: "com.apple.calculator"), "com.apple.calculator")
        XCTAssertNil(AppPublisher.bundleID(for: "No Such App 12345"))
        XCTAssertNil(AppPublisher.bundleID(for: ""))
    }

    func testAppChoice() {
        var cfg = ServerConfig()
        XCTAssertEqual(AppPublisher.choose(clientRequest: "", config: cfg), .desktop)
        // Windows shells are not requests for a Mac app.
        XCTAssertEqual(AppPublisher.choose(clientRequest: "C:\\Windows\\explorer.exe", config: cfg), .desktop)
        // Not allowed unless listed.
        if case .refused = AppPublisher.choose(clientRequest: "Calculator", config: cfg) {} else { XCTFail("should refuse") }
        cfg.allowedClientApps = ["Calculator"]
        XCTAssertEqual(AppPublisher.choose(clientRequest: "com.apple.calculator", config: cfg), .app("com.apple.calculator"))
        if case .refused = AppPublisher.choose(clientRequest: "Nope 999", config: cfg) {} else { XCTFail("should refuse") }
        cfg.publishedApp = "Calculator"
        XCTAssertEqual(AppPublisher.choose(clientRequest: "", config: cfg), .app("com.apple.calculator"))
    }

    func testPlaceholderRenders() {
        let pb = LockedPlaceholder.render(width: 1280, height: 800, title: "This Mac is locked", detail: "x")
        XCTAssertNotNil(pb)
        XCTAssertEqual(pb.map { CVPixelBufferGetWidth($0) }, 1280)
    }
}
