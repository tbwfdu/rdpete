import XCTest
import AppKit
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

    func testClosingOverlayBlursVideoFrames() throws {
        // The H.264 path captures full-range 4:2:0; a flat grey frame must come out as dimmed grey.
        var pb: CVPixelBuffer?
        let attrs: [String: Any] = [kCVPixelBufferIOSurfacePropertiesKey as String: [:]]
        XCTAssertEqual(CVPixelBufferCreate(nil, 64, 48, kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, attrs as CFDictionary, &pb), kCVReturnSuccess)
        let frame = try XCTUnwrap(pb)
        CVPixelBufferLockBaseAddress(frame, [])
        memset(CVPixelBufferGetBaseAddressOfPlane(frame, 0), 200, CVPixelBufferGetBytesPerRowOfPlane(frame, 0) * 48)
        memset(CVPixelBufferGetBaseAddressOfPlane(frame, 1), 128, CVPixelBufferGetBytesPerRowOfPlane(frame, 1) * 24)
        CVPixelBufferUnlockBaseAddress(frame, [])
        let out = try XCTUnwrap(ClosingOverlay.blurredBase(frame, windows: [EGFXGraphics.RailWindow(id: 1, x: 0, y: 0, width: 64, height: 48)]))
        XCTAssertEqual(CVPixelBufferGetPixelFormatType(out), kCVPixelFormatType_32BGRA)
        CVPixelBufferLockBaseAddress(out, .readOnly)
        let p = CVPixelBufferGetBaseAddress(out)!.assumingMemoryBound(to: UInt8.self) + 24 * CVPixelBufferGetBytesPerRow(out) + 32 * 4
        let (b, g, r, alpha) = (Int(p[0]), Int(p[1]), Int(p[2]), Int(p[3]))
        CVPixelBufferUnlockBaseAddress(out, .readOnly)
        for c in [b, g, r] { XCTAssertEqual(c, 150, accuracy: 3) }       // 200 * 3/4
        XCTAssertEqual(alpha, 255)
    }

    func testClosingOverlayRenders() throws {
        // A striped "app window" on a dark desktop, blurred with the closing message on top.
        let w = 1600, h = 1000
        let base = try XCTUnwrap(LockedPlaceholder.render(width: w, height: h, title: "Safari", detail: "Start Page"))
        let win = EGFXGraphics.RailWindow(id: 1, x: 200, y: 120, width: 1100, height: 700)
        let blurred = try XCTUnwrap(ClosingOverlay.blurredBase(base, windows: [win]))
        let pb = try XCTUnwrap(ClosingOverlay.render(base: blurred, width: w, height: h, windows: [win], title: "Safari is closing\u{2026}", step: 3))
        XCTAssertEqual(CVPixelBufferGetWidth(pb), w)
        if let dir = ProcessInfo.processInfo.environment["RDPETE_TEST_OUTPUT"] {
            CVPixelBufferLockBaseAddress(pb, .readOnly)
            defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
            let ctx = try XCTUnwrap(CGContext(data: CVPixelBufferGetBaseAddress(pb), width: w, height: h, bitsPerComponent: 8,
                                              bytesPerRow: CVPixelBufferGetBytesPerRow(pb), space: CGColorSpaceCreateDeviceRGB(),
                                              bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue))
            let rep = NSBitmapImageRep(cgImage: try XCTUnwrap(ctx.makeImage()))
            try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("closing.png"))
        }
    }
}
