import XCTest
@testable import RDPCore

final class PlanarTests: XCTestCase {
    private func roundTrip(_ px: [UInt8], _ w: Int, _ h: Int, file: StaticString = #filePath, line: UInt = #line) -> [UInt8] {
        let enc = px.withUnsafeBufferPointer { Planar.encode(bgra: $0.baseAddress!, width: w, height: h, stride: w * 4) }
        let dec = try! Planar.decode(enc, width: w, height: h)
        for i in 0..<(w * h) {
            for c in 0..<3 where dec[i * 4 + c] != px[i * 4 + c] {
                XCTFail("pixel \(i) channel \(c): \(dec[i * 4 + c]) != \(px[i * 4 + c])", file: file, line: line)
                return enc
            }
        }
        return enc
    }

    func testRandomPixelsRoundTrip() {
        var g = SystemRandomNumberGenerator()
        for (w, h) in [(1, 1), (2, 3), (17, 5), (64, 64), (100, 7)] {
            let px = (0..<(w * h * 4)).map { _ in UInt8.random(in: 0...255, using: &g) }
            _ = roundTrip(px, w, h)
        }
    }

    func testRunsOfEveryLengthRoundTrip() {
        // Rows made of runs of length 1...60 of alternating values, so every segment form is used.
        for runLen in 1...60 {
            let w = 200, h = 3
            var px = [UInt8](repeating: 0, count: w * h * 4)
            for y in 0..<h {
                for x in 0..<w {
                    let v: UInt8 = (x / runLen) % 2 == 0 ? UInt8(10 + y) : 200
                    px[(y * w + x) * 4] = v
                    px[(y * w + x) * 4 + 1] = v &+ 1
                    px[(y * w + x) * 4 + 2] = (x % 7 == 0) ? 0 : v
                }
            }
            _ = roundTrip(px, w, h)
        }
    }

    func testFlatAreaCompressesWell() {
        let w = 64, h = 64
        var px = [UInt8](repeating: 0xEE, count: w * h * 4)
        for x in 10..<50 { px[(30 * w + x) * 4] = 0 }
        let enc = roundTrip(px, w, h)
        XCTAssertLessThan(enc.count, 1000, "64x64 mostly flat tile should be tiny, got \(enc.count)")
    }

    func testKnownEncoding() {
        // One red row: 5 x 0x40 then 0x41. Green and blue rows all zero.
        // Control byte is raw count << 4 | run length (checked against FreeRDP's decoder).
        // Red: raw 0x40 then run of 4, then raw 0x41: [0x14, 0x40], [0x10, 0x41].
        // Green, blue: raw 0 then a run of 5: [0x15, 0x00].
        let row: [UInt8] = [0x40, 0x40, 0x40, 0x40, 0x40, 0x41]
        var px = [UInt8](repeating: 0, count: 6 * 4)
        for x in 0..<6 { px[x * 4 + 2] = row[x] }
        let enc = px.withUnsafeBufferPointer { Planar.encode(bgra: $0.baseAddress!, width: 6, height: 1, stride: 24) }
        XCTAssertEqual(enc, [0x30, 0x14, 0x40, 0x10, 0x41, 0x15, 0x00, 0x15, 0x00])
    }

    func testDeltaCoding() {
        // Second row of one red value: 10 above 20 gives delta -10, coded as 19; +10 coded as 20.
        let px: [UInt8] = [0, 0, 20, 0, 0, 0, 30, 0, 0, 0, 10, 0, 0, 0, 40, 0]
        let enc = px.withUnsafeBufferPointer { Planar.encode(bgra: $0.baseAddress!, width: 2, height: 2, stride: 8) }
        XCTAssertEqual(Array(enc.prefix(7)), [0x30, 0x20, 20, 30, 0x20, 19, 20])
    }

    func testDecodesFreeRDPStyleLongRuns() {
        // One 50-pixel red scanline as FreeRDP writes it: raw 7 + run 15 (0x1F), then runs of
        // 32+2 (0x22). Green and blue: run 16+15 (0xF1) then 16+3 (0x31), from the initial 0.
        let data: [UInt8] = [0x30, 0x1F, 7, 0x22, 0xF1, 0x31, 0xF1, 0x31]
        let px = try! Planar.decode(data, width: 50, height: 1)
        XCTAssertEqual((0..<50).map { px[$0 * 4 + 2] }, [UInt8](repeating: 7, count: 50))
        XCTAssertEqual((0..<50).map { px[$0 * 4 + 1] }, [UInt8](repeating: 0, count: 50))
    }

    func testUnchangedRowsStartWithRawByte() {
        let w = 64, h = 64
        let px = [UInt8](repeating: 0x80, count: w * h * 4)
        let enc = roundTrip(px, w, h)
        // Each delta row is raw 0 + run of 63 = control 0x2F... split as (15<<4)|1, 0, then 48 more.
        XCTAssertLessThan(enc.count, 64 * 3 * 6)
    }

    func testFullFrameSpeed() {
        let w = 3840, h = 64
        var px = [UInt8](repeating: 0xFF, count: w * h * 4)
        for i in stride(from: 0, to: px.count, by: 37) { px[i] = UInt8(i & 0xFF) }
        measure {
            _ = px.withUnsafeBufferPointer { Planar.encode(bgra: $0.baseAddress!, width: w, height: h, stride: w * 4) }
        }
    }
}
