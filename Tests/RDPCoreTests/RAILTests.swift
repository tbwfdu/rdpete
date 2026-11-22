import XCTest
@testable import RDPCore

final class RAILTests: XCTestCase {
    func testExecParse() throws {
        let prog = "||Calculator".utf16leBytes
        var w = ByteWriter()
        w.u16le(0x0001); w.u16le(UInt16(12 + prog.count)); w.u16le(0)
        w.u16le(UInt16(prog.count)); w.u16le(0); w.u16le(0); w.append(prog)
        XCTAssertEqual(try RAIL.parse(w.bytes), .exec(program: "||Calculator", workingDir: "", arguments: ""))
        XCTAssertEqual(RAIL.programName("||Calculator"), "Calculator")
    }

    func testWorkAreaParse() throws {
        var w = ByteWriter()
        w.u16le(0x0003); w.u16le(16); w.u32le(0x002F)
        w.i16le(0); w.i16le(25); w.i16le(1512); w.i16le(945)
        XCTAssertEqual(try RAIL.parse(w.bytes), .workArea(left: 0, top: 25, right: 1512, bottom: 945))
        var o = ByteWriter()
        o.u16le(0x0003); o.u16le(9); o.u32le(0x0011); o.u8(0)
        XCTAssertEqual(try RAIL.parse(o.bytes), .sysparam(param: 0x0011))
    }

    func testWindowOrderLayout() throws {
        let win = WindowOrders.Window(id: 0x42, title: "Hi", x: 10, y: 20, width: 300, height: 200, isPopup: false)
        let o = WindowOrders.window(win, isNew: true)
        var r = ByteReader(o)
        XCTAssertEqual(try r.u8(), 0x2E)
        XCTAssertEqual(Int(try r.u16le()), o.count)          // OrderSize covers the whole order
        let fields = try r.u32le()
        XCTAssertNotEqual(fields & WindowOrders.stateNew, 0)
        XCTAssertEqual(try r.u32le(), 0x42)                  // WindowId
        XCTAssertEqual(try r.u32le(), 0)                     // Owner
        let style = try r.u32le(); _ = try r.u32le()
        XCTAssertEqual(style, 0x14CF_0000)                   // what Windows sends for a normal window
        // Fields Windows never sends, which mstsc rejects.
        XCTAssertEqual(fields & (WindowOrders.fieldRPContent | WindowOrders.fieldRootParent | WindowOrders.fieldClientSize), 0)
        XCTAssertEqual(fields & 0xFFFF, 0xDF9E)              // same field set as the MS-RDPERP 4.1.1.1 capture
        XCTAssertEqual(try r.u8(), 5)
        XCTAssertEqual(Int(try r.u16le()), 4)                // "Hi" in UTF-16
        XCTAssertEqual(String(utf16le: try r.bytes(4)), "Hi")
        XCTAssertEqual(try r.i32le(), 10); XCTAssertEqual(try r.i32le(), 20)   // ClientOffset
        try r.skip(16)                                        // resize margins
        XCTAssertEqual(try r.i32le(), 10); XCTAssertEqual(try r.i32le(), 20)   // WindowOffset
        try r.skip(8)                                         // client delta
        XCTAssertEqual(try r.u32le(), 300); XCTAssertEqual(try r.u32le(), 200) // WindowSize
    }

    func testIconMaskIsDWORDAligned() throws {
        let o = WindowOrders.windowIcon(1, big: false, cacheEntry: 0, width: 16, height: 16, bgra: [UInt8](repeating: 0, count: 16 * 16 * 4))
        var r = ByteReader(o)
        try r.skip(7 + 4 + 2 + 1 + 1 + 2 + 2)                 // header, id, cache entry/id, bpp, width, height
        XCTAssertEqual(try r.u16le(), 64)                     // CbBitsMask, as Windows sends for 16x16
        XCTAssertEqual(try r.u16le(), 1024)                   // CbBitsColor
    }

    func testLocalMoveSizeLayout() throws {
        let p = RAIL.localMoveSize(windowID: 7, start: true, x: 120, y: 14)
        var r = ByteReader(p)
        XCTAssertEqual(try r.u16le(), 0x0009)                 // TS_RAIL_ORDER_LOCALMOVESIZE
        XCTAssertEqual(try r.u16le(), 16)                     // orderLength
        XCTAssertEqual(try r.u32le(), 7)
        XCTAssertEqual(try r.u16le(), 1)                      // IsMoveSizeStart
        XCTAssertEqual(try r.u16le(), 9)                      // RAIL_WMSZ_MOVE
        XCTAssertEqual(try r.i16le(), 120); XCTAssertEqual(try r.i16le(), 14)
    }

    func testDesktopOrder() throws {
        let o = WindowOrders.desktop(arcCompleted: true, active: 7, zOrder: [7, 8])
        var r = ByteReader(o)
        _ = try r.u8(); _ = try r.u16le()
        let f = try r.u32le()
        XCTAssertNotEqual(f & WindowOrders.desktopArcCompleted, 0)
        XCTAssertEqual(try r.u32le(), 7)
        XCTAssertEqual(try r.u8(), 2)
    }
}
