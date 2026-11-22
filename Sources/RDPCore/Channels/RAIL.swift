import Foundation

/// Remote Programs (RemoteApp) virtual channel and windowing orders (MS-RDPERP).
public enum RAIL {
    public static let channelName = "rail"

    public enum Order: UInt16 {
        case exec = 0x0001, activate = 0x0002, sysparam = 0x0003, syscommand = 0x0004
        case handshake = 0x0005, notifyEvent = 0x0006, windowMove = 0x0008, localMoveSize = 0x0009
        case minMaxInfo = 0x000A, clientStatus = 0x000B, sysmenu = 0x000C, langbarInfo = 0x000D
        case getAppIDRequest = 0x000E, getAppIDResponse = 0x000F, execResult = 0x0080
        case handshakeEx = 0x0013, zorderSync = 0x0014, cloak = 0x0015, powerDisplayRequest = 0x0016
        case snapArrange = 0x0017, getAppIDResponseEx = 0x0018, textScaleInfo = 0x0019, caretBlinkInfo = 0x001A
    }

    public enum ExecResult: UInt16 {
        case ok = 0x0000, decodeFailed = 0x0002, notInAllowList = 0x0003, fileNotFound = 0x0005, fail = 0x0006, sessionLocked = 0x0007
    }

    // System commands (Windows SC_*)
    public static let scSize: UInt16 = 0xF000
    public static let scMove: UInt16 = 0xF010
    public static let scMinimize: UInt16 = 0xF020
    public static let scMaximize: UInt16 = 0xF030
    public static let scClose: UInt16 = 0xF060
    public static let scKeyMenu: UInt16 = 0xF100
    public static let scRestore: UInt16 = 0xF120
    public static let scDefault: UInt16 = 0xF160

    static func pdu(_ order: Order, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 4)
        w.u16le(order.rawValue); w.u16le(UInt16(body.count + 4)); w.append(body)
        return w.bytes
    }

    public static func handshake(build: UInt32 = 7600) -> [UInt8] {
        var w = ByteWriter(); w.u32le(build); return pdu(.handshake, w.bytes)
    }

    public static func execResult(_ result: ExecResult, program: String, raw: UInt32 = 0) -> [UInt8] {
        let p = program.utf16leBytes
        var w = ByteWriter()
        w.u16le(0); w.u16le(result.rawValue); w.u32le(raw); w.u16le(0); w.u16le(UInt16(p.count)); w.append(p)
        return pdu(.execResult, w.bytes)
    }

    /// Server system parameter: screen saver off / not secure (what Windows hosts send).
    public static func serverSysparams() -> [[UInt8]] {
        var a = ByteWriter(); a.u32le(0x0011); a.u8(0)   // SPI_SETSCREENSAVEACTIVE = FALSE
        var b = ByteWriter(); b.u32le(0x0077); b.u8(0)   // SPI_SETSCREENSAVESECURE = FALSE
        return [pdu(.sysparam, a.bytes), pdu(.sysparam, b.bytes)]
    }

    public static func getAppIDResponse(windowID: UInt32, appID: String) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(windowID)
        var id = Array(appID.utf16leBytes.prefix(518))
        id += [UInt8](repeating: 0, count: 520 - id.count)
        w.append(id)
        return pdu(.getAppIDResponse, w.bytes)
    }

    public static let moveSizeMove: UInt16 = 0x0009   // RAIL_WMSZ_MOVE

    /// Server Move/Size Start (start: true, x/y = cursor offset from the window's top-left) or
    /// End (start: false, x/y = the window's final top-left) PDU (MS-RDPERP 2.2.2.7.2-3).
    public static func localMoveSize(windowID: UInt32, start: Bool, type: UInt16 = moveSizeMove, x: Int, y: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(windowID); w.u16le(start ? 1 : 0); w.u16le(type)
        w.i16le(Int16(clamping: x)); w.i16le(Int16(clamping: y))
        return pdu(.localMoveSize, w.bytes)
    }

    public static func minMaxInfo(windowID: UInt32, maxWidth: Int, maxHeight: Int) -> [UInt8] {
        var w = ByteWriter()
        w.u32le(windowID)
        w.i16le(Int16(clamping: maxWidth)); w.i16le(Int16(clamping: maxHeight))
        w.i16le(0); w.i16le(0)
        w.i16le(100); w.i16le(60)
        w.i16le(Int16(clamping: maxWidth)); w.i16le(Int16(clamping: maxHeight))
        return pdu(.minMaxInfo, w.bytes)
    }

    public enum Incoming: Equatable {
        case handshake(build: UInt32)
        case handshakeEx(build: UInt32, flags: UInt32)
        case clientStatus(flags: UInt32)
        case exec(program: String, workingDir: String, arguments: String)
        case sysparam(param: UInt32)
        /// SPI_SETWORKAREA: the client's usable desktop area (screen minus taskbar or menu bar).
        case workArea(left: Int, top: Int, right: Int, bottom: Int)
        case activate(windowID: UInt32, enabled: Bool)
        case syscommand(windowID: UInt32, command: UInt16)
        case windowMove(windowID: UInt32, left: Int, top: Int, right: Int, bottom: Int)
        case sysmenu(windowID: UInt32, x: Int, y: Int)
        case getAppID(windowID: UInt32)
        case cloak(windowID: UInt32, cloaked: Bool)
        case other(UInt16)
    }

    public static func parse(_ msg: [UInt8]) throws -> Incoming {
        var r = ByteReader(msg)
        let type = try r.u16le()
        let len = Int(try r.u16le())
        var b = try r.sub(max(0, min(len, msg.count) - 4))
        switch Order(rawValue: type) {
        case .handshake: return .handshake(build: try b.u32le())
        case .handshakeEx: return .handshakeEx(build: try b.u32le(), flags: try b.u32le())
        case .clientStatus: return .clientStatus(flags: try b.u32le())
        case .exec:
            _ = try b.u16le()
            let lExe = Int(try b.u16le()), lDir = Int(try b.u16le()), lArgs = Int(try b.u16le())
            let exe = String(utf16le: try b.bytes(lExe))
            let dir = String(utf16le: try b.bytes(lDir))
            let args = String(utf16le: try b.bytes(min(lArgs, b.remaining)))
            return .exec(program: exe, workingDir: dir, arguments: args)
        case .sysparam:
            let param = try b.u32le()
            if param == 0x002F, b.remaining >= 8 {
                let l = Int(try b.i16le()), t = Int(try b.i16le()), rr = Int(try b.i16le()), bb = Int(try b.i16le())
                return .workArea(left: l, top: t, right: rr, bottom: bb)
            }
            return .sysparam(param: param)
        case .activate: return .activate(windowID: try b.u32le(), enabled: try b.u8() != 0)
        case .syscommand: return .syscommand(windowID: try b.u32le(), command: try b.u16le())
        case .windowMove:
            let id = try b.u32le()
            let l = Int(try b.i16le()), t = Int(try b.i16le()), rr = Int(try b.i16le()), bb = Int(try b.i16le())
            return .windowMove(windowID: id, left: l, top: t, right: rr, bottom: bb)
        case .sysmenu:
            let id = try b.u32le()
            return .sysmenu(windowID: id, x: Int(try b.i16le()), y: Int(try b.i16le()))
        case .getAppIDRequest: return .getAppID(windowID: try b.u32le())
        case .cloak: return .cloak(windowID: try b.u32le(), cloaked: try b.u8() != 0)
        default: return .other(type)
        }
    }

    /// Program named in a client Exec ("||Calculator" aliases drop the bars).
    public static func programName(_ exe: String) -> String {
        var s = exe.trimmingCharacters(in: .whitespacesAndNewlines)
        while s.hasPrefix("|") { s.removeFirst() }
        return s
    }
}

/// Windowing Alternate Secondary Drawing Orders (MS-RDPERP 2.2.1.3), sent in fast-path Orders updates.
public enum WindowOrders {
    // FieldsPresentFlags
    public static let typeWindow: UInt32 = 0x0100_0000
    public static let typeDesktop: UInt32 = 0x0400_0000
    public static let stateNew: UInt32 = 0x1000_0000
    public static let stateDeleted: UInt32 = 0x2000_0000
    public static let icon: UInt32 = 0x4000_0000
    public static let fieldOwner: UInt32 = 0x0000_0002
    public static let fieldTitle: UInt32 = 0x0000_0004
    public static let fieldStyle: UInt32 = 0x0000_0008
    public static let fieldShow: UInt32 = 0x0000_0010
    public static let fieldWndRects: UInt32 = 0x0000_0100
    public static let fieldVisibility: UInt32 = 0x0000_0200
    public static let fieldWndSize: UInt32 = 0x0000_0400
    public static let fieldWndOffset: UInt32 = 0x0000_0800
    public static let fieldVisOffset: UInt32 = 0x0000_1000
    public static let fieldIconBig: UInt32 = 0x0000_2000
    public static let fieldClientOffset: UInt32 = 0x0000_4000
    public static let fieldClientDelta: UInt32 = 0x0000_8000
    public static let fieldClientSize: UInt32 = 0x0001_0000
    public static let fieldRPContent: UInt32 = 0x0002_0000
    public static let fieldRootParent: UInt32 = 0x0004_0000
    public static let fieldResizeMarginX: UInt32 = 0x0000_0080
    public static let fieldResizeMarginY: UInt32 = 0x0800_0000
    // Desktop order fields
    public static let desktopNone: UInt32 = 0x0000_0001
    public static let desktopHooked: UInt32 = 0x0000_0002
    public static let desktopArcCompleted: UInt32 = 0x0000_0004
    public static let desktopArcBegan: UInt32 = 0x0000_0008
    public static let desktopZOrder: UInt32 = 0x0000_0010
    public static let desktopActiveWindow: UInt32 = 0x0000_0020

    // Window styles
    public static let wsPopup: UInt32 = 0x8000_0000
    public static let wsVisible: UInt32 = 0x1000_0000
    public static let wsSysMenu: UInt32 = 0x0008_0000
    public static let wsMinimizeBox: UInt32 = 0x0002_0000
    public static let wsMaximizeBox: UInt32 = 0x0001_0000
    public static let wsExAppWindow: UInt32 = 0x0004_0000
    public static let wsExToolWindow: UInt32 = 0x0000_0080
    public static let wsExTopmost: UInt32 = 0x0000_0008
    public static let wsExNoActivate: UInt32 = 0x0800_0000
    public static let wsOverlappedWindow: UInt32 = 0x00CF_0000   // caption, sysmenu, thick frame, min/max boxes
    public static let wsClipSiblings: UInt32 = 0x0400_0000
    public static let wsExWindowEdge: UInt32 = 0x0000_0100

    /// Everything a client needs to show one window.
    public struct Window: Equatable {
        public var id: UInt32
        public var owner: UInt32
        public var title: String
        public var x: Int, y: Int, width: Int, height: Int
        public var isPopup: Bool
        /// Minimized (or hidden) on the Mac: still listed, as Windows does, so the client keeps a
        /// taskbar button instead of thinking the app has gone.
        public var minimized: Bool
        public init(id: UInt32, owner: UInt32 = 0, title: String, x: Int, y: Int, width: Int, height: Int, isPopup: Bool, minimized: Bool = false) {
            self.id = id; self.owner = owner; self.title = title
            self.x = x; self.y = y; self.width = width; self.height = height; self.isPopup = isPopup
            self.minimized = minimized
        }
        // As in the MS-RDPERP capture of a Windows server: visible overlapped windows (0x14CF0000,
        // WS_EX_WINDOWEDGE), and visible tool-window popups.
        var style: UInt32 { isPopup ? wsPopup | wsVisible | wsClipSiblings : wsOverlappedWindow | wsVisible | wsClipSiblings }
        var exStyle: UInt32 { isPopup ? wsExToolWindow | wsExTopmost : wsExWindowEdge }
    }

    static func order(_ fields: UInt32, _ body: [UInt8]) -> [UInt8] {
        var w = ByteWriter(capacity: body.count + 7)
        w.u8(0x0B << 2 | 0x02)             // TS_ALTSEC_WINDOW, TS_SECONDARY
        w.u16le(UInt16(body.count + 7))    // OrderSize (whole order)
        w.u32le(fields)
        w.append(body)
        return w.bytes
    }

    static func unicode(_ s: String) -> [UInt8] {
        let b = Array(s.utf16leBytes.prefix(520))
        var w = ByteWriter(); w.u16le(UInt16(b.count)); w.append(b); return w.bytes
    }

    /// New window (all fields) or an update of geometry/title/owner for an existing one.
    public static func window(_ win: Window, isNew: Bool) -> [UInt8] {
        // Exactly the fields a Windows server sends (MS-RDPERP 4.1.1.1). ClientAreaSize, RPContent and
        // RootParent are never sent by Windows, and mstsc drops the session when it receives them.
        var f = typeWindow | fieldOwner | fieldStyle | fieldShow | fieldTitle | fieldClientOffset
            | fieldResizeMarginX | fieldResizeMarginY | fieldWndOffset | fieldClientDelta | fieldWndSize
            | fieldWndRects | fieldVisOffset | fieldVisibility
        if isNew { f |= stateNew }
        var w = ByteWriter()
        w.u32le(win.id)
        w.u32le(win.owner)                                   // OwnerWindowId
        w.u32le(win.style); w.u32le(win.exStyle)             // Style, ExtendedStyle
        w.u8(win.minimized ? 2 : 5)                          // ShowState: SW_SHOWMINIMIZED or SW_SHOW
        w.append(unicode(win.title))                         // TitleInfo
        w.i32le(Int32(win.x)); w.i32le(Int32(win.y))         // ClientOffset (screen position of the content)
        w.u32le(0); w.u32le(0)                               // Left, right resize margins (macOS draws its own)
        w.u32le(0); w.u32le(0)                               // Top, bottom resize margins
        w.i32le(Int32(win.x)); w.i32le(Int32(win.y))         // WindowOffset
        w.i32le(0); w.i32le(0)                               // WindowClientDelta
        w.u32le(UInt32(win.width)); w.u32le(UInt32(win.height)) // WindowSize
        w.u16le(1)                                           // NumWindowRects
        w.u16le(0); w.u16le(0); w.u16le(UInt16(clamping: win.width)); w.u16le(UInt16(clamping: win.height))
        w.i32le(Int32(win.x)); w.i32le(Int32(win.y))         // VisibleOffset
        w.u16le(1)                                           // NumVisibilityRects
        w.u16le(0); w.u16le(0); w.u16le(UInt16(clamping: win.width)); w.u16le(UInt16(clamping: win.height))
        return order(f, w.bytes)
    }

    public static func deleteWindow(_ id: UInt32) -> [UInt8] {
        var w = ByteWriter(); w.u32le(id)
        return order(typeWindow | stateDeleted, w.bytes)
    }

    /// Window icon (32bpp, top-down BGRA input) for the taskbar and title bar.
    public static func windowIcon(_ id: UInt32, big: Bool, cacheEntry: UInt16, width: Int, height: Int, bgra: [UInt8]) -> [UInt8] {
        // Mask rows are DWORD-aligned, as in the MS-RDPERP 4.1.1.3 capture (16x16 icon: 64-byte mask).
        // mstsc drops the session if CbBitsMask is any other size.
        let andRow = ((width + 31) / 32) * 4
        var color = [UInt8](repeating: 0, count: width * height * 4)
        for y in 0..<height {
            let src = (height - 1 - y) * width * 4
            color.replaceSubrange(y * width * 4..<(y + 1) * width * 4, with: bgra[src..<src + width * 4])
        }
        var w = ByteWriter()
        w.u32le(id)
        w.u16le(cacheEntry); w.u8(0)          // CacheEntry, CacheId
        w.u8(32)                               // Bpp
        w.u16le(UInt16(width)); w.u16le(UInt16(height))
        w.u16le(UInt16(andRow * height))       // CbBitsMask
        w.u16le(UInt16(color.count))           // CbBitsColor
        w.zeros(andRow * height)               // BitsMask (alpha carries transparency)
        w.append(color)
        return order(typeWindow | icon | (big ? fieldIconBig : 0), w.bytes)
    }

    /// Monitored-desktop order: start/end of a full sync, active window and z-order (front first).
    public static func desktop(arcBegan: Bool = false, arcCompleted: Bool = false, active: UInt32? = nil, zOrder: [UInt32]? = nil) -> [UInt8] {
        var f = typeDesktop | desktopHooked
        if arcBegan { f |= desktopArcBegan }
        if arcCompleted { f |= desktopArcCompleted }
        var w = ByteWriter()
        if let active { f |= desktopActiveWindow; w.u32le(active) }
        if let z = zOrder {
            f |= desktopZOrder
            let ids = Array(z.prefix(255))
            w.u8(UInt8(ids.count))
            for id in ids { w.u32le(id) }
        }
        return order(f, w.bytes)
    }

    public static func desktopNotMonitored() -> [UInt8] { order(typeDesktop | desktopNone, []) }

    /// Wraps orders as the payload of a fast-path Orders update.
    public static func fastPathPayload(_ orders: [[UInt8]]) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(UInt16(orders.count))
        for o in orders { w.append(o) }
        return w.bytes
    }

    /// Slow-path Orders update body (TS_UPDATE_ORDERS_PDU_DATA).
    public static func slowPathPayload(_ orders: [[UInt8]]) -> [UInt8] {
        var w = ByteWriter()
        w.u16le(0); w.u16le(0); w.u16le(UInt16(orders.count)); w.u16le(0)
        for o in orders { w.append(o) }
        return w.bytes
    }
}
