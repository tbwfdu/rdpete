import Foundation
import CoreGraphics
import CPrivate

/// Pixel geometry the session renders at.
public struct SessionGeometry: Equatable, CustomStringConvertible {
    public var pixelWidth: Int
    public var pixelHeight: Int
    /// 2 for a HiDPI (Retina) virtual display, 1 otherwise.
    public var scale: Int

    public var description: String { "\(pixelWidth)x\(pixelHeight)\(scale > 1 ? " @\(scale)x" : "")" }

    /// Largest frame the H.264 encoder takes.
    public static let h264Limit = 4096
    /// Largest virtual display RDPete creates.
    public static let displayLimit = 8192

    /// Too big for H.264: the session is sent with an uncompressed codec instead.
    public var exceedsH264: Bool { pixelWidth > Self.h264Limit || pixelHeight > Self.h264Limit }

    /// Fits a client's requested size into the configured limits and encoder constraints.
    /// RemoteApp sessions are not capped for H.264: clients place windows and report the mouse in
    /// their own desktop's pixels, so the session must match it (Windows App on a Retina Mac asks
    /// for 7680x2160 and turns H.264 off for RemoteApp anyway). Larger sessions go uncompressed.
    public static func fit(width: Int, height: Int, clientScalePercent: UInt32, config: ServerConfig,
                           remoteApp: Bool = false) -> SessionGeometry {
        var w = max(640, width), h = max(480, height)
        let maxW = remoteApp ? displayLimit : min(config.maxWidth, h264Limit)
        let maxH = remoteApp ? displayLimit : min(config.maxHeight, h264Limit)
        if w > maxW || h > maxH {
            let f = min(Double(maxW) / Double(w), Double(maxH) / Double(h))
            w = Int(Double(w) * f); h = Int(Double(h) * f)
        }
        var scale = 1
        switch config.hidpi {
        case .on: scale = 2
        case .off: scale = 1
        case .auto: scale = clientScalePercent >= 150 ? 2 : 1
        }
        // Keep dimensions even (4:2:0 video) and divisible by the scale.
        let align = scale * 2
        w -= w % align; h -= h % align
        return SessionGeometry(pixelWidth: w, pixelHeight: h, scale: scale)
    }
}

/// Owns the display the session shows: a CGVirtualDisplay or a physical screen.
public final class DisplayManager {
    public private(set) var displayID: CGDirectDisplayID = 0
    public private(set) var geometry: SessionGeometry
    private let mode: DisplayMode
    private var virtualDisplay: CGVirtualDisplay?
    private var mirroredPhysical: [CGDirectDisplayID] = []
    private static let serial = UInt32.random(in: 1...0xFFFF)

    public enum DisplayError: Error, CustomStringConvertible {
        case unavailable(String)
        public var description: String { if case .unavailable(let s) = self { return s }; return "" }
    }

    public init(mode: DisplayMode, geometry: SessionGeometry, mirrorDisplayID: CGDirectDisplayID = 0) throws {
        self.mode = mode
        self.geometry = geometry
        switch mode {
        case .mirror:
            let id = mirrorDisplayID != 0 && DisplayManager.onlineDisplays().contains(mirrorDisplayID) ? mirrorDisplayID : CGMainDisplayID()
            displayID = id
            self.geometry = DisplayManager.physicalGeometry(id)
        case .virtual, .extend:
            try createVirtual()
            if mode == .virtual { foldPhysicalDisplays() }
        }
    }

    deinit { teardown() }

    public static func onlineDisplays() -> [CGDirectDisplayID] {
        var count: UInt32 = 0
        CGGetOnlineDisplayList(0, nil, &count)
        var ids = [CGDirectDisplayID](repeating: 0, count: Int(count))
        CGGetOnlineDisplayList(count, &ids, &count)
        return Array(ids.prefix(Int(count)))
    }

    public static func physicalGeometry(_ id: CGDirectDisplayID) -> SessionGeometry {
        guard let mode = CGDisplayCopyDisplayMode(id) else {
            return SessionGeometry(pixelWidth: Int(CGDisplayPixelsWide(id)), pixelHeight: Int(CGDisplayPixelsHigh(id)), scale: 1)
        }
        let pw = mode.pixelWidth, ph = mode.pixelHeight
        let scale = max(1, pw / max(1, mode.width))
        return SessionGeometry(pixelWidth: pw - pw % 2, pixelHeight: ph - ph % 2, scale: scale)
    }

    public var canResize: Bool { mode != .mirror }

    // MARK: Virtual display

    private func createVirtual() throws {
        guard NSClassFromString("CGVirtualDisplay") != nil else {
            throw DisplayError.unavailable("CGVirtualDisplay is not available on this macOS version")
        }
        let desc = CGVirtualDisplayDescriptor()
        desc.name = "RDPete"
        desc.maxPixelsWide = 8192
        desc.maxPixelsHigh = 8192
        // ~110 DPI physical size keeps macOS's default scaling sensible.
        desc.sizeInMillimeters = CGSize(width: Double(geometry.pixelWidth) / Double(geometry.scale) * 25.4 / 110.0,
                                        height: Double(geometry.pixelHeight) / Double(geometry.scale) * 25.4 / 110.0)
        desc.vendorID = 0x5244            // "RD"
        desc.productID = 0x5045           // "PE"
        desc.serialNum = DisplayManager.serial
        desc.queue = DispatchQueue.global(qos: .userInteractive)
        desc.terminationHandler = { _, _ in Log.warning("virtual display terminated by the system") }
        guard let vd = CGVirtualDisplay(descriptor: desc) else {
            throw DisplayError.unavailable("could not create a virtual display")
        }
        virtualDisplay = vd
        displayID = vd.displayID
        try apply(geometry)
        Log.info("virtual display \(displayID) created at \(geometry)")
    }

    private func apply(_ g: SessionGeometry) throws {
        guard let vd = virtualDisplay else { return }
        let settings = CGVirtualDisplaySettings()
        settings.hiDPI = g.scale > 1 ? 1 : 0
        let w = UInt32(g.pixelWidth / g.scale), h = UInt32(g.pixelHeight / g.scale)
        settings.modes = [CGVirtualDisplayMode(width: w, height: h, refreshRate: 60)]
        guard vd.apply(settings) else { throw DisplayError.unavailable("virtual display rejected mode \(g)") }
        // Wait for the window server to bring the display online at the requested size.
        let deadline = Date().addingTimeInterval(3)
        while Date() < deadline {
            if DisplayManager.onlineDisplays().contains(displayID),
               let mode = CGDisplayCopyDisplayMode(displayID), mode.pixelWidth == g.pixelWidth, mode.pixelHeight == g.pixelHeight {
                return
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        guard DisplayManager.onlineDisplays().contains(displayID), CGDisplayCopyDisplayMode(displayID) != nil else {
            throw DisplayError.unavailable("virtual display \(displayID) did not come online")
        }
        let actual = DisplayManager.physicalGeometry(displayID)
        Log.warning("virtual display reports \(actual) instead of \(g)")
        geometry = actual
    }

    /// Changes the virtual display's resolution (Display Control resize). Returns the new geometry.
    public func resize(to g: SessionGeometry) throws -> SessionGeometry {
        guard mode != .mirror, g != geometry else { return geometry }
        geometry = g
        try apply(g)
        Log.info("virtual display resized to \(geometry)")
        return geometry
    }

    /// Physical screens mirror the virtual display so every window lands where the client can see it.
    private func foldPhysicalDisplays() {
        let physical = DisplayManager.onlineDisplays().filter { $0 != displayID && CGDisplayMirrorsDisplay($0) == kCGNullDirectDisplay }
        guard !physical.isEmpty else { return }
        var cfg: CGDisplayConfigRef?
        guard CGBeginDisplayConfiguration(&cfg) == .success, let cfg else { return }
        for id in physical { CGConfigureDisplayMirrorOfDisplay(cfg, id, displayID) }
        let err = CGCompleteDisplayConfiguration(cfg, .forAppOnly)
        if err == .success {
            mirroredPhysical = physical
            Log.info("physical displays \(physical) now mirror the session display")
        } else {
            Log.warning("could not mirror physical displays (\(err.rawValue)); windows on them stay off-screen for the client")
        }
    }

    public func teardown() {
        if !mirroredPhysical.isEmpty {
            var cfg: CGDisplayConfigRef?
            if CGBeginDisplayConfiguration(&cfg) == .success, let cfg {
                for id in mirroredPhysical { CGConfigureDisplayMirrorOfDisplay(cfg, id, kCGNullDirectDisplay) }
                CGCompleteDisplayConfiguration(cfg, .forAppOnly)
            }
            mirroredPhysical = []
        }
        if virtualDisplay != nil {
            Log.info("removing virtual display \(displayID)")
            virtualDisplay = nil
        }
    }
}
