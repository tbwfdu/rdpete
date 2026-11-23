import Foundation
import CoreVideo
import CoreMedia
import RDPCore

/// What the graphics layers need from the connection.
protocol GraphicsOutput: AnyObject {
    func sendDVC(channelID: UInt32, _ message: [UInt8])
    func sendBitmapUpdate(_ update: [UInt8])
    var config: ServerConfig { get }
    func makeFrameSource(geometry: SessionGeometry, pixelFormat: OSType) -> FrameSource?
    func graphicsGeometryChanged(_ g: SessionGeometry)
    func graphicsFailed(_ reason: String)
    /// RemoteApp: the client cannot stretch window surfaces, so windows must go out unscaled.
    func graphicsCannotScaleWindows()
}

/// Shared frame-pacing state: frames in flight until the client acknowledges them.
private struct Pacing {
    var inFlight = 0
    var maxInFlight = 3
    var ackSuspended = false
    var pending: (CVPixelBuffer, CMTime)?
    var needKeyframe = true
    var suppressed = false
    var generation = 0
    /// The Mac is locked: real frames are withheld and a placeholder is shown instead.
    var locked = false
    /// RemoteApp: the "closing" overlay is showing; like `locked`, only rendered frames are sent.
    var overlay = false
}

/// MS-RDPEGFX server: one surface mapped to the output, H.264 (AVC420) or uncompressed tiles.
final class EGFXGraphics {
    enum Phase { case awaitingCaps, running, stopped }

    private weak var output: GraphicsOutput?
    private let channelID: UInt32
    private let lock = NSLock()
    private let control = DispatchQueue(label: "rdpete.egfx.control", qos: .userInteractive)
    /// Every frame submission (encoder or tile differ) runs here, so they never overlap.
    private let encodeQueue = DispatchQueue(label: "rdpete.egfx.encode", qos: .userInteractive)
    private var lastPTS = CMTime.invalid
    private var phase = Phase.awaitingCaps
    private var pacing = Pacing()
    private var geometry: SessionGeometry
    private var useAVC = false
    private var surfaceID: UInt16 = 0
    private var nextFrameID: UInt32 = 1
    private var encoder: H264Encoder?
    private var source: FrameSource?
    private var tiles: TileDiffer?
    private var display: DisplayManager?
    private var lastFrame: (CVPixelBuffer, CMTime, Int)?
    private(set) var codecName = "pending"

    // RemoteApp: the desktop surface stays off-screen; each window has its own surface,
    // filled by client-side copies from the desktop surface.
    struct RailWindow: Equatable {
        var id: UInt32; var x: Int; var y: Int; var width: Int; var height: Int
        /// Menus and the menu-bar strip: left untouched by the closing overlay.
        var isPopup = false
    }
    let railMode: Bool
    private var railWindows: [RailWindow] = []
    private var windowSurfaces: [UInt32: (surface: UInt16, width: Int, height: Int)] = [:]
    private var nextWindowSurface: UInt16 = 0x0100
    /// RemoteApp: client desktop size over session size. Windows are stretched by this much on the
    /// client when the session is smaller than the client's desktop (it is capped for H.264).
    private var railScale = (x: 1.0, y: 1.0)
    private var confirmedVersion: UInt32 = 0
    private var confirmedFlags: UInt32 = 0
    /// MapSurfaceToScaledWindow needs 10.7 without the SCALEDMAP_DISABLE flag.
    private var clientScalesWindows: Bool {
        confirmedVersion >= EGFX.version107 && confirmedFlags & EGFX.flagScaledMapDisable == 0
    }
    /// Whether the client can stretch window surfaces; nil until it has sent its capabilities.
    var canScaleWindows: Bool? {
        lock.lock(); defer { lock.unlock() }
        return confirmedVersion == 0 ? nil : clientScalesWindows
    }

    func setRailScale(x: Double, y: Double) {
        lock.lock(); railScale = (x, y); lock.unlock()
    }
    /// RemoteApp: stop refreshing window surfaces, so a closing window keeps its last image.
    private var railFrozen = false
    /// The last frame before the freeze: the base of the "closing" overlay.
    private var frozenFrame: CVPixelBuffer?
    private var closingTimer: DispatchSourceTimer?

    func setRailFrozen(_ frozen: Bool) {
        lock.lock()
        railFrozen = frozen
        frozenFrame = frozen ? lastFrame?.0 : nil
        lock.unlock()
    }

    /// RemoteApp: shows the frozen window images blurred, with "<app> is closing" and a spinner,
    /// until the session ends.
    func showClosing(title: String) {
        lock.lock()
        guard railMode, phase == .running, closingTimer == nil, let base = frozenFrame ?? lastFrame?.0 else { lock.unlock(); return }
        pacing.overlay = true
        pacing.pending = nil
        pacing.needKeyframe = true
        railFrozen = false                    // overlay frames are copied into the window surfaces
        let windows = railWindows, g = geometry, gen = pacing.generation
        lock.unlock()
        let appWindows = windows.filter { !$0.isPopup }
        guard let blurred = ClosingOverlay.blurredBase(base, windows: appWindows) else { return }
        var step = 0
        let t = DispatchSource.makeTimerSource(queue: control)
        t.schedule(deadline: .now(), repeating: 0.08)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            self.lock.lock(); let live = self.phase == .running && self.pacing.overlay; self.lock.unlock()
            guard live, let pb = ClosingOverlay.render(base: blurred, width: g.pixelWidth, height: g.pixelHeight,
                                                       windows: appWindows, title: title, step: step) else { return }
            step += 1
            self.captured(pb, CMTime(value: CMTimeValue(Date().timeIntervalSince1970 * 600), timescale: 600), gen, placeholder: true)
        }
        t.resume()
        lock.lock(); closingTimer = t; lock.unlock()
    }
    private var uncountedFrames = Set<UInt32>()
    /// Serialises everything sent on the graphics channel that depends on the window list.
    private let sendLock = NSLock()
    var framesSent: UInt64 = 0
    var onAudio: ((CMSampleBuffer) -> Void)?
    /// Frame flow counters for the debug summary every 2 s (captured, acknowledged).
    private var framesCaptured = 0, framesAcked = 0
    /// Bytes of non-H.264 frame data before and after compression, for the same summary.
    private var bytesRaw = 0, bytesEncoded = 0
    private let usePlanar: Bool
    private var lastStats = (captured: 0, sent: UInt64(0), acked: 0)
    private var statsTimer: DispatchSourceTimer?

    /// Logs frame flow every 2 s while it changes or is stuck, to tell a stalled client from a
    /// stalled capture.
    private func startStats() {
        let t = DispatchSource.makeTimerSource(queue: control)
        t.schedule(deadline: .now() + 2, repeating: 2)
        t.setEventHandler { [weak self] in
            guard let self, Log.minimumLevel <= .debug else { return }
            self.lock.lock()
            let c = self.framesCaptured, s = self.framesSent, a = self.framesAcked, p = self.pacing
            let last = self.lastStats
            self.lastStats = (c, s, a)
            let raw = self.bytesRaw, enc = self.bytesEncoded
            self.bytesRaw = 0; self.bytesEncoded = 0
            self.lock.unlock()
            let stuck = p.inFlight >= p.maxInFlight && !p.ackSuspended && a == last.acked
            guard c != last.captured || s != last.sent || a != last.acked || stuck else { return }
            Log.debug("EGFX: in 2 s captured \(c - last.captured), sent \(s - last.sent), acknowledged \(a - last.acked); " +
                      "in flight \(p.inFlight)/\(p.maxInFlight)\(p.ackSuspended ? ", acks suspended" : "")" +
                      "\(p.pending != nil ? ", a frame waiting" : "")\(p.suppressed ? ", output suppressed" : "")" +
                      "\(stuck ? ", STALLED waiting for the client" : "")" +
                      (raw > 0 ? "; \(enc / 1024) KB sent for \(raw / 1024) KB of pixels" : ""))
        }
        t.resume()
        statsTimer = t
    }

    init(output: GraphicsOutput, channelID: UInt32, geometry: SessionGeometry, display: DisplayManager?, railMode: Bool = false) {
        self.railMode = railMode
        usePlanar = output.config.planar
        self.output = output
        self.channelID = channelID
        self.geometry = geometry
        self.display = display
        pacing.maxInFlight = max(1, output.config.maxFramesInFlight)
    }

    // MARK: Client messages (reader thread)

    func handle(_ message: [UInt8]) {
        let pdus: [EGFX.Incoming]
        do { pdus = try EGFX.parse(message) } catch {
            Log.warning("EGFX: bad client message: \(error)")
            return
        }
        for pdu in pdus {
            switch pdu {
            case .capsAdvertise(let sets):
                capsAdvertised(sets)
            case let .frameAcknowledge(queueDepth, frameID, _):
                lock.lock(); let uncounted = uncountedFrames.remove(frameID) != nil; lock.unlock()
                if !uncounted { frameAcknowledged(suspend: queueDepth == EGFX.suspendFrameAcknowledgement) }
            case .qoeFrameAcknowledge:
                break
            case .cacheImportOffer:
                send([EGFX.cacheImportReply()])
            case .other(let cmd):
                Log.debug("EGFX: ignoring client PDU 0x\(String(cmd, radix: 16))")
            }
        }
    }

    private func capsAdvertised(_ sets: [EGFX.CapSet]) {
        let versions = sets.map { String(format: "0x%08X/0x%X", $0.version, $0.flags) }.joined(separator: " ")
        Log.info("EGFX client capabilities: \(versions)")
        lock.lock(); let tooBig = geometry.exceedsH264; lock.unlock()
        if tooBig { Log.info("EGFX: session \(geometry) is larger than H.264 allows; using uncompressed frames") }
        guard let out = output, let sel = EGFX.select(sets, allowAVC: out.config.h264 && !tooBig) else {
            Log.error("EGFX: no supported capability version")
            output?.graphicsFailed("no supported graphics pipeline version")
            return
        }
        lock.lock()
        useAVC = sel.avc420
        confirmedVersion = sel.capSet.version
        confirmedFlags = sel.capSet.flags
        codecName = useAVC ? "H.264 (AVC420)" : usePlanar ? "planar" : "uncompressed"
        let unscalable = railMode && (railScale.x != 1 || railScale.y != 1) && !clientScalesWindows
        lock.unlock()
        if unscalable {
            Log.warning("RemoteApp: the client cannot stretch windows (scaled mapping disabled); windows are sent unscaled, so positions may not match")
            lock.lock(); railScale = (1, 1); lock.unlock()
            output?.graphicsCannotScaleWindows()
        }
        Log.info(String(format: "EGFX: confirmed version 0x%08X, codec %@", sel.capSet.version, codecName))
        send([EGFX.capsConfirm(sel.capSet)])
        control.async { self.startPipeline() }
        control.async { self.startStats() }
    }

    private func frameAcknowledged(suspend: Bool) {
        lock.lock()
        framesAcked += 1
        if suspend {
            pacing.ackSuspended = true
            pacing.inFlight = 0
        } else {
            pacing.ackSuspended = false
            pacing.inFlight = max(0, pacing.inFlight - 1)
        }
        let next = takePendingLocked()
        lock.unlock()
        if let (pb, pts, key, gen) = next { submit(pb, pts, key, gen) }
    }

    // MARK: Pipeline lifecycle (control queue)

    private func startPipeline() {
        stopSource()   // a repeated CapsAdvertise must not leave the previous capture running
        lock.lock()
        let g = geometry
        let avc = useAVC
        surfaceID &+= 1
        let sid = surfaceID
        lock.unlock()

        var pdus = [EGFX.resetGraphics(width: g.pixelWidth, height: g.pixelHeight),
                    EGFX.createSurface(id: sid, width: g.pixelWidth, height: g.pixelHeight)]
        if !railMode { pdus.append(EGFX.mapSurfaceToOutput(id: sid)) }
        if sid > 1 { pdus.insert(EGFX.deleteSurface(id: sid - 1), at: 0) }
        sendLock.lock()
        send(pdus)
        // Reset Graphics deletes every client surface: recreate the window surfaces.
        windowSurfaces.removeAll()
        sendLock.unlock()

        guard let out = output else { return }
        var enc: H264Encoder?
        if avc {
            do {
                enc = try H264Encoder(width: g.pixelWidth, height: g.pixelHeight, fps: out.config.fps,
                                      bitrateMbps: out.config.bitrateMbps, profile: out.config.h264Profile) { [weak self] o in
                    self?.encoded(o)
                }
            } catch {
                Log.error("H.264 unavailable (\(error)); falling back to uncompressed")
                lock.lock(); useAVC = false; codecName = usePlanar ? "planar" : "uncompressed"; lock.unlock()
            }
        }
        let format = enc != nil ? kCVPixelFormatType_420YpCbCr8BiPlanarFullRange : kCVPixelFormatType_32BGRA
        guard let src = out.makeFrameSource(geometry: g, pixelFormat: format) else {
            out.graphicsFailed("screen capture unavailable")
            return
        }
        lock.lock()
        encoder = enc
        tiles = enc == nil ? TileDiffer(width: g.pixelWidth, height: g.pixelHeight) : nil
        encodeQueue.sync { lastPTS = .invalid }
        pacing.generation += 1
        pacing.inFlight = 0
        pacing.pending = nil
        pacing.needKeyframe = true
        let gen = pacing.generation
        source = src
        phase = .running
        lock.unlock()

        if railMode { lock.lock(); let w = railWindows; lock.unlock(); updateWindows(w, force: true) }
        src.onFrame = { [weak self] pb, pts in self?.captured(pb, pts, gen) }
        lock.lock(); let startLocked = pacing.locked; lock.unlock()
        if startLocked { control.async { self.sendPlaceholder() } }
        src.onAudio = { [weak self] sb in self?.onAudio?(sb) }
        src.onStopped = { [weak self] err in
            if err != nil { self?.output?.graphicsFailed("screen capture stopped: \(err!.localizedDescription)") }
        }
        lock.lock(); let stillRunning = phase == .running && source === src; lock.unlock()
        guard stillRunning else { return }      // the session ended while we waited for the app
        do {
            try src.start()
        } catch {
            Log.error("capture start failed: \(error)")
            out.graphicsFailed("screen capture failed: \(error.localizedDescription)")
        }
    }

    private func stopSource() {
        lock.lock()
        let src = source, enc = encoder
        source = nil
        encoder = nil
        lastFrame = nil
        pacing.generation += 1
        pacing.pending = nil
        lock.unlock()
        src?.stop()
        enc?.invalidate()
    }

    func resize(to requested: SessionGeometry) {
        control.async {
            self.lock.lock()
            let running = self.phase == .running
            let current = self.geometry, avc = self.useAVC
            self.lock.unlock()
            guard running, requested != current else { return }
            if avc && requested.exceedsH264 {
                Log.warning("resize to \(requested) ignored: larger than H.264 allows")
                return
            }
            self.stopSource()
            var g = requested
            if let d = self.display {
                guard d.canResize else { return }
                do { g = try d.resize(to: requested) } catch {
                    Log.error("resize failed: \(error)")
                    g = d.geometry
                }
            }
            self.lock.lock(); self.geometry = g; self.lock.unlock()
            self.output?.graphicsGeometryChanged(g)
            self.startPipeline()
        }
    }

    func updateCaptureApps(_ ids: [String]) {
        lock.lock(); let src = source; lock.unlock()
        control.async { src?.updateApps(ids) }
    }

    func refresh() {
        lock.lock(); pacing.needKeyframe = true; lock.unlock()
        resendLastFrameIfIdle()
    }

    /// ScreenCaptureKit only delivers frames when the screen changes; on a static screen,
    /// re-encode the last captured frame so a refresh or restore takes effect immediately.
    private func resendLastFrameIfIdle() {
        control.asyncAfter(deadline: .now() + 0.15) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            guard self.pacing.needKeyframe, let (pb, pts, gen) = self.lastFrame else { self.lock.unlock(); return }
            self.lock.unlock()
            self.captured(pb, CMTimeAdd(pts, CMTime(value: 1, timescale: 600)), gen)
        }
    }

    func setSuppressed(_ s: Bool) {
        lock.lock()
        pacing.suppressed = s
        if !s { pacing.needKeyframe = true }
        lock.unlock()
        Log.info(s ? "client suppressed output (minimised)" : "client resumed output")
        if !s { resendLastFrameIfIdle() }
    }

    /// Shows a "locked" placeholder instead of the screen (or returns to the screen).
    func setLocked(_ locked: Bool) {
        lock.lock()
        let changed = pacing.locked != locked
        pacing.locked = locked
        pacing.pending = nil
        pacing.needKeyframe = true
        lock.unlock()
        guard changed else { return }
        if locked { control.async { self.sendPlaceholder() } } else { resendLastFrameIfIdle() }
    }

    private func sendPlaceholder() {
        lock.lock()
        let g = geometry, gen = pacing.generation, locked = pacing.locked, running = phase == .running
        lock.unlock()
        guard locked, running,
              let pb = LockedPlaceholder.render(width: g.pixelWidth, height: g.pixelHeight, title: "This Mac is locked",
                                                detail: "Type your Mac password and press Return to unlock it.") else { return }
        lock.lock(); pacing.needKeyframe = true; lock.unlock()
        captured(pb, CMTime(value: CMTimeValue(Date().timeIntervalSince1970 * 600), timescale: 600), gen, placeholder: true)
    }

    func stop() {
        lock.lock(); phase = .stopped; let t = closingTimer; closingTimer = nil; lock.unlock()
        t?.cancel()
        control.async { self.statsTimer?.cancel(); self.statsTimer = nil }
        stopSource()
    }

    // MARK: Frames

    private func captured(_ pb: CVPixelBuffer, _ pts: CMTime, _ gen: Int, placeholder: Bool = false) {
        lock.lock()
        if !placeholder { framesCaptured += 1 }
        if gen == pacing.generation && !placeholder { lastFrame = (pb, pts, gen) }
        guard phase == .running, gen == pacing.generation, !pacing.suppressed else { lock.unlock(); return }
        // While locked nothing captured leaves the Mac; only the placeholder is sent.
        if (pacing.locked || pacing.overlay) != placeholder { lock.unlock(); return }
        if !pacing.ackSuspended && pacing.inFlight >= pacing.maxInFlight {
            pacing.pending = (pb, pts)   // newest frame wins; sent when the client catches up
            lock.unlock()
            return
        }
        pacing.inFlight += 1
        let key = pacing.needKeyframe
        pacing.needKeyframe = false
        lock.unlock()
        submit(pb, pts, key, gen)
    }

    private func takePendingLocked() -> (CVPixelBuffer, CMTime, Bool, Int)? {
        guard phase == .running, !pacing.suppressed, let p = pacing.pending,
              pacing.ackSuspended || pacing.inFlight < pacing.maxInFlight else { return nil }
        pacing.pending = nil
        pacing.inFlight += 1
        let key = pacing.needKeyframe
        pacing.needKeyframe = false
        return (p.0, p.1, key, pacing.generation)
    }

    private func submit(_ pb: CVPixelBuffer, _ pts: CMTime, _ key: Bool, _ gen: Int) {
        encodeQueue.async { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let enc = self.encoder, differ = self.tiles, current = gen == self.pacing.generation
            self.lock.unlock()
            guard current else { self.frameDone(sent: false); return }
            if let enc {
                // VideoToolbox requires increasing timestamps; a re-sent frame may carry an older one.
                var t = pts
                if self.lastPTS.isValid && CMTimeCompare(t, self.lastPTS) <= 0 {
                    t = CMTimeAdd(self.lastPTS, CMTime(value: 1, timescale: 600))
                }
                self.lastPTS = t
                enc.encode(pb, pts: t, forceKeyframe: key)
            } else if let differ {
                self.sendUncompressed(pb, differ: differ, full: key, gen: gen)
            } else {
                self.frameDone(sent: false)
            }
        }
    }

    private func encoded(_ o: H264Encoder.Output?) {
        guard let o else { frameDone(sent: false); return }
        lock.lock()
        guard phase == .running else { lock.unlock(); return }
        let fid = nextFrameID
        nextFrameID &+= 1
        let sid = surfaceID
        let g = geometry
        lock.unlock()
        let rect = EGFX.Rect(left: 0, top: 0, right: g.pixelWidth, bottom: g.pixelHeight)
        let bitmap = EGFX.avc420Bitmap(regions: [rect], h264: o.annexB)
        sendLock.lock()
        send([EGFX.startFrame(id: fid),
              EGFX.wireToSurface1(surface: sid, codec: .avc420, rect: rect, bitmap: bitmap)]
             + windowCopies(from: sid, geometry: g) + [EGFX.endFrame(id: fid)])
        sendLock.unlock()
        frameDone(sent: true)
    }

    private func sendUncompressed(_ pb: CVPixelBuffer, differ: TileDiffer, full: Bool, gen: Int) {
        let rects = differ.diff(pb, full: full)
        guard !rects.isEmpty else { frameDone(sent: false); return }
        lock.lock()
        let fid = nextFrameID
        nextFrameID &+= 1
        let sid = surfaceID
        lock.unlock()
        var pdus = [EGFX.startFrame(id: fid)]
        let planar = usePlanar
        var raw = 0, sent = 0
        if planar {
            // Tiles of at most 64x64, each pointing into its changed region's pixels.
            var tiles: [(rect: Int, x: Int, w: Int)] = []
            for (i, r) in rects.enumerated() {
                for x in stride(from: 0, to: r.w, by: Planar.maxTile) { tiles.append((i, x, min(Planar.maxTile, r.w - x))) }
            }
            var bitmaps = [[UInt8]](repeating: [], count: tiles.count)
            bitmaps.withUnsafeMutableBufferPointer { out in
                DispatchQueue.concurrentPerform(iterations: tiles.count) { i in
                    let t = tiles[i], r = rects[t.rect]
                    out[i] = r.pixels.withUnsafeBufferPointer {
                        Planar.encode(bgra: $0.baseAddress! + t.x * 4, width: t.w, height: r.h, stride: r.w * 4)
                    }
                }
            }
            for (i, t) in tiles.enumerated() {
                let r = rects[t.rect]
                let rect = EGFX.Rect(left: r.x + t.x, top: r.y, right: r.x + t.x + t.w, bottom: r.y + r.h)
                sent += bitmaps[i].count
                pdus.append(EGFX.wireToSurface1(surface: sid, codec: .planar, rect: rect, bitmap: bitmaps[i]))
            }
            raw = rects.reduce(0) { $0 + $1.pixels.count }
        } else {
            for r in rects {
                let rect = EGFX.Rect(left: r.x, top: r.y, right: r.x + r.w, bottom: r.y + r.h)
                raw += r.pixels.count; sent += r.pixels.count
                pdus.append(EGFX.wireToSurface1(surface: sid, codec: .uncompressed, rect: rect, bitmap: r.pixels))
            }
        }
        lock.lock(); bytesRaw += raw; bytesEncoded += sent; lock.unlock()
        sendLock.lock()
        lock.lock(); let g = geometry; lock.unlock()
        pdus += windowCopies(from: sid, geometry: g)
        pdus.append(EGFX.endFrame(id: fid))
        send(pdus)
        sendLock.unlock()
        frameDone(sent: true)
    }

    private func frameDone(sent: Bool) {
        lock.lock()
        if sent { framesSent += 1 }
        // Frames the client will never acknowledge (not sent, or acks suspended) free their slot now.
        if !sent || pacing.ackSuspended { pacing.inFlight = max(0, pacing.inFlight - 1) }
        let next = sent ? nil : takePendingLocked()
        lock.unlock()
        if let (pb, pts, key, gen) = next { submit(pb, pts, key, gen) }
    }

    // MARK: RemoteApp windows

    /// Updates the windows whose content comes from the desktop surface. Call after the client
    /// has been told about the windows (window orders), since surfaces are mapped to them.
    func updateWindows(_ windows: [RailWindow], force: Bool = false) {
        guard railMode else { return }
        lock.lock()
        let changed = force || windows != railWindows
        railWindows = windows
        let running = phase == .running
        let sid = surfaceID
        let g = geometry
        let scale = railScale, scaled = clientScalesWindows && (railScale.x != 1 || railScale.y != 1)
        lock.unlock()
        guard changed, running else { return }

        sendLock.lock(); defer { sendLock.unlock() }
        var pdus: [[UInt8]] = []
        let wanted = Dictionary(windows.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        for (id, ws) in windowSurfaces where wanted[id] == nil || wanted[id]!.width != ws.width || wanted[id]!.height != ws.height {
            pdus.append(EGFX.deleteSurface(id: ws.surface))
            windowSurfaces[id] = nil
        }
        for w in windows where windowSurfaces[w.id] == nil && w.width > 0 && w.height > 0 {
            let surf = nextWindowSurface
            nextWindowSurface = nextWindowSurface == 0xFFF0 ? 0x0100 : nextWindowSurface + 1
            windowSurfaces[w.id] = (surf, w.width, w.height)
            pdus.append(EGFX.createSurface(id: surf, width: w.width, height: w.height))
            if scaled {
                // Same rounding as the window orders (RemoteAppSession.forClient).
                let tw = Int((Double(w.width) * scale.x).rounded()), th = Int((Double(w.height) * scale.y).rounded())
                pdus.append(EGFX.mapSurfaceToScaledWindow(id: surf, windowID: UInt64(w.id), width: w.width, height: w.height,
                                                          targetWidth: tw, targetHeight: th))
            } else {
                pdus.append(EGFX.mapSurfaceToWindow(id: surf, windowID: UInt64(w.id), width: w.width, height: w.height))
            }
        }
        // A copy-only frame so new or moved windows show their content immediately.
        lock.lock()
        let fid = nextFrameID
        nextFrameID &+= 1
        uncountedFrames.insert(fid)
        lock.unlock()
        pdus.append(EGFX.startFrame(id: fid))
        pdus += windowCopies(from: sid, geometry: g)
        pdus.append(EGFX.endFrame(id: fid))
        send(pdus)
    }

    /// SurfaceToSurface copies from the desktop surface into each window surface. Hold `sendLock`.
    private func windowCopies(from desktop: UInt16, geometry g: SessionGeometry) -> [[UInt8]] {
        guard railMode else { return [] }
        lock.lock(); var windows = railWindows; let frozen = railFrozen, overlay = pacing.overlay; lock.unlock()
        guard !frozen else { return [] }
        // The closing overlay only repaints app windows; popups keep their last image.
        if overlay { windows = windows.filter { !$0.isPopup } }
        var out: [[UInt8]] = []
        for w in windows {
            guard let ws = windowSurfaces[w.id] else { continue }
            let l = max(0, w.x), t = max(0, w.y)
            let r = min(g.pixelWidth, w.x + min(w.width, ws.width)), b = min(g.pixelHeight, w.y + min(w.height, ws.height))
            guard r > l, b > t else { continue }
            out.append(EGFX.surfaceToSurface(from: desktop, to: ws.surface,
                                             rect: EGFX.Rect(left: l, top: t, right: r, bottom: b),
                                             destX: l - w.x, destY: t - w.y))
        }
        return out
    }

    private func send(_ pdus: [[UInt8]]) {
        if railMode && Log.minimumLevel <= .debug {
            let cmds = pdus.compactMap { $0.count >= 2 ? String(format: "%04x", UInt16($0[0]) | UInt16($0[1]) << 8) : nil }
            if cmds.contains(where: { !["000b", "000c", "0001", "0005"].contains($0) }) {
                Log.debug("EGFX (RemoteApp) sending: \(cmds.joined(separator: " "))")
            }
        }
        // Whole PDUs per channel message, at most ~4 MB each: Windows App on macOS drops the
        // connection on a single 66 MB message (an uncompressed 7680x2160 frame).
        var blob: [UInt8] = []
        blob.reserveCapacity(min(Self.maxMessage, pdus.reduce(0) { $0 + $1.count }))
        for p in pdus {
            if !blob.isEmpty && blob.count + p.count > Self.maxMessage {
                output?.sendDVC(channelID: channelID, ZGFX.segment(blob))
                blob.removeAll(keepingCapacity: true)
            }
            blob += p
        }
        if !blob.isEmpty { output?.sendDVC(channelID: channelID, ZGFX.segment(blob)) }
    }

    static let maxMessage = 4 * 1024 * 1024
}

/// Detects changed 64x64 tiles between BGRA frames and extracts their pixels.
final class TileDiffer {
    struct Rect { var x: Int, y: Int, w: Int, h: Int, pixels: [UInt8] }
    let width: Int, height: Int
    private let tile = 64
    private var previous: [UInt8]
    private var valid = false

    init(width: Int, height: Int) {
        self.width = width; self.height = height
        previous = [UInt8](repeating: 0, count: width * height * 4)
    }

    func invalidate() { valid = false }

    /// Returns changed regions, merged horizontally per tile row. Pixels are top-down XRGB.
    func diff(_ pb: CVPixelBuffer, full: Bool) -> [Rect] {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        guard let base = CVPixelBufferGetBaseAddress(pb)?.assumingMemoryBound(to: UInt8.self) else { return [] }
        let rowStride = CVPixelBufferGetBytesPerRow(pb)
        let w = min(width, CVPixelBufferGetWidth(pb)), h = min(height, CVPixelBufferGetHeight(pb))
        let forceAll = full || !valid
        var out: [Rect] = []
        previous.withUnsafeMutableBufferPointer { prev in
            for ty in stride(from: 0, to: h, by: tile) {
                let th = min(tile, h - ty)
                var runStart = -1
                func flush(_ endX: Int) {
                    guard runStart >= 0 else { return }
                    let rw = endX - runStart
                    var px = [UInt8](repeating: 0, count: rw * th * 4)
                    for row in 0..<th {
                        let src = base + (ty + row) * rowStride + runStart * 4
                        px.withUnsafeMutableBytes { memcpy($0.baseAddress! + row * rw * 4, src, rw * 4) }
                        memcpy(prev.baseAddress! + ((ty + row) * width + runStart) * 4, src, rw * 4)
                    }
                    out.append(Rect(x: runStart, y: ty, w: rw, h: th, pixels: px))
                    runStart = -1
                }
                for tx in stride(from: 0, to: w, by: tile) {
                    let tw = min(tile, w - tx)
                    var changed = forceAll
                    if !changed {
                        for row in 0..<th {
                            let src = base + (ty + row) * rowStride + tx * 4
                            let old = prev.baseAddress! + ((ty + row) * width + tx) * 4
                            if memcmp(src, old, tw * 4) != 0 { changed = true; break }
                        }
                    }
                    if changed { if runStart < 0 { runStart = tx } } else { flush(tx) }
                }
                flush(w)
            }
        }
        valid = true
        return out
    }
}

/// Fallback for clients without the graphics pipeline: uncompressed fast-path bitmap updates.
final class LegacyGraphics {
    private weak var output: GraphicsOutput?
    private let geometry: SessionGeometry
    private let bpp: Int
    private var source: FrameSource?
    private var differ: TileDiffer
    private let lock = NSLock()
    private var suppressed = false
    private var lastSent = Date.distantPast
    private let interval: TimeInterval
    private let queue = DispatchQueue(label: "rdpete.legacy", qos: .userInteractive)
    private var latest: CVPixelBuffer?
    private var dirty = false
    private var flushScheduled = false
    private var stopped = false
    var onAudio: ((CMSampleBuffer) -> Void)?

    init(output: GraphicsOutput, geometry: SessionGeometry, bpp: Int) {
        self.output = output
        self.geometry = geometry
        self.bpp = [16, 24, 32].contains(bpp) ? bpp : 32
        differ = TileDiffer(width: geometry.pixelWidth, height: geometry.pixelHeight)
        interval = 1.0 / Double(min(20, max(1, output.config.fps)))
    }

    func start() {
        lock.lock(); let gone = stopped; lock.unlock()
        guard !gone else { return }
        guard let src = output?.makeFrameSource(geometry: geometry, pixelFormat: kCVPixelFormatType_32BGRA) else {
            output?.graphicsFailed("screen capture unavailable")
            return
        }
        source = src
        src.onFrame = { [weak self] pb, _ in self?.frame(pb) }
        src.onAudio = { [weak self] sb in self?.onAudio?(sb) }
        do { try src.start() } catch { output?.graphicsFailed("screen capture failed: \(error.localizedDescription)") }
        // The session may have ended while capture was starting.
        lock.lock(); let ended = stopped; lock.unlock()
        if ended { src.stop(); source = nil; return }
        Log.info("legacy bitmap graphics at \(geometry) \(bpp) bpp (client has no graphics pipeline)")
    }

    func stop() {
        lock.lock(); stopped = true; lock.unlock()
        source?.stop(); source = nil
    }

    func updateCaptureApps(_ ids: [String]) { queue.async { self.source?.updateApps(ids) } }

    /// Repaint everything from the last captured frame (Refresh Rect, restore from minimised).
    func refresh() {
        lock.lock(); differ.invalidate(); lock.unlock()
        queue.async { self.flush(force: true) }
    }

    func setSuppressed(_ s: Bool) {
        lock.lock(); suppressed = s; if !s { differ.invalidate() }; lock.unlock()
        if !s { queue.async { self.flush(force: true) } }
    }

    private var locked = false

    func setLocked(_ l: Bool) {
        queue.async {
            guard self.locked != l else { return }
            self.locked = l
            self.lock.lock(); self.differ.invalidate(); self.lock.unlock()
            if l, let pb = LockedPlaceholder.render(width: self.geometry.pixelWidth, height: self.geometry.pixelHeight,
                                                   title: "This Mac is locked", detail: "Type your Mac password and press Return to unlock it.") {
                self.send(pb)
            } else {
                self.flush(force: true)
            }
        }
    }

    private func frame(_ pb: CVPixelBuffer) {
        queue.async {
            guard !self.locked else { self.latest = pb; return }
            self.latest = pb
            self.dirty = true
            self.flush(force: false)
        }
    }

    /// Runs on `queue`. Sends the newest frame, or schedules it for when the rate limit allows,
    /// so the final state of a burst is never dropped (ScreenCaptureKit only sends changes).
    private func flush(force: Bool) {
        guard !locked, let pb = latest, dirty || force else { return }
        let wait = interval - Date().timeIntervalSince(lastSent)
        if wait > 0 && !force {
            if !flushScheduled {
                flushScheduled = true
                queue.asyncAfter(deadline: .now() + wait) { self.flushScheduled = false; self.flush(force: false) }
            }
            return
        }
        dirty = false
        lastSent = Date()
        send(pb)
    }

    private func send(_ pb: CVPixelBuffer) {
        lock.lock(); defer { lock.unlock() }
        guard !suppressed, !stopped else { return }
        let rects = differ.diff(pb, full: false)
        let bytesPerPixel = bpp / 8
        for r in rects {
            // Split each run into <= 64x64 rectangles so one bitmap fits a 16-bit length.
            var x = 0
            while x < r.w {
                let w = min(64, r.w - x)
                let rowBytes = ((w * bytesPerPixel) + 3) & ~3
                var bmp = [UInt8](repeating: 0, count: rowBytes * r.h)
                for row in 0..<r.h {
                    let dstRow = (r.h - 1 - row) * rowBytes        // bottom-up
                    let src = (row * r.w + x) * 4
                    for col in 0..<w {
                        let s = src + col * 4
                        let b = r.pixels[s], g = r.pixels[s + 1], rd = r.pixels[s + 2]
                        let d = dstRow + col * bytesPerPixel
                        switch bpp {
                        case 32: bmp[d] = b; bmp[d + 1] = g; bmp[d + 2] = rd; bmp[d + 3] = 0xFF
                        case 24: bmp[d] = b; bmp[d + 1] = g; bmp[d + 2] = rd
                        default:
                            let v = UInt16(rd >> 3) << 11 | UInt16(g >> 2) << 5 | UInt16(b >> 3)
                            bmp[d] = UInt8(v & 0xFF); bmp[d + 1] = UInt8(v >> 8)
                        }
                    }
                }
                var u = ByteWriter(capacity: bmp.count + 24)
                u.u16le(1)                      // UPDATETYPE_BITMAP
                u.u16le(1)                      // one rectangle
                u.u16le(UInt16(r.x + x)); u.u16le(UInt16(r.y))
                u.u16le(UInt16(r.x + x + w - 1)); u.u16le(UInt16(r.y + r.h - 1))
                u.u16le(UInt16(rowBytes / bytesPerPixel)); u.u16le(UInt16(r.h))
                u.u16le(UInt16(bpp)); u.u16le(0)
                u.u16le(UInt16(bmp.count))
                u.append(bmp)
                output?.sendBitmapUpdate(u.bytes)
                x += w
            }
        }
    }
}
