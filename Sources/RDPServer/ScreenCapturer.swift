import Foundation
import ScreenCaptureKit
import CoreMedia
import CoreVideo
import CoreText
import AppKit
import Accelerate

/// Frames and audio for the session.
protocol FrameSource: AnyObject {
    var onFrame: ((CVPixelBuffer, CMTime) -> Void)? { get set }
    var onAudio: ((CMSampleBuffer) -> Void)? { get set }
    var onStopped: ((Error?) -> Void)? { get set }
    func start() throws
    func stop()
    /// Restricts capture to these apps' windows (RemoteApp sessions add apps as clients launch them).
    func updateApps(_ bundleIDs: [String])
}

extension FrameSource {
    func updateApps(_ bundleIDs: [String]) {}
}

/// ScreenCaptureKit capture of one display (video, optionally system audio).
final class ScreenCapturer: NSObject, FrameSource, SCStreamOutput, SCStreamDelegate {
    var onFrame: ((CVPixelBuffer, CMTime) -> Void)?
    var onAudio: ((CMSampleBuffer) -> Void)?
    var onStopped: ((Error?) -> Void)?

    private let displayID: CGDirectDisplayID
    private let width: Int
    private let height: Int
    private let fps: Int
    private let pixelFormat: OSType
    private let captureAudio: Bool
    /// When set, only these apps' windows (and the menu bar) are captured.
    private var appBundleIDs: [String]?
    private var display: SCDisplay?
    private var stream: SCStream?
    private let videoQueue = DispatchQueue(label: "rdpete.capture.video", qos: .userInteractive)
    private let audioQueue = DispatchQueue(label: "rdpete.capture.audio", qos: .userInteractive)

    static var hasPermission: Bool { CGPreflightScreenCaptureAccess() }

    init(displayID: CGDirectDisplayID, width: Int, height: Int, fps: Int, pixelFormat: OSType, captureAudio: Bool, appBundleIDs: [String]? = nil) {
        self.appBundleIDs = appBundleIDs
        self.displayID = displayID
        self.width = width
        self.height = height
        self.fps = fps
        self.pixelFormat = pixelFormat
        self.captureAudio = captureAudio
    }

    func start() throws {
        let (display, content) = try findDisplay()
        self.display = display
        let filter = makeFilter(display: display, content: content)
        let cfg = SCStreamConfiguration()
        cfg.width = width
        cfg.height = height
        cfg.pixelFormat = pixelFormat
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(1, fps)))
        cfg.queueDepth = 6
        cfg.showsCursor = false                 // the client draws the pointer locally
        cfg.scalesToFit = true
        cfg.colorSpaceName = CGColorSpace.itur_709
        cfg.colorMatrix = CGDisplayStream.yCbCrMatrix_ITU_R_709_2
        if #available(macOS 14.0, *) { cfg.captureResolution = .best }
        if captureAudio {
            cfg.capturesAudio = true
            cfg.sampleRate = 48_000
            cfg.channelCount = 2
            cfg.excludesCurrentProcessAudio = true
        }
        let s = SCStream(filter: filter, configuration: cfg, delegate: self)
        try s.addStreamOutput(self, type: .screen, sampleHandlerQueue: videoQueue)
        if captureAudio { try s.addStreamOutput(self, type: .audio, sampleHandlerQueue: audioQueue) }
        try waitAsync { try await s.startCapture() }
        stream = s
        Log.info("capturing display \(displayID) at \(width)x\(height) \(fps) fps\(captureAudio ? " with audio" : "")")
    }

    private func makeFilter(display: SCDisplay, content: SCShareableContent) -> SCContentFilter {
        guard let bundles = appBundleIDs else {
            return SCContentFilter(display: display, excludingApplications: [], exceptingWindows: [])
        }
        // Exclude every other app rather than including the published ones: an app that has just
        // launched may not be listed yet, and the menu bar is not an app at all.
        let others = content.applications.filter { !bundles.contains($0.bundleIdentifier) }
        Log.info("app-only capture: showing \(bundles), hiding \(others.count) other app(s)")
        return SCContentFilter(display: display, excludingApplications: others, exceptingWindows: [])
    }

    func updateApps(_ bundleIDs: [String]) {
        appBundleIDs = bundleIDs
        guard let s = stream, let display else { return }
        do {
            let content = try waitAsyncResult { try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true) }
            let filter = makeFilter(display: display, content: content)
            try waitAsync { try await s.updateContentFilter(filter) }
        } catch {
            Log.error("could not update the capture filter: \(error.localizedDescription)")
        }
    }

    func stop() {
        guard let s = stream else { return }
        stream = nil
        try? waitAsync { try await s.stopCapture() }
    }

    private func findDisplay() throws -> (SCDisplay, SCShareableContent) {
        // A freshly created virtual display can take a moment to appear in shareable content.
        let deadline = Date().addingTimeInterval(5)
        var lastError: Error?
        while Date() < deadline {
            do {
                let content = try waitAsyncResult { try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true) }
                if let d = content.displays.first(where: { $0.displayID == displayID }) {
                    return (d, content)
                }
            } catch {
                lastError = error
                if (error as NSError).code == SCStreamError.userDeclined.rawValue { break }
            }
            Thread.sleep(forTimeInterval: 0.2)
        }
        throw lastError ?? NSError(domain: "RDPete", code: 1, userInfo: [NSLocalizedDescriptionKey: "display \(displayID) not available for capture"])
    }

    // MARK: SCStreamOutput

    func stream(_ stream: SCStream, didOutputSampleBuffer sb: CMSampleBuffer, of type: SCStreamOutputType) {
        switch type {
        case .screen:
            guard let attachments = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
                  let info = attachments.first,
                  let raw = info[.status] as? Int, let status = SCFrameStatus(rawValue: raw),
                  status == .complete,
                  let pb = CMSampleBufferGetImageBuffer(sb) else { return }
            onFrame?(pb, CMSampleBufferGetPresentationTimeStamp(sb))
        case .audio:
            onAudio?(sb)
        default:
            break
        }
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        Log.error("screen capture stopped: \(error.localizedDescription)")
        onStopped?(error)
    }
}

/// Runs an async throwing closure synchronously (we call SCK from plain threads).
func waitAsync(_ body: @escaping () async throws -> Void) throws {
    _ = try waitAsyncResult { try await body(); return () }
}

func waitAsyncResult<T>(_ body: @escaping () async throws -> T) throws -> T {
    let sem = DispatchSemaphore(value: 0)
    var result: Result<T, Error>!
    Task.detached {
        do { result = .success(try await body()) } catch { result = .failure(error) }
        sem.signal()
    }
    sem.wait()
    return try result.get()
}

/// Synthetic animated source for testing the protocol without Screen Recording permission.
final class TestPatternSource: FrameSource {
    var onFrame: ((CVPixelBuffer, CMTime) -> Void)?
    var onAudio: ((CMSampleBuffer) -> Void)?
    var onStopped: ((Error?) -> Void)?
    private let width: Int, height: Int, fps: Int
    private var timer: DispatchSourceTimer?
    private var pool: CVPixelBufferPool?
    private var frame = 0

    init(width: Int, height: Int, fps: Int) {
        self.width = width; self.height = height; self.fps = fps
    }

    func start() throws {
        let attrs: [String: Any] = [
            kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA,
            kCVPixelBufferWidthKey as String: width,
            kCVPixelBufferHeightKey as String: height,
            kCVPixelBufferIOSurfacePropertiesKey as String: [:],
        ]
        CVPixelBufferPoolCreate(nil, nil, attrs as CFDictionary, &pool)
        let t = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "rdpete.testpattern", qos: .userInteractive))
        t.schedule(deadline: .now(), repeating: 1.0 / Double(max(1, fps)))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume()
        timer = t
    }

    func stop() { timer?.cancel(); timer = nil }

    private func tick() {
        guard let pool else { return }
        var pbOut: CVPixelBuffer?
        CVPixelBufferPoolCreatePixelBuffer(nil, pool, &pbOut)
        guard let pb = pbOut else { return }
        CVPixelBufferLockBaseAddress(pb, [])
        let base = CVPixelBufferGetBaseAddress(pb)!.assumingMemoryBound(to: UInt8.self)
        let stride = CVPixelBufferGetBytesPerRow(pb)
        let f = frame
        for y in 0..<height {
            let row = base + y * stride
            for x in 0..<width {
                let p = row + x * 4
                p[0] = UInt8(truncatingIfNeeded: x + f * 2)      // B
                p[1] = UInt8(truncatingIfNeeded: y + f)          // G
                p[2] = UInt8(truncatingIfNeeded: (x ^ y) >> 2)   // R
                p[3] = 255
            }
        }
        // Moving white box so motion is obvious.
        let bx = (f * 8) % max(1, width - 100), by = (f * 4) % max(1, height - 100)
        for y in by..<min(height, by + 100) {
            memset(base + y * stride + bx * 4, 0xFF, 400)
        }
        CVPixelBufferUnlockBaseAddress(pb, [])
        frame += 1
        onFrame?(pb, CMTime(value: CMTimeValue(f), timescale: CMTimeScale(max(1, fps))))
    }
}


/// The frame shown instead of the desktop while the Mac is locked.
enum LockedPlaceholder {
    static func render(width: Int, height: Int, title: String, detail: String) -> CVPixelBuffer? {
        var out: CVPixelBuffer?
        let attrs: [String: Any] = [kCVPixelBufferIOSurfacePropertiesKey as String: [:]]
        guard CVPixelBufferCreate(nil, width, height, kCVPixelFormatType_32BGRA, attrs as CFDictionary, &out) == kCVReturnSuccess,
              let pb = out else { return nil }
        CVPixelBufferLockBaseAddress(pb, [])
        defer { CVPixelBufferUnlockBaseAddress(pb, []) }
        guard let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb), width: width, height: height, bitsPerComponent: 8,
                                  bytesPerRow: CVPixelBufferGetBytesPerRow(pb), space: CGColorSpaceCreateDeviceRGB(),
                                  bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue) else { return nil }
        ctx.setFillColor(CGColor(red: 0.10, green: 0.11, blue: 0.13, alpha: 1))
        ctx.fill(CGRect(x: 0, y: 0, width: width, height: height))
        let scale = max(1, CGFloat(height) / 900)
        func line(_ text: String, size: CGFloat, y: CGFloat, alpha: CGFloat) {
            let font = CTFontCreateUIFontForLanguage(.system, size * scale, nil)!
            let attr = NSAttributedString(string: text, attributes: [
                NSAttributedString.Key(kCTFontAttributeName as String): font,
                NSAttributedString.Key(kCTForegroundColorAttributeName as String): CGColor(gray: 1, alpha: alpha),
            ])
            let ctLine = CTLineCreateWithAttributedString(attr)
            let w = CTLineGetTypographicBounds(ctLine, nil, nil, nil)
            ctx.textPosition = CGPoint(x: (CGFloat(width) - CGFloat(w)) / 2, y: y)
            CTLineDraw(ctLine, ctx)
        }
        let mid = CGFloat(height) / 2
        // Simple padlock glyph.
        let s = 40 * scale
        ctx.setStrokeColor(CGColor(gray: 1, alpha: 0.85)); ctx.setLineWidth(6 * scale)
        ctx.addArc(center: CGPoint(x: CGFloat(width) / 2, y: mid + 90 * scale + s * 0.9), radius: s * 0.55, startAngle: 0, endAngle: .pi, clockwise: false)
        ctx.strokePath()
        ctx.setFillColor(CGColor(gray: 1, alpha: 0.85))
        ctx.fill(CGRect(x: CGFloat(width) / 2 - s * 0.8, y: mid + 70 * scale, width: s * 1.6, height: s * 1.2))
        line(title, size: 34, y: mid + 10 * scale, alpha: 0.95)
        line(detail, size: 18, y: mid - 30 * scale, alpha: 0.7)
        return pb
    }
}

/// RemoteApp: the frame shown while the app's last window closes. The frozen frame is blurred and
/// dimmed, and each window gets "<app> is closing" with a spinner that advances one spoke per frame.
enum ClosingOverlay {
    /// Blurs and dims `buffer` in place, at quarter size (three box passes, close to a Gaussian).
    private static func blur(_ buffer: inout vImage_Buffer) -> Bool {
        let sw = max(2, Int(buffer.width) / 4), sh = max(2, Int(buffer.height) / 4)
        guard let a = malloc(sw * sh * 4), let b = malloc(sw * sh * 4) else { return false }
        defer { free(a); free(b) }
        var small = vImage_Buffer(data: a, height: vImagePixelCount(sh), width: vImagePixelCount(sw), rowBytes: sw * 4)
        var tmp = vImage_Buffer(data: b, height: vImagePixelCount(sh), width: vImagePixelCount(sw), rowBytes: sw * 4)
        guard vImageScale_ARGB8888(&buffer, &small, nil, 0) == kvImageNoError else { return false }
        let k = UInt32(min(15, (min(sw, sh) / 2) | 1))
        for _ in 0..<3 {
            guard vImageBoxConvolve_ARGB8888(&small, &tmp, nil, 0, 0, k, k, nil, vImage_Flags(kvImageEdgeExtend)) == kvImageNoError,
                  vImageCopyBuffer(&tmp, &small, 4, 0) == kvImageNoError else { return false }
        }
        // Dim the colour channels (BGRA: byte 3 is alpha) so white text stands out.
        let px = a.assumingMemoryBound(to: UInt8.self)
        for i in 0..<(sw * sh) {
            px[i * 4] = UInt8(Int(px[i * 4]) * 3 / 4)
            px[i * 4 + 1] = UInt8(Int(px[i * 4 + 1]) * 3 / 4)
            px[i * 4 + 2] = UInt8(Int(px[i * 4 + 2]) * 3 / 4)
            px[i * 4 + 3] = 255
        }
        return vImageScale_ARGB8888(&small, &buffer, nil, vImage_Flags(kvImageHighQualityResampling)) == kvImageNoError
    }

    /// The frame as BGRA with each of `windows` blurred and dimmed within its own bounds.
    static func blurredBase(_ pb: CVPixelBuffer, windows: [EGFXGraphics.RailWindow]) -> CVPixelBuffer? {
        let w = CVPixelBufferGetWidth(pb), h = CVPixelBufferGetHeight(pb)
        guard w >= 8, h >= 8, let full = makeBuffer(width: w, height: h) else { return nil }
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        CVPixelBufferLockBaseAddress(full, [])
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly); CVPixelBufferUnlockBaseAddress(full, []) }
        var dst = vImage_Buffer(data: CVPixelBufferGetBaseAddress(full), height: vImagePixelCount(h), width: vImagePixelCount(w),
                                rowBytes: CVPixelBufferGetBytesPerRow(full))
        switch CVPixelBufferGetPixelFormatType(pb) {
        case kCVPixelFormatType_32BGRA:
            var src = vImage_Buffer(data: CVPixelBufferGetBaseAddress(pb), height: vImagePixelCount(h), width: vImagePixelCount(w),
                                    rowBytes: CVPixelBufferGetBytesPerRow(pb))
            guard vImageCopyBuffer(&src, &dst, 4, 0) == kvImageNoError else { return nil }
        case kCVPixelFormatType_420YpCbCr8BiPlanarFullRange, kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange:
            let fullRange = CVPixelBufferGetPixelFormatType(pb) == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            var range = fullRange
                ? vImage_YpCbCrPixelRange(Yp_bias: 0, CbCr_bias: 128, YpRangeMax: 255, CbCrRangeMax: 255, YpMax: 255, YpMin: 0, CbCrMax: 255, CbCrMin: 0)
                : vImage_YpCbCrPixelRange(Yp_bias: 16, CbCr_bias: 128, YpRangeMax: 235, CbCrRangeMax: 240, YpMax: 235, YpMin: 16, CbCrMax: 240, CbCrMin: 16)
            var info = vImage_YpCbCrToARGB()
            guard vImageConvert_YpCbCrToARGB_GenerateConversion(kvImage_YpCbCrToARGBMatrix_ITU_R_709_2, &range, &info,
                                                                  kvImage420Yp8_CbCr8, kvImageARGB8888, 0) == kvImageNoError else { return nil }
            var yp = vImage_Buffer(data: CVPixelBufferGetBaseAddressOfPlane(pb, 0), height: vImagePixelCount(h), width: vImagePixelCount(w),
                                   rowBytes: CVPixelBufferGetBytesPerRowOfPlane(pb, 0))
            var cbcr = vImage_Buffer(data: CVPixelBufferGetBaseAddressOfPlane(pb, 1), height: vImagePixelCount(h / 2), width: vImagePixelCount(w / 2),
                                     rowBytes: CVPixelBufferGetBytesPerRowOfPlane(pb, 1))
            let toBGRA: [UInt8] = [3, 2, 1, 0]
            guard vImageConvert_420Yp8_CbCr8ToARGB8888(&yp, &cbcr, &dst, &info, toBGRA, 255, 0) == kvImageNoError else { return nil }
        default:
            return nil
        }
        // Blur each app window on its own, so nothing outside its bounds bleeds in.
        for win in windows {
            let x0 = max(0, win.x), y0 = max(0, win.y)
            let x1 = min(w, win.x + win.width), y1 = min(h, win.y + win.height)
            guard x1 - x0 >= 8, y1 - y0 >= 8 else { continue }
            var region = vImage_Buffer(data: dst.data + y0 * dst.rowBytes + x0 * 4, height: vImagePixelCount(y1 - y0),
                                       width: vImagePixelCount(x1 - x0), rowBytes: dst.rowBytes)
            guard blur(&region) else { return nil }
        }
        return full
    }

    private static func makeBuffer(width: Int, height: Int) -> CVPixelBuffer? {
        var out: CVPixelBuffer?
        let attrs: [String: Any] = [kCVPixelBufferIOSurfacePropertiesKey as String: [:]]
        guard CVPixelBufferCreate(nil, width, height, kCVPixelFormatType_32BGRA, attrs as CFDictionary, &out) == kCVReturnSuccess else { return nil }
        return out
    }

    static func render(base: CVPixelBuffer, width: Int, height: Int, windows: [EGFXGraphics.RailWindow], title: String, step: Int) -> CVPixelBuffer? {
        guard CVPixelBufferGetWidth(base) == width, CVPixelBufferGetHeight(base) == height,
              let pb = makeBuffer(width: width, height: height) else { return nil }
        CVPixelBufferLockBaseAddress(base, .readOnly)
        CVPixelBufferLockBaseAddress(pb, [])
        let srcRow = CVPixelBufferGetBytesPerRow(base), dstRow = CVPixelBufferGetBytesPerRow(pb)
        if let s = CVPixelBufferGetBaseAddress(base), let d = CVPixelBufferGetBaseAddress(pb) {
            for y in 0..<height { memcpy(d + y * dstRow, s + y * srcRow, min(srcRow, dstRow)) }
        }
        CVPixelBufferUnlockBaseAddress(base, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, []) }
        guard let ctx = CGContext(data: CVPixelBufferGetBaseAddress(pb), width: width, height: height, bitsPerComponent: 8,
                                  bytesPerRow: CVPixelBufferGetBytesPerRow(pb), space: CGColorSpaceCreateDeviceRGB(),
                                  bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue) else { return nil }
        let scale = max(1, CGFloat(height) / 900)
        let font = CTFontCreateUIFontForLanguage(.system, 22 * scale, nil)!
        let text = CTLineCreateWithAttributedString(NSAttributedString(string: title, attributes: [
            NSAttributedString.Key(kCTFontAttributeName as String): font,
            NSAttributedString.Key(kCTForegroundColorAttributeName as String): CGColor(gray: 1, alpha: 0.95),
        ]))
        let textWidth = CGFloat(CTLineGetTypographicBounds(text, nil, nil, nil))
        for w in windows where w.height >= Int(120 * scale) && w.width >= Int(textWidth) + 40 {
            // CoreGraphics is bottom-up; window rects are top-down.
            let cx = CGFloat(w.x) + CGFloat(w.width) / 2
            let cy = CGFloat(height) - (CGFloat(w.y) + CGFloat(w.height) / 2)
            let spokes = 12
            for i in 0..<spokes {
                let angle = -CGFloat(i) * 2 * .pi / CGFloat(spokes) + .pi / 2
                let age = (i - step % spokes + spokes) % spokes
                ctx.setStrokeColor(CGColor(gray: 1, alpha: 1 - CGFloat(age) / CGFloat(spokes) * 0.85))
                ctx.setLineWidth(3.5 * scale)
                ctx.setLineCap(.round)
                let c = CGPoint(x: cx, y: cy + 28 * scale)
                ctx.move(to: CGPoint(x: c.x + cos(angle) * 9 * scale, y: c.y + sin(angle) * 9 * scale))
                ctx.addLine(to: CGPoint(x: c.x + cos(angle) * 18 * scale, y: c.y + sin(angle) * 18 * scale))
                ctx.strokePath()
            }
            ctx.textPosition = CGPoint(x: cx - textWidth / 2, y: cy - 22 * scale)
            CTLineDraw(text, ctx)
        }
        return pb
    }
}
