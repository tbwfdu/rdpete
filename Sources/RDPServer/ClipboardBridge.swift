import Foundation
import AppKit
import RDPCore

/// Bidirectional text and image clipboard over cliprdr (MS-RDPECLIP).
final class ClipboardBridge {
    private let send: ([UInt8]) -> Void
    private var timer: Timer?
    private var lastChangeCount = -1
    private var ourChangeCount = -1
    private var longNames = false
    private var requestedFormat: UInt32?
    private var clientReady = false
    private let lock = NSLock()

    init(send: @escaping ([UInt8]) -> Void) { self.send = send }

    func begin() {
        send(CLIPRDR.capabilities())
        send(CLIPRDR.monitorReady())
        DispatchQueue.main.async {
            self.lastChangeCount = NSPasteboard.general.changeCount
            self.timer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] _ in self?.poll() }
        }
    }

    func stop() {
        DispatchQueue.main.async { self.timer?.invalidate(); self.timer = nil }
    }

    // MARK: Mac -> client

    private func poll() {
        let pb = NSPasteboard.general
        guard pb.changeCount != lastChangeCount else { return }
        lastChangeCount = pb.changeCount
        guard pb.changeCount != ourChangeCount, clientReady else { return }
        var formats: [CLIPRDR.Format] = []
        if pb.string(forType: .string) != nil {
            formats.append(.init(id: CLIPRDR.cfUnicodeText))
            formats.append(.init(id: CLIPRDR.cfText))
        }
        if pb.data(forType: .png) != nil || pb.data(forType: .tiff) != nil {
            formats.append(.init(id: CLIPRDR.cfDIB))
        }
        guard !formats.isEmpty else { return }
        lock.lock(); let ln = longNames; lock.unlock()
        send(CLIPRDR.formatList(formats, longNames: ln))
    }

    private func provide(_ format: UInt32) -> [UInt8]? {
        // NSPasteboard reads are thread-safe; avoid hopping to main (it may be waiting on us).
        var result: [UInt8]?
        do {
            let pb = NSPasteboard.general
            switch format {
            case CLIPRDR.cfUnicodeText:
                if let s = pb.string(forType: .string) { result = CLIPRDR.unicodeText(s) }
            case CLIPRDR.cfText:
                if let s = pb.string(forType: .string) {
                    let norm = s.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\n", with: "\r\n")
                    result = Array(norm.data(using: .windowsCP1252, allowLossyConversion: true) ?? Data()) + [0]
                }
            case CLIPRDR.cfDIB:
                let data = pb.data(forType: .png) ?? pb.data(forType: .tiff)
                if let data, let rep = NSBitmapImageRep(data: data), let cg = rep.cgImage { result = DIB.encode(cg) }
            default:
                break
            }
        }
        return result
    }

    // MARK: Client -> Mac

    func handle(_ message: [UInt8]) {
        lock.lock(); let ln = longNames; lock.unlock()
        guard let msg = try? CLIPRDR.parse(message, longNames: ln) else { return }
        switch msg {
        case .capabilities(let flags):
            lock.lock(); longNames = flags & CLIPRDR.useLongFormatNames != 0; lock.unlock()
            DispatchQueue.main.async { self.clientReady = true; self.lastChangeCount = -1 }
        case .formatList(let formats):
            send(CLIPRDR.formatListResponse(ok: true))
            DispatchQueue.main.async { self.clientReady = true }
            let ids = Set(formats.map(\.id))
            let want: UInt32? = ids.contains(CLIPRDR.cfUnicodeText) ? CLIPRDR.cfUnicodeText
                : ids.contains(CLIPRDR.cfDIBV5) ? CLIPRDR.cfDIBV5
                : ids.contains(CLIPRDR.cfDIB) ? CLIPRDR.cfDIB
                : ids.contains(CLIPRDR.cfText) ? CLIPRDR.cfText : nil
            if let want {
                lock.lock(); requestedFormat = want; lock.unlock()
                send(CLIPRDR.formatDataRequest(want))
            }
        case .formatDataRequest(let id):
            send(CLIPRDR.formatDataResponse(provide(id)))
        case let .formatDataResponse(ok, data):
            lock.lock(); let fmt = requestedFormat; requestedFormat = nil; lock.unlock()
            guard ok, let fmt else { return }
            DispatchQueue.main.async { self.apply(format: fmt, data: data) }
        case .formatListResponse:
            break
        case .other(let t):
            Log.debug("cliprdr: ignoring message type \(t)")
        }
    }

    private func apply(format: UInt32, data: [UInt8]) {
        let pb = NSPasteboard.general
        switch format {
        case CLIPRDR.cfUnicodeText:
            pb.clearContents()
            pb.setString(CLIPRDR.string(fromUnicodeText: data), forType: .string)
        case CLIPRDR.cfText:
            let s = String(data: Data(data.prefix { $0 != 0 }), encoding: .windowsCP1252) ?? ""
            pb.clearContents()
            pb.setString(s.replacingOccurrences(of: "\r\n", with: "\n"), forType: .string)
        case CLIPRDR.cfDIB, CLIPRDR.cfDIBV5:
            guard let image = DIB.decode(data) else { Log.warning("cliprdr: unreadable bitmap"); return }
            let rep = NSBitmapImageRep(cgImage: image)
            guard let png = rep.representation(using: .png, properties: [:]) else { return }
            pb.clearContents()
            pb.setData(png, forType: .png)
            if let tiff = rep.tiffRepresentation { pb.setData(tiff, forType: .tiff) }
        default:
            return
        }
        ourChangeCount = pb.changeCount
        lastChangeCount = pb.changeCount
    }
}

/// Windows device-independent bitmaps (BITMAPINFOHEADER / BITMAPV5HEADER + pixels).
enum DIB {
    static func encode(_ image: CGImage) -> [UInt8]? {
        let w = image.width, h = image.height
        guard w > 0, h > 0, w * h < 64 * 1024 * 1024 else { return nil }
        var pixels = [UInt8](repeating: 0, count: w * h * 4)
        let ok = pixels.withUnsafeMutableBytes { buf -> Bool in
            guard let ctx = CGContext(data: buf.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4,
                                      space: CGColorSpaceCreateDeviceRGB(),
                                      bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue) else { return false }
            // Draw flipped so memory ends up bottom-up as DIBs expect.
            ctx.translateBy(x: 0, y: CGFloat(h))
            ctx.scaleBy(x: 1, y: -1)
            ctx.draw(image, in: CGRect(x: 0, y: 0, width: w, height: h))
            return true
        }
        guard ok else { return nil }
        var wr = ByteWriter(capacity: 40 + pixels.count)
        wr.u32le(40); wr.i32le(Int32(w)); wr.i32le(Int32(h)); wr.u16le(1); wr.u16le(32)
        wr.u32le(0); wr.u32le(UInt32(pixels.count)); wr.u32le(2835); wr.u32le(2835); wr.u32le(0); wr.u32le(0)
        wr.append(pixels)
        return wr.bytes
    }

    static func decode(_ data: [UInt8]) -> CGImage? {
        var r = ByteReader(data)
        guard let hdrSize = try? r.u32le(), hdrSize >= 40, let w32 = try? r.i32le(), let h32 = try? r.i32le(),
              (try? r.u16le()) != nil, let bpp = try? r.u16le(), let compression = try? r.u32le() else { return nil }
        let w = Int(w32), h = Int(abs(h32))
        let bottomUp = h32 > 0
        guard w > 0, h > 0, w * h < 64 * 1024 * 1024, bpp == 32 || bpp == 24, compression == 0 || compression == 3 else { return nil }
        var offset = Int(hdrSize)
        if compression == 3 && hdrSize == 40 { offset += 12 } // BI_BITFIELDS masks follow a v1 header
        let srcStride = ((w * Int(bpp) / 8) + 3) & ~3
        guard data.count >= offset + srcStride * h else { return nil }
        var out = [UInt8](repeating: 0, count: w * h * 4)
        for y in 0..<h {
            let srcRow = offset + (bottomUp ? (h - 1 - y) : y) * srcStride
            for x in 0..<w {
                let s = srcRow + x * Int(bpp) / 8
                let d = (y * w + x) * 4
                out[d] = data[s]; out[d + 1] = data[s + 1]; out[d + 2] = data[s + 2]
                out[d + 3] = bpp == 32 ? data[s + 3] : 0xFF
            }
        }
        // Many apps write 32bpp DIBs with a zero alpha channel; treat all-zero alpha as opaque.
        if bpp == 32 && !stride(from: 3, to: out.count, by: 4).contains(where: { out[$0] != 0 }) {
            for i in stride(from: 3, to: out.count, by: 4) { out[i] = 0xFF }
        }
        guard let provider = CGDataProvider(data: Data(out) as CFData) else { return nil }
        return CGImage(width: w, height: h, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: w * 4,
                       space: CGColorSpaceCreateDeviceRGB(),
                       bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.first.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
                       provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
    }
}
