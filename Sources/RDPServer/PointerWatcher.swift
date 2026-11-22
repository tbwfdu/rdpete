import Foundation
import AppKit
import CPrivate
import RDPCore

/// Watches the system cursor and reports shape changes so the client can draw it locally.
final class PointerWatcher {
    private var timer: Timer?
    private var lastSeed: Int32 = -1
    private var scale: CGFloat
    private let maxSize: Int
    private let onShape: (PointerShape) -> Void

    init(scale: CGFloat, maxSize: Int, onShape: @escaping (PointerShape) -> Void) {
        self.scale = scale
        self.maxSize = maxSize
        self.onShape = onShape
    }

    func start() {
        DispatchQueue.main.async {
            self.timer = Timer.scheduledTimer(withTimeInterval: 1.0 / 30.0, repeats: true) { [weak self] _ in self?.poll() }
            self.poll()
        }
    }

    func stop() {
        DispatchQueue.main.async { self.timer?.invalidate(); self.timer = nil }
    }

    func forceResend() { DispatchQueue.main.async { self.lastSeed = -1 } }

    /// Cursor images must follow the display's backing scale after a resize.
    func setScale(_ s: CGFloat) { DispatchQueue.main.async { self.scale = s; self.lastSeed = -1 } }

    private func poll() {
        let seed = CGSCurrentCursorSeed()
        guard seed != lastSeed else { return }
        lastSeed = seed
        guard let cursor = NSCursor.currentSystem, let shape = PointerWatcher.render(cursor, scale: scale, maxSize: maxSize) else { return }
        onShape(shape)
    }

    static func render(_ cursor: NSCursor, scale requested: CGFloat, maxSize: Int) -> PointerShape? {
        let image = cursor.image
        let pts = image.size
        guard pts.width > 0, pts.height > 0 else { return nil }
        let scale = min(requested, CGFloat(maxSize) / max(pts.width, pts.height))
        let w = max(1, Int((pts.width * scale).rounded())), h = max(1, Int((pts.height * scale).rounded()))
        var pixels = [UInt8](repeating: 0, count: w * h * 4)
        let cs = CGColorSpaceCreateDeviceRGB()
        let ok = pixels.withUnsafeMutableBytes { buf -> Bool in
            guard let ctx = CGContext(data: buf.baseAddress, width: w, height: h, bitsPerComponent: 8, bytesPerRow: w * 4, space: cs,
                                      bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue) else { return false }
            let ns = NSGraphicsContext(cgContext: ctx, flipped: false)
            NSGraphicsContext.saveGraphicsState()
            NSGraphicsContext.current = ns
            image.draw(in: NSRect(x: 0, y: 0, width: w, height: h), from: .zero, operation: .copy, fraction: 1)
            NSGraphicsContext.restoreGraphicsState()
            return true
        }
        guard ok else { return nil }
        // Un-premultiply: RDP alpha cursors expect straight alpha.
        for i in stride(from: 0, to: pixels.count, by: 4) {
            let a = Int(pixels[i + 3])
            if a > 0 && a < 255 {
                for c in 0..<3 { pixels[i + c] = UInt8(min(255, Int(pixels[i + c]) * 255 / a)) }
            }
        }
        let hs = cursor.hotSpot
        return PointerShape(width: w, height: h,
                            hotX: min(w - 1, Int((hs.x * scale).rounded())),
                            hotY: min(h - 1, Int((hs.y * scale).rounded())),
                            bgra: pixels)
    }
}

/// LRU mapping of pointer shapes to client cache slots.
struct PointerCache {
    private var slots: [Int: Int] = [:]      // shape hash -> slot
    private var order: [Int] = []            // hashes, most recent last
    let capacity: Int

    init(capacity: Int) { self.capacity = max(1, min(capacity, 64)) }

    /// Returns (slot, alreadyCached).
    mutating func slot(for shape: PointerShape) -> (UInt16, Bool) {
        var h = Hasher()
        h.combine(shape.width); h.combine(shape.height); h.combine(shape.hotX); h.combine(shape.hotY)
        h.combine(shape.bgra)
        let key = h.finalize()
        if let s = slots[key] {
            order.removeAll { $0 == key }
            order.append(key)
            return (UInt16(s), true)
        }
        var slot = slots.count
        if slots.count >= capacity, let evict = order.first {
            order.removeFirst()
            slot = slots.removeValue(forKey: evict) ?? 0
        }
        slots[key] = slot
        order.append(key)
        return (UInt16(slot), false)
    }
}
