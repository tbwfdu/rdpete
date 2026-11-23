import Foundation

/// MS-RDPEGDI 2.2.2.5.1 planar bitmap codec: lossless RGB planes, each scanline after the first
/// stored as the difference from the one above, then run-length encoded. Every EGFX client
/// supports it, and it shrinks screen content (text, flat colour) many times over raw pixels.
public enum Planar {
    /// Format header: RLE (0x10) and no alpha plane (0x20); colour loss level 0 (plain RGB).
    static let headerRLENoAlpha: UInt8 = 0x30
    static let headerRLE: UInt8 = 0x10
    static let headerNoAlpha: UInt8 = 0x20

    /// Encodes a BGRA (XRGB little-endian) region. `stride` is the source row length in bytes.
    public static func encode(bgra: UnsafePointer<UInt8>, width: Int, height: Int, stride: Int) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(width * height / 2 + 64)
        out.append(headerRLENoAlpha)
        var row = [UInt8](repeating: 0, count: width)
        // Plane order is red, green, blue; BGRA byte offsets 2, 1, 0.
        for channel in [2, 1, 0] {
            for y in 0..<height {
                let cur = bgra + y * stride + channel
                if y == 0 {
                    for x in 0..<width { row[x] = cur[x * 4] }
                } else {
                    let above = cur - stride
                    for x in 0..<width {
                        let d = Int8(truncatingIfNeeded: cur[x * 4] &- above[x * 4])
                        row[x] = d >= 0 ? UInt8(d) << 1 : UInt8(-Int(d) * 2 - 1)
                    }
                }
                encodeScanline(row, into: &out)
            }
        }
        return out
    }

    /// Largest bitmap RDPete sends as one planar image; bigger regions are split into tiles of
    /// this size, as Microsoft's and FreeRDP's servers do.
    public static let maxTile = 64

    /// Run-length encodes one scanline of (delta-coded) plane values (MS-RDPEGDI 2.2.2.5.1.1).
    /// Each segment is a control byte (run length << 4 | raw count), the raw bytes, then a run
    /// repeating the last value written; run fields 1 and 2 mean runs of 16+ and 32+ with no raw bytes.
    static func encodeScanline(_ v: [UInt8], into out: inout [UInt8]) {
        let n = v.count
        var last: UInt8 = 0
        var rawStart = 0
        var x = 0
        while x < n {
            let c = v[x]
            var r = 1
            while x + r < n && v[x + r] == c { r += 1 }
            let pending = x - rawStart
            // A scanline always starts with a raw byte: Windows App closes the graphics channel
            // on a run with no raw byte before it (FreeRDP's encoder never sends one either).
            if x > 0 && pending == 0 && c == last && r >= 3 {
                emitRun(r, value: c, into: &out)
                x += r
                rawStart = x
            } else if r >= 4 {
                // c ends the raw bytes and the rest of the run repeats it.
                emit(raw: v[rawStart...x], run: r - 1, into: &out)
                last = c
                x += r
                rawStart = x
            } else {
                x += r
            }
        }
        if rawStart < n { emit(raw: v[rawStart..<n], run: 0, into: &out) }
    }

    private static func emit(raw: ArraySlice<UInt8>, run: Int, into out: inout [UInt8]) {
        var raw = raw
        while raw.count > 15 {
            out.append(0x0F)
            out.append(contentsOf: raw.prefix(15))
            raw = raw.dropFirst(15)
        }
        guard let value = raw.last else { emitRun(run, value: 0, into: &out); return }
        var first = min(run, 15)
        // Leave 0 or at least 3 for emitRun, so the remainder is still a run.
        if run - first > 0 && run - first < 3 { first = run - 3 }
        if first < 3 { first = 0 }
        out.append(UInt8(first << 4) | UInt8(raw.count))
        out.append(contentsOf: raw)
        emitRun(run - first, value: value, into: &out)
    }

    /// A run with no raw bytes; `value` is the last value written, which the run repeats.
    private static func emitRun(_ count: Int, value: UInt8, into out: inout [UInt8]) {
        var run = count
        while run > 0 {
            if run >= 47 {
                out.append(0x2F); run -= 47
            } else if run >= 32 {
                out.append(0x20 | UInt8(run - 32)); run = 0
            } else if run >= 16 {
                out.append(0x10 | UInt8(run - 16)); run = 0
            } else if run >= 3 {
                out.append(UInt8(run << 4)); run = 0
            } else {
                out.append(UInt8(run))
                for _ in 0..<run { out.append(value) }
                run = 0
            }
        }
    }

    public enum DecodeError: Error { case truncated, unsupported(UInt8), overrun, runAtScanlineStart }

    /// Decodes to top-down BGRA (alpha 0xFF). Supports colour loss level 0 without subsampling,
    /// with or without RLE and alpha, which is what RDPete sends.
    public static func decode(_ data: [UInt8], width: Int, height: Int) throws -> [UInt8] {
        guard let header = data.first else { throw DecodeError.truncated }
        guard header & 0x0F == 0 else { throw DecodeError.unsupported(header) }
        let rle = header & headerRLE != 0
        let hasAlpha = header & headerNoAlpha == 0
        var out = [UInt8](repeating: 0xFF, count: width * height * 4)
        var pos = 1
        let channels = hasAlpha ? [3, 2, 1, 0] : [2, 1, 0]
        for channel in channels {
            var plane = [UInt8](repeating: 0, count: width * height)
            if rle {
                for y in 0..<height {
                    var x = 0
                    var value: UInt8 = 0
                    var line = [UInt8](repeating: 0, count: width)
                    while x < width {
                        guard pos < data.count else { throw DecodeError.truncated }
                        let control = data[pos]; pos += 1
                        var run = Int(control >> 4), raw = Int(control & 0x0F)
                        // Be as strict as Windows App: a scanline must start with a raw byte.
                        if x == 0 && (raw == 0 || run == 1 || run == 2) { throw DecodeError.runAtScanlineStart }
                        if run == 1 { run = 16 + raw; raw = 0 } else if run == 2 { run = 32 + raw; raw = 0 }
                        guard x + raw + run <= width else { throw DecodeError.overrun }
                        guard pos + raw <= data.count else { throw DecodeError.truncated }
                        for _ in 0..<raw { value = data[pos]; pos += 1; line[x] = value; x += 1 }
                        for _ in 0..<run { line[x] = value; x += 1 }
                    }
                    for x in 0..<width {
                        if y == 0 {
                            plane[x] = line[x]
                        } else {
                            let v = line[x]
                            let delta = v & 1 == 0 ? Int(v >> 1) : -(Int(v >> 1) + 1)
                            plane[y * width + x] = plane[(y - 1) * width + x] &+ UInt8(truncatingIfNeeded: delta)
                        }
                    }
                }
            } else {
                guard pos + width * height <= data.count else { throw DecodeError.truncated }
                for i in 0..<(width * height) { plane[i] = data[pos + i] }
                pos += width * height
            }
            for i in 0..<(width * height) { out[i * 4 + channel] = plane[i] }
        }
        return out
    }
}
