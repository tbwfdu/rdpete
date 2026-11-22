import Foundation
import CoreMedia
import AudioToolbox
import RDPCore

/// Streams captured system audio to the client over rdpsnd (MS-RDPEA) as 16-bit PCM.
final class AudioStreamer {
    private let send: ([UInt8]) -> Void
    private let lock = NSLock()
    private let offered: [RDPSND.Format] = [.pcm48kStereo, .pcm44kStereo]
    private var formatIndex: UInt16?
    private var outputRate: Double = 48_000
    private var ready = false
    private var block: UInt8 = 0
    private var pending = 0
    private var accumulator: [Int16] = []
    private let start = Date()
    private var resamplePos: Double = 0
    private var lastInput: (Int16, Int16) = (0, 0)
    private let chunkFrames: Int

    init(send: @escaping ([UInt8]) -> Void) {
        self.send = send
        chunkFrames = 960 // 20 ms at 48 kHz
    }

    func begin() {
        send(RDPSND.serverFormats(offered))
    }

    func handle(_ message: [UInt8]) {
        guard let msg = try? RDPSND.parse(message) else { return }
        switch msg {
        case let .formats(flags, version, formats):
            Log.info("rdpsnd: client version \(version), \(formats.count) formats, flags 0x\(String(flags, radix: 16))")
            guard flags & 0x1 != 0 else { Log.info("rdpsnd: client audio not alive (playback disabled)"); return }
            guard version >= 8 else { Log.warning("rdpsnd: client version \(version) lacks Wave2; audio disabled"); return }
            if let i = formats.firstIndex(where: { $0.tag == 1 && $0.channels == 2 && $0.bitsPerSample == 16 && $0.sampleRate == 48_000 }) {
                lock.lock(); formatIndex = UInt16(i); outputRate = 48_000; lock.unlock()
            } else if let i = formats.firstIndex(where: { $0.tag == 1 && $0.channels == 2 && $0.bitsPerSample == 16 && $0.sampleRate == 44_100 }) {
                lock.lock(); formatIndex = UInt16(i); outputRate = 44_100; lock.unlock()
            } else {
                Log.warning("rdpsnd: no common PCM format")
                return
            }
            send(RDPSND.training(timestamp: timestamp()))
        case .trainingConfirm:
            lock.lock(); ready = formatIndex != nil; lock.unlock()
            Log.info("rdpsnd: audio ready (\(Int(outputRate)) Hz)")
        case .waveConfirm:
            lock.lock(); pending = max(0, pending - 1); lock.unlock()
        default:
            break
        }
    }

    func stop() {
        lock.lock(); let was = ready; ready = false; lock.unlock()
        if was { send(RDPSND.closeMessage()) }
    }

    private func timestamp() -> UInt16 { UInt16(truncatingIfNeeded: Int(Date().timeIntervalSince(start) * 1000)) }

    /// Called on the capture audio queue with float32 PCM from ScreenCaptureKit.
    func push(_ sb: CMSampleBuffer) {
        lock.lock()
        guard ready, let fmtIdx = formatIndex else { lock.unlock(); return }
        let rate = outputRate
        lock.unlock()

        guard let desc = CMSampleBufferGetFormatDescription(sb),
              let asbdPtr = CMAudioFormatDescriptionGetStreamBasicDescription(desc) else { return }
        let asbd = asbdPtr.pointee
        guard asbd.mFormatID == kAudioFormatLinearPCM, asbd.mFormatFlags & kAudioFormatFlagIsFloat != 0 else { return }
        let frames = CMSampleBufferGetNumSamples(sb)
        guard frames > 0 else { return }

        var ablSize = 0
        CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(sb, bufferListSizeNeededOut: &ablSize, bufferListOut: nil,
                                                                bufferListSize: 0, blockBufferAllocator: nil, blockBufferMemoryAllocator: nil,
                                                                flags: 0, blockBufferOut: nil)
        let ablMem = UnsafeMutableRawPointer.allocate(byteCount: ablSize, alignment: 16)
        defer { ablMem.deallocate() }
        let abl = ablMem.bindMemory(to: AudioBufferList.self, capacity: 1)
        var blockOut: CMBlockBuffer?
        guard CMSampleBufferGetAudioBufferListWithRetainedBlockBuffer(sb, bufferListSizeNeededOut: nil, bufferListOut: abl,
                                                                      bufferListSize: ablSize, blockBufferAllocator: nil,
                                                                      blockBufferMemoryAllocator: nil, flags: 0,
                                                                      blockBufferOut: &blockOut) == noErr else { return }
        let buffers = UnsafeMutableAudioBufferListPointer(abl)
        let nonInterleaved = asbd.mFormatFlags & kAudioFormatFlagIsNonInterleaved != 0
        let channels = Int(asbd.mChannelsPerFrame)

        func sample(_ ch: Int, _ i: Int) -> Float {
            if nonInterleaved {
                let b = buffers[min(ch, buffers.count - 1)]
                return b.mData!.assumingMemoryBound(to: Float.self)[i]
            }
            let b = buffers[0]
            return b.mData!.assumingMemoryBound(to: Float.self)[i * channels + min(ch, channels - 1)]
        }
        func toI16(_ f: Float) -> Int16 { Int16(max(-1, min(1, f)) * 32767) }

        let inRate = asbd.mSampleRate
        if abs(inRate - rate) < 1 {
            accumulator.reserveCapacity(accumulator.count + frames * 2)
            for i in 0..<frames {
                accumulator.append(toI16(sample(0, i)))
                accumulator.append(toI16(sample(channels > 1 ? 1 : 0, i)))
            }
        } else {
            // Linear resampling (e.g. 48 kHz capture -> 44.1 kHz client).
            let step = inRate / rate
            while resamplePos < Double(frames) {
                let i = Int(resamplePos)
                let t = Float(resamplePos - Double(i))
                for ch in 0..<2 {
                    let c = channels > 1 ? ch : 0
                    let a = i == 0 ? Float(ch == 0 ? lastInput.0 : lastInput.1) / 32767 : sample(c, i - 1)
                    let b = sample(c, min(i, frames - 1))
                    accumulator.append(toI16(a + (b - a) * t))
                }
                resamplePos += step
            }
            resamplePos -= Double(frames)
            lastInput = (toI16(sample(0, frames - 1)), toI16(sample(channels > 1 ? 1 : 0, frames - 1)))
        }

        let chunkSamples = Int(Double(chunkFrames) * rate / 48_000) * 2
        while accumulator.count >= chunkSamples {
            let chunk = Array(accumulator[0..<chunkSamples])
            accumulator.removeFirst(chunkSamples)
            lock.lock()
            if pending > 25 {          // > ~500 ms queued: drop to keep latency bounded
                lock.unlock()
                continue
            }
            pending += 1
            let blk = block
            block &+= 1
            lock.unlock()
            var bytes = [UInt8](repeating: 0, count: chunk.count * 2)
            chunk.withUnsafeBytes { src in bytes.withUnsafeMutableBytes { $0.copyMemory(from: src) } }
            let ms = UInt32(truncatingIfNeeded: Int(Date().timeIntervalSince(start) * 1000))
            send(RDPSND.wave2(timestamp: UInt16(truncatingIfNeeded: ms), formatIndex: fmtIdx, block: blk, audioTimestamp: ms, data: bytes))
        }
    }
}
