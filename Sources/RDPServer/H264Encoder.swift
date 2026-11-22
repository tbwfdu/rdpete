import Foundation
import VideoToolbox
import CoreMedia

/// Low-latency hardware H.264 encoder producing Annex B access units for AVC420.
final class H264Encoder {
    struct Output {
        var annexB: [UInt8]
        var isKeyframe: Bool
    }

    private var session: VTCompressionSession?
    let width: Int
    let height: Int
    private let onOutput: (Output?) -> Void

    init(width: Int, height: Int, fps: Int, bitrateMbps: Double, profile: H264Profile, onOutput: @escaping (Output?) -> Void) throws {
        self.width = width
        self.height = height
        self.onOutput = onOutput

        func create(lowLatency: Bool) -> VTCompressionSession? {
            var spec: [CFString: Any] = [kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: true]
            if lowLatency { spec[kVTVideoEncoderSpecification_EnableLowLatencyRateControl] = true }
            var s: VTCompressionSession?
            let st = VTCompressionSessionCreate(allocator: nil, width: Int32(width), height: Int32(height),
                                                codecType: kCMVideoCodecType_H264, encoderSpecification: spec as CFDictionary,
                                                imageBufferAttributes: nil, compressedDataAllocator: nil,
                                                outputCallback: nil, refcon: nil, compressionSessionOut: &s)
            return st == noErr ? s : nil
        }
        guard let s = create(lowLatency: true) ?? create(lowLatency: false) else {
            throw NSError(domain: "RDPete", code: 2, userInfo: [NSLocalizedDescriptionKey: "cannot create H.264 encoder for \(width)x\(height)"])
        }
        session = s

        let profileLevel: CFString
        switch profile {
        case .baseline: profileLevel = kVTProfileLevel_H264_ConstrainedBaseline_AutoLevel
        case .main: profileLevel = kVTProfileLevel_H264_Main_AutoLevel
        case .high: profileLevel = kVTProfileLevel_H264_High_AutoLevel
        }
        let bitrate = Int(bitrateMbps * 1_000_000)
        let props: [CFString: Any] = [
            kVTCompressionPropertyKey_RealTime: true,
            kVTCompressionPropertyKey_AllowFrameReordering: false,
            kVTCompressionPropertyKey_ProfileLevel: profileLevel,
            kVTCompressionPropertyKey_AverageBitRate: bitrate,
            kVTCompressionPropertyKey_ExpectedFrameRate: fps,
            kVTCompressionPropertyKey_MaxKeyFrameInterval: fps * 600,
            kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration: 600,
            kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality: true,
            kVTCompressionPropertyKey_ColorPrimaries: kCVImageBufferColorPrimaries_ITU_R_709_2,
            kVTCompressionPropertyKey_TransferFunction: kCVImageBufferTransferFunction_ITU_R_709_2,
            kVTCompressionPropertyKey_YCbCrMatrix: kCVImageBufferYCbCrMatrix_ITU_R_709_2,
        ]
        for (k, v) in props {
            let st = VTSessionSetProperty(s, key: k, value: v as CFTypeRef)
            if st != noErr { Log.debug("encoder property \(k) not applied (\(st))") }
        }
        // Cap bursts at ~1.5x the average over one second.
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_DataRateLimits,
                             value: [Int(Double(bitrate) * 1.5 / 8), 1] as CFArray)
        if profile != .baseline {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_H264EntropyMode, value: kVTH264EntropyMode_CABAC)
        }
        VTCompressionSessionPrepareToEncodeFrames(s)
        Log.info("H.264 encoder \(width)x\(height) \(profile.rawValue) \(bitrateMbps) Mbit/s \(fps) fps")
    }

    deinit { invalidate() }

    func invalidate() {
        if let s = session {
            VTCompressionSessionCompleteFrames(s, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(s)
        }
        session = nil
    }

    func encode(_ pixelBuffer: CVPixelBuffer, pts: CMTime, forceKeyframe: Bool) {
        guard let s = session else { onOutput(nil); return }
        let opts: CFDictionary? = forceKeyframe ? [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary : nil
        let st = VTCompressionSessionEncodeFrame(s, imageBuffer: pixelBuffer, presentationTimeStamp: pts,
                                                 duration: .invalid, frameProperties: opts, infoFlagsOut: nil) { [weak self] status, flags, sb in
            guard let self else { return }
            guard status == noErr, !flags.contains(.frameDropped), let sb, let out = H264Encoder.annexB(sb) else {
                self.onOutput(nil)
                return
            }
            self.onOutput(out)
        }
        if st != noErr {
            Log.warning("H.264 encode failed: \(st)")
            onOutput(nil)
        }
    }

    /// Converts an AVCC sample buffer into Annex B, prefixing SPS/PPS on keyframes.
    static func annexB(_ sb: CMSampleBuffer) -> Output? {
        guard let block = CMSampleBufferGetDataBuffer(sb), let fmt = CMSampleBufferGetFormatDescription(sb) else { return nil }
        var isKey = true
        if let atts = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[CFString: Any]],
           let first = atts.first, let notSync = first[kCMSampleAttachmentKey_NotSync] as? Bool {
            isKey = !notSync
        }
        let start: [UInt8] = [0, 0, 0, 1]
        var out: [UInt8] = []
        var nalHeaderLength: Int32 = 4
        if isKey {
            var count = 0
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, parameterSetIndex: 0, parameterSetPointerOut: nil,
                                                               parameterSetSizeOut: nil, parameterSetCountOut: &count,
                                                               nalUnitHeaderLengthOut: &nalHeaderLength)
            for i in 0..<count {
                var ptr: UnsafePointer<UInt8>?
                var size = 0
                if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, parameterSetIndex: i, parameterSetPointerOut: &ptr,
                                                                      parameterSetSizeOut: &size, parameterSetCountOut: nil,
                                                                      nalUnitHeaderLengthOut: nil) == noErr, let ptr {
                    out += start
                    out.append(contentsOf: UnsafeBufferPointer(start: ptr, count: size))
                }
            }
        } else {
            CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, parameterSetIndex: 0, parameterSetPointerOut: nil,
                                                               parameterSetSizeOut: nil, parameterSetCountOut: nil,
                                                               nalUnitHeaderLengthOut: &nalHeaderLength)
        }
        var total = 0
        var dataPtr: UnsafeMutablePointer<CChar>?
        guard CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &total, dataPointerOut: &dataPtr) == noErr,
              let dataPtr else { return nil }
        // The block buffer may be non-contiguous; copy if needed.
        var bytes = [UInt8](repeating: 0, count: total)
        if CMBlockBufferIsRangeContiguous(block, atOffset: 0, length: total) {
            _ = bytes.withUnsafeMutableBytes { memcpy($0.baseAddress!, dataPtr, total) }
        } else {
            CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: total, destination: &bytes)
        }
        out.reserveCapacity(out.count + total + 16)
        let hl = Int(nalHeaderLength)
        var off = 0
        while off + hl <= total {
            var len = 0
            for i in 0..<hl { len = len << 8 | Int(bytes[off + i]) }
            off += hl
            guard len > 0, off + len <= total else { break }
            out += start
            out.append(contentsOf: bytes[off..<off + len])
            off += len
        }
        return Output(annexB: out, isKeyframe: isKey)
    }
}
