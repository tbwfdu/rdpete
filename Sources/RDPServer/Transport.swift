import Foundation
import Security
import Darwin
import RDPCore

public enum TransportError: Error, CustomStringConvertible {
    case closed
    case io(String)
    case tls(OSStatus)

    public var description: String {
        switch self {
        case .closed: return "connection closed"
        case .io(let s): return "I/O error: \(s)"
        case .tls(let s): return "TLS error \(s)"
        }
    }
}

/// A TCP connection that starts in cleartext and can be upgraded to TLS in place
/// (RDP negotiates security inside X.224 before the TLS handshake).
///
/// Thread model: one reader thread calls the read methods; any thread may call `write`.
/// SecureTransport contexts are not safe for concurrent use, so every SSL call holds `ioLock`.
/// The reader waits for readability *outside* the lock so writers are not starved.
public final class Transport {
    public let fd: Int32
    public let peer: String
    private var ssl: SSLContext?
    private let ioLock = NSLock()
    private var readBuffer: [UInt8] = []
    private var readOffset = 0
    private let closedFlag = AtomicFlag()
    private let io: IOContext
    public private(set) var bytesSent: UInt64 = 0
    public private(set) var bytesReceived: UInt64 = 0

    public init(fd: Int32, peer: String) {
        self.fd = fd
        self.peer = peer
        io = IOContext(fd: fd)
        var on: Int32 = 1
        setsockopt(fd, Int32(IPPROTO_TCP), TCP_NODELAY, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, socklen_t(MemoryLayout<Int32>.size))
        var buf: Int32 = 4 * 1024 * 1024
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &buf, socklen_t(MemoryLayout<Int32>.size))
        // A peer that stops reading must not wedge writers forever.
        var tv = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    deinit {
        if let ssl { SSLClose(ssl) }
        Darwin.close(fd)
    }

    public var isClosed: Bool { closedFlag.value }
    public var isTLS: Bool { ssl != nil }

    /// Unblocks any pending reads/writes; the reader thread then tears the session down.
    public func shutdown() {
        if closedFlag.setIfUnset() {
            Darwin.shutdown(fd, SHUT_RDWR)
        }
    }

    // MARK: TLS

    public func startTLS(identity: SecIdentity) throws {
        guard let ctx = SSLCreateContext(nil, .serverSide, .streamType) else { throw TransportError.tls(-1) }
        var st = SSLSetIOFuncs(ctx, transportRead, transportWrite)
        guard st == noErr else { throw TransportError.tls(st) }
        st = SSLSetConnection(ctx, Unmanaged.passUnretained(io).toOpaque())
        guard st == noErr else { throw TransportError.tls(st) }
        st = SSLSetCertificate(ctx, [identity] as CFArray)
        guard st == noErr else { throw TransportError.tls(st) }
        SSLSetProtocolVersionMin(ctx, .tlsProtocol1)
        SSLSetProtocolVersionMax(ctx, .tlsProtocol12)
        try handshake(ctx, allow: [])
        ssl = ctx
        var proto = SSLProtocol.sslProtocolUnknown
        SSLGetNegotiatedProtocolVersion(ctx, &proto)
        var cipher = SSLCipherSuite()
        SSLGetNegotiatedCipher(ctx, &cipher)
        Log.debug("TLS established with \(peer): protocol \(proto.rawValue) cipher 0x\(String(cipher, radix: 16))")
    }

    /// Drives SSLHandshake, waiting for socket readability whenever it would block.
    private func handshake(_ ctx: SSLContext, allow: [OSStatus]) throws {
        // Long enough for a person to answer a client's certificate prompt: Windows App on
        // macOS holds the handshake open while its "verify certificate" dialog is showing.
        let start = Date()
        let deadline = start.addingTimeInterval(90)
        var seen = (0, 0)
        // Timeline of the handshake (who sent what, when), to tell a slow client from a slow server.
        func trace(_ what: String) {
            let now = (io.bytesRead, io.bytesWritten)
            guard now != seen || what != "" else { return }
            seen = now
            Log.debug("TLS \(peer): +\(String(format: "%.2f", Date().timeIntervalSince(start))) s, read \(now.0) written \(now.1) bytes\(what)")
        }
        defer { trace(" (done)") }
        while true {
            let st = SSLHandshake(ctx)
            trace("")
            if st == noErr { return }
            if allow.contains(st) { continue }
            guard st == errSSLWouldBlock else { trace(" (error \(st))"); throw TransportError.tls(st) }
            if Date() > deadline { throw TransportError.io("TLS handshake timed out") }
            if io.takeProgress() { continue }
            try waitReadable()
        }
    }

    /// Client-side TLS (used by the probe tool). Certificate validation is skipped;
    /// returns the server's SubjectPublicKey for CredSSP binding.
    public func startClientTLS() throws -> [UInt8] {
        guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else { throw TransportError.tls(-1) }
        SSLSetIOFuncs(ctx, transportRead, transportWrite)
        SSLSetConnection(ctx, Unmanaged.passUnretained(io).toOpaque())
        SSLSetSessionOption(ctx, .breakOnServerAuth, true)
        SSLSetProtocolVersionMin(ctx, .tlsProtocol12)
        try handshake(ctx, allow: [errSSLPeerAuthCompleted])
        ssl = ctx
        var trust: SecTrust?
        SSLCopyPeerTrust(ctx, &trust)
        guard let trust, let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate], let leaf = chain.first,
              let key = SecCertificateCopyKey(leaf), let ext = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
            throw TransportError.io("no server certificate")
        }
        return Array(ext)
    }

    // MARK: Reading

    private func fill() throws {
        if readOffset > 0 && readOffset == readBuffer.count { readBuffer.removeAll(keepingCapacity: true); readOffset = 0 }
        else if readOffset > 1 << 20 { readBuffer.removeFirst(readOffset); readOffset = 0 }
        var chunk = [UInt8](repeating: 0, count: 65_536)
        if let ctx = ssl {
            while true {
                if closedFlag.value { throw TransportError.closed }
                var processed = 0
                var progressed = false
                repeat {
                    ioLock.lock()
                    let before = io.bytesRead
                    let st = chunk.withUnsafeMutableBytes { SSLRead(ctx, $0.baseAddress!, $0.count, &processed) }
                    progressed = io.bytesRead != before
                    ioLock.unlock()
                    if processed > 0 {
                        readBuffer.append(contentsOf: chunk[0..<processed])
                        bytesReceived += UInt64(processed)
                        return
                    }
                    switch st {
                    case noErr, errSSLWouldBlock: break
                    case errSSLClosedGraceful, errSSLClosedNoNotify, errSSLClosedAbort: throw TransportError.closed
                    default: throw TransportError.tls(st)
                    }
                    // SecureTransport may hold a complete record it pulled in this call; retry before waiting.
                } while progressed
                try waitReadable()
            }
        } else {
            while true {
                let n = chunk.withUnsafeMutableBytes { recv(fd, $0.baseAddress!, $0.count, 0) }
                if n > 0 {
                    readBuffer.append(contentsOf: chunk[0..<n])
                    bytesReceived += UInt64(n)
                    return
                }
                if n == 0 { throw TransportError.closed }
                if errno == EINTR { continue }
                throw closedFlag.value ? TransportError.closed : TransportError.io(String(cString: strerror(errno)))
            }
        }
    }

    private func waitReadable() throws {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        while true {
            if closedFlag.value { throw TransportError.closed }
            let r = poll(&pfd, 1, 1000)
            if r > 0 { return }
            if r < 0 && errno != EINTR { throw TransportError.io(String(cString: strerror(errno))) }
        }
    }

    public func readExact(_ n: Int) throws -> [UInt8] {
        while readBuffer.count - readOffset < n { try fill() }
        let out = Array(readBuffer[readOffset..<readOffset + n])
        readOffset += n
        return out
    }

    /// Reads one RDP PDU: either a TPKT frame or a fast-path PDU.
    public enum PDU {
        case tpkt([UInt8])
        case fastPath([UInt8])
    }

    public func readPDU() throws -> PDU {
        let first = try readExact(1)
        if first[0] == 0x03 {
            let hdr = try readExact(3)
            let len = Int(hdr[1]) << 8 | Int(hdr[2])
            guard len >= 4 else { throw ProtocolError.malformed("TPKT length \(len)") }
            return .tpkt(first + hdr + (try readExact(len - 4)))
        }
        var head = first + (try readExact(1))
        if head[1] & 0x80 != 0 { head += try readExact(1) }
        guard let total = FastPathInput.pduLength(head), total >= head.count else {
            throw ProtocolError.malformed("fast-path length")
        }
        return .fastPath(head + (try readExact(total - head.count)))
    }

    /// Reads one DER-encoded message (CredSSP TSRequest).
    public func readDER() throws -> [UInt8] {
        var head = try readExact(2)
        var len = Int(head[1])
        if head[1] & 0x80 != 0 {
            let n = Int(head[1] & 0x7F)
            guard n >= 1 && n <= 4 else { throw ProtocolError.malformed("DER length") }
            let lb = try readExact(n)
            head += lb
            len = lb.reduce(0) { $0 << 8 | Int($1) }
        }
        guard len < 1 << 20 else { throw ProtocolError.malformed("CredSSP message too large") }
        return head + (try readExact(len))
    }

    // MARK: Writing

    public func write(_ bytes: [UInt8]) throws {
        if bytes.isEmpty { return }
        if closedFlag.value { throw TransportError.closed }
        ioLock.lock(); defer { ioLock.unlock() }
        try bytes.withUnsafeBytes { raw in
            var off = 0
            let base = raw.baseAddress!
            while off < raw.count {
                if let ctx = ssl {
                    var processed = 0
                    let st = SSLWrite(ctx, base + off, raw.count - off, &processed)
                    off += processed
                    if st != noErr && st != errSSLWouldBlock { throw TransportError.tls(st) }
                } else {
                    let n = send(fd, base + off, raw.count - off, 0)
                    if n > 0 { off += n; continue }
                    if n < 0 && errno == EINTR { continue }
                    throw TransportError.io(String(cString: strerror(errno)))
                }
            }
        }
        bytesSent += UInt64(bytes.count)
    }
}

// SecureTransport I/O callbacks. The connection ref encodes fd + 1.
private func transportRead(_ conn: SSLConnectionRef, _ data: UnsafeMutableRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
    // Never block here: SecureTransport may ask for more bytes than the peer has sent (e.g. the
    // next record header while the peer waits for our reply). Blocking would hold the I/O lock and
    // deadlock the writer. Return what is available plus errSSLWouldBlock; callers poll and retry.
    let io = Unmanaged<IOContext>.fromOpaque(conn).takeUnretainedValue()
    let fd = io.fd
    let want = length.pointee
    var got = 0
    defer { io.bytesRead &+= got }
    while got < want {
        let n = recv(fd, data + got, want - got, MSG_DONTWAIT)
        if n > 0 { got += n; continue }
        length.pointee = got
        if n == 0 { return got > 0 ? noErr : errSSLClosedGraceful }
        if errno == EINTR { continue }
        if errno == EAGAIN || errno == EWOULDBLOCK { return errSSLWouldBlock }
        return errSSLClosedAbort
    }
    length.pointee = got
    return noErr
}

private func transportWrite(_ conn: SSLConnectionRef, _ data: UnsafeRawPointer, _ length: UnsafeMutablePointer<Int>) -> OSStatus {
    let io = Unmanaged<IOContext>.fromOpaque(conn).takeUnretainedValue()
    let fd = io.fd
    let want = length.pointee
    var sent = 0
    defer { io.bytesWritten &+= sent }
    while sent < want {
        let n = send(fd, data + sent, want - sent, 0)
        if n > 0 { sent += n; continue }
        if n < 0 && errno == EINTR { continue }
        // EAGAIN here means SO_SNDTIMEO expired: the peer stopped reading. Treat as fatal.
        length.pointee = sent
        return errSSLClosedAbort
    }
    length.pointee = sent
    return noErr
}

/// SecureTransport callback context. `bytesRead` lets readers tell "no data yet" from "progress made".
final class IOContext {
    let fd: Int32
    var bytesRead = 0
    var bytesWritten = 0
    private var lastSeen = 0
    init(fd: Int32) { self.fd = fd }
    func takeProgress() -> Bool { defer { lastSeen = bytesRead }; return bytesRead != lastSeen }
}

/// Tiny lock-based flag (avoids pulling in the Atomics package).
final class AtomicFlag {
    private var v = false
    private let lock = NSLock()
    var value: Bool { lock.lock(); defer { lock.unlock() }; return v }
    /// Sets the flag; returns true if this call changed it.
    func setIfUnset() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if v { return false }
        v = true
        return true
    }
}
