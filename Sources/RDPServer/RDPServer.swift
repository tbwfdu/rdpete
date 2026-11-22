import Foundation
import Darwin
import Security
import RDPCore

public struct SessionSummary: Equatable, Sendable {
    public var clientName: String
    public var address: String
    public var user: String
    public var security: String
    public var resolution: String
    public var codec: String
    public var app: String
    public var started: Date
}

public enum ServerState: Equatable, Sendable {
    case stopped
    case listening(port: UInt16)
    case failed(String)
}

public struct ServerStatus: Equatable, Sendable {
    public var state: ServerState = .stopped
    public var session: SessionSummary?
    public var certificateFingerprint: String = ""
    /// The download page's address while it is being served.
    public var webPortalURL: String = ""
    public init() {}
}

/// Accepts connections, enforces a single active session, and rate-limits failed logons.
public final class RDPServer {
    public private(set) var config: ServerConfig
    private let credentials: CredentialStore
    private var identity: ServerIdentity?
    private var listenFD: Int32 = -1
    private var acceptThread: Thread?
    private var portal: WebPortal?
    private let lock = NSLock()
    private var connections: [UUID: RDPConnection] = [:]
    private var activeSession: RDPConnection?
    private var failures: [String: [Date]] = [:]
    private let maxPendingHandshakes = 8
    private let callbackQueue = DispatchQueue(label: "rdpete.server.status")
    let privacy = PrivacyManager()

    public private(set) var status = ServerStatus()
    /// Called on the main queue whenever the status changes.
    public var onStatusChange: ((ServerStatus) -> Void)?

    public init(config: ServerConfig, credentials: CredentialStore) {
        self.config = config
        self.credentials = credentials
    }

    public var certificateFingerprint: String { identity?.sha256Fingerprint ?? "" }

    // MARK: Start / stop

    public func start() throws {
        stop()
        Log.minimumLevel = config.verboseLogging ? .debug : .info
        let id = try ServerIdentity.loadOrCreate(directory: config.dataDirectory, customPath: config.certificatePath,
                                                 customPassword: CertificatePassword.load(), extraNames: config.certificateNames)
        identity = id
        Log.info("TLS certificate \(id.subject) SHA-256 \(id.sha256Fingerprint)")
        if config.requireNLA && credentials.ntHash(for: config.username) == nil {
            Log.warning("NLA is required but no password is set for \(config.username); clients will be refused")
        }

        let fd = try RDPServer.makeListener(address: config.bindAddress, port: config.port)
        listenFD = fd
        let t = Thread { [weak self] in self?.acceptLoop(fd) }
        t.name = "rdpete.accept"
        t.start()
        acceptThread = t
        if !config.testPattern { ConsoleMonitor.shared.start() }
        Log.info("listening on \(config.bindAddress):\(config.port)")
        var portalURL = ""
        if config.webPortal {
            // The portal is optional: a failure is logged and RDP keeps running.
            do {
                let publisher = try RDPPublisher.loadOrCreate(directory: config.dataDirectory)
                let p = WebPortal(server: self, config: config, identity: id, publisher: publisher, credentials: credentials)
                try p.start()
                portal = p
                portalURL = "https://\(ProcessInfo.processInfo.hostName):\(config.webPortalPort)/"
            } catch {
                Log.error("web portal not started: \(error)")
            }
        }
        updateStatus {
            $0.state = .listening(port: self.config.port); $0.certificateFingerprint = id.sha256Fingerprint
            $0.webPortalURL = portalURL
        }
    }

    public func stop() {
        portal?.stop()
        portal = nil
        if listenFD >= 0 {
            Darwin.shutdown(listenFD, SHUT_RDWR)
            Darwin.close(listenFD)
            listenFD = -1
            Log.info("listener stopped")
        }
        lock.lock()
        let all = Array(connections.values)
        lock.unlock()
        for c in all { c.terminate(errorInfo: ShareControl.errinfoRPCInitiatedDisconnect, wait: true) }
        privacy.shutdown()
        updateStatus { $0.state = .stopped; $0.session = nil; $0.webPortalURL = "" }
    }

    public func update(config: ServerConfig) throws {
        let wasRunning = listenFD >= 0
        self.config = config
        if wasRunning { try start() }
    }

    public func disconnectSession() {
        lock.lock(); let s = activeSession; lock.unlock()
        s?.terminate(errorInfo: ShareControl.errinfoRPCInitiatedDisconnect, wait: false)
    }

    static func makeListener(address: String, port: UInt16) throws -> Int32 {
        let loopbackOnly = address == "127.0.0.1" || address == "localhost"
        let fd = socket(loopbackOnly ? AF_INET : AF_INET6, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TransportError.io("socket: \(String(cString: strerror(errno)))") }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        let rc: Int32
        if loopbackOnly {
            var a = sockaddr_in()
            a.sin_family = sa_family_t(AF_INET)
            a.sin_port = port.bigEndian
            a.sin_addr.s_addr = inet_addr("127.0.0.1")
            rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        } else {
            var off: Int32 = 0
            setsockopt(fd, Int32(IPPROTO_IPV6), IPV6_V6ONLY, &off, socklen_t(MemoryLayout<Int32>.size))
            var a = sockaddr_in6()
            a.sin6_family = sa_family_t(AF_INET6)
            a.sin6_port = port.bigEndian
            a.sin6_addr = in6addr_any
            rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
        }
        guard rc == 0 else {
            let msg = String(cString: strerror(errno))
            Darwin.close(fd)
            throw TransportError.io("cannot listen on port \(port): \(msg)")
        }
        guard listen(fd, 16) == 0 else {
            Darwin.close(fd)
            throw TransportError.io("listen: \(String(cString: strerror(errno)))")
        }
        return fd
    }

    private func acceptLoop(_ fd: Int32) {
        while true {
            var addr = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let cfd = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &len) } }
            if cfd < 0 {
                if errno == EINTR { continue }
                return // listener closed
            }
            let peer = RDPServer.describe(addr)
            let host = RDPServer.host(of: addr)
            if isLockedOut(host) {
                Log.warning("\(peer): refused (too many failed logons)")
                Darwin.close(cfd)
                continue
            }
            lock.lock()
            let pending = connections.values.filter { $0 !== activeSession }.count
            lock.unlock()
            if pending >= maxPendingHandshakes {
                Log.warning("\(peer): refused (too many pending connections)")
                Darwin.close(cfd)
                continue
            }
            guard let identity else { Darwin.close(cfd); continue }
            Log.info("\(peer): connected")
            let transport = Transport(fd: cfd, peer: host)
            let conn = RDPConnection(transport: transport, server: self, config: config, identity: identity, credentials: credentials)
            lock.lock(); connections[conn.id] = conn; lock.unlock()
            let t = Thread { conn.run() }
            t.name = "rdpete.session.\(peer)"
            t.qualityOfService = .userInteractive
            t.start()
        }
    }

    static func host(of addr: sockaddr_storage) -> String {
        var a = addr
        var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let len = socklen_t(a.ss_len)
        _ = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getnameinfo($0, len, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST)
        } }
        var s = String(cString: buf)
        if s.hasPrefix("::ffff:") { s.removeFirst(7) }
        return s
    }

    static func describe(_ addr: sockaddr_storage) -> String {
        var port: UInt16 = 0
        var a = addr
        if Int32(addr.ss_family) == AF_INET {
            port = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin_port) } }
        } else if Int32(addr.ss_family) == AF_INET6 {
            port = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin6_port) } }
        }
        return "\(host(of: addr)):\(port)"
    }

    // MARK: Session bookkeeping (called by connections)

    func claim(_ c: RDPConnection) {
        privacy.cancelPendingLock()
        lock.lock()
        let previous = activeSession
        activeSession = c
        lock.unlock()
        if let previous, previous !== c {
            Log.info("new session from \(c.transport.peer) replaces the one from \(previous.transport.peer)")
            previous.terminate(errorInfo: ShareControl.errinfoDisconnectedByOtherConnection, wait: true)
        }
        connectionUpdated(c)
    }

    func connectionUpdated(_ c: RDPConnection) {
        lock.lock()
        let isActive = activeSession === c
        lock.unlock()
        guard isActive else { return }
        let i = c.info
        let summary = SessionSummary(clientName: i.clientName, address: i.clientAddress, user: i.user, security: i.security,
                                     resolution: i.geometry?.description ?? "", codec: i.codec, app: i.app, started: i.started)
        updateStatus { $0.session = summary }
    }

    func connectionEnded(_ c: RDPConnection) {
        lock.lock()
        connections[c.id] = nil
        let wasActive = activeSession === c
        if wasActive { activeSession = nil }
        lock.unlock()
        if wasActive {
            Log.info("session from \(c.transport.peer) ended")
            updateStatus { $0.session = nil }
        }
    }

    func recordAuthFailure(address: String) {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        var list = (failures[address] ?? []).filter { now.timeIntervalSince($0) < 300 }
        list.append(now)
        failures[address] = list
        if list.count >= 5 { Log.warning("\(address): locked out for 5 minutes after \(list.count) failed logons") }
    }

    func recordAuthSuccess(address: String) {
        lock.lock(); failures[address] = nil; lock.unlock()
    }

    func isLockedOut(_ address: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        let list = (failures[address] ?? []).filter { now.timeIntervalSince($0) < 300 }
        failures[address] = list.isEmpty ? nil : list
        return list.count >= 5
    }

    private func updateStatus(_ change: @escaping (inout ServerStatus) -> Void) {
        callbackQueue.async {
            change(&self.status)
            let s = self.status
            DispatchQueue.main.async { self.onStatusChange?(s) }
        }
    }
}

/// Password for a user-supplied PKCS#12, kept in the keychain.
public enum CertificatePassword {
    private static let service = "com.rdpete.server.p12"
    public static func load() -> String {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
        return String(data: d, encoding: .utf8) ?? ""
    }
    public static func save(_ password: String) {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service]
        SecItemDelete(q as CFDictionary)
        guard !password.isEmpty else { return }
        var add = q
        add[kSecValueData as String] = Data(password.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }
}
