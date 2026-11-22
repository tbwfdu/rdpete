import XCTest
@testable import RDPServer

final class ListenerTests: XCTestCase {
    private func port(of fd: Int32) -> UInt16 {
        var a = sockaddr_storage()
        var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
        _ = withUnsafeMutablePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &len) } }
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt16(bigEndian: $0.pointee.sin_port) } }
    }

    /// Connects to 127.0.0.1 with a short timeout; true if the connection was accepted.
    private func canConnect(_ port: UInt16) -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        var a = sockaddr_in()
        a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        a.sin_family = sa_family_t(AF_INET)
        a.sin_port = port.bigEndian
        a.sin_addr.s_addr = inet_addr("127.0.0.1")
        let rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        if rc == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        guard poll(&pfd, 1, 1000) == 1 else { return false }
        var err: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len)
        return err == 0
    }

    func testFamilies() throws {
        var cfg = ServerConfig()
        cfg.listenInterface = "lo0"
        cfg.ipVersions = .ipv4
        var fds = try Listener.open(config: cfg, port: 0)
        XCTAssertEqual(fds.count, 1)
        XCTAssertTrue(canConnect(port(of: fds[0])))
        fds.forEach { close($0) }

        cfg.ipVersions = .both
        fds = try Listener.open(config: cfg, port: 0)
        XCTAssertEqual(fds.count, 2)
        fds.forEach { close($0) }
    }

    func testInterfaceRestriction() throws {
        // Bound to a real interface, a loopback connection must not be accepted.
        guard let other = NetworkInterface.all().first else { throw XCTSkip("no network interface") }
        var cfg = ServerConfig()
        cfg.listenInterface = other.name
        cfg.ipVersions = .ipv4
        let fds = try Listener.open(config: cfg, port: 0)
        defer { fds.forEach { close($0) } }
        XCTAssertFalse(canConnect(port(of: fds[0])))
    }

    func testLegacyLoopbackAndMissingInterface() {
        var cfg = ServerConfig()
        cfg.bindAddress = "127.0.0.1"
        XCTAssertEqual(cfg.effectiveInterface, "lo0")
        cfg.listenInterface = "zz9"
        XCTAssertThrowsError(try Listener.open(config: cfg, port: 0))
    }
}
