import Foundation
import SystemConfiguration
import RDPCore

/// Which IP versions the server listens on.
public enum IPVersions: String, Codable, CaseIterable, Sendable {
    case both, ipv4, ipv6

    public var title: String {
        switch self {
        case .both: return "IPv4 and IPv6"
        case .ipv4: return "IPv4 only"
        case .ipv6: return "IPv6 only"
        }
    }
}

/// A network interface the server can be restricted to.
public struct NetworkInterface: Identifiable, Hashable, Sendable {
    /// BSD name, such as "en0".
    public let name: String
    /// Name macOS shows for it, such as "Ethernet" or "Wi-Fi".
    public let displayName: String
    /// Usable addresses: IPv4 first, then global IPv6 (link-local addresses are left out).
    public let addresses: [String]
    public var id: String { name }

    public static let loopback = "lo0"

    /// Interfaces that are up and have an IPv4 or global IPv6 address, loopback excluded.
    public static func all() -> [NetworkInterface] {
        var names: [String: String] = [:]
        for i in (SCNetworkInterfaceCopyAll() as? [SCNetworkInterface]) ?? [] {
            if let bsd = SCNetworkInterfaceGetBSDName(i) as String?,
               let shown = SCNetworkInterfaceGetLocalizedDisplayName(i) as String? { names[bsd] = shown }
        }
        var v4: [String: [String]] = [:], v6: [String: [String]] = [:], order: [String] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        for p in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = p.pointee
            guard let sa = ifa.ifa_addr, ifa.ifa_flags & UInt32(IFF_UP) != 0,
                  ifa.ifa_flags & UInt32(IFF_LOOPBACK) == 0 else { continue }
            let name = String(cString: ifa.ifa_name)
            let family = Int32(sa.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let addr = String(cString: buf)
            if family == AF_INET6 && addr.lowercased().hasPrefix("fe80") { continue }
            if !order.contains(name) { order.append(name) }
            if family == AF_INET { v4[name, default: []].append(addr) } else { v6[name, default: []].append(addr) }
        }
        return order.map { n in
            NetworkInterface(name: n, displayName: names[n] ?? n, addresses: (v4[n] ?? []) + (v6[n] ?? []))
        }
    }
}

/// Opens the listening sockets for a configuration: one per IP version, optionally restricted
/// to one interface (IP_BOUND_IF, so it keeps working when the interface's address changes).
enum Listener {
    static func open(config: ServerConfig, port: UInt16) throws -> [Int32] {
        let iface = config.effectiveInterface
        let loopback = iface == NetworkInterface.loopback
        var index: UInt32 = 0
        if !iface.isEmpty && !loopback {
            index = if_nametoindex(iface)
            guard index != 0 else { throw TransportError.io("network interface \(iface) not found") }
        }
        let families: [Int32]
        switch config.ipVersions {
        case .both: families = [AF_INET, AF_INET6]
        case .ipv4: families = [AF_INET]
        case .ipv6: families = [AF_INET6]
        }
        var fds: [Int32] = []
        var lastError: Error?
        for f in families {
            do {
                fds.append(try socket(family: f, port: port, loopback: loopback, interfaceIndex: index))
            } catch {
                // With both versions selected, one may be unavailable (IPv6 turned off, say).
                Log.warning("not listening on \(f == AF_INET ? "IPv4" : "IPv6") port \(port): \(error)")
                lastError = error
            }
        }
        if fds.isEmpty { throw lastError ?? TransportError.io("no listening socket") }
        return fds
    }

    /// For the log, for example "IPv4 and IPv6 on all interfaces".
    static func describe(config: ServerConfig, port: UInt16) -> String {
        let iface = config.effectiveInterface
        let where_ = iface.isEmpty ? "all interfaces" : iface == NetworkInterface.loopback ? "loopback only" : iface
        return "port \(port), \(config.ipVersions.title) on \(where_)"
    }

    private static func socket(family: Int32, port: UInt16, loopback: Bool, interfaceIndex: UInt32) throws -> Int32 {
        let fd = Darwin.socket(family, SOCK_STREAM, 0)
        guard fd >= 0 else { throw TransportError.io("socket: \(String(cString: strerror(errno)))") }
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, socklen_t(MemoryLayout<Int32>.size))
        var idx = interfaceIndex
        let rc: Int32
        if family == AF_INET {
            if idx != 0 { setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size)) }
            var a = sockaddr_in()
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            a.sin_family = sa_family_t(AF_INET)
            a.sin_port = port.bigEndian
            a.sin_addr.s_addr = loopback ? inet_addr("127.0.0.1") : INADDR_ANY
            rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        } else {
            setsockopt(fd, Int32(IPPROTO_IPV6), IPV6_V6ONLY, &on, socklen_t(MemoryLayout<Int32>.size))
            if idx != 0 { setsockopt(fd, Int32(IPPROTO_IPV6), IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size)) }
            var a = sockaddr_in6()
            a.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            a.sin6_family = sa_family_t(AF_INET6)
            a.sin6_port = port.bigEndian
            a.sin6_addr = loopback ? in6addr_loopback : in6addr_any
            rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size)) } }
        }
        guard rc == 0 else {
            let msg = String(cString: strerror(errno))
            Darwin.close(fd)
            throw TransportError.io("cannot listen on port \(port): \(msg)")
        }
        guard listen(fd, 16) == 0 else {
            let msg = String(cString: strerror(errno))
            Darwin.close(fd)
            throw TransportError.io("listen: \(msg)")
        }
        return fd
    }
}
