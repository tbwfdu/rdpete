import Foundation

/// Just enough HTTP/1.1 for RDPete's download portal: GET/HEAD, no bodies, one request per connection.
public struct HTTPRequest: Equatable {
    public let method: String
    public let path: String
    public let query: [String: String]
    /// Header names in lower case.
    public let headers: [String: String]

    public static let maxHeadSize = 16 * 1024

    /// Parses the request head (everything before the blank line).
    public static func parse(_ head: [UInt8]) throws -> HTTPRequest {
        guard let text = String(bytes: head, encoding: .utf8) ?? String(bytes: head, encoding: .isoLatin1) else {
            throw ProtocolError.malformed("HTTP head")
        }
        var lines = text.components(separatedBy: "\r\n")
        let parts = lines.removeFirst().split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count == 3, parts[2].hasPrefix("HTTP/1.") else { throw ProtocolError.malformed("HTTP request line") }
        var headers: [String: String] = [:]
        for line in lines where !line.isEmpty {
            guard let colon = line.firstIndex(of: ":") else { throw ProtocolError.malformed("HTTP header") }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            headers[name] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let target = String(parts[1])
        let pathPart = target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
        var query: [String: String] = [:]
        if pathPart.count == 2 {
            for pair in pathPart[1].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
                let decode = { (s: Substring) in s.replacingOccurrences(of: "+", with: " ").removingPercentEncoding ?? "" }
                query[decode(kv[0])] = kv.count == 2 ? decode(kv[1]) : ""
            }
        }
        guard let path = String(pathPart[0]).removingPercentEncoding, path.hasPrefix("/") else {
            throw ProtocolError.malformed("HTTP path")
        }
        return HTTPRequest(method: String(parts[0]), path: path, query: query, headers: headers)
    }

    /// User name and password from an Authorization: Basic header.
    public var basicCredentials: (user: String, password: String)? {
        guard let auth = headers["authorization"], auth.lowercased().hasPrefix("basic "),
              let data = Data(base64Encoded: String(auth.dropFirst(6)).trimmingCharacters(in: .whitespaces)),
              let s = String(data: data, encoding: .utf8), let colon = s.firstIndex(of: ":") else { return nil }
        return (String(s[..<colon]), String(s[s.index(after: colon)...]))
    }

    /// A cookie's value from the Cookie header.
    public func cookie(_ name: String) -> String? {
        guard let header = headers["cookie"] else { return nil }
        for part in header.split(separator: ";") {
            let kv = part.split(separator: "=", maxSplits: 1)
            if kv.count == 2, kv[0].trimmingCharacters(in: .whitespaces) == name {
                return kv[1].trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    /// Whether the client wants the connection kept open (HTTP/1.1 default).
    public var keepAlive: Bool { headers["connection"]?.lowercased().contains("close") != true }

    /// Host name from the Host header without the port, if it is a plausible host name or address.
    public var hostName: String? {
        guard var h = headers["host"], !h.isEmpty else { return nil }
        if h.hasPrefix("[") {
            guard let end = h.firstIndex(of: "]") else { return nil }
            h = String(h[...end])
        } else if let colon = h.lastIndex(of: ":") {
            h = String(h[..<colon])
        }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:[]")
        guard !h.isEmpty, h.count <= 253, h.unicodeScalars.allSatisfy(allowed.contains) else { return nil }
        return h
    }
}

public enum HTTPResponse {
    public static func build(status: Int, reason: String, headers: [(String, String)], body: [UInt8],
                             includeBody: Bool = true, keepAlive: Bool = false) -> [UInt8] {
        var head = "HTTP/1.1 \(status) \(reason)\r\n"
        for (k, v) in headers + [("Content-Length", String(body.count)), ("Connection", keepAlive ? "keep-alive" : "close")] {
            head += "\(k): \(v)\r\n"
        }
        head += "\r\n"
        return Array(head.utf8) + (includeBody ? body : [])
    }
}

public enum HTML {
    public static func escape(_ s: String) -> String {
        var out = ""
        for c in s {
            switch c {
            case "&": out += "&amp;"
            case "<": out += "&lt;"
            case ">": out += "&gt;"
            case "\"": out += "&quot;"
            case "'": out += "&#39;"
            default: out.append(c)
            }
        }
        return out
    }

    /// Percent-encodes a value for use in a URL query.
    public static func queryValue(_ s: String) -> String {
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? ""
    }
}
