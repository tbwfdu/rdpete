import Foundation
import Security
import CryptoKit
import RDPCore

/// TLS server identity: a generated self-signed certificate or a user-supplied PKCS#12.
public final class ServerIdentity {
    public let identity: SecIdentity
    public let certificate: SecCertificate
    /// SubjectPublicKey (BIT STRING contents of SubjectPublicKeyInfo), needed by CredSSP.
    public let publicKey: [UInt8]
    public let sha256Fingerprint: String
    public let sha1Thumbprint: String
    public let subject: String

    init(identity: SecIdentity) throws {
        self.identity = identity
        var cert: SecCertificate?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert else {
            throw CertificateError.invalid("identity has no certificate")
        }
        certificate = cert
        guard let key = SecCertificateCopyKey(cert),
              let ext = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
            throw CertificateError.invalid("cannot read certificate public key")
        }
        publicKey = Array(ext)
        let der = SecCertificateCopyData(cert) as Data
        sha256Fingerprint = SHA256.hash(data: der).map { String(format: "%02X", $0) }.joined(separator: ":")
        sha1Thumbprint = Insecure.SHA1.hash(data: der).map { String(format: "%02x", $0) }.joined()
        subject = (SecCertificateCopySubjectSummary(cert) as String?) ?? "?"
    }

    public enum CertificateError: Error, CustomStringConvertible {
        case invalid(String), generation(String)
        public var description: String {
            switch self {
            case .invalid(let s): return "certificate: \(s)"
            case .generation(let s): return "certificate generation failed: \(s)"
            }
        }
    }

    /// Loads an identity from PKCS#12 data without touching the keychain.
    public static func load(p12: Data, password: String) throws -> ServerIdentity {
        var items: CFArray?
        let opts: [String: Any] = [
            kSecImportExportPassphrase as String: password,
            kSecImportToMemoryOnly as String: true,
        ]
        let st = SecPKCS12Import(p12 as CFData, opts as CFDictionary, &items)
        guard st == errSecSuccess, let arr = items as? [[String: Any]], let first = arr.first,
              let ident = first[kSecImportItemIdentity as String] else {
            throw CertificateError.invalid("PKCS#12 import failed (\(st))")
        }
        return try ServerIdentity(identity: ident as! SecIdentity)
    }

    /// Loads the configured certificate, or the generated one (creating it on first use).
    public static func loadOrCreate(directory: URL, customPath: String = "", customPassword: String = "",
                                    extraNames: [String] = []) throws -> ServerIdentity {
        if !customPath.isEmpty {
            let data = try Data(contentsOf: URL(fileURLWithPath: (customPath as NSString).expandingTildeInPath))
            return try load(p12: data, password: customPassword)
        }
        let p12URL = directory.appendingPathComponent("server-identity.p12")
        let passURL = directory.appendingPathComponent("server-identity.pass")
        if let data = try? Data(contentsOf: p12URL), let pass = try? String(contentsOf: passURL, encoding: .utf8) {
            if let id = try? load(p12: data, password: pass) { return id }
            Log.warning("stored TLS identity unreadable; generating a new one")
        }
        try generate(p12URL: p12URL, passURL: passURL, extraNames: extraNames)
        return try load(p12: Data(contentsOf: p12URL), password: String(contentsOf: passURL, encoding: .utf8))
    }

    public static func reset(directory: URL) {
        try? FileManager.default.removeItem(at: directory.appendingPathComponent("server-identity.p12"))
        try? FileManager.default.removeItem(at: directory.appendingPathComponent("server-identity.pass"))
    }

    /// Generates the RSA-2048 self-signed TLS certificate.
    static func generate(p12URL: URL, passURL: URL, extraNames: [String] = []) throws {
        let host = ProcessInfo.processInfo.hostName
        let short = host.components(separatedBy: ".").first ?? host
        let cn = short.isEmpty ? "RDPete" : short
        var names = ["DNS:\(cn)", "DNS:\(cn).local", "DNS:\(host)"]
        for n in extraNames {
            var v4 = in_addr(), v6 = in6_addr()
            let isIP = inet_pton(AF_INET, n, &v4) == 1 || inet_pton(AF_INET6, n, &v6) == 1
            let entry = (isIP ? "IP:" : "DNS:") + n
            if !names.contains(entry), n.allSatisfy({ $0.isLetter || $0.isNumber || ".-:".contains($0) }) { names.append(entry) }
        }
        try generate(p12URL: p12URL, passURL: passURL, subject: "CN = \(cn)", extensions: """
            basicConstraints = critical,CA:FALSE
            keyUsage = critical,digitalSignature,keyEncipherment
            extendedKeyUsage = serverAuth
            subjectAltName = \(names.joined(separator: ","))
            """)
        Log.info("generated self-signed TLS certificate for \(cn)")
    }

    /// Generates an RSA-2048 self-signed certificate (10 years) with the system LibreSSL and
    /// stores it as an owner-only PKCS#12 plus its random password.
    static func generate(p12URL: URL, passURL: URL, subject: String, extensions: String) throws {
        let fm = FileManager.default
        let dir = p12URL.deletingLastPathComponent()
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let work = dir.appendingPathComponent(".gen-\(UUID().uuidString)")
        try fm.createDirectory(at: work, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: work) }

        let conf = """
        [req]
        distinguished_name = dn
        x509_extensions = ext
        prompt = no
        [dn]
        \(subject)
        [ext]
        \(extensions)
        """
        try Data(conf.utf8).write(to: work.appendingPathComponent("req.cnf"))
        let password = Hash.random(24).hex

        func run(_ args: [String]) throws {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
            p.arguments = args
            p.currentDirectoryURL = work
            let err = Pipe()
            p.standardError = err
            p.standardOutput = FileHandle.nullDevice
            try p.run()
            p.waitUntilExit()
            if p.terminationStatus != 0 {
                let msg = String(data: err.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                throw CertificateError.generation("openssl \(args.first ?? ""): \(msg)")
            }
        }
        try run(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256", "-days", "3650",
                 "-keyout", "key.pem", "-out", "cert.pem", "-config", "req.cnf"])
        try run(["pkcs12", "-export", "-inkey", "key.pem", "-in", "cert.pem", "-name", "RDPete",
                 "-out", "identity.p12", "-passout", "pass:\(password)"])
        // Create both files owner-only from the start so they are never briefly readable by others.
        let p12 = try Data(contentsOf: work.appendingPathComponent("identity.p12"))
        try? fm.removeItem(at: p12URL)
        try? fm.removeItem(at: passURL)
        guard writeOwnerOnly(Data(password.utf8), to: passURL), writeOwnerOnly(p12, to: p12URL) else {
            throw CertificateError.generation("cannot write identity files in \(dir.path)")
        }
    }

    /// Creates a new file readable only by the owner (O_EXCL, mode 0600) and writes `data`.
    static func writeOwnerOnly(_ data: Data, to url: URL) -> Bool {
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        return data.withUnsafeBytes { raw in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress! + off, raw.count - off)
                if n <= 0 { return false }
                off += n
            }
            return true
        }
    }
}
