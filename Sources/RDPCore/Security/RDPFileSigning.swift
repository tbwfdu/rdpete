import Foundation

/// Signed .rdp files, in the format Microsoft's rdpsign.exe produces: the security relevant
/// settings plus a signscope line, as UTF-16LE with a trailing NUL, signed as a detached SHA-256
/// PKCS#7 message. The signature gets a 12-byte header and is Base64 encoded into the file.
/// mstsc opens such a file without the "Unknown remote connection" warning when the signer's
/// certificate is trusted (Trusted Root plus the TrustedCertThumbprints policy).
public enum RDPFileSigning {
    /// Settings covered by the signature, in the order rdpsign lists them in signscope.
    static let signable: [(prefix: String, name: String)] = [
        ("full address:s:", "Full Address"), ("alternate full address:s:", "Alternate Full Address"),
        ("pcb:s:", "PCB"), ("use redirection server name:i:", "Use Redirection Server Name"),
        ("server port:i:", "Server Port"), ("negotiate security layer:i:", "Negotiate Security Layer"),
        ("enablecredsspsupport:i:", "EnableCredSspSupport"), ("disableconnectionsharing:i:", "DisableConnectionSharing"),
        ("autoreconnection enabled:i:", "AutoReconnection Enabled"), ("gatewayhostname:s:", "GatewayHostname"),
        ("gatewayusagemethod:i:", "GatewayUsageMethod"), ("gatewayprofileusagemethod:i:", "GatewayProfileUsageMethod"),
        ("gatewaycredentialssource:i:", "GatewayCredentialsSource"), ("support url:s:", "Support URL"),
        ("promptcredentialonce:i:", "PromptCredentialOnce"), ("require pre-authentication:i:", "Require pre-authentication"),
        ("pre-authentication server address:s:", "Pre-authentication server address"),
        ("alternate shell:s:", "Alternate Shell"), ("shell working directory:s:", "Shell Working Directory"),
        ("remoteapplicationprogram:s:", "RemoteApplicationProgram"),
        ("remoteapplicationexpandworkingdir:s:", "RemoteApplicationExpandWorkingdir"),
        ("remoteapplicationmode:i:", "RemoteApplicationMode"), ("remoteapplicationguid:s:", "RemoteApplicationGuid"),
        ("remoteapplicationname:s:", "RemoteApplicationName"), ("remoteapplicationicon:s:", "RemoteApplicationIcon"),
        ("remoteapplicationfile:s:", "RemoteApplicationFile"),
        ("remoteapplicationfileextensions:s:", "RemoteApplicationFileExtensions"),
        ("remoteapplicationcmdline:s:", "RemoteApplicationCmdLine"),
        ("remoteapplicationexpandcmdline:s:", "RemoteApplicationExpandCmdLine"),
        ("prompt for credentials:i:", "Prompt For Credentials"), ("authentication level:i:", "Authentication Level"),
        ("audiomode:i:", "AudioMode"), ("redirectdrives:i:", "RedirectDrives"), ("redirectprinters:i:", "RedirectPrinters"),
        ("redirectcomports:i:", "RedirectCOMPorts"), ("redirectsmartcards:i:", "RedirectSmartCards"),
        ("redirectposdevices:i:", "RedirectPOSDevices"), ("redirectclipboard:i:", "RedirectClipboard"),
        ("devicestoredirect:s:", "DevicesToRedirect"), ("drivestoredirect:s:", "DrivesToRedirect"),
        ("loadbalanceinfo:s:", "LoadBalanceInfo"), ("redirectdirectx:i:", "RedirectDirectX"),
        ("rdgiskdcproxy:i:", "RDGIsKDCProxy"), ("kdcproxyname:s:", "KDCProxyName"),
        ("eventloguploadaddress:s:", "EventLogUploadAddress"),
    ]

    public struct Prepared: Equatable {
        /// All settings lines, existing signature lines removed, alternate full address pinned.
        public let lines: [String]
        public let scope: String
        /// The bytes that get signed.
        public let message: [UInt8]
    }

    /// Normalises the settings and builds the message to sign.
    public static func prepare(_ text: String) throws -> Prepared {
        var lines = text.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("signature:s:") && !$0.hasPrefix("signscope:s:") }
        // Pin a missing alternate full address to the full address, so it cannot be added later
        // without breaking the signature.
        if let full = lines.first(where: { $0.hasPrefix("full address:s:") }),
           !lines.contains(where: { $0.hasPrefix("alternate full address:s:") }) {
            lines.append("alternate full address:s:" + full.dropFirst("full address:s:".count))
        }
        var signLines: [String] = [], names: [String] = []
        for s in signable {
            for l in lines where l.hasPrefix(s.prefix) { signLines.append(l); names.append(s.name) }
        }
        guard !names.isEmpty else { throw ProtocolError.malformed("no signable .rdp settings") }
        let scope = "signscope:s:" + names.joined(separator: ",")
        let message = (signLines + [scope]).joined(separator: "\r\n") + "\r\n" + "\u{0}"
        return Prepared(lines: lines, scope: scope, message: message.utf16leBytes)
    }

    /// Returns the signed file: UTF-16LE with a byte order mark, as mstsc expects.
    /// `sign` returns an RSA PKCS#1 v1.5 SHA-256 signature of its input.
    public static func sign(_ text: String, certificate: [UInt8], sign: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
        let p = try prepare(text)
        let pkcs7 = try CMSSignedData.detached(content: p.message, certificate: certificate, sign: sign)
        var blob = ByteWriter()
        blob.u32le(0x0001_0001); blob.u32le(1); blob.u32le(UInt32(pkcs7.count)); blob.append(pkcs7)
        let out = (p.lines + [p.scope, "signature:s:" + Data(blob.bytes).base64EncodedString()])
            .joined(separator: "\r\n") + "\r\n"
        return [0xFF, 0xFE] + out.utf16leBytes
    }
}

/// Detached CMS SignedData (RFC 5652) with one RSA signer, SHA-256 and signed attributes.
public enum CMSSignedData {
    static let sha256 = ASN1.sequence([ASN1.oid([2, 16, 840, 1, 101, 3, 4, 2, 1]), [0x05, 0x00]])
    static let rsaEncryption = ASN1.sequence([ASN1.oid([1, 2, 840, 113549, 1, 1, 1]), [0x05, 0x00]])
    static let dataOID = ASN1.oid([1, 2, 840, 113549, 1, 7, 1])

    public static func detached(content: [UInt8], certificate: [UInt8], sign: ([UInt8]) throws -> [UInt8]) throws -> [UInt8] {
        // Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] version, serial, sigAlg, issuer, ... } }
        let tbs = try ASN1.parse(certificate).children()
        guard let tbsFields = try tbs.first?.children() else { throw ProtocolError.malformed("certificate") }
        let fields = tbsFields.first?.tag == 0xA0 ? Array(tbsFields.dropFirst()) : tbsFields
        guard fields.count >= 3, fields[0].tag == 0x02, fields[2].tag == 0x30 else {
            throw ProtocolError.malformed("certificate issuer/serial")
        }
        let serial = fields[0].raw, issuer = fields[2].raw

        func attribute(_ oid: [UInt], _ value: [UInt8]) -> [UInt8] {
            ASN1.sequence([ASN1.oid(oid), ASN1.tlv(0x31, value)])
        }
        // DER orders SET OF members by their encodings.
        let attrs = [attribute([1, 2, 840, 113549, 1, 9, 3], dataOID),
                     attribute([1, 2, 840, 113549, 1, 9, 4], ASN1.octetString(Hash.sha256(content)))]
            .sorted { $0.lexicographicallyPrecedes($1) }
            .flatMap { $0 }
        let signature = try sign(ASN1.tlv(0x31, attrs))

        let signerInfo = ASN1.sequence([
            ASN1.integer(1),
            ASN1.sequence([issuer, serial]),
            sha256,
            ASN1.tlv(0xA0, attrs),
            rsaEncryption,
            ASN1.octetString(signature),
        ])
        let signedData = ASN1.sequence([
            ASN1.integer(1),
            ASN1.tlv(0x31, sha256),
            ASN1.sequence([dataOID]),
            ASN1.tlv(0xA0, certificate),
            ASN1.tlv(0x31, signerInfo),
        ])
        return ASN1.sequence([ASN1.oid([1, 2, 840, 113549, 1, 7, 2]), ASN1.context(0, signedData)])
    }
}
