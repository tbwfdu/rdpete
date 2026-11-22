import Foundation
import Security
import CryptoKit
import RDPCore

/// The certificate RDPete signs .rdp files with. It is generated on first use and kept next to
/// the TLS identity; only the public certificate is ever exported, for Windows PCs to trust.
public final class RDPPublisher {
    public let certificate: [UInt8]
    /// SHA-1 thumbprint as Windows shows it (upper case hex), for TrustedCertThumbprints.
    public let thumbprint: String
    public let subject: String
    public let expires: Date?
    private let key: SecKey

    static let fileName = "rdp-publisher.p12"
    static let passName = "rdp-publisher.pass"

    init(identity: SecIdentity) throws {
        var cert: SecCertificate?
        var key: SecKey?
        guard SecIdentityCopyCertificate(identity, &cert) == errSecSuccess, let cert,
              SecIdentityCopyPrivateKey(identity, &key) == errSecSuccess, let key else {
            throw ServerIdentity.CertificateError.invalid("publisher identity incomplete")
        }
        self.key = key
        certificate = Array(SecCertificateCopyData(cert) as Data)
        thumbprint = Insecure.SHA1.hash(data: certificate).map { String(format: "%02X", $0) }.joined()
        subject = (SecCertificateCopySubjectSummary(cert) as String?) ?? "?"
        let values = SecCertificateCopyValues(cert, [kSecOIDX509V1ValidityNotAfter] as CFArray, nil) as? [String: Any]
        let notAfter = (values?[kSecOIDX509V1ValidityNotAfter as String] as? [String: Any])?[kSecPropertyKeyValue as String]
        expires = (notAfter as? NSNumber).map { Date(timeIntervalSinceReferenceDate: $0.doubleValue) }
    }

    /// Loads the publisher certificate, generating it on first use.
    private static let generationLock = NSLock()

    public static func loadOrCreate(directory: URL) throws -> RDPPublisher {
        generationLock.lock(); defer { generationLock.unlock() }
        let p12URL = directory.appendingPathComponent(fileName)
        let passURL = directory.appendingPathComponent(passName)
        if let data = try? Data(contentsOf: p12URL), let pass = try? String(contentsOf: passURL, encoding: .utf8),
           let id = try? ServerIdentity.load(p12: data, password: pass) {
            return try RDPPublisher(identity: id.identity)
        }
        try? FileManager.default.removeItem(at: p12URL)
        try? FileManager.default.removeItem(at: passURL)
        let host = ProcessInfo.processInfo.hostName.components(separatedBy: ".").first ?? ""
        try ServerIdentity.generate(p12URL: p12URL, passURL: passURL,
                                    subject: "CN = RDPete Publisher\nO = \(host.isEmpty ? "RDPete" : host)",
                                    extensions: """
                                    basicConstraints = critical,CA:FALSE
                                    keyUsage = critical,digitalSignature
                                    extendedKeyUsage = serverAuth,codeSigning
                                    """)
        Log.info("generated .rdp publisher certificate")
        let id = try ServerIdentity.load(p12: Data(contentsOf: p12URL), password: String(contentsOf: passURL, encoding: .utf8))
        return try RDPPublisher(identity: id.identity)
    }

    /// Deletes the publisher certificate; files signed with it stop being trusted.
    public static func reset(directory: URL) {
        try? FileManager.default.removeItem(at: directory.appendingPathComponent(fileName))
        try? FileManager.default.removeItem(at: directory.appendingPathComponent(passName))
    }

    /// Signs .rdp settings text and returns the file contents (UTF-16LE).
    public func sign(_ rdp: String) throws -> Data {
        Data(try RDPFileSigning.sign(rdp, certificate: certificate) { message in
            var err: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA256, Data(message) as CFData, &err) as Data? else {
                throw ServerIdentity.CertificateError.invalid("signing failed: \(err?.takeRetainedValue().localizedDescription ?? "?")")
            }
            return Array(sig)
        })
    }

    /// DER certificate, for a .cer file.
    public var certificateFile: Data { Data(certificate) }

    /// The generated self-signed TLS certificate, or nil when a CA-issued PKCS#12 is configured
    /// (that one is trusted through its CA instead).
    public static func selfSignedServerCertificate(config: ServerConfig) -> [UInt8]? {
        guard config.certificatePath.isEmpty,
              let id = try? ServerIdentity.loadOrCreate(directory: config.dataDirectory, extraNames: config.certificateNames) else { return nil }
        return Array(SecCertificateCopyData(id.certificate) as Data)
    }

    /// PowerShell script that trusts this certificate on a Windows PC (Administrator), with
    /// -WhatIf for a dry run, a confirmation prompt, and -Remove to undo. With `serverCertificate`
    /// it also trusts RDPete's self-signed TLS certificate, which RemoteApp and Desktop
    /// Connections requires before it subscribes to the feed.
    public func trustScript(serverCertificate: [UInt8]?) -> String {
        let b64 = Data(certificate).base64EncodedString()
        let tlsB64 = serverCertificate.map { Data($0).base64EncodedString() } ?? ""
        return """
        # Trusts RDPete's certificates on this PC:
        #   1. adds the .rdp publisher certificate to the Local Machine Trusted Root store
        #   2. adds its thumbprint to the TrustedCertThumbprints policy (existing entries are kept),
        #      so mstsc opens .rdp files signed by RDPete without the "Unknown remote connection" warning
        #   3. adds RDPete's self-signed server (TLS) certificate to Trusted Root, if included, so
        #      RemoteApp and Desktop Connections can subscribe to its feed and mstsc trusts the server
        #
        # Run in an Administrator PowerShell. Add -WhatIf to see the changes without making them,
        # or -Remove to undo them:
        #   powershell -ExecutionPolicy Bypass -File .\\Trust-RDPete-Publisher.ps1
        #
        # Subject:    \(subject)
        # Thumbprint: \(thumbprint)

        [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
        param([switch] $Remove)
        $ErrorActionPreference = 'Stop'

        $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
        if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run this script from an Administrator PowerShell.'
        }

        $der = [Convert]::FromBase64String('\(b64)')
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, $der)
        $thumb = $cert.Thumbprint
        $key = 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services'
        Write-Host "Certificate: $($cert.Subject)"
        Write-Host "Thumbprint:  $thumb"

        $current = $null
        if (Test-Path $key) { $current = (Get-ItemProperty -Path $key -Name TrustedCertThumbprints -ErrorAction SilentlyContinue).TrustedCertThumbprints }
        $list = @("$current" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })

        $tls = $null
        if ('\(tlsB64)') {
            $tls = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [Convert]::FromBase64String('\(tlsB64)'))
            Write-Host "Server certificate: $($tls.Subject) ($($tls.Thumbprint))"
        }

        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store 'Root', 'LocalMachine'
        if ($Remove) {
            if ($PSCmdlet.ShouldProcess('LocalMachine\\Root', "Remove certificate $thumb")) {
                $store.Open('ReadWrite'); $store.Remove($cert); $store.Close()
            }
            if ($tls -and $PSCmdlet.ShouldProcess('LocalMachine\\Root', "Remove server certificate $($tls.Thumbprint)")) {
                $store.Open('ReadWrite'); $store.Remove($tls); $store.Close()
            }
            $rest = @($list | Where-Object { $_ -ne $thumb })
            if ($rest.Count -ne $list.Count -and $PSCmdlet.ShouldProcess($key, "Set TrustedCertThumbprints to '$($rest -join ',')'")) {
                if ($rest.Count -gt 0) { Set-ItemProperty -Path $key -Name TrustedCertThumbprints -Value ($rest -join ',') }
                else { Remove-ItemProperty -Path $key -Name TrustedCertThumbprints }
            }
            return
        }

        if ($PSCmdlet.ShouldProcess('LocalMachine\\Root', "Add certificate $($cert.Subject) ($thumb)")) {
            $store.Open('ReadWrite'); $store.Add($cert); $store.Close()
        }
        if ($tls -and $PSCmdlet.ShouldProcess('LocalMachine\\Root', "Add server certificate $($tls.Subject) ($($tls.Thumbprint))")) {
            $store.Open('ReadWrite'); $store.Add($tls); $store.Close()
        }
        if ($list -contains $thumb) {
            Write-Host 'TrustedCertThumbprints already lists this certificate.'
        } else {
            $value = (@($list) + $thumb) -join ','
            if ($PSCmdlet.ShouldProcess($key, "Set TrustedCertThumbprints to '$value'")) {
                if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
                Set-ItemProperty -Path $key -Name TrustedCertThumbprints -Value $value
            }
        }

        """
    }

    // MARK: .rdp contents

    public enum Kind: String, Sendable {
        /// The app's windows as separate windows on the client (MS-RDPERP).
        case remoteApp
        /// A normal session showing only the app (.rdp "alternate shell").
        case shell
        /// The whole desktop (or the published app, if one is set).
        case desktop
    }

    /// Unsigned .rdp settings for connecting to this Mac. `app` is a name or bundle ID.
    /// The address is the configured one, else `fallbackHost`, else this Mac's host name.
    public static func rdpSettings(kind: Kind, app: String, displayName: String, config: ServerConfig,
                                   fallbackHost: String? = nil) -> String {
        let configured = config.rdpFileAddress.trimmingCharacters(in: .whitespaces)
        let host = !configured.isEmpty ? configured : (fallbackHost ?? ProcessInfo.processInfo.hostName)
        var lines = ["full address:s:" + (config.port == 3389 ? host : "\(host):\(config.port)"),
                     "username:s:" + config.username]
        switch kind {
        case .remoteApp:
            lines += ["remoteapplicationmode:i:1",
                      "remoteapplicationprogram:s:||" + app,
                      "remoteapplicationname:s:" + displayName,
                      "disableremoteappcapscheck:i:1"]
        case .shell:
            lines += ["alternate shell:s:" + app, "screen mode id:i:2"]
        case .desktop:
            lines += ["screen mode id:i:2"]
        }
        lines += ["audiomode:i:0", "redirectclipboard:i:1", "dynamic resolution:i:1"]
        return lines.joined(separator: "\r\n") + "\r\n"
    }

    /// File name for an exported .rdp file.
    public static func fileName(kind: Kind, displayName: String) -> String {
        let safe = displayName.components(separatedBy: CharacterSet(charactersIn: "/\\:*?\"<>|")).joined()
        switch kind {
        case .remoteApp: return "\(safe).rdp"
        case .shell: return "\(safe) (full session).rdp"
        case .desktop: return "\(safe).rdp"
        }
    }
}
