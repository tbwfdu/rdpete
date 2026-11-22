import Foundation
import AppKit
import RDPCore

/// HTTPS download page for the published apps: signed .rdp files, the publisher certificate and
/// the Windows trust script. It uses the RDP server's TLS certificate and the same login as RDP
/// (HTTP Basic over TLS, checked against the stored NT hash), and shares the RDP lockout.
final class WebPortal {
    private unowned let server: RDPServer
    private let config: ServerConfig
    private let identity: ServerIdentity
    private let publisher: RDPPublisher
    private let credentials: CredentialStore
    private var listenFD: Int32 = -1
    private let lock = NSLock()
    private var active = 0
    private var iconCache: [String: [UInt8]] = [:]
    private let maxConnections = 16

    init(server: RDPServer, config: ServerConfig, identity: ServerIdentity, publisher: RDPPublisher, credentials: CredentialStore) {
        self.server = server
        self.config = config
        self.identity = identity
        self.publisher = publisher
        self.credentials = credentials
    }

    func start() throws {
        let fd = try RDPServer.makeListener(address: config.bindAddress, port: config.webPortalPort)
        listenFD = fd
        let t = Thread { [weak self] in self?.acceptLoop(fd) }
        t.name = "rdpete.web.accept"
        t.start()
        Log.info("web portal on https://\(ProcessInfo.processInfo.hostName):\(config.webPortalPort)/")
    }

    func stop() {
        guard listenFD >= 0 else { return }
        Darwin.shutdown(listenFD, SHUT_RDWR)
        Darwin.close(listenFD)
        listenFD = -1
        Log.info("web portal stopped")
    }

    private func acceptLoop(_ fd: Int32) {
        while true {
            var addr = sockaddr_storage()
            var len = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let cfd = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &len) } }
            if cfd < 0 {
                if errno == EINTR { continue }
                return
            }
            let host = RDPServer.host(of: addr)
            lock.lock()
            let busy = active >= maxConnections
            if !busy { active += 1 }
            lock.unlock()
            if busy || server.isLockedOut(host) { Darwin.close(cfd); continue }
            let transport = Transport(fd: cfd, peer: host)
            let t = Thread { [weak self] in
                self?.serve(transport)
                self?.lock.lock(); self?.active -= 1; self?.lock.unlock()
            }
            t.name = "rdpete.web.\(host)"
            t.start()
        }
    }

    private func serve(_ transport: Transport) {
        // A client gets 30 s for the whole exchange.
        DispatchQueue.global().asyncAfter(deadline: .now() + 30) { [weak transport] in transport?.shutdown() }
        defer { transport.shutdown() }
        do {
            try transport.startTLS(identity: identity.identity)
            var head: [UInt8] = []
            while !head.ends(with: [13, 10, 13, 10]) {
                head += try transport.readExact(1)
                if head.count > HTTPRequest.maxHeadSize { throw ProtocolError.malformed("HTTP head too large") }
            }
            let request = try HTTPRequest.parse(Array(head.dropLast(4)))
            let response = respond(to: request, peer: transport.peer)
            try transport.write(response)
        } catch {
            Log.debug("web \(transport.peer): \(error)")
        }
    }

    // MARK: Routing

    private func respond(to req: HTTPRequest, peer: String) -> [UInt8] {
        let head = req.method == "HEAD"
        guard req.method == "GET" || head else {
            return HTTPResponse.build(status: 405, reason: "Method Not Allowed", headers: [("Allow", "GET, HEAD")], body: [])
        }
        guard authorized(req, peer: peer) else {
            return HTTPResponse.build(status: 401, reason: "Unauthorized",
                                      headers: [("WWW-Authenticate", "Basic realm=\"RDPete\", charset=\"UTF-8\"")] + Self.common,
                                      body: Array("Log in with your RDPete user name and password.".utf8), includeBody: !head)
        }
        func ok(_ type: String, _ body: [UInt8], download: String? = nil) -> [UInt8] {
            var h = [("Content-Type", type)] + Self.common
            if let download { h.append(("Content-Disposition", "attachment; filename=\"\(Self.asciiFileName(download))\"")) }
            return HTTPResponse.build(status: 200, reason: "OK", headers: h, body: body, includeBody: !head)
        }
        let notFound = HTTPResponse.build(status: 404, reason: "Not Found", headers: Self.common, body: Array("Not found".utf8), includeBody: !head)

        switch req.path {
        case "/":
            return ok("text/html; charset=utf-8", Array(page().utf8))
        case "/rdp":
            let app = req.query["app"] ?? ""
            let kind = RDPPublisher.Kind(rawValue: req.query["kind"] ?? "") ?? .remoteApp
            let name: String
            if kind == .desktop {
                name = ProcessInfo.processInfo.hostName
            } else {
                guard apps().contains(where: { $0.spec == app }) else { return notFound }
                name = AppPublisherNames.status(app)
            }
            let text = RDPPublisher.rdpSettings(kind: kind, app: app, displayName: name, config: config, fallbackHost: req.hostName)
            guard let data = try? publisher.sign(text) else {
                return HTTPResponse.build(status: 500, reason: "Internal Server Error", headers: Self.common, body: [], includeBody: !head)
            }
            Log.info("web \(peer): downloaded \(RDPPublisher.fileName(kind: kind, displayName: name))")
            return ok("application/x-rdp", Array(data), download: RDPPublisher.fileName(kind: kind, displayName: name))
        case "/icon":
            guard let app = req.query["app"], apps().contains(where: { $0.spec == app }), let png = icon(app) else { return notFound }
            return ok("image/png", png)
        case "/RDPete-Publisher.cer":
            return ok("application/pkix-cert", publisher.certificate, download: "RDPete Publisher.cer")
        case "/Trust-RDPete-Publisher.ps1":
            let script = [0xEF, 0xBB, 0xBF] + Array(publisher.trustScript.replacingOccurrences(of: "\n", with: "\r\n").utf8)
            return ok("application/octet-stream", script, download: "Trust-RDPete-Publisher.ps1")
        default:
            return notFound
        }
    }

    private static let common: [(String, String)] = [
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
        ("Strict-Transport-Security", "max-age=31536000"),
    ]

    private static func asciiFileName(_ s: String) -> String {
        String(s.unicodeScalars.map { $0.isASCII && $0 != "\"" && $0 != "\\" && $0.value >= 0x20 ? Character($0) : "_" })
    }

    // MARK: Login

    private func authorized(_ req: HTTPRequest, peer: String) -> Bool {
        guard let creds = req.basicCredentials else { return false }
        var user = creds.user
        if let slash = user.lastIndex(of: "\\") { user = String(user[user.index(after: slash)...]) }
        var good = false
        if user.lowercased() == config.username.lowercased() {
            if let stored = credentials.ntHash(for: config.username) {
                let given = NTLMServer.ntHash(password: creds.password)
                good = stored.count == given.count && zip(stored, given).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
            } else if !config.requireNLA && config.allowMacAccountLogin {
                good = MacAccount.verify(user: config.username, password: creds.password)
            }
        }
        if good { server.recordAuthSuccess(address: peer) } else {
            Log.warning("web \(peer): failed login for \(user)")
            server.recordAuthFailure(address: peer)
        }
        return good
    }

    // MARK: Content

    private struct App { let spec: String; let name: String }

    /// The apps clients may request that exist on this Mac.
    private func apps() -> [App] {
        var seen = Set<String>()
        return config.allowedClientApps.compactMap { spec in
            let name = AppPublisherNames.status(spec)
            guard name != "not found", seen.insert(spec).inserted else { return nil }
            return App(spec: spec, name: name)
        }
    }

    private func icon(_ spec: String) -> [UInt8]? {
        lock.lock(); if let c = iconCache[spec] { lock.unlock(); return c }; lock.unlock()
        guard let id = AppPublisher.bundleID(for: spec),
              let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) else { return nil }
        // The bundle's own .icns; NSWorkspace can hand out a generic placeholder off the main thread.
        var image: NSImage?
        if let bundle = Bundle(url: url) {
            let file = (bundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String) ?? "AppIcon"
            let name = file.hasSuffix(".icns") ? String(file.dropLast(5)) : file
            if let icns = bundle.url(forResource: name, withExtension: "icns") { image = NSImage(contentsOf: icns) }
        }
        let icon = image ?? NSWorkspace.shared.icon(forFile: url.path)
        let side = 128
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: side, pixelsHigh: side, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0),
              let ctx = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = ctx
        icon.draw(in: NSRect(x: 0, y: 0, width: side, height: side))
        NSGraphicsContext.restoreGraphicsState()
        guard let png = rep.representation(using: .png, properties: [:]) else { return nil }
        lock.lock(); iconCache[spec] = Array(png); lock.unlock()
        return Array(png)
    }

    private func page() -> String {
        let e = HTML.escape
        let mac = ProcessInfo.processInfo.hostName
        let published = config.publishedApp.isEmpty ? nil : AppPublisherNames.status(config.publishedApp)
        let cards = apps().map { app -> String in
            let q = HTML.queryValue(app.spec)
            return """
            <li class="app">
              <img src="/icon?app=\(q)" alt="" width="64" height="64">
              <div class="name">\(e(app.name))</div>
              <a class="button primary" href="/rdp?kind=remoteApp&app=\(q)">Open</a>
              <a class="small" href="/rdp?kind=shell&app=\(q)">Full session</a>
            </li>
            """
        }.joined(separator: "\n")
        let desktopLabel = published.map { "Desktop (shows \(e($0)))" } ?? "Desktop"
        return """
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>RDPete Apps</title>
        <style>
        :root { --bg: #f5f5f7; --card: #fff; --text: #1d1d1f; --muted: #6e6e73; --line: #d2d2d7; --accent: #0a66d8; --accent-text: #fff; }
        @media (prefers-color-scheme: dark) {
          :root { --bg: #161617; --card: #232325; --text: #f5f5f7; --muted: #a1a1a6; --line: #3a3a3c; --accent: #3d8bfd; --accent-text: #fff; }
        }
        * { box-sizing: border-box; }
        body { margin: 0; background: var(--bg); color: var(--text); font: 15px/1.5 -apple-system, "Segoe UI", system-ui, sans-serif; }
        main { max-width: 960px; margin: 0 auto; padding: 32px 16px 48px; }
        h1 { font-size: 26px; margin: 0 0 4px; }
        h2 { font-size: 18px; margin: 36px 0 12px; }
        p { margin: 0 0 8px; }
        .muted { color: var(--muted); }
        ul.apps { list-style: none; padding: 0; margin: 20px 0 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 16px; }
        .app { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 20px 14px 16px; display: flex; flex-direction: column; align-items: center; gap: 8px; text-align: center; }
        .app .name { font-weight: 600; overflow-wrap: anywhere; }
        .button { display: inline-block; padding: 6px 18px; border-radius: 8px; border: 1px solid var(--line); color: var(--text); text-decoration: none; font-weight: 500; }
        .button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
        .small { font-size: 13px; color: var(--accent); text-decoration: none; }
        .panel { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 18px 20px; }
        ol { margin: 8px 0 0; padding-left: 22px; }
        li + li { margin-top: 8px; }
        code { font: 13px ui-monospace, Consolas, monospace; overflow-wrap: anywhere; }
        .row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 12px; }
        footer { margin-top: 36px; font-size: 13px; color: var(--muted); }
        </style>
        </head>
        <body>
        <main>
        <h1>Apps on \(e(mac))</h1>
        <p class="muted">Click an app to download a signed connection file, then open it. <strong>Open</strong> shows the app's windows on your desktop (RemoteApp); <strong>Full session</strong> shows it in a single window.</p>
        \(cards.isEmpty ? "<p class=\"panel\">No apps are published yet. Add some on the Mac in RDPete Settings ▸ Apps ▸ Apps clients may request.</p>" : "<ul class=\"apps\">\(cards)</ul>")

        <h2>Desktop</h2>
        <div class="row"><a class="button" href="/rdp?kind=desktop">\(desktopLabel)</a></div>

        <h2>First time on this Windows PC?</h2>
        <div class="panel">
        <p>The files are signed by <strong>\(e(publisher.subject))</strong>. Trust that publisher once so Remote Desktop opens them without the "Unknown remote connection" warning.</p>
        <ol>
        <li>Download the trust script, then run it in an <strong>Administrator</strong> PowerShell. It asks before each change; add <code>-WhatIf</code> to preview them, or <code>-Remove</code> to undo them later.<br>
        <code>powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\Trust-RDPete-Publisher.ps1"</code></li>
        <li>Or deploy the certificate yourself: put it in Trusted Root Certification Authorities and add thumbprint <code>\(publisher.thumbprint)</code> to the <code>TrustedCertThumbprints</code> Remote Desktop policy.</li>
        </ol>
        <div class="row">
        <a class="button primary" href="/Trust-RDPete-Publisher.ps1">Trust script</a>
        <a class="button" href="/RDPete-Publisher.cer">Certificate (.cer)</a>
        </div>
        </div>

        <footer>
        <p>Server certificate SHA-256: <code>\(identity.sha256Fingerprint)</code></p>
        <p>Remote Desktop on a Mac, iPad or phone (Windows App) opens these files too; it ignores the signature.</p>
        </footer>
        </main>
        </body>
        </html>
        """
    }
}

private extension Array where Element == UInt8 {
    func ends(with suffix: [UInt8]) -> Bool { count >= suffix.count && Array(self[(count - suffix.count)...]) == suffix }
}
