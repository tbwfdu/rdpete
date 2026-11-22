import Foundation
import AppKit
import CryptoKit
import RDPCore

/// HTTPS service for the published apps:
/// - a download page for browsers (HTTP Basic login),
/// - the RemoteApp and Desktop Connections web feed (MS-TSWP) for Windows and for Windows App on
///   macOS/iOS, with NTLM login and the feed's .ASPXAUTH cookie,
/// - signed .rdp files, icons, the publisher certificate and the Windows trust script.
/// It uses the RDP server's TLS certificate and login, and shares the RDP lockout.
final class WebPortal {
    private unowned let server: RDPServer
    private let config: ServerConfig
    private let identity: ServerIdentity
    private let publisher: RDPPublisher
    private let credentials: CredentialStore
    private var listenFDs: [Int32] = []
    private let lock = NSLock()
    private var active = 0
    private var iconCache: [String: [UInt8]] = [:]
    private let maxConnections = 16
    /// LastUpdated in the feed; changes when RDPete restarts, so clients refresh then.
    private let started = Date()

    static let feedPath = "/RDWeb/Feed/webfeed.aspx"
    static let loginPath = "/RDWeb/FeedLogin/WebFeedLogin.aspx"
    /// Paths clients try for the feed (RD Web Access and Azure Virtual Desktop conventions).
    static let feedAliases = ["/rdweb/feed/webfeed.aspx", "/rdweb/feed", "/rdweb/feed/", "/rdweb", "/rdweb/",
                              "/api/feeddiscovery/webfeeddiscovery.aspx", "/api/arm/feeddiscovery"]

    // Feed login tickets, shared across restarts of the portal (not of RDPete).
    private static let ticketLock = NSLock()
    private static var tickets: [String: Date] = [:]
    private static let ticketLifetime: TimeInterval = 7 * 24 * 3600

    init(server: RDPServer, config: ServerConfig, identity: ServerIdentity, publisher: RDPPublisher, credentials: CredentialStore) {
        self.server = server
        self.config = config
        self.identity = identity
        self.publisher = publisher
        self.credentials = credentials
    }

    func start() throws {
        listenFDs = try Listener.open(config: config, port: config.webPortalPort)
        for fd in listenFDs {
            let t = Thread { [weak self] in self?.acceptLoop(fd) }
            t.name = "rdpete.web.accept"
            t.start()
        }
        let base = "https://\(ProcessInfo.processInfo.hostName):\(config.webPortalPort)"
        Log.info("web portal on \(base)/ (feed \(base)\(Self.feedPath))")
    }

    func stop() {
        guard !listenFDs.isEmpty else { return }
        for fd in listenFDs { Darwin.shutdown(fd, SHUT_RDWR); Darwin.close(fd) }
        listenFDs = []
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
            let refuse = busy || server.isLockedOut("web " + host)
            if !refuse { active += 1 }
            lock.unlock()
            if refuse { Darwin.close(cfd); continue }
            let transport = Transport(fd: cfd, peer: host)
            let t = Thread { [weak self] in
                self?.serve(transport)
                self?.lock.lock(); self?.active -= 1; self?.lock.unlock()
            }
            t.name = "rdpete.web.\(host)"
            t.start()
        }
    }

    /// Per-connection state. NTLM over HTTP authenticates the connection, not each request.
    private final class Connection {
        var ntlm: NTLMServer?
        var authenticated = false
        var lastActivity = Date()
        let opened = Date()
    }

    private func serve(_ transport: Transport) {
        let conn = Connection()
        // Idle connections close after 20 s; any connection after 5 minutes.
        let timer = DispatchSource.makeTimerSource(queue: .global())
        timer.schedule(deadline: .now() + 5, repeating: 5)
        timer.setEventHandler { [weak transport] in
            let now = Date()
            if now.timeIntervalSince(conn.lastActivity) > 20 || now.timeIntervalSince(conn.opened) > 300 { transport?.shutdown() }
        }
        timer.resume()
        defer { timer.cancel(); transport.shutdown() }
        do {
            try transport.startTLS(identity: identity.identity)
            for _ in 0..<200 {
                var head: [UInt8] = []
                while !head.ends(with: [13, 10, 13, 10]) {
                    head += try transport.readExact(1)
                    if head.count > HTTPRequest.maxHeadSize { throw ProtocolError.malformed("HTTP head too large") }
                }
                conn.lastActivity = Date()
                let request = try HTTPRequest.parse(Array(head.dropLast(4)))
                let (response, keepOpen) = respond(to: request, conn: conn, peer: transport.peer)
                try transport.write(response)
                conn.lastActivity = Date()
                if !keepOpen { break }
            }
        } catch {
            Log.debug("web \(transport.peer): \(error)")
        }
    }

    // MARK: Routing

    private enum Client { case browser, radc, windowsApp }

    private static func client(_ req: HTTPRequest) -> Client {
        let ua = req.headers["user-agent"] ?? ""
        if ua.hasPrefix("TSWorkspace") { return .radc }
        if ua.hasPrefix("com.microsoft.rdc.") && ua.contains("RdCore/") { return .windowsApp }
        return .browser
    }

    private func respond(to req: HTTPRequest, conn: Connection, peer: String) -> ([UInt8], Bool) {
        let head = req.method == "HEAD"
        let keep = req.keepAlive
        func reply(_ status: Int, _ reason: String, _ headers: [(String, String)], _ body: [UInt8], keepAlive: Bool? = nil) -> ([UInt8], Bool) {
            let k = keepAlive ?? keep
            return (HTTPResponse.build(status: status, reason: reason, headers: headers + Self.common, body: body,
                                       includeBody: !head, keepAlive: k), k)
        }
        guard req.method == "GET" || head else {
            return reply(405, "Method Not Allowed", [("Allow", "GET, HEAD")], [], keepAlive: false)
        }
        if server.isLockedOut("web " + peer) {
            return reply(403, "Forbidden", [], Array("Too many failed logins; try again in 5 minutes.".utf8), keepAlive: false)
        }

        let client = Self.client(req)
        let path = req.path.lowercased()
        var isFeed = Self.feedAliases.contains(path)
        let isLogin = path == Self.loginPath.lowercased()
        // Workspace clients that land anywhere else (the URL the user typed, "/") get the feed.
        if client != .browser && !isLogin && !path.hasPrefix("/rdweb/pages/") { isFeed = true }

        switch authenticate(req, conn: conn, peer: peer) {
        case .challenge(let token):
            return reply(401, "Unauthorized", [("WWW-Authenticate", token)], [], keepAlive: true)
        case .failed, .missing:
            if isFeed && client != .windowsApp {
                // MS-TSWP 3.1.5.1.1: send the client to the login URL, which hands out a ticket.
                return reply(302, "Found", [("Location", Self.loginPath)], [], keepAlive: true)
            }
            if isLogin || client != .browser {
                return reply(401, "Unauthorized", [("WWW-Authenticate", "NTLM")], [], keepAlive: true)
            }
            return reply(401, "Unauthorized", [("WWW-Authenticate", "Basic realm=\"RDPete\", charset=\"UTF-8\"")],
                         Array("Log in with your RDPete user name and password.".utf8))
        case .ok:
            break
        }

        func ok(_ type: String, _ body: [UInt8], download: String? = nil) -> ([UInt8], Bool) {
            var h = [("Content-Type", type)]
            if let download { h.append(("Content-Disposition", "attachment; filename=\"\(Self.asciiFileName(download))\"")) }
            return reply(200, "OK", h, body)
        }
        let notFound = reply(404, "Not Found", [], Array("Not found".utf8))

        if isLogin {
            Log.info("web \(peer): workspace login (\(client))")
            return ok("application/x-msts-webfeed-login; charset=utf-8", Array(Self.issueTicket().utf8))
        }
        if isFeed {
            let schema = WebFeed.schemaVersion(accept: req.headers["accept"])
            let host = rdpHost(req)
            let xml = WebFeed.xml(schema: schema, publisherID: host, publisherName: "RDPete on \(Self.shortHost)",
                                  terminalServer: host, updated: started, now: Date(),
                                  resources: feedResources().map(\.feed))
            Log.info("web \(peer): feed (schema \(schema), \(client))")
            return ok(WebFeed.contentType(schema: schema), Array(xml.utf8))
        }
        if path.hasPrefix("/rdweb/pages/rdp/") && path.hasSuffix(".rdp") {
            let id = String(path.dropFirst("/rdweb/pages/rdp/".count).dropLast(4))
            guard let r = feedResources().first(where: { $0.id == id }) else { return notFound }
            return rdpFile(kind: r.kind, app: r.spec, name: r.title, req: req, peer: peer).map { ok("application/x-rdp", $0, download: $1) } ?? notFound
        }
        if path.hasPrefix("/rdweb/pages/icons/") {
            let file = String(path.dropFirst("/rdweb/pages/icons/".count))
            let base = file.split(separator: "_").first.map(String.init) ?? ""
            guard let r = feedResources().first(where: { file.hasPrefix($0.id) && base.hasPrefix($0.id) }) else { return notFound }
            if file == r.id + ".ico" {
                let images = [16, 32, 48, 256].compactMap { s in icon(r.spec, size: s).map { (size: s, png: $0) } }
                guard !images.isEmpty else { return notFound }
                return ok("image/x-icon", ICO.build(images))
            }
            for s in WebFeed.pngSizes where file == "\(r.id)_\(s)x\(s).png" {
                return icon(r.spec, size: s).map { ok("image/png", $0) } ?? notFound
            }
            return notFound
        }

        switch req.path {
        case "/":
            return ok("text/html; charset=utf-8", Array(page(req).utf8))
        case "/rdp":
            let app = req.query["app"] ?? ""
            let kind = RDPPublisher.Kind(rawValue: req.query["kind"] ?? "") ?? .remoteApp
            if kind != .desktop && !apps().contains(where: { $0.spec == app }) { return notFound }
            let name = kind == .desktop ? ProcessInfo.processInfo.hostName : AppPublisherNames.status(app)
            return rdpFile(kind: kind, app: app, name: name, req: req, peer: peer).map { ok("application/x-rdp", $0, download: $1) } ?? notFound
        case "/icon":
            guard let app = req.query["app"], apps().contains(where: { $0.spec == app }), let png = icon(app, size: 128) else { return notFound }
            return ok("image/png", png)
        case "/RDPete-Publisher.cer":
            return ok("application/pkix-cert", publisher.certificate, download: "RDPete Publisher.cer")
        case "/RDPete-Server.cer":
            return ok("application/pkix-cert", serverCertificate, download: "RDPete Server.cer")
        case "/Trust-RDPete-Publisher.ps1":
            let script = [0xEF, 0xBB, 0xBF] + Array(trustScript.replacingOccurrences(of: "\n", with: "\r\n").utf8)
            return ok("application/octet-stream", script, download: "Trust-RDPete-Publisher.ps1")
        default:
            return notFound
        }
    }

    private static let common: [(String, String)] = [
        ("Cache-Control", "private, no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
        ("Strict-Transport-Security", "max-age=31536000"),
    ]

    private static func asciiFileName(_ s: String) -> String {
        String(s.unicodeScalars.map { $0.isASCII && $0 != "\"" && $0 != "\\" && $0.value >= 0x20 ? Character($0) : "_" })
    }

    private static var shortHost: String { ProcessInfo.processInfo.hostName.components(separatedBy: ".").first ?? "Mac" }

    private var serverCertificate: [UInt8] { Array(SecCertificateCopyData(identity.certificate) as Data) }

    private var trustScript: String {
        publisher.trustScript(serverCertificate: config.certificatePath.isEmpty ? serverCertificate : nil)
    }

    /// The address .rdp files and the feed use: the configured one, else the one the client used.
    private func rdpHost(_ req: HTTPRequest) -> String {
        let configured = config.rdpFileAddress.trimmingCharacters(in: .whitespaces)
        return !configured.isEmpty ? configured : (req.hostName ?? ProcessInfo.processInfo.hostName)
    }

    private func rdpFile(kind: RDPPublisher.Kind, app: String, name: String, req: HTTPRequest, peer: String) -> ([UInt8], String)? {
        let text = RDPPublisher.rdpSettings(kind: kind, app: app, displayName: name, config: config, fallbackHost: req.hostName)
        guard let data = try? publisher.sign(text) else { return nil }
        let file = RDPPublisher.fileName(kind: kind, displayName: name)
        Log.info("web \(peer): downloaded \(file)")
        return (Array(data), file)
    }

    // MARK: Login

    private enum AuthResult { case ok, challenge(String), failed, missing }

    private func authenticate(_ req: HTTPRequest, conn: Connection, peer: String) -> AuthResult {
        if conn.authenticated { return .ok }
        if let ticket = req.cookie(".ASPXAUTH"), Self.validTicket(ticket) { return .ok }
        guard let auth = req.headers["authorization"] else { return .missing }
        let parts = auth.split(separator: " ", maxSplits: 1).map(String.init)
        guard parts.count == 2 else { return .failed }
        let scheme = parts[0].lowercased()

        if scheme == "ntlm" || scheme == "negotiate" {
            // Windows App only manages NTLM, so only NTLM is offered; raw NTLM sent under
            // "Negotiate" is accepted as well and answered in the same scheme.
            guard let token = Data(base64Encoded: parts[1]).map(Array.init), NTLMServer.isNTLM(token), token.count > 8 else {
                return .failed
            }
            let replyScheme = scheme == "ntlm" ? "NTLM" : "Negotiate"
            switch token[8] {
            case 1:
                let ntlm = NTLMServer(computerName: Self.shortHost.uppercased()) { [config, credentials] user, _ in
                    user.caseInsensitiveCompare(config.username) == .orderedSame ? credentials.ntHash(for: config.username) : nil
                }
                do {
                    let challenge = try ntlm.challenge(forNegotiate: token)
                    conn.ntlm = ntlm
                    return .challenge("\(replyScheme) \(Data(challenge).base64EncodedString())")
                } catch { return .failed }
            case 3:
                guard let ntlm = conn.ntlm else { return .failed }
                conn.ntlm = nil
                do {
                    let who = try ntlm.authenticate(token)
                    conn.authenticated = true
                    server.recordAuthSuccess(address: "web " + peer)
                    Log.info("web \(peer): NTLM login as \(who.domain.isEmpty ? "" : who.domain + "\\")\(who.user)")
                    return .ok
                } catch {
                    Log.warning("web \(peer): failed NTLM login (\(error))")
                    server.recordAuthFailure(address: "web " + peer)
                    return .failed
                }
            default:
                return .failed
            }
        }

        if scheme == "basic", let creds = req.basicCredentials {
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
            if good { server.recordAuthSuccess(address: "web " + peer); return .ok }
            Log.warning("web \(peer): failed login for \(user)")
            server.recordAuthFailure(address: "web " + peer)
            return .failed
        }
        return .failed
    }

    private static func issueTicket() -> String {
        let t = Hash.random(32).hex
        ticketLock.lock(); defer { ticketLock.unlock() }
        let now = Date()
        tickets = tickets.filter { $0.value > now }
        if tickets.count >= 256, let oldest = tickets.min(by: { $0.value < $1.value })?.key { tickets[oldest] = nil }
        tickets[t] = now.addingTimeInterval(ticketLifetime)
        return t
    }

    private static func validTicket(_ t: String) -> Bool {
        ticketLock.lock(); defer { ticketLock.unlock() }
        guard let exp = tickets[t] else { return false }
        if exp < Date() { tickets[t] = nil; return false }
        return true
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

    private struct FeedResource {
        let id: String, kind: RDPPublisher.Kind, spec: String, title: String
        var feed: WebFeed.Resource {
            WebFeed.Resource(id: id, alias: (kind == .desktop ? "desktop" : "app-") + (kind == .desktop ? "" : id.prefix(12)),
                             title: title, type: kind == .desktop ? "Desktop" : "RemoteApp",
                             iconBase: "/RDWeb/Pages/icons/\(id)", rdpURL: "/RDWeb/Pages/rdp/\(id).rdp")
        }
    }

    /// The feed's resources: each allowed app as a RemoteApp, plus the desktop. IDs are stable.
    private func feedResources() -> [FeedResource] {
        func id(_ s: String) -> String { Insecure.SHA1.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined() }
        let desktopTitle = config.publishedApp.isEmpty ? "\(Self.shortHost) Desktop" : AppPublisherNames.status(config.publishedApp)
        return apps().map { FeedResource(id: id("rdpete|remoteapp|\($0.spec)"), kind: .remoteApp, spec: $0.spec, title: $0.name) }
            + [FeedResource(id: id("rdpete|desktop"), kind: .desktop, spec: "", title: desktopTitle)]
    }

    /// PNG of an app's icon (or this Mac's for "") at `size` pixels square.
    private func icon(_ spec: String, size: Int) -> [UInt8]? {
        let key = "\(spec)#\(size)"
        lock.lock(); if let c = iconCache[key] { lock.unlock(); return c }; lock.unlock()
        let image: NSImage
        if spec.isEmpty {
            guard let computer = NSImage(named: NSImage.computerName) else { return nil }
            image = computer
        } else {
            guard let id = AppPublisher.bundleID(for: spec),
                  let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) else { return nil }
            // The bundle's own .icns; NSWorkspace can hand out a generic placeholder off the main thread.
            var icns: NSImage?
            if let bundle = Bundle(url: url) {
                let file = (bundle.object(forInfoDictionaryKey: "CFBundleIconFile") as? String) ?? "AppIcon"
                let name = file.hasSuffix(".icns") ? String(file.dropLast(5)) : file
                if let u = bundle.url(forResource: name, withExtension: "icns") { icns = NSImage(contentsOf: u) }
            }
            image = icns ?? NSWorkspace.shared.icon(forFile: url.path)
        }
        guard let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: size, pixelsHigh: size, bitsPerSample: 8,
                                         samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                         bytesPerRow: 0, bitsPerPixel: 0),
              let ctx = NSGraphicsContext(bitmapImageRep: rep) else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = ctx
        image.draw(in: NSRect(x: 0, y: 0, width: size, height: size))
        NSGraphicsContext.restoreGraphicsState()
        guard let png = rep.representation(using: .png, properties: [:]) else { return nil }
        lock.lock(); iconCache[key] = Array(png); lock.unlock()
        return Array(png)
    }

    private func page(_ req: HTTPRequest) -> String {
        let e = HTML.escape
        let mac = ProcessInfo.processInfo.hostName
        let published = config.publishedApp.isEmpty ? nil : AppPublisherNames.status(config.publishedApp)
        let host = req.headers["host"].flatMap { req.hostName != nil ? $0 : nil } ?? "\(mac):\(config.webPortalPort)"
        let feedURL = "https://\(host)\(Self.feedPath)"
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
        h3 { font-size: 15px; margin: 0 0 6px; }
        p { margin: 0 0 8px; }
        .muted { color: var(--muted); }
        ul.apps { list-style: none; padding: 0; margin: 20px 0 0; display: grid; grid-template-columns: repeat(auto-fill, minmax(170px, 1fr)); gap: 16px; }
        .app { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 20px 14px 16px; display: flex; flex-direction: column; align-items: center; gap: 8px; text-align: center; }
        .app .name { font-weight: 600; overflow-wrap: anywhere; }
        .button { display: inline-block; padding: 6px 18px; border-radius: 8px; border: 1px solid var(--line); color: var(--text); text-decoration: none; font-weight: 500; }
        .button.primary { background: var(--accent); border-color: var(--accent); color: var(--accent-text); }
        .small { font-size: 13px; color: var(--accent); text-decoration: none; }
        .panels { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 16px; }
        .panel { background: var(--card); border: 1px solid var(--line); border-radius: 14px; padding: 18px 20px; }
        ol { margin: 8px 0 0; padding-left: 22px; }
        li + li { margin-top: 8px; }
        code { font: 13px ui-monospace, Consolas, monospace; overflow-wrap: anywhere; }
        .feed { display: block; margin: 8px 0; padding: 8px 10px; border: 1px solid var(--line); border-radius: 8px; user-select: all; }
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

        <h2>Subscribe</h2>
        <p class="muted">Subscribing puts these apps in the Start menu or in Windows App and keeps them up to date, with no downloads. The feed URL is:</p>
        <code class="feed">\(e(feedURL))</code>
        <div class="panels">
        <div class="panel">
        <h3>Windows</h3>
        <ol>
        <li>Run the trust script below once, so Windows trusts this server's certificate.</li>
        <li>Open Control Panel ▸ RemoteApp and Desktop Connections ▸ Access RemoteApp and desktops, and enter the feed URL.</li>
        <li>Log in with your RDPete user name and password. The apps appear in the Start menu under "Work Resources".</li>
        </ol>
        </div>
        <div class="panel">
        <h3>Windows App on Mac, iPad or iPhone</h3>
        <ol>
        <li>Download the server certificate below and trust it (Mac: open it in Keychain Access and set it to Always Trust).</li>
        <li>In Windows App choose + ▸ Add Workspace and enter the feed URL.</li>
        <li>Log in with your RDPete user name and password.</li>
        </ol>
        </div>
        </div>

        <h2>First time on this Windows PC?</h2>
        <div class="panel">
        <p>The connection files are signed by <strong>\(e(publisher.subject))</strong>. The trust script makes Windows trust that publisher (no "Unknown remote connection" warning)\(config.certificatePath.isEmpty ? " and this server's certificate (needed to subscribe)" : ""). Run it in an <strong>Administrator</strong> PowerShell. It asks before each change; add <code>-WhatIf</code> to preview them, or <code>-Remove</code> to undo them later.</p>
        <code class="feed">powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\\Downloads\\Trust-RDPete-Publisher.ps1"</code>
        <p class="muted">Deploying with Group Policy or MDM instead? Put both certificates in Trusted Root Certification Authorities and add thumbprint <code>\(publisher.thumbprint)</code> to the <code>TrustedCertThumbprints</code> Remote Desktop policy.</p>
        <div class="row">
        <a class="button primary" href="/Trust-RDPete-Publisher.ps1">Trust script</a>
        <a class="button" href="/RDPete-Publisher.cer">Publisher certificate</a>
        <a class="button" href="/RDPete-Server.cer">Server certificate</a>
        </div>
        </div>

        <footer>
        <p>Server certificate SHA-256: <code>\(identity.sha256Fingerprint)</code></p>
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
