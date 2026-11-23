import Foundation
import CoreGraphics
import ApplicationServices
import RDPServer

struct CommandLineOptions {
    var showHelp = false
    var headless = false
    var overrides: [(inout ServerConfig) -> Void] = []
    var password: String?
    var setPassword = false
    var checkPermissions = false
    var requestPermissions = false
    var listDisplays = false
    var resetCertificate = false
    var showFingerprint = false
    var exportRDP: String?
    var exportShell = false
    var exportOut: String?
    var exportPublisher: String?
    var dataDir: String?

    static let help = """
    RDPete: an RDP server for macOS.

    Usage: RDPete [options]

    Without options RDPete runs as a menu-bar app using the saved settings.

    Server options (override saved settings for this run):
      --headless              run without UI, logging to stderr (Ctrl-C to stop)
      --port <n>              listen port (default 3389)
      --bind <addr>           0.0.0.0 (all interfaces) or 127.0.0.1
      --interface <name>      accept connections only on this interface (en0, lo0, ...)
      --ip <both|4|6>         IP versions to listen on (default both)
      --user <name>           account name clients log in with
      --password <pass>       use this password for this run only (not stored)
      --no-nla                allow TLS-only security (credentials checked after TLS)
      --mode <m>              virtual | extend | mirror
      --hidpi <m>             auto | on | off
      --fps <n>               capture frame rate (default 60)
      --bitrate <mbps>        H.264 bitrate (default 25)
      --profile <p>           baseline | main | high
      --no-h264               send uncompressed frames instead of H.264
      --no-planar             send raw pixels instead of planar compression when not using H.264
      --no-audio              disable audio redirection
      --no-clipboard          disable clipboard sharing
      --publish-app <app>     show only this app (bundle ID or name) instead of the desktop
      --allow-app <app>       let clients pick this app with .rdp "alternate shell" (repeatable)
      --no-curtain            keep this Mac's screens on during sessions
      --no-lock-on-input      don't lock when this Mac's own keyboard or mouse is used
      --lock-after <s>        lock this Mac s seconds after a session ends (0 = never; default 30)
      --no-auto-unlock        don't unlock a locked Mac with the session password
      --web-portal            serve the signed .rdp files on a login-protected HTTPS page
      --web-port <n>          port for that page (default 8443)
      --test-pattern          serve a synthetic test image (no permissions needed)
      --data-dir <path>       where the TLS identity is stored
      --verbose               debug logging

    Utilities (run and exit):
      --set-password          prompt for the RDP password and store it in the keychain
      --check-permissions     report Screen Recording and Accessibility status
      --request-permissions   ask macOS for the permissions RDPete needs
      --list-displays         list displays and their IDs
      --fingerprint           print the TLS certificate fingerprint
      --reset-certificate     delete the generated TLS certificate (a new one is made on start)
      --export-rdp <app>      write a signed RemoteApp .rdp file for an app ("desktop" for the desktop)
        --shell               ...as a full session showing only the app instead of RemoteApp
        --out <file>          where to write it (default: ./<app>.rdp)
      --export-publisher <dir>  write the .rdp signing certificate (.cer) and a Windows trust script
      --help                  this text
    """

    static func parse(_ argv: [String]) -> CommandLineOptions {
        var o = CommandLineOptions()
        var i = 1
        func next() -> String {
            i += 1
            guard i < argv.count else {
                FileHandle.standardError.write(Data("missing value for \(argv[i - 1])\n".utf8))
                exit(2)
            }
            return argv[i]
        }
        while i < argv.count {
            let a = argv[i]
            switch a {
            case "-h", "--help": o.showHelp = true
            case "--headless": o.headless = true
            case "--port": let v = UInt16(next()) ?? 3389; o.overrides.append { $0.port = v }
            case "--bind": let v = next(); o.overrides.append { $0.bindAddress = v }
            case "--interface": let v = next(); o.overrides.append { $0.listenInterface = v }
            case "--ip":
                let v = next()
                guard let ip: IPVersions = ["both": .both, "4": .ipv4, "6": .ipv6, "ipv4": .ipv4, "ipv6": .ipv6][v.lowercased()] else {
                    FileHandle.standardError.write(Data("--ip takes both, 4 or 6\n".utf8))
                    exit(2)
                }
                o.overrides.append { $0.ipVersions = ip }
            case "--user": let v = next(); o.overrides.append { $0.username = v }
            case "--password": o.password = next()
            case "--no-nla": o.overrides.append { $0.requireNLA = false }
            case "--mode": let v = DisplayMode(rawValue: next()) ?? .virtual; o.overrides.append { $0.displayMode = v }
            case "--hidpi": let v = HiDPIMode(rawValue: next()) ?? .auto; o.overrides.append { $0.hidpi = v }
            case "--fps": let v = Int(next()) ?? 60; o.overrides.append { $0.fps = max(1, min(120, v)) }
            case "--bitrate": let v = Double(next()) ?? 25; o.overrides.append { $0.bitrateMbps = max(1, v) }
            case "--profile": let v = H264Profile(rawValue: next()) ?? .high; o.overrides.append { $0.h264Profile = v }
            case "--no-h264": o.overrides.append { $0.h264 = false }
            case "--no-planar": o.overrides.append { $0.planar = false }
            case "--no-audio": o.overrides.append { $0.audio = false }
            case "--no-clipboard": o.overrides.append { $0.clipboard = false }
            case "--test-pattern": o.overrides.append { $0.testPattern = true }
            case "--publish-app": let v = next(); o.overrides.append { $0.publishedApp = v }
            case "--allow-app": let v = next(); o.overrides.append { $0.allowedClientApps.append(v) }
            case "--no-curtain": o.overrides.append { $0.privacyCurtain = false }
            case "--no-lock-on-input": o.overrides.append { $0.lockOnLocalInput = false }
            case "--lock-after": let v = Int(next()) ?? 30; o.overrides.append { $0.lockAfterDisconnectSeconds = max(0, v) }
            case "--no-auto-unlock": o.overrides.append { $0.autoUnlock = false }
            case "--web-portal": o.overrides.append { $0.webPortal = true }
            case "--web-port": let v = UInt16(next()) ?? 8443; o.overrides.append { $0.webPortalPort = v }
            case "--verbose": o.overrides.append { $0.verboseLogging = true }
            case "--data-dir": o.dataDir = next()
            case "--set-password": o.setPassword = true
            case "--check-permissions": o.checkPermissions = true
            case "--request-permissions": o.requestPermissions = true
            case "--list-displays": o.listDisplays = true
            case "--reset-certificate": o.resetCertificate = true
            case "--fingerprint": o.showFingerprint = true
            case "--export-rdp": o.exportRDP = next()
            case "--shell": o.exportShell = true
            case "--out": o.exportOut = next()
            case "--export-publisher": o.exportPublisher = next()
            default:
                // Ignore arguments macOS adds when launching an app bundle.
                if !a.hasPrefix("-psn_") && !a.hasPrefix("-NS") && !a.hasPrefix("-Apple") {
                    FileHandle.standardError.write(Data("unknown option \(a) (see --help)\n".utf8))
                    exit(2)
                }
                if a.hasPrefix("-NS") || a.hasPrefix("-Apple") { i += 1 }
            }
            i += 1
        }
        if let d = o.dataDir { o.overrides.append { $0.dataDirectoryOverride = d } }
        return o
    }

    func config() -> ServerConfig {
        var c = ServerConfig.load()
        for f in overrides { f(&c) }
        return c
    }

    func credentialStore(for config: ServerConfig) -> CredentialStore {
        if let password {
            let m = MemoryCredentialStore()
            try? m.setPassword(password, for: config.username)
            return m
        }
        return KeychainCredentialStore()
    }

    /// Runs a one-shot command if one was requested. Returns the exit code.
    func runUtility() -> Int32? {
        let cfg = config()
        if setPassword {
            guard let p1 = readSecret("RDP password for \(cfg.username): "), !p1.isEmpty,
                  let p2 = readSecret("Repeat: "), p1 == p2 else {
                print("Passwords did not match.")
                return 1
            }
            do {
                try KeychainCredentialStore().setPassword(p1, for: cfg.username)
                var c = ServerConfig.load(); c.username = cfg.username; c.save()
                print("Stored. Clients log in as \(cfg.username).")
                return 0
            } catch {
                print("Could not store the password: \(error.localizedDescription)")
                return 1
            }
        }
        if checkPermissions || requestPermissions {
            if requestPermissions {
                _ = CGRequestScreenCaptureAccess()
                _ = AXIsProcessTrustedWithOptions([kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary)
            }
            print("Screen Recording: \(Permissions.screenRecording ? "granted" : "NOT granted")")
            print("Accessibility:    \(Permissions.accessibility ? "granted" : "NOT granted")")
            return 0
        }
        if listDisplays {
            for d in DisplayManager.onlineDisplays() {
                let g = DisplayManager.physicalGeometry(d)
                print("\(d)\t\(g)\(CGDisplayIsMain(d) != 0 ? "\tmain" : "")")
            }
            return 0
        }
        if resetCertificate {
            ServerIdentity.reset(directory: cfg.dataDirectory)
            print("Certificate removed; a new one will be generated on next start.")
            return 0
        }
        if exportRDP != nil || exportPublisher != nil {
            do {
                let publisher = try RDPPublisher.loadOrCreate(directory: cfg.dataDirectory)
                if let dir = exportPublisher {
                    let d = URL(fileURLWithPath: (dir as NSString).expandingTildeInPath)
                    try FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
                    try publisher.certificateFile.write(to: d.appendingPathComponent("RDPete Publisher.cer"))
                    let script = Data([0xEF, 0xBB, 0xBF]) + Data(publisher.trustScript(serverCertificate: RDPPublisher.selfSignedServerCertificate(config: cfg)).replacingOccurrences(of: "\n", with: "\r\n").utf8)
                    try script.write(to: d.appendingPathComponent("Trust-RDPete-Publisher.ps1"))
                    print("Wrote RDPete Publisher.cer and Trust-RDPete-Publisher.ps1 to \(d.path)")
                    print("Thumbprint: \(publisher.thumbprint)")
                }
                if let app = exportRDP {
                    let desktop = app.lowercased() == "desktop"
                    let kind: RDPPublisher.Kind = desktop ? .desktop : (exportShell ? .shell : .remoteApp)
                    let name = desktop ? ProcessInfo.processInfo.hostName : AppPublisherNames.status(app)
                    if !desktop && name == "not found" { print("\(app) is not installed on this Mac."); return 1 }
                    if !desktop && !cfg.allowedClientApps.contains(app) && cfg.publishedApp != app {
                        print("Note: \(app) is not in the allowed apps list, so RDPete will refuse it until you add it.")
                    }
                    let data = try publisher.sign(RDPPublisher.rdpSettings(kind: kind, app: app, displayName: name, config: cfg))
                    let out = exportOut ?? RDPPublisher.fileName(kind: kind, displayName: name)
                    try data.write(to: URL(fileURLWithPath: (out as NSString).expandingTildeInPath))
                    print("Wrote signed \(out)")
                }
                return 0
            } catch {
                print("\(error)")
                return 1
            }
        }
        if showFingerprint {
            do {
                let id = try ServerIdentity.loadOrCreate(directory: cfg.dataDirectory, customPath: cfg.certificatePath,
                                                         customPassword: CertificatePassword.load())
                print("Subject: \(id.subject)")
                print("SHA-256: \(id.sha256Fingerprint)")
                print("SHA-1 thumbprint: \(id.sha1Thumbprint)")
                return 0
            } catch {
                print("\(error)")
                return 1
            }
        }
        return nil
    }

    private func readSecret(_ prompt: String) -> String? {
        guard let p = getpass(prompt) else { return nil }
        return String(cString: p)
    }
}

enum Permissions {
    static var screenRecording: Bool { CGPreflightScreenCaptureAccess() }
    static var accessibility: Bool { AXIsProcessTrusted() }
}

/// Runs the server without UI until interrupted.
final class HeadlessRunner {
    let options: CommandLineOptions
    init(options: CommandLineOptions) { self.options = options }

    func run() {
        Log.echoToStderr = true
        Log.configureFile()
        let cfg = options.config()
        let server = RDPServer(config: cfg, credentials: options.credentialStore(for: cfg))
        if !cfg.testPattern {
            if !Permissions.screenRecording { Log.warning("Screen Recording permission is not granted (run --request-permissions)") }
            if !Permissions.accessibility { Log.warning("Accessibility permission is not granted; remote input will not work") }
        }
        do {
            try server.start()
        } catch {
            Log.error("cannot start: \(error)")
            exit(1)
        }
        let stop: @convention(c) (Int32) -> Void = { _ in
            Log.info("stopping")
            exit(0)
        }
        signal(SIGINT, stop)
        signal(SIGTERM, stop)
        // The main run loop services pointer polling, clipboard timers and status callbacks.
        withExtendedLifetime(server) { RunLoop.main.run() }
    }
}
