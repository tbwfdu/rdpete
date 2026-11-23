import Foundation
import Security
import RDPCore
import OpenDirectory

/// How the RDP session relates to the Mac's screens.
public enum DisplayMode: String, Codable, CaseIterable, Sendable {
    /// A virtual display sized to the client; physical screens mirror it so every window is reachable.
    case virtual
    /// A virtual display added next to the physical screens.
    case extend
    /// Share an existing physical screen at its own resolution.
    case mirror

    public var title: String {
        switch self {
        case .virtual: return "Virtual display (physical screens mirror it)"
        case .extend: return "Extra virtual display"
        case .mirror: return "Mirror a physical display"
        }
    }
}

public enum HiDPIMode: String, Codable, CaseIterable, Sendable {
    case auto, on, off
}

public enum ModifierMapping: String, Codable, CaseIterable, Sendable {
    /// Swap Ctrl and Command for Windows clients, keep them as-is for Apple clients.
    case auto
    /// Ctrl -> Control, Windows key -> Command.
    case standard
    /// Ctrl -> Command, Windows key -> Control (PC-style shortcuts).
    case swapped
}

public enum H264Profile: String, Codable, CaseIterable, Sendable {
    case baseline, main, high
}

public struct ServerConfig: Codable, Equatable, Sendable {
    public var port: UInt16 = 3389
    /// Older setting: "127.0.0.1" meant loopback only. Superseded by `listenInterface`.
    public var bindAddress: String = "0.0.0.0"
    /// BSD name of the only interface to accept connections on ("" = all, "lo0" = this Mac only).
    public var listenInterface: String = ""
    public var ipVersions: IPVersions = .both
    public var username: String = NSUserName()
    /// Require Network Level Authentication (CredSSP). Strongly recommended.
    public var requireNLA: Bool = true
    /// When NLA is off, allow clients that send credentials in the Client Info PDU to be checked
    /// against this Mac's account via OpenDirectory.
    public var allowMacAccountLogin: Bool = true
    public var displayMode: DisplayMode = .virtual
    public var mirrorDisplayID: UInt32 = 0
    public var hidpi: HiDPIMode = .auto
    public var maxWidth: Int = 3840
    public var maxHeight: Int = 2400
    public var fps: Int = 60
    public var bitrateMbps: Double = 25
    public var h264: Bool = true
    /// Lossless planar compression for frames not sent as H.264 (off sends raw pixels).
    public var planar: Bool = true
    public var h264Profile: H264Profile = .high
    public var maxFramesInFlight: Int = 3
    public var audio: Bool = true
    public var clipboard: Bool = true
    public var modifierMapping: ModifierMapping = .auto
    public var preventSleep: Bool = true
    public var startOnLaunch: Bool = true
    public var verboseLogging: Bool = false
    /// Optional PKCS#12 file with a CA-issued certificate. Empty uses the generated self-signed one.
    public var certificatePath: String = ""
    /// Developer aid: serve a generated test pattern instead of the screen (no permissions needed).
    public var testPattern: Bool = false
    /// Where the generated TLS identity lives (empty = ~/Library/Application Support/RDPete).
    public var dataDirectoryOverride: String = ""

    // Privacy
    /// Black out the Mac's physical screens while a session is connected.
    public var privacyCurtain: Bool = true
    /// Lock the Mac if someone uses its own keyboard or mouse during a session.
    public var lockOnLocalInput: Bool = true
    /// Lock the Mac this many seconds after the last session ends (0 = never).
    public var lockAfterDisconnectSeconds: Int = 30
    /// When a client connects to a locked Mac, unlock it with the password the client logged in with
    /// (only after macOS confirms it is this account's login password).
    public var autoUnlock: Bool = true

    // Published app
    /// Bundle ID of the app every session shows (empty = the full desktop).
    public var publishedApp: String = ""
    /// Apps a client may pick with the .rdp "alternate shell" setting (bundle IDs or names).
    public var allowedClientApps: [String] = []
    /// Host name (or address) written into exported .rdp files (empty = this Mac's host name).
    public var rdpFileAddress: String = ""
    /// Serve a login-protected HTTPS page with the signed .rdp files and the trust script.
    public var webPortal: Bool = false
    public var webPortalPort: UInt16 = 8443
    public init() {}

    static let defaultsKey = "ServerConfig"

    public static func load(defaults: UserDefaults = .standard) -> ServerConfig {
        guard let data = defaults.data(forKey: defaultsKey),
              let cfg = try? JSONDecoder().decode(ServerConfig.self, from: data) else { return ServerConfig() }
        return cfg
    }

    public func save(defaults: UserDefaults = .standard) {
        if let data = try? JSONEncoder().encode(self) { defaults.set(data, forKey: ServerConfig.defaultsKey) }
    }

    // Tolerate configs saved by older builds that lack newer keys.
    public init(from decoder: Decoder) throws {
        self.init()
        let c = try decoder.container(keyedBy: CodingKeys.self)
        func v<T: Decodable>(_ k: CodingKeys, _ d: T) -> T { (try? c.decodeIfPresent(T.self, forKey: k)) ?? nil ?? d }
        port = v(.port, port); bindAddress = v(.bindAddress, bindAddress); username = v(.username, username)
        listenInterface = v(.listenInterface, listenInterface); ipVersions = v(.ipVersions, ipVersions)
        requireNLA = v(.requireNLA, requireNLA); allowMacAccountLogin = v(.allowMacAccountLogin, allowMacAccountLogin)
        displayMode = v(.displayMode, displayMode); mirrorDisplayID = v(.mirrorDisplayID, mirrorDisplayID)
        hidpi = v(.hidpi, hidpi); maxWidth = v(.maxWidth, maxWidth); maxHeight = v(.maxHeight, maxHeight)
        fps = v(.fps, fps); bitrateMbps = v(.bitrateMbps, bitrateMbps); h264 = v(.h264, h264)
        planar = v(.planar, planar)
        h264Profile = v(.h264Profile, h264Profile); maxFramesInFlight = v(.maxFramesInFlight, maxFramesInFlight)
        audio = v(.audio, audio); clipboard = v(.clipboard, clipboard)
        modifierMapping = v(.modifierMapping, modifierMapping); preventSleep = v(.preventSleep, preventSleep)
        startOnLaunch = v(.startOnLaunch, startOnLaunch); verboseLogging = v(.verboseLogging, verboseLogging)
        certificatePath = v(.certificatePath, certificatePath); testPattern = v(.testPattern, testPattern)
        dataDirectoryOverride = v(.dataDirectoryOverride, dataDirectoryOverride)
        privacyCurtain = v(.privacyCurtain, privacyCurtain); lockOnLocalInput = v(.lockOnLocalInput, lockOnLocalInput)
        lockAfterDisconnectSeconds = v(.lockAfterDisconnectSeconds, lockAfterDisconnectSeconds)
        autoUnlock = v(.autoUnlock, autoUnlock)
        publishedApp = v(.publishedApp, publishedApp); allowedClientApps = v(.allowedClientApps, allowedClientApps)
        rdpFileAddress = v(.rdpFileAddress, rdpFileAddress)
        webPortal = v(.webPortal, webPortal); webPortalPort = v(.webPortalPort, webPortalPort)
    }

    /// The interface to listen on, honouring the older loopback-only `bindAddress`.
    public var effectiveInterface: String {
        if !listenInterface.isEmpty { return listenInterface }
        return ["127.0.0.1", "localhost", "::1"].contains(bindAddress) ? NetworkInterface.loopback : ""
    }

    /// Extra names for the generated TLS certificate: the address written into .rdp files.
    public var certificateNames: [String] {
        let a = rdpFileAddress.trimmingCharacters(in: .whitespaces)
        return a.isEmpty ? [] : [a]
    }

    public var dataDirectory: URL {
        if !dataDirectoryOverride.isEmpty { return URL(fileURLWithPath: (dataDirectoryOverride as NSString).expandingTildeInPath) }
        return FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support/RDPete")
    }
}

/// Stores the NT hash of the RDP password (never the password itself).
public protocol CredentialStore: AnyObject {
    func ntHash(for user: String) -> [UInt8]?
    func setPassword(_ password: String, for user: String) throws
    func clear(user: String)
}

public final class KeychainCredentialStore: CredentialStore {
    private let service = "com.rdpete.server.nthash"
    public init() {}

    public func ntHash(for user: String) -> [UInt8]? {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: user.lowercased(),
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data, d.count == 16 else { return nil }
        return Array(d)
    }

    public func setPassword(_ password: String, for user: String) throws {
        clear(user: user)
        let add: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: user.lowercased(),
            kSecAttrLabel as String: "RDPete login",
            kSecValueData as String: Data(NTLMServer.ntHash(password: password)),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let st = SecItemAdd(add as CFDictionary, nil)
        guard st == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(st),
                          userInfo: [NSLocalizedDescriptionKey: "Keychain error \(st)"])
        }
    }

    public func clear(user: String) {
        let q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: user.lowercased(),
        ]
        SecItemDelete(q as CFDictionary)
    }
}

/// In-memory store for command-line / test use.
public final class MemoryCredentialStore: CredentialStore {
    private var hashes: [String: [UInt8]] = [:]
    public init() {}
    public func ntHash(for user: String) -> [UInt8]? { hashes[user.lowercased()] }
    public func setPassword(_ password: String, for user: String) throws { hashes[user.lowercased()] = NTLMServer.ntHash(password: password) }
    public func clear(user: String) { hashes[user.lowercased()] = nil }
}

public enum MacAccount {
    /// Verifies a password against the local macOS account via OpenDirectory.
    public static func verify(user: String, password: String) -> Bool {
        do {
            let session = ODSession.default()
            let node = try ODNode(session: session, type: ODNodeType(kODNodeTypeLocalNodes))
            let record = try node.record(withRecordType: kODRecordTypeUsers, name: user, attributes: nil)
            try record.verifyPassword(password)
            return true
        } catch {
            Log.info("macOS account check failed for \(user): \(error.localizedDescription)")
            return false
        }
    }
}
