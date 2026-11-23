import Foundation
import CoreGraphics
import CoreVideo
import IOKit.pwr_mgt
import RDPCore

/// One client connection: negotiation, authentication, the MCS connection sequence,
/// capability exchange, and the active session with all its channels.
final class RDPConnection: GraphicsOutput, RemoteAppOutput {
    struct Info {
        var clientName = ""
        var clientAddress: String
        var user = ""
        var security = ""
        var geometry: SessionGeometry?
        var codec = ""
        var started = Date()
        var clientBuild: UInt32 = 0
        var app = ""
    }

    let id = UUID()
    let transport: Transport
    let config: ServerConfig
    private weak var server: RDPServer?
    private let identity: ServerIdentity
    private let credentials: CredentialStore

    private(set) var info: Info
    private var selected: X224.SecurityProtocols = .ssl
    private var requestedProtocols: X224.SecurityProtocols = .rdp
    private var clientData = ClientData()
    private var clientCaps = Capabilities.ClientCapabilities()
    private var authenticatedUser: String?
    private var userID: UInt16 = 1007
    private var channelByID: [UInt16: String] = [:]
    private var channelIDByName: [String: UInt16] = [:]
    private var joined = Set<UInt16>()
    private var reassemblers: [UInt16: StaticChannel.Reassembler] = [:]
    private var active = false
    private var activatedOnce = false

    // Dynamic channels
    private let dvcParser = DVC.Parser()
    private var dvcNames: [UInt32: String] = [:]
    private var nextDVC: UInt32 = 1
    private var egfxChannel: UInt32?
    private var dispChannel: UInt32?
    private var dvcReady = false

    // Session services
    private var display: DisplayManager?
    private var geometry: SessionGeometry?
    private var egfx: EGFXGraphics?
    private var legacy: LegacyGraphics?
    private var input: InputInjector?
    private var pointer: PointerWatcher?
    private var pointerCache = PointerCache(capacity: 25)
    private let pointerQueue = DispatchQueue(label: "rdpete.pointer")
    private var audio: AudioStreamer?
    private var clipboard: ClipboardBridge?
    private var rdpdrDone = false
    private var sleepAssertion: IOPMAssertionID = 0
    private var resizeWork: DispatchWorkItem?
    private let stateLock = NSLock()
    private let terminated = AtomicFlag()
    private let finishedSemaphore = DispatchSemaphore(value: 0)
    private var pendingErrorInfo: UInt32?
    // Privacy, locking and published app
    private var publisher: AppPublisher?
    private var unlockPassword: String?
    private var consoleObserver: UUID?
    private let waker = DisplayWaker()
    private var privacyActive = false
    private var clientWantsRemoteApp = false
    private var remoteApp: RemoteAppSession?
    private var lastRailWindows: [EGFXGraphics.RailWindow] = []
    /// RemoteApp: client desktop over session size (see configureRailScale).
    private var railScale = (x: 1.0, y: 1.0)

    init(transport: Transport, server: RDPServer, config: ServerConfig, identity: ServerIdentity, credentials: CredentialStore) {
        self.transport = transport
        self.server = server
        self.config = config
        self.identity = identity
        self.credentials = credentials
        info = Info(clientAddress: transport.peer)
    }

    // MARK: Lifecycle

    func run() {
        // Unauthenticated connections get a bounded time to finish the handshake, long enough
        // for the user to answer the client's certificate and credential prompts.
        DispatchQueue.global().asyncAfter(deadline: .now() + 120) { [weak self] in
            guard let self, !self.activatedOnce, !self.transport.isClosed else { return }
            Log.warning("\(self.info.clientAddress): handshake timed out")
            self.transport.shutdown()
        }
        do {
            try negotiateSecurity()
            try connectMCS()
            try readLoop()
        } catch TransportError.closed {
            Log.info("\(info.clientAddress): connection closed")
            dumpTrace()
        } catch let e as ProtocolError {
            if case .authenticationFailed(let why) = e {
                Log.warning("\(info.clientAddress): authentication failed: \(why)")
                server?.recordAuthFailure(address: transport.peer)
            } else {
                Log.error("\(info.clientAddress): protocol error: \(e)")
            }
        } catch {
            Log.error("\(info.clientAddress): \(error)")
        }
        teardown()
        finishedSemaphore.signal()
    }

    /// Ends the session from another thread (e.g. a newer connection took over).
    func terminate(errorInfo: UInt32?, wait: Bool) {
        if terminated.setIfUnset() {
            if let code = errorInfo, active {
                try? sendShareControl(ShareControl.errorInfo(code))
            }
            try? sendMCSRaw(MCS.disconnectProviderUltimatum())
            transport.shutdown()
        }
        if wait { _ = finishedSemaphore.wait(timeout: .now() + 10); finishedSemaphore.signal() }
    }

    private func teardown() {
        stateLock.lock()
        active = false
        let e = egfx, l = legacy, p = pointer, a = audio, c = clipboard, d = display, i = input, pub = publisher, ra = remoteApp
        egfx = nil; legacy = nil; pointer = nil; audio = nil; clipboard = nil; display = nil; input = nil; publisher = nil; remoteApp = nil
        stateLock.unlock()
        unlockPassword = nil
        if let o = consoleObserver { ConsoleMonitor.shared.removeObserver(o) }
        e?.stop(); l?.stop(); p?.stop(); a?.stop(); c?.stop()
        pub?.stop()
        ra?.stop()
        i?.releaseAll()
        d?.teardown()
        if sleepAssertion != 0 { IOPMAssertionRelease(sleepAssertion); sleepAssertion = 0 }
        if privacyActive { server?.privacy.sessionEnded(config: config) }
        transport.shutdown()
        server?.connectionEnded(self)
    }

    // MARK: Phase 1: X.224 negotiation, TLS, CredSSP

    private func negotiateSecurity() throws {
        guard case .tpkt(let frame) = try transport.readPDU() else { throw ProtocolError.malformed("expected X.224 CR") }
        let req = try X224.parseConnectionRequest(frame)
        let requested = req.requestedProtocols
        requestedProtocols = requested
        Log.info("\(info.clientAddress): client offers \(requested)\(req.cookie.map { " (\($0))" } ?? "")")

        let canNLA = credentials.ntHash(for: config.username) != nil
        if requested.contains(.hybrid) || requested.contains(.hybridEx), canNLA {
            selected = requested.contains(.hybridEx) ? .hybridEx : .hybrid
        } else if requested.contains(.ssl) && !config.requireNLA {
            selected = .ssl
        } else {
            let code: X224.FailureCode
            if !requested.contains(.ssl) { code = .sslRequiredByServer }
            else if !canNLA { code = .sslNotAllowedByServer; Log.error("NLA is required but no RDPete password is set") }
            else { code = .hybridRequiredByServer }
            try transport.write(X224.connectionFailure(code))
            throw ProtocolError.unsupported("no acceptable security protocol (client offered \(requested))")
        }
        // EXTENDED_CLIENT_DATA_SUPPORTED | DYNVC_GFX_PROTOCOL_SUPPORTED
        try transport.write(X224.connectionConfirm(selected: selected, flags: 0x01 | 0x02))
        try transport.startTLS(identity: identity.identity)
        info.security = selected.contains(.hybrid) || selected.contains(.hybridEx) ? "TLS + NLA" : "TLS"

        guard selected.contains(.hybrid) || selected.contains(.hybridEx) else { return }
        let ntlm = NTLMServer(computerName: ProcessInfo.processInfo.hostName.components(separatedBy: ".").first ?? "MAC") { [config, credentials] user, _ in
            user.caseInsensitiveCompare(config.username) == .orderedSame ? credentials.ntHash(for: config.username) : nil
        }
        let cssp = CredSSPServer(ntlm: ntlm, publicKey: identity.publicKey)
        while true {
            let msg = try transport.readDER()
            let step: CredSSPServer.Step
            do { step = try cssp.process(msg) } catch {
                if case ProtocolError.authenticationFailed = error, let reply = cssp.failureReply() {
                    try? transport.write(reply)
                }
                throw error
            }
            switch step {
            case .reply(let r):
                try transport.write(r)
            case let .complete(id, creds):
                if let creds, !creds.password.isEmpty { unlockPassword = creds.password }
                authenticatedUser = id.user
                info.user = id.user
                Log.info("\(info.clientAddress): NLA authenticated \(id.user)\(id.workstation.isEmpty ? "" : " from \(id.workstation)")")
                if selected.contains(.hybridEx) {
                    try transport.write(EarlyUserAuthorization.result(EarlyUserAuthorization.success))
                }
                return
            }
        }
    }

    // MARK: Phase 2: MCS connect, channel joins, Client Info, licensing, capabilities

    private func readMCSPayload() throws -> [UInt8] {
        while true {
            switch try transport.readPDU() {
            case .tpkt(let frame):
                guard let p = try X224.payload(ofDataFrame: frame) else { throw TransportError.closed }
                return p
            case .fastPath:
                continue // input before activation is ignored
            }
        }
    }

    private func connectMCS() throws {
        let gccBlocks = try MCS.parseConnectInitial(readMCSPayload())
        clientData = try ClientData.parse(gccBlocks)
        info.clientName = clientData.clientName
        info.clientBuild = clientData.clientBuild
        if clientData.serverSelectedProtocol != 0 && clientData.serverSelectedProtocol != selected.rawValue {
            throw ProtocolError.authenticationFailed("security protocol mismatch (possible downgrade attack)")
        }
        Log.info("\(info.clientAddress): client '\(clientData.clientName)' build \(clientData.clientBuild) " +
                 "desktop \(clientData.desktopWidth)x\(clientData.desktopHeight) scale \(clientData.effectiveScaleFactor)% " +
                 "monitors \(clientData.monitors.count) channels \(clientData.channels.map(\.name)) gfx \(clientData.supportsGFX)")
        for m in clientData.monitors {
            Log.info("\(info.clientAddress): monitor \(m.left),\(m.top) to \(m.right),\(m.bottom)\(m.primary ? " (primary)" : "")")
        }

        var ids: [UInt16] = []
        for (i, ch) in clientData.channels.enumerated() {
            let id = MCS.ioChannelID + 1 + UInt16(i)
            ids.append(id)
            channelByID[id] = ch.name
            channelIDByName[ch.name] = id
        }
        // The user channel takes the first ID after the static channels; it must not collide with them.
        userID = MCS.ioChannelID + 1 + UInt16(clientData.channels.count)
        let serverData = ServerData.build(clientRequestedProtocols: requestedProtocols.rawValue, channelIDs: ids, messageChannelID: nil)
        let response = MCS.connectResponse(gccUserData: GCC.conferenceCreateResponse(serverData: serverData))
        try transport.write(X224.data(response))

        // Erect domain, attach user, channel joins, then the Client Info PDU on the I/O channel.
        while true {
            let payload = try readMCSPayload()
            switch try MCS.parseDomainPDU(payload) {
            case .erectDomain:
                continue
            case .attachUser:
                Log.debug("\(info.clientAddress): MCS attach user -> \(userID)")
                try transport.write(X224.data(MCS.attachUserConfirm(userID: userID)))
            case let .channelJoin(_, channel):
                joined.insert(channel)
                Log.debug("\(info.clientAddress): MCS join \(channelByID[channel] ?? String(channel))")
                try transport.write(X224.data(MCS.channelJoinConfirm(userID: userID, channel: channel)))
            case let .sendData(_, channel, data) where channel == MCS.ioChannelID:
                Log.info("\(info.clientAddress): MCS connected (\(joined.count) channels joined); client info received")
                try handleClientInfo(data)
                return
            case .sendData:
                continue
            case .disconnect:
                throw TransportError.closed
            }
        }
    }

    private func handleClientInfo(_ data: [UInt8]) throws {
        let ci = try ClientInfo.parse(data)
        if !ci.clientAddress.isEmpty { info.clientAddress = "\(transport.peer) (\(ci.clientAddress))" }
        if authenticatedUser == nil {
            // TLS-only security: credentials arrive here.
            let user = ci.userName.isEmpty ? config.username : ci.userName
            var ok = false
            if user.caseInsensitiveCompare(config.username) == .orderedSame, !ci.password.isEmpty {
                if let stored = credentials.ntHash(for: config.username) {
                    ok = constantTimeEqual(stored, NTLMServer.ntHash(password: ci.password))
                } else if config.allowMacAccountLogin {
                    ok = MacAccount.verify(user: config.username, password: ci.password)
                }
            }
            guard ok else {
                try? sendShareControl(ShareControl.errorInfo(ShareControl.errinfoServerDeniedConnection))
                try? sendMCSRaw(MCS.disconnectProviderUltimatum())
                throw ProtocolError.authenticationFailed(ci.password.isEmpty ? "client sent no password (enable credential prompting on the client)" : "invalid credentials for \(user)")
            }
            authenticatedUser = user
            info.user = user
            Log.info("\(info.clientAddress): TLS logon accepted for \(user)")
        }
        server?.recordAuthSuccess(address: transport.peer)
        if unlockPassword == nil && !ci.password.isEmpty { unlockPassword = ci.password }

        if !config.testPattern {
            let console = ConsoleMonitor.shared.readNow()
            if console == .offConsole {
                try? sendShareControl(ShareControl.errorInfo(ShareControl.errinfoServerDeniedConnection))
                try? sendMCSRaw(MCS.disconnectProviderUltimatum())
                throw ProtocolError.unsupported("another user has this Mac's screen; refusing the session")
            }
        }

        clientWantsRemoteApp = ci.isRemoteApp
        if clientWantsRemoteApp { Log.info("\(info.clientAddress): client is in RemoteApp mode") }
        // Which app does this session publish (if any)? RemoteApp clients name it later, in an Exec.
        switch clientWantsRemoteApp ? .desktop : AppPublisher.choose(clientRequest: ci.alternateShell, config: config) {
        case .desktop:
            break
        case .app(let id):
            info.app = id
        case .refused(let why):
            try? sendShareControl(ShareControl.errorInfo(ShareControl.errinfoServerDeniedConnection))
            try? sendMCSRaw(MCS.disconnectProviderUltimatum())
            throw ProtocolError.unsupported("client requested \(why)")
        }

        // Only an authenticated connection may displace the current session.
        server?.claim(self)

        waker.poke(force: true)
        if !config.testPattern, config.autoUnlock, let pw = unlockPassword, ConsoleMonitor.shared.state == .locked {
            Log.info("this Mac is locked; unlocking it with the session password")
            _ = LockScreenUnlocker.unlock(password: pw)
        }
        unlockPassword = nil

        try sendIO(Licensing.validClient())
        try prepareDisplay()
        guard let g = geometry else { throw ProtocolError.unsupported("no session geometry") }
        try sendShareControl(Capabilities.demandActive(width: g.pixelWidth, height: g.pixelHeight, keyboardLayout: clientData.keyboardLayout, remoteApp: isRemoteApp))
    }

    private func prepareDisplay() throws {
        let req = clientData.primaryMonitorSize
        let fit = SessionGeometry.fit(width: req.width, height: req.height, clientScalePercent: clientData.effectiveScaleFactor,
                                      config: config, remoteApp: wantsRemoteAppSize)
        if config.testPattern {
            geometry = fit
        } else {
            Log.info("preparing \(config.displayMode.rawValue) display at \(fit)")
            let t0 = Date()
            let d = try DisplayManager(mode: config.displayMode, geometry: fit, mirrorDisplayID: config.mirrorDisplayID)
            Log.info(String(format: "display ready in %.2f s", Date().timeIntervalSince(t0)))
            display = d
            geometry = d.geometry
        }
        info.geometry = geometry
        server?.connectionUpdated(self)
        Log.info("session display \(geometry!) (\(config.testPattern ? "test pattern" : config.displayMode.rawValue))")
    }

    // MARK: Phase 3: active session

    private func readLoop() throws {
        while !terminated.value {
            switch try transport.readPDU() {
            case .fastPath(let pdu):
                guard active else { continue }
                let events = try FastPathInput.parse(pdu)
                stateLock.lock(); let inj = input, ra = remoteApp; stateLock.unlock()
                inj?.handle(ra?.filterInput(events) ?? events)
                waker.poke()
            case .tpkt(let frame):
                guard let payload = try X224.payload(ofDataFrame: frame) else { return }
                switch try MCS.parseDomainPDU(payload) {
                case let .sendData(_, channel, data):
                    trace("in", channel == MCS.ioChannelID ? "io" : channelByID[channel] ?? "ch \(channel)", data)
                    if channel == MCS.ioChannelID {
                        try handleIO(data)
                    } else if let name = channelByID[channel] {
                        try handleStatic(channel: channel, name: name, chunk: data)
                    }
                case let .channelJoin(_, channel):
                    joined.insert(channel)
                    try transport.write(X224.data(MCS.channelJoinConfirm(userID: userID, channel: channel)))
                case .disconnect(let reason):
                    Log.info("\(info.clientAddress): client disconnected (reason \(reason))")
                    if Log.minimumLevel <= .debug { dumpTrace() }
                    return
                default:
                    break
                }
            }
        }
    }

    private func handleIO(_ data: [UInt8]) throws {
        switch try ShareControl.parse(data) {
        case .confirmActive(let caps):
            clientCaps = caps
            pointerCache = PointerCache(capacity: caps.pointerCache > 0 ? caps.pointerCache : 25)
            Log.info("\(info.clientAddress): confirm active: os \(caps.osMajorType) fastpath-out \(caps.fastPathOutput) " +
                     "bpp \(caps.preferredBpp) input 0x\(String(caps.inputFlags, radix: 16)) " +
                     "multifrag \(caps.multifragmentMaxRequestSize) largeptr \(caps.largePointerFlags) " +
                     "rail 0x\(String(caps.railSupportLevel, radix: 16)) window \(caps.windowSupportLevel) icons \(caps.iconCaches)x\(caps.iconCacheEntries)")
        case let .data(type, body):
            try handleData(type: type, body: body)
        case .other:
            break
        }
    }

    private func handleData(type: UInt8, body: [UInt8]) throws {
        switch ShareControl.DataType(rawValue: type) {
        case .synchronize:
            try sendShareControl(ShareControl.synchronize(targetUser: userID))
        case .control:
            var r = ByteReader(body)
            let action = try r.u16le()
            if action == ShareControl.ControlAction.cooperate.rawValue {
                try sendShareControl(ShareControl.control(action: .cooperate))
            } else if action == ShareControl.ControlAction.request.rawValue {
                try sendShareControl(ShareControl.control(action: .granted, grantID: userID, controlID: UInt32(MCS.serverChannelID)))
            }
        case .fontList:
            try sendShareControl(ShareControl.fontMap())
            activate()
        case .input:
            guard active else { return }
            let events = try SlowPathInput.parse(body)
            stateLock.lock(); let inj = input, ra = remoteApp; stateLock.unlock()
            inj?.handle(ra?.filterInput(events) ?? events)
        case .refreshRect:
            stateLock.lock(); egfx?.refresh(); legacy?.refresh(); stateLock.unlock()
        case .suppressOutput:
            let allow = body.first.map { $0 != 0 } ?? true
            stateLock.lock(); egfx?.setSuppressed(!allow); legacy?.setSuppressed(!allow); stateLock.unlock()
        case .shutdownRequest:
            Log.info("\(info.clientAddress): client requested shutdown")
            try? sendMCSRaw(MCS.disconnectProviderUltimatum())
            transport.shutdown()
        case .persistentKeyList, .bitmapCacheErrorPDU, .offscreenCacheError, .frameAcknowledge:
            break
        default:
            Log.debug("share data PDU type \(type) ignored")
        }
    }

    // MARK: Activation

    private func activate() {
        if active {
            // Reactivation after a deactivate-all: just refresh.
            stateLock.lock(); egfx?.refresh(); legacy?.refresh(); stateLock.unlock()
            return
        }
        active = true
        activatedOnce = true
        guard let g = geometry else { return }
        Log.info("\(info.clientAddress): session active for \(info.user) at \(g)")
        try? sendShareControl(ShareControl.logonNotification())

        if config.preventSleep {
            IOPMAssertionCreateWithName(kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
                                        IOPMAssertionLevel(kIOPMAssertionLevelOn), "RDPete remote session" as CFString, &sleepAssertion)
            var activity: IOPMAssertionID = 0
            IOPMAssertionDeclareUserActivity("RDPete client connected" as CFString, kIOPMUserActiveLocal, &activity)
        }

        let swap: Bool
        switch config.modifierMapping {
        case .standard: swap = false
        case .swapped: swap = true
        case .auto: swap = clientCaps.isWindows
        }
        if !config.testPattern, let d = display {
            if !InputInjector.hasPermission { Log.warning("Accessibility permission missing: input will be ignored by macOS") }
            let inj = InputInjector(target: .init(displayID: d.displayID, pixelWidth: g.pixelWidth, pixelHeight: g.pixelHeight), swapCtrlCmd: swap)
            inj.setModes(keyboardOnly: ConsoleMonitor.shared.state != .unlocked, blockAppSwitching: !info.app.isEmpty || isRemoteApp)
            stateLock.lock()
            input = inj
            stateLock.unlock()
            startPrivacyAndApp(display: d)
            let maxPtr = clientCaps.largePointerFlags & 0x2 != 0 ? 384 : (clientCaps.largePointerFlags & 0x1 != 0 ? 96 : 96)
            let pw = PointerWatcher(scale: CGFloat(g.scale), maxSize: maxPtr) { [weak self] shape in self?.sendPointer(shape) }
            stateLock.lock(); pointer = pw; stateLock.unlock()
            pw.start()
        }

        if config.testPattern && isRemoteApp {
            let ra = RemoteAppSession(output: self, displayID: 0, geometry: g, testMode: true)
            ra.iconCaches = clientCaps.iconCaches; ra.iconCacheEntries = clientCaps.iconCacheEntries
            configureRailScale(ra, geometry: g)
            stateLock.lock(); remoteApp = ra; stateLock.unlock()
            ra.begin()
        }

        if config.audio, channelIDByName[RDPSND.channelName] != nil {
            let a = AudioStreamer { [weak self] msg in self?.sendStatic(RDPSND.channelName, msg) }
            stateLock.lock(); audio = a; stateLock.unlock()
            if channelIDByName[RDPDR.channelName] == nil { a.begin() }
        }
        if channelIDByName[RDPDR.channelName] != nil {
            sendStatic(RDPDR.channelName, RDPDR.serverAnnounce(clientID: 1))
        }
        if config.clipboard, channelIDByName[CLIPRDR.channelName] != nil {
            let c = ClipboardBridge { [weak self] msg in self?.sendStatic(CLIPRDR.channelName, msg) }
            stateLock.lock(); clipboard = c; stateLock.unlock()
            c.begin()
        }

        // RemoteApp windows get per-window surfaces fed from the H.264 desktop surface. The
        // `bitmaps` diagnostic switch falls back to bitmap updates.
        let useGFX = clientData.supportsGFX && !(isRemoteApp && railDebug.contains("bitmaps"))
        if isRemoteApp { Log.info("RemoteApp: window content via \(useGFX ? "the graphics pipeline (H.264)" : "bitmap updates")") }
        if useGFX, channelIDByName["drdynvc"] != nil {
            sendStatic("drdynvc", DVC.capabilitiesRequest(version: 3))
            DispatchQueue.global().asyncAfter(deadline: .now() + 8) { [weak self] in
                guard let self, self.active else { return }
                self.stateLock.lock(); let started = self.egfx != nil || self.legacy != nil; self.stateLock.unlock()
                if !started { Log.warning("graphics pipeline did not start; using bitmap updates"); self.startLegacy() }
            }
        } else {
            startLegacy()
        }
        server?.connectionUpdated(self)
    }

    /// RemoteApp clients place windows and report the mouse in their own desktop's pixels. When the
    /// session is smaller (capped for H.264), scale between the two, if the client can stretch
    /// window surfaces.
    private func configureRailScale(_ ra: RemoteAppSession, geometry g: SessionGeometry) {
        let cw = Int(clientData.desktopWidth), ch = Int(clientData.desktopHeight)
        guard cw > g.pixelWidth + 1 || ch > g.pixelHeight + 1 else { return }
        stateLock.lock(); let known = egfx?.canScaleWindows; stateLock.unlock()
        if known == false {
            Log.warning("RemoteApp: client desktop \(cw)x\(ch) is larger than the session \(g), and the client cannot stretch windows")
            return
        }
        let kx = Double(cw) / Double(g.pixelWidth), ky = Double(ch) / Double(g.pixelHeight)
        ra.clientScale = (kx, ky)
        stateLock.lock(); railScale = (kx, ky); let e = egfx; stateLock.unlock()
        e?.setRailScale(x: kx, y: ky)
        Log.info("RemoteApp: client desktop \(cw)x\(ch), session \(g): windows scaled " +
                 String(format: "%.2fx%.2f", kx, ky))
    }

    /// Privacy curtain, local-input lock, console-lock tracking and the published app.
    private func startPrivacyAndApp(display d: DisplayManager) {
        let excluded: Set<CGDirectDisplayID> = config.displayMode == .mirror ? [] : [d.displayID]
        server?.privacy.sessionStarted(config: config, excluding: excluded)
        privacyActive = true

        if isRemoteApp {
            let ra = RemoteAppSession(output: self, displayID: d.displayID, geometry: geometry ?? d.geometry, testMode: false)
            ra.iconCaches = clientCaps.iconCaches; ra.iconCacheEntries = clientCaps.iconCacheEntries
            ra.showMenuStrip = !clientCaps.isMac
            configureRailScale(ra, geometry: geometry ?? d.geometry)
            stateLock.lock(); remoteApp = ra; stateLock.unlock()
            ra.begin()
        }

        consoleObserver = ConsoleMonitor.shared.observe { [weak self] state in self?.consoleChanged(state) }
        if ConsoleMonitor.shared.state != .unlocked { consoleChanged(ConsoleMonitor.shared.state) }

        if !info.app.isEmpty {
            let pub = AppPublisher(bundleID: info.app, displayID: d.displayID)
            pub.onTerminated = { [weak self] in
                self?.terminate(errorInfo: ShareControl.errinfoLogoffByUser, wait: false)
            }
            stateLock.lock(); publisher = pub; stateLock.unlock()
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self else { return }
                if !pub.launch() { self.graphicsFailed("could not launch \(pub.bundleID)") }
                self.info.app = pub.appName
                self.server?.connectionUpdated(self)
            }
        }
    }

    private func consoleChanged(_ state: ConsoleState) {
        stateLock.lock(); let e = egfx, l = legacy, inj = input; stateLock.unlock()
        switch state {
        case .offConsole:
            Log.warning("another user took this Mac's screen; ending the session")
            terminate(errorInfo: ShareControl.errinfoDisconnectedByOtherConnection, wait: false)
        case .locked:
            e?.setLocked(true); l?.setLocked(true)
            inj?.setModes(keyboardOnly: true, blockAppSwitching: !info.app.isEmpty)
        case .unlocked:
            e?.setLocked(false); l?.setLocked(false)
            inj?.setModes(keyboardOnly: false, blockAppSwitching: !info.app.isEmpty)
            server?.privacy.rearmLocalInputLock(config: config)
        }
    }

    private func startLegacy() {
        guard let g = geometry else { return }
        stateLock.lock()
        guard legacy == nil, egfx == nil else { stateLock.unlock(); return }
        let bpp = clientCaps.preferredBpp >= 32 ? 32 : Int(max(16, clientCaps.preferredBpp))
        let l = LegacyGraphics(output: self, geometry: g, bpp: bpp)
        let a = audio
        l.onAudio = { sb in a?.push(sb) }
        legacy = l
        info.codec = "bitmap (\(bpp) bpp)"
        stateLock.unlock()
        // Starting capture can wait for a RemoteApp program to launch: never block the reader thread.
        DispatchQueue.global(qos: .userInteractive).async { l.start() }
        if !config.testPattern && ConsoleMonitor.shared.state == .locked { l.setLocked(true) }
        server?.connectionUpdated(self)
    }

    // MARK: Static channels

    private func handleStatic(channel: UInt16, name: String, chunk: [UInt8]) throws {
        var r = reassemblers[channel] ?? StaticChannel.Reassembler()
        let message = try r.add(chunk)
        reassemblers[channel] = r
        guard let message else { return }
        switch name {
        case "drdynvc": try handleDVC(message)
        case RDPSND.channelName:
            stateLock.lock(); let a = audio; stateLock.unlock()
            a?.handle(message)
        case CLIPRDR.channelName:
            stateLock.lock(); let c = clipboard; stateLock.unlock()
            c?.handle(message)
        case RDPDR.channelName: handleRDPDR(message)
        case RAIL.channelName:
            stateLock.lock(); let ra = remoteApp; stateLock.unlock()
            ra?.handle(message)
        default: break
        }
    }

    private func handleRDPDR(_ message: [UInt8]) {
        guard let msg = try? RDPDR.parse(message) else { return }
        switch msg {
        case .clientName:
            sendStatic(RDPDR.channelName, RDPDR.serverCapabilities())
            sendStatic(RDPDR.channelName, RDPDR.clientIDConfirm(clientID: 1))
        case .clientCapability:
            sendStatic(RDPDR.channelName, RDPDR.userLoggedOn())
            if !rdpdrDone {
                rdpdrDone = true
                stateLock.lock(); let a = audio; stateLock.unlock()
                a?.begin()
            }
        case .deviceListAnnounce(let ids):
            for id in ids { sendStatic(RDPDR.channelName, RDPDR.deviceReply(deviceID: id, status: 0xC000_00BB)) }
        default:
            break
        }
    }

    private func handleDVC(_ pdu: [UInt8]) throws {
        switch try dvcParser.parse(pdu) {
        case .capabilities(let version):
            Log.info("drdynvc: client version \(version)")
            guard !dvcReady else { return }
            dvcReady = true
            let gfxID = nextDVC; nextDVC += 1
            dvcNames[gfxID] = EGFX.channelName
            egfxChannel = gfxID
            sendStatic("drdynvc", DVC.createRequest(channelID: gfxID, name: EGFX.channelName))
            if display?.canResize ?? config.testPattern {
                let dispID = nextDVC; nextDVC += 1
                dvcNames[dispID] = DisplayControl.channelName
                dispChannel = dispID
                sendStatic("drdynvc", DVC.createRequest(channelID: dispID, name: DisplayControl.channelName))
            }
        case let .createResponse(channelID, status):
            let name = dvcNames[channelID] ?? "?"
            guard status >= 0 else {
                Log.warning("drdynvc: client refused \(name) (0x\(String(UInt32(bitPattern: status), radix: 16)))")
                if channelID == egfxChannel { egfxChannel = nil; startLegacy() }
                return
            }
            Log.info("drdynvc: opened \(name)")
            if channelID == egfxChannel, let g = geometry {
                let e = EGFXGraphics(output: self, channelID: channelID, geometry: g, display: display, railMode: isRemoteApp)
                e.setRailScale(x: railScale.x, y: railScale.y)
                stateLock.lock()
                let a = audio
                e.onAudio = { sb in a?.push(sb) }
                egfx = e
                let railNow = lastRailWindows
                stateLock.unlock()
                if e.railMode { e.updateWindows(railNow) }   // windows synced before the pipeline existed
                if !config.testPattern && ConsoleMonitor.shared.state == .locked { e.setLocked(true) }
            } else if channelID == dispChannel {
                sendDVC(channelID: channelID, DisplayControl.caps(maxMonitors: 1, maxArea: UInt32(max(config.maxWidth, config.maxHeight))))
            }
        case let .data(channelID, message):
            if channelID == egfxChannel {
                stateLock.lock(); let e = egfx; stateLock.unlock()
                e?.handle(message)
                stateLock.lock(); info.codec = e?.codecName ?? info.codec; stateLock.unlock()
            } else if channelID == dispChannel {
                if let monitors = try DisplayControl.parseLayout(message) { scheduleResize(monitors) }
            }
        case .close(let channelID):
            Log.info("drdynvc: client closed \(dvcNames[channelID] ?? "?")")
            if channelID == egfxChannel {
                stateLock.lock(); let e = egfx; egfx = nil; stateLock.unlock()
                e?.stop()
                egfxChannel = nil
                startLegacy()
            }
        case .ignored:
            break
        }
    }

    private func scheduleResize(_ monitors: [DisplayControl.Monitor]) {
        guard let m = monitors.first(where: { $0.primary }) ?? monitors.first else { return }
        let scale = m.desktopScale >= 100 ? m.desktopScale : clientData.effectiveScaleFactor
        let g = SessionGeometry.fit(width: m.width, height: m.height, clientScalePercent: scale, config: config, remoteApp: isRemoteApp)
        resizeWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.stateLock.lock(); let e = self.egfx; self.stateLock.unlock()
            Log.info("client requested \(m.width)x\(m.height) @\(scale)% -> \(g)")
            e?.resize(to: g)
        }
        resizeWork = work
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.35, execute: work)
    }

    /// RemoteApp is used when the client asked for it, supports it, and opened the rail channel.
    /// Sizing happens before the client's capabilities arrive, so go by what it asked for.
    private var wantsRemoteAppSize: Bool { clientWantsRemoteApp && channelIDByName[RAIL.channelName] != nil }

    private var isRemoteApp: Bool {
        clientWantsRemoteApp && clientCaps.supportsRemoteApp && channelIDByName[RAIL.channelName] != nil
    }

    // MARK: RemoteAppOutput

    func sendRail(_ message: [UInt8]) { sendStatic(RAIL.channelName, message) }

    /// RemoteApp diagnostics (see RemoteAppDebug): `no-bitmaps`, `no-windows` and `slowpath`
    /// drop or reroute one kind of output so a client rejection can be pinned down.
    private lazy var railDebug = RemoteAppDebug.flags

    func sendWindowOrders(_ orders: [[UInt8]]) {
        if isRemoteApp && railDebug.contains("no-windows") { return }
        // Keep each Orders update comfortably inside one fast-path PDU.
        var batch: [[UInt8]] = []
        var size = 0
        func flush() {
            guard !batch.isEmpty else { return }
            trace("out", "orders x\(batch.count)", WindowOrders.fastPathPayload(batch))
            if clientCaps.fastPathOutput && !railDebug.contains("slowpath") {
                try? transport.write(FastPathOutput.update(.orders, WindowOrders.fastPathPayload(batch)))
            } else {
                try? sendShareControl(ShareControl.data(.update, WindowOrders.slowPathPayload(batch)))
            }
            batch = []; size = 0
        }
        for o in orders {
            if size + o.count > 12_000 { flush() }
            batch.append(o); size += o.count
        }
        flush()
    }

    func railWindowsChanged(_ windows: [EGFXGraphics.RailWindow]) {
        stateLock.lock(); let e = egfx; lastRailWindows = windows; stateLock.unlock()
        e?.updateWindows(windows)
    }

    func railAppsChanged(bundleIDs: [String]) {
        stateLock.lock(); let e = egfx, l = legacy; stateLock.unlock()
        e?.updateCaptureApps(bundleIDs)
        l?.updateCaptureApps(bundleIDs)
        info.app = bundleIDs.joined(separator: ", ")
        server?.connectionUpdated(self)
    }

    func railFreezeContent(_ frozen: Bool) {
        stateLock.lock(); let e = egfx, l = legacy; stateLock.unlock()
        e?.setRailFrozen(frozen)
        l?.setSuppressed(frozen)
    }

    func railShowClosing(title: String) {
        stateLock.lock(); let e = egfx; stateLock.unlock()
        e?.showClosing(title: title)
    }

    func railAllAppsQuit() {
        terminate(errorInfo: ShareControl.errinfoLogoffByUser, wait: false)
    }

    // MARK: GraphicsOutput

    func makeFrameSource(geometry g: SessionGeometry, pixelFormat: OSType) -> FrameSource? {
        if config.testPattern { return TestPatternSource(width: g.pixelWidth, height: g.pixelHeight, fps: config.fps) }
        guard let d = display else { return nil }
        if !ScreenCapturer.hasPermission { Log.error("Screen Recording permission missing") }
        stateLock.lock(); let wantAudio = audio != nil, pub = publisher, ra = remoteApp; stateLock.unlock()
        var apps: [String]?
        if let ra {
            apps = ra.waitForFirstApp()
        } else if let pub {
            pub.waitUntilReady()
            apps = [pub.bundleID]
        }
        return ScreenCapturer(displayID: d.displayID, width: g.pixelWidth, height: g.pixelHeight, fps: config.fps,
                              pixelFormat: pixelFormat, captureAudio: wantAudio, appBundleIDs: apps)
    }

    func graphicsGeometryChanged(_ g: SessionGeometry) {
        stateLock.lock()
        geometry = g
        info.geometry = g
        if let d = display { input?.updateTarget(.init(displayID: d.displayID, pixelWidth: g.pixelWidth, pixelHeight: g.pixelHeight)) }
        stateLock.unlock()
        pointer?.setScale(CGFloat(g.scale))
        if let d = display {
            publisher?.displayChanged(d.displayID)
            remoteApp?.displayChanged(d.displayID, geometry: g)
        }
        server?.connectionUpdated(self)
    }

    func graphicsCannotScaleWindows() {
        stateLock.lock(); railScale = (1, 1); let ra = remoteApp; stateLock.unlock()
        ra?.setClientScale(x: 1, y: 1)
    }

    func graphicsFailed(_ reason: String) {
        Log.error("\(info.clientAddress): \(reason)")
        terminate(errorInfo: ShareControl.errinfoServerInsufficientPrivileges, wait: false)
    }

    func sendBitmapUpdate(_ update: [UInt8]) {
        if isRemoteApp && railDebug.contains("no-bitmaps") { return }
        trace("out", "bitmap", update)
        if clientCaps.fastPathOutput {
            // Fast-path PDUs must stay under 16383 bytes for mstsc: larger updates are fragmented.
            try? transport.write(FastPathOutput.update(.bitmap, update))
        } else {
            try? sendShareControl(ShareControl.data(.update, update))
        }
    }

    // MARK: Traffic trace (RemoteApp diagnostics)

    private let traceLock = NSLock()
    private var traceRing: [String] = []
    private var traceT0 = Date()

    /// Records the most recent PDUs in each direction so an abrupt client disconnect can be explained.
    private func trace(_ dir: String, _ what: String, _ bytes: [UInt8], count: Int? = nil) {
        // Audio streams continuously and would push everything else out of the ring.
        guard isRemoteApp, what != RDPSND.channelName else { return }
        let ms = Int(Date().timeIntervalSince(traceT0) * 1000)
        let head = bytes.prefix(24).map { String(format: "%02x", $0) }.joined()
        let line = "+\(ms)ms \(dir) \(what) len \(count ?? bytes.count) \(head)"
        traceLock.lock()
        if let last = traceRing.last, what == "bitmap", last.contains(" bitmap ") {
            traceRing[traceRing.count - 1] = line + " (and earlier bitmaps)"
        } else {
            traceRing.append(line)
            if traceRing.count > 40 { traceRing.removeFirst(traceRing.count - 40) }
        }
        traceLock.unlock()
    }

    private func dumpTrace() {
        traceLock.lock(); let lines = traceRing; traceLock.unlock()
        guard !lines.isEmpty else { return }
        Log.info("last \(lines.count) PDUs before the close (RemoteApp trace):")
        for l in lines { Log.info("  \(l)") }
    }

    // MARK: Sending

    private func sendMCSRaw(_ payload: [UInt8]) throws { try transport.write(X224.data(payload)) }

    private func sendIO(_ data: [UInt8]) throws {
        trace("out", "io", data)
        try transport.write(MCS.sendDataIndicationFrame(userID: userID, channel: MCS.ioChannelID, data))
    }

    func sendShareControl(_ pdu: [UInt8]) throws { try sendIO(pdu) }

    func sendStatic(_ name: String, _ message: [UInt8]) {
        guard let ch = channelIDByName[name] else { return }
        trace("out", name, message)
        var out: [UInt8] = []
        for chunk in StaticChannel.chunks(message) {
            out += MCS.sendDataIndicationFrame(userID: userID, channel: ch, chunk)
        }
        try? transport.write(out)
    }

    func sendDVC(channelID: UInt32, _ message: [UInt8]) {
        guard let ch = channelIDByName["drdynvc"] else { return }
        trace("out", "dvc \(channelID)", message)
        // Build every TPKT/MCS/channel/DVC frame straight into one buffer: no per-chunk arrays.
        var w = ByteWriter(capacity: message.count + (message.count / 1500 + 2) * 32)
        let initiator = userID - MCS.baseChannelID
        message.withUnsafeBufferPointer { msg in
            DVC.forEachPDU(channelID: channelID, length: msg.count) { header, range in
                let pduLen = header.count + range.count
                let chunkLen = 8 + pduLen
                let mcsLen = 6 + (chunkLen < 0x80 ? 1 : 2) + chunkLen
                X224.writeDataHeader(&w, payloadLength: mcsLen)
                w.u8(MCS.DomainPDU.sendDataIndication.rawValue << 2)
                w.u16be(initiator)
                w.u16be(ch)
                w.u8(0x70)
                PER.writeLength(&w, chunkLen)
                w.u32le(UInt32(pduLen))
                w.u32le(StaticChannel.flagFirst | StaticChannel.flagLast)
                w.append(header)
                w.append(contentsOf: UnsafeBufferPointer(rebasing: msg[range]))
            }
        }
        try? transport.write(w.bytes)
    }

    private func sendPointer(_ shape: PointerShape) {
        pointerQueue.async { [weak self] in
            guard let self, self.active else { return }
            let (slot, cached) = self.pointerCache.slot(for: shape)
            let code: FastPathOutput.UpdateCode
            let payload: [UInt8]
            if cached {
                code = .cachedPointer; payload = PointerShape.cached(index: slot)
            } else {
                (code, payload) = shape.update(cacheIndex: slot)
                if code == .largePointer && self.clientCaps.largePointerFlags == 0 { return }
            }
            self.trace("out", "pointer \(code)", payload)
            if self.clientCaps.fastPathOutput {
                try? self.transport.write(FastPathOutput.update(code, payload))
            } else {
                // Slow-path TS_POINTER_PDU message types.
                let msgType: UInt16 = code == .cachedPointer ? 7 : (code == .largePointer ? 9 : 8)
                var w = ByteWriter(); w.u16le(msgType); w.u16le(0); w.append(payload)
                try? self.sendShareControl(ShareControl.data(.pointer, w.bytes))
            }
        }
    }
}
