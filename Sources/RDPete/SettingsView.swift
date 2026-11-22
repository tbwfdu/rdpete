import SwiftUI
import AppKit
import ApplicationServices
import RDPServer
import UniformTypeIdentifiers

struct SettingsView: View {
    @EnvironmentObject var model: AppModel
    @State private var pane: Pane? = .general

    enum Pane: String, CaseIterable, Identifiable {
        case general, security, display, privacy, apps, permissions, log
        var id: String { rawValue }
        var title: String {
            switch self {
            case .general: return "General"
            case .security: return "Security"
            case .display: return "Display"
            case .privacy: return "Privacy"
            case .apps: return "Apps"
            case .permissions: return "Permissions"
            case .log: return "Log"
            }
        }
        var icon: String {
            switch self {
            case .general: return "gearshape"
            case .security: return "lock"
            case .display: return "display"
            case .privacy: return "eye.slash"
            case .apps: return "square.grid.2x2"
            case .permissions: return "hand.raised"
            case .log: return "doc.text"
            }
        }
    }

    var body: some View {
        NavigationSplitView {
            List(Pane.allCases, selection: $pane) { p in
                Label(p.title, systemImage: p.icon).tag(p)
            }
            .navigationSplitViewColumnWidth(min: 160, ideal: 180, max: 220)
        } detail: {
            Group {
                switch pane ?? .general {
                case .general: GeneralTab()
                case .security: SecurityTab()
                case .display: DisplayTab()
                case .privacy: PrivacyTab()
                case .apps: AppsTab()
                case .permissions: PermissionsTab()
                case .log: LogTab()
                }
            }
            .padding()
            .navigationTitle((pane ?? .general).title)
        }
        .frame(minWidth: 780, minHeight: 540)
    }
}

/// Edits a draft copy of the config; changes apply when the user clicks Apply.
private struct ConfigEditor<Content: View>: View {
    @EnvironmentObject var model: AppModel
    @State private var draft = ServerConfig()
    @State private var loaded = false
    let content: (Binding<ServerConfig>) -> Content

    init(@ViewBuilder content: @escaping (Binding<ServerConfig>) -> Content) { self.content = content }

    var body: some View {
        VStack(alignment: .leading) {
            Form { content($draft) }
                .formStyle(.grouped)
            HStack {
                if let err = model.lastError { Text(err).foregroundStyle(.red).font(.caption).lineLimit(2) }
                Spacer()
                Button("Revert") { draft = model.config }.disabled(draft == model.config)
                Button("Apply") { model.apply(draft) }
                    .keyboardShortcut(.defaultAction)
                    .disabled(draft == model.config)
            }
        }
        .onAppear { if !loaded { draft = model.config; loaded = true } }
        .onChange(of: model.config) { _, new in draft = new }
    }
}

private struct GeneralTab: View {
    @EnvironmentObject var model: AppModel
    @State private var interfaces = NetworkInterface.all()

    var body: some View {
        ConfigEditor { $c in
            Section("Server") {
                HStack {
                    statusText
                    Spacer()
                    Button(model.isRunning ? "Stop" : "Start") { model.isRunning ? model.stop() : model.start() }
                }
                if let s = model.status.session {
                    LabeledContent("Session", value: "\(s.user) from \(s.clientName.isEmpty ? s.address : s.clientName)")
                    LabeledContent("Display", value: "\(s.resolution) · \(s.codec) · \(s.security)")
                    Button("Disconnect") { model.server.disconnectSession() }
                }
                TextField("Port", value: $c.port, format: .number.grouping(.never))
                Picker("Listen on", selection: Binding(get: { c.effectiveInterface },
                                                       set: { c.listenInterface = $0; c.bindAddress = "0.0.0.0" })) {
                    Text("All interfaces").tag("")
                    Text("This Mac only (loopback)").tag(NetworkInterface.loopback)
                    ForEach(interfaces) { i in
                        Text(i.addresses.isEmpty ? "\(i.displayName) (\(i.name))"
                                                 : "\(i.displayName) (\(i.name)) \(i.addresses[0])").tag(i.name)
                    }
                    let chosen = c.effectiveInterface
                    if !chosen.isEmpty, chosen != NetworkInterface.loopback, !interfaces.contains(where: { $0.name == chosen }) {
                        Text("\(chosen) (not connected)").tag(chosen)
                    }
                }
                Picker("IP versions", selection: $c.ipVersions) {
                    ForEach(IPVersions.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                Toggle("Start server when RDPete opens", isOn: $c.startOnLaunch)
                Toggle("Open RDPete at login", isOn: Binding(get: { model.launchAtLogin }, set: { model.setLaunchAtLogin($0) }))
            }
            Section("Session") {
                Toggle("Share clipboard (text and images)", isOn: $c.clipboard)
                Toggle("Play this Mac's audio on the client", isOn: $c.audio)
                Toggle("Keep the display awake while connected", isOn: $c.preventSleep)
                Picker("Ctrl and ⌘ keys", selection: $c.modifierMapping) {
                    Text("Automatic (swap for Windows clients)").tag(ModifierMapping.auto)
                    Text("Ctrl → Control, Win → ⌘").tag(ModifierMapping.standard)
                    Text("Ctrl → ⌘, Win → Control").tag(ModifierMapping.swapped)
                }
                Toggle("Verbose logging", isOn: $c.verboseLogging)
            }
        }
    }

    private var statusText: some View {
        switch model.status.state {
        case .stopped: return Text("Stopped").foregroundStyle(.secondary)
        case .listening(let p): return Text(verbatim: "Listening on port \(p)").foregroundStyle(.green)
        case .failed(let m): return Text("Error: \(m)").foregroundStyle(.red)
        }
    }
}

private struct SecurityTab: View {
    @EnvironmentObject var model: AppModel
    @State private var password = ""
    @State private var confirm = ""
    @State private var message: String?
    @State private var verifyMac = true

    var body: some View {
        ConfigEditor { $c in
            Section("Login") {
                TextField("User name", text: $c.username)
                SecureField("New password", text: $password)
                SecureField("Confirm password", text: $confirm)
                Toggle("Require it to match this Mac's login password", isOn: $verifyMac)
                HStack {
                    Text(model.passwordIsSet ? "A password is set for \(model.config.username)." : "No password set yet.")
                        .foregroundStyle(model.passwordIsSet ? Color.secondary : Color.orange)
                    Spacer()
                    Button("Save Password") { savePassword(user: c.username) }
                        .disabled(password.isEmpty || password != confirm)
                }
                if let message { Text(message).font(.caption) }
                Text("Only a hash of the password is stored, in your keychain. Save settings first if you changed the user name.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Network Level Authentication") {
                Toggle("Require NLA (recommended)", isOn: $c.requireNLA)
                if !c.requireNLA {
                    Toggle("Accept this Mac's account password when no RDPete password is set", isOn: $c.allowMacAccountLogin)
                    Text("Without NLA, clients must allow TLS-only connections (mstsc: enablecredsspsupport:i:0).")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            Section("Certificate") {
                LabeledContent("SHA-256", value: model.status.certificateFingerprint.isEmpty ? "(start the server)" : model.status.certificateFingerprint)
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                TextField("Custom PKCS#12 (optional)", text: $c.certificatePath)
                Button("Generate New Self-Signed Certificate") {
                    ServerIdentity.reset(directory: model.config.dataDirectory)
                    if model.isRunning { model.start() }
                }
            }
        }
    }

    private func savePassword(user: String) {
        guard password == confirm else { return }
        if verifyMac && !MacAccount.verify(user: user, password: password) {
            message = "That is not the macOS login password for \(user)."
            return
        }
        var c = model.config
        c.username = user
        model.apply(c)
        do {
            try model.setPassword(password)
            message = "Saved."
            password = ""; confirm = ""
            if !model.isRunning { model.start() }
        } catch {
            message = "Could not save: \(error.localizedDescription)"
        }
    }
}

private struct DisplayTab: View {
    var body: some View {
        ConfigEditor { $c in
            Section("Display") {
                Picker("Mode", selection: $c.displayMode) {
                    ForEach(DisplayMode.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                if c.displayMode == .mirror {
                    Picker("Screen", selection: $c.mirrorDisplayID) {
                        Text("Main display").tag(UInt32(0))
                        ForEach(DisplayManager.onlineDisplays(), id: \.self) { id in
                            Text("Display \(id) (\(DisplayManager.physicalGeometry(id).description))").tag(id)
                        }
                    }
                } else {
                    Picker("HiDPI (Retina)", selection: $c.hidpi) {
                        Text("Automatic (when the client scales 150% or more)").tag(HiDPIMode.auto)
                        Text("Always").tag(HiDPIMode.on)
                        Text("Never").tag(HiDPIMode.off)
                    }
                    Stepper("Max width: \(c.maxWidth)", value: $c.maxWidth, in: 1024...4096, step: 128)
                    Stepper("Max height: \(c.maxHeight)", value: $c.maxHeight, in: 768...4096, step: 128)
                }
            }
            Section("Video") {
                Toggle("H.264 hardware encoding", isOn: $c.h264)
                Picker("H.264 profile", selection: $c.h264Profile) {
                    Text("High (best quality)").tag(H264Profile.high)
                    Text("Main").tag(H264Profile.main)
                    Text("Constrained Baseline (most compatible)").tag(H264Profile.baseline)
                }
                .disabled(!c.h264)
                Stepper("Frame rate: \(c.fps) fps", value: $c.fps, in: 10...120, step: 5)
                HStack {
                    Text("Bitrate: \(Int(c.bitrateMbps)) Mbit/s")
                    Slider(value: $c.bitrateMbps, in: 2...100, step: 1)
                }
                Stepper("Frames in flight: \(c.maxFramesInFlight)", value: $c.maxFramesInFlight, in: 1...8)
                Text("Fewer frames in flight lowers latency; more keeps motion smooth on slow links.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

private struct PrivacyTab: View {
    var body: some View {
        ConfigEditor { $c in
            Section("While a client is connected") {
                Toggle("Darken this Mac's screens", isOn: $c.privacyCurtain)
                Toggle("Lock this Mac if its own keyboard or mouse is used", isOn: $c.lockOnLocalInput)
                Text("The client still sees the session normally. The screens come back when the session ends.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("When the session ends") {
                Picker("Lock this Mac", selection: $c.lockAfterDisconnectSeconds) {
                    Text("Immediately").tag(1)
                    Text("After 30 seconds").tag(30)
                    Text("After 2 minutes").tag(120)
                    Text("After 10 minutes").tag(600)
                    Text("Never").tag(0)
                }
                Text("Reconnecting before then cancels the lock.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Locked Mac") {
                Toggle("Unlock with the client's password when it connects", isOn: $c.autoUnlock)
                Text("Only when that password is this Mac's login password. Otherwise the client sees a \"locked\" screen and can type the password there.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

private struct AppsTab: View {
    @EnvironmentObject var model: AppModel
    @State private var newApp = ""
    @State private var confirmNewCertificate = false
    @State private var exportMessage: String?

    var body: some View {
        ConfigEditor { $c in
            Section("Published app") {
                HStack {
                    TextField("Bundle ID or app name (empty = full desktop)", text: $c.publishedApp)
                    Button("Choose…") { if let id = Self.pickApp() { c.publishedApp = id } }
                }
                Text(Self.describe(c.publishedApp))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Apps clients may request") {
                ForEach(c.allowedClientApps, id: \.self) { app in
                    HStack {
                        Text(app)
                        Spacer()
                        Text(AppPublisherNames.status(app)).font(.caption).foregroundStyle(.secondary)
                        Menu("Export .rdp") {
                            Button("RemoteApp (app windows on the client desktop)…") { export(.remoteApp, app: app, config: c) }
                            Button("Full session showing only this app…") { export(.shell, app: app, config: c) }
                        }
                        .fixedSize()
                        .disabled(AppPublisherNames.status(app) == "not found")
                        Button(role: .destructive) { c.allowedClientApps.removeAll { $0 == app } } label: { Image(systemName: "minus.circle") }
                            .buttonStyle(.borderless)
                    }
                }
                HStack {
                    TextField("Add bundle ID or app name", text: $newApp)
                    Button("Choose…") { if let id = Self.pickApp(), !c.allowedClientApps.contains(id) { c.allowedClientApps.append(id) } }
                    Button("Add") {
                        let v = newApp.trimmingCharacters(in: .whitespaces)
                        if !v.isEmpty && !c.allowedClientApps.contains(v) { c.allowedClientApps.append(v) }
                        newApp = ""
                    }.disabled(newApp.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Text("A client picks one with the .rdp setting  alternate shell:s:Safari  (a name or bundle ID). Apps not listed are refused. Apply changes before exporting.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Web page") {
                Toggle("Publish the apps on a web page (HTTPS)", isOn: $c.webPortal)
                if c.webPortal {
                    TextField("Port", value: $c.webPortalPort, format: .number.grouping(.never))
                    if !model.status.webPortalURL.isEmpty {
                        HStack {
                            Text(model.status.webPortalURL).textSelection(.enabled)
                            Spacer()
                            Button("Open") { if let u = URL(string: model.status.webPortalURL) { NSWorkspace.shared.open(u) } }
                        }
                        let feed = model.status.webPortalURL + "RDWeb/Feed/webfeed.aspx"
                        HStack {
                            LabeledContent("Feed URL") { Text(feed).textSelection(.enabled) }
                            Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(feed, forType: .string) }
                        }
                    }
                }
                Text("Opens a second port. Anyone who can reach it sees a login prompt; after logging in with the RDPete user name and password they can download signed .rdp files for the apps below, the desktop, and the Windows trust script. Windows (Control Panel ▸ RemoteApp and Desktop Connections) and Windows App on Mac, iPad and iPhone (Add Workspace) can subscribe to the feed URL. It uses the server's TLS certificate, which those clients must trust: on Windows the trust script does that. If you set an address for .rdp files, generate a new TLS certificate under Security so the address is in it. Failed logins count towards the same lockout as RDP.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Signed .rdp files") {
                TextField("Address in .rdp files", text: $c.rdpFileAddress, prompt: Text(ProcessInfo.processInfo.hostName))
                if let p = model.publisher {
                    LabeledContent("Publisher", value: p.subject)
                    LabeledContent("Thumbprint", value: p.thumbprint)
                        .font(.system(.caption, design: .monospaced))
                        .textSelection(.enabled)
                    if let exp = p.expires {
                        LabeledContent("Expires", value: exp.formatted(date: .abbreviated, time: .omitted))
                    }
                }
                HStack {
                    Button("Export Desktop .rdp…") { export(.desktop, app: "", config: c) }
                    Spacer()
                    Button("Export Certificate…") { exportCertificate() }
                    Button("Export Windows Trust Script…") { exportTrustScript() }
                }
                HStack {
                    if let exportMessage { Text(exportMessage).font(.caption) }
                    Spacer()
                    Button("New Publisher Certificate…") { confirmNewCertificate = true }
                }
                Text("RDPete signs exported .rdp files with its own publisher certificate. To stop mstsc warning \"Unknown remote connection\", trust the certificate on each Windows PC once: run the exported trust script in an Administrator PowerShell (add -WhatIf for a dry run), or import the .cer into Trusted Root and add the thumbprint to the TrustedCertThumbprints policy.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
        .onAppear { model.loadPublisher() }
        .confirmationDialog("Replace the publisher certificate?", isPresented: $confirmNewCertificate) {
            Button("Replace", role: .destructive) {
                model.resetPublisher()
                exportMessage = "New certificate created. Trust it on each PC again and re-export your .rdp files."
            }
        } message: {
            Text("PCs that trust the current certificate will warn about .rdp files signed with the new one until they trust it too. Files already signed keep working until the old certificate is removed from the PC.")
        }
    }

    private func export(_ kind: RDPPublisher.Kind, app: String, config: ServerConfig) {
        guard let publisher = model.loadPublisher() else { return }
        let name: String
        switch kind {
        case .desktop: name = config.publishedApp.isEmpty ? ProcessInfo.processInfo.hostName : AppPublisherNames.status(config.publishedApp)
        default: name = AppPublisherNames.status(app)
        }
        let text = RDPPublisher.rdpSettings(kind: kind, app: app, displayName: name, config: config)
        do {
            let data = try publisher.sign(text)
            if let url = Self.save(name: RDPPublisher.fileName(kind: kind, displayName: name), type: UTType(filenameExtension: "rdp") ?? .data) {
                try data.write(to: url)
                exportMessage = "Saved \(url.lastPathComponent)."
            }
        } catch {
            exportMessage = "Could not export: \(error)"
        }
    }

    private func exportCertificate() {
        guard let publisher = model.loadPublisher(),
              let url = Self.save(name: "RDPete Publisher.cer", type: UTType(filenameExtension: "cer") ?? .data) else { return }
        do { try publisher.certificateFile.write(to: url); exportMessage = "Saved \(url.lastPathComponent)." }
        catch { exportMessage = "Could not save: \(error.localizedDescription)" }
    }

    private func exportTrustScript() {
        guard let publisher = model.loadPublisher(),
              let url = Self.save(name: "Trust-RDPete-Publisher.ps1", type: UTType(filenameExtension: "ps1") ?? .plainText) else { return }
        // UTF-8 with a BOM, so Windows PowerShell 5.1 reads it correctly.
        do { try (Data([0xEF, 0xBB, 0xBF]) + Data(publisher.trustScript(serverCertificate: RDPPublisher.selfSignedServerCertificate(config: model.config)).replacingOccurrences(of: "\n", with: "\r\n").utf8)).write(to: url)
             exportMessage = "Saved \(url.lastPathComponent)." }
        catch { exportMessage = "Could not save: \(error.localizedDescription)" }
    }

    private static func save(name: String, type: UTType) -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = name
        panel.allowedContentTypes = [type]
        panel.canCreateDirectories = true
        return panel.runModal() == .OK ? panel.url : nil
    }

    static func describe(_ spec: String) -> String {
        if spec.trimmingCharacters(in: .whitespaces).isEmpty { return "Sessions show the whole desktop." }
        return AppPublisherNames.status(spec) == "not found"
            ? "Not found on this Mac."
            : "Sessions show only this app, maximized; other apps are hidden. Quitting it ends the session."
    }

    static func pickApp() -> String? {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return Bundle(url: url)?.bundleIdentifier
    }
}

private struct PermissionsTab: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Form {
            Section {
                row("Screen Recording", granted: model.screenRecording,
                    detail: "Lets RDPete capture the screen.",
                    request: { _ = CGRequestScreenCaptureAccess() },
                    pane: "Privacy_ScreenCapture")
                row("Accessibility", granted: model.accessibility,
                    detail: "Lets RDPete control the mouse and keyboard.",
                    request: { _ = AXIsProcessTrustedWithOptions([kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary) },
                    pane: "Privacy_Accessibility")
            } footer: {
                Text("macOS ties these permissions to RDPete's code signature. If they stop working after a rebuild, remove RDPete from the list and add it again.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Button("Refresh") { model.refreshPermissions() }
        }
        .formStyle(.grouped)
        .onAppear { model.refreshPermissions() }
    }

    private func row(_ title: String, granted: Bool, detail: String, request: @escaping () -> Void, pane: String) -> some View {
        HStack {
            Image(systemName: granted ? "checkmark.circle.fill" : "xmark.circle.fill").foregroundStyle(granted ? .green : .red)
            VStack(alignment: .leading) {
                Text(title)
                Text(detail).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if !granted {
                Button("Request") { request(); DispatchQueue.main.asyncAfter(deadline: .now() + 1) { model.refreshPermissions() } }
                Button("Open Settings") {
                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?\(pane)")!)
                }
            }
        }
    }
}

private struct LogTab: View {
    @State private var lines: [String] = []
    private let timer = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 1) {
                        ForEach(Array(lines.enumerated()), id: \.offset) { i, line in
                            Text(line).font(.system(.caption, design: .monospaced)).textSelection(.enabled).id(i)
                        }
                    }
                }
                .onChange(of: lines.count) { _, n in if n > 0 { proxy.scrollTo(n - 1) } }
            }
            HStack {
                Spacer()
                Button("Open Log File") { NSWorkspace.shared.activateFileViewerSelecting([Log.logFileURL]) }
            }
        }
        .onAppear { lines = Log.recent }
        .onReceive(timer) { _ in if Log.recent.count != lines.count || Log.recent.last != lines.last { lines = Log.recent } }
    }
}
