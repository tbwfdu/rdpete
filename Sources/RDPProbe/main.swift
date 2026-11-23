import Foundation
import Darwin
import VideoToolbox
import CoreMedia
import ImageIO
import UniformTypeIdentifiers
import RDPCore
import RDPServer

// rdpete-probe: a minimal RDP client that exercises an RDP server end to end.
// It negotiates TLS + NLA, runs the MCS connection sequence and capability exchange,
// opens the graphics pipeline, decodes H.264 frames with VideoToolbox, optionally asks
// for a resize, and writes the last frame to a PNG.

struct Options {
    var host = "127.0.0.1"
    var port: UInt16 = 3389
    var user = ""
    var password = ""
    var domain = ""
    var width = 1600
    var height = 1000
    var frames = 30
    var resize: (Int, Int)?
    var avc = true
    var scaledMap = true
    var gfx = true
    var tlsOnly = false
    var out: String?
    var timeout: TimeInterval = 20
    var shell = ""
    var expectRefusal = false
    var remoteApp: String?
    var expectExecFailure = false
}

func usage() -> Never {
    print("""
    usage: rdpete-probe [options] host[:port]
      -u <user>  -p <password>  [-d <domain>]
      --size WxH         initial desktop size (default 1600x1000)
      --frames N         frames to receive before finishing (default 30)
      --resize WxH       request a resize after the first frames
      --no-avc           advertise only EGFX 8.0 (uncompressed frames)
      --no-scaled-map    set SCALEDMAP_DISABLE in the 10.7 capabilities (as Windows App on macOS does)
      --no-gfx           do not advertise the graphics pipeline (bitmap updates)
      --tls-only         offer TLS only (no NLA); credentials go in Client Info
      --out file.png     save the last decoded frame
      --timeout S        give up after S seconds (default 20)
      --shell <app>      request an app via the Client Info alternate shell
      --expect-refusal   succeed only if the server refuses the session after logon
      --remote-app <p>   RemoteApp mode: launch program p (e.g. ||Calculator) and check its windows
      --expect-exec-failure  in RemoteApp mode, succeed only if the server refuses the program
    """)
    exit(2)
}

func parseOptions() -> Options {
    var o = Options()
    var args = Array(CommandLine.arguments.dropFirst())
    func size(_ s: String) -> (Int, Int)? {
        let p = s.lowercased().split(separator: "x").compactMap { Int($0) }
        return p.count == 2 ? (p[0], p[1]) : nil
    }
    while !args.isEmpty {
        let a = args.removeFirst()
        func val() -> String { guard !args.isEmpty else { usage() }; return args.removeFirst() }
        switch a {
        case "-u": o.user = val()
        case "-p": o.password = val()
        case "-d": o.domain = val()
        case "--size": guard let s = size(val()) else { usage() }; (o.width, o.height) = s
        case "--frames": o.frames = Int(val()) ?? 30
        case "--resize": o.resize = size(val())
        case "--no-avc": o.avc = false
        case "--no-scaled-map": o.scaledMap = false
        case "--no-gfx": o.gfx = false
        case "--tls-only": o.tlsOnly = true
        case "--out": o.out = val()
        case "--timeout": o.timeout = Double(val()) ?? 20
        case "--shell": o.shell = val()
        case "--expect-refusal": o.expectRefusal = true
        case "--remote-app": o.remoteApp = val()
        case "--expect-exec-failure": o.expectExecFailure = true
        case "-h", "--help": usage()
        default:
            let parts = a.split(separator: ":")
            o.host = String(parts[0])
            if parts.count > 1 { o.port = UInt16(parts[1]) ?? 3389 }
        }
    }
    if o.user.isEmpty { usage() }
    return o
}

func fail(_ msg: String) -> Never {
    if opts.expectRefusal && (msg.contains("Disconnect Provider Ultimatum") || msg.contains("connection ended")) {
        print("  ✓ server refused the session as expected (\(msg))")
        print("PASS")
        exit(0)
    }
    print("FAIL: \(msg)")
    exit(1)
}

func step(_ msg: String) { print("  ✓ \(msg)") }

let opts = parseOptions()
DispatchQueue.global().asyncAfter(deadline: .now() + opts.timeout) { fail("timed out after \(Int(opts.timeout)) s") }

// MARK: Connect

func connectTCP(_ host: String, _ port: UInt16) -> Int32 {
    var hints = addrinfo(ai_flags: 0, ai_family: AF_UNSPEC, ai_socktype: SOCK_STREAM, ai_protocol: 0,
                         ai_addrlen: 0, ai_canonname: nil, ai_addr: nil, ai_next: nil)
    var res: UnsafeMutablePointer<addrinfo>?
    guard getaddrinfo(host, String(port), &hints, &res) == 0, let ai = res else { fail("cannot resolve \(host)") }
    defer { freeaddrinfo(res) }
    let fd = socket(ai.pointee.ai_family, SOCK_STREAM, 0)
    guard connect(fd, ai.pointee.ai_addr, ai.pointee.ai_addrlen) == 0 else { fail("connect: \(String(cString: strerror(errno)))") }
    return fd
}

let t = Transport(fd: connectTCP(opts.host, opts.port), peer: opts.host)
setvbuf(stdout, nil, _IOLBF, 0)
print("Connecting to \(opts.host):\(opts.port) as \(opts.user)")

// X.224 Connection Request
let requested: UInt32 = opts.tlsOnly ? 0x1 : 0x1 | 0x2 | 0x8
var cr = ByteWriter()
let cookie = Array("Cookie: mstshash=\(opts.user)\r\n".utf8)
cr.u8(UInt8(6 + cookie.count + 8)); cr.u8(0xE0); cr.u16be(0); cr.u16be(0); cr.u8(0)
cr.append(cookie)
cr.u8(1); cr.u8(0); cr.u16le(8); cr.u32le(requested)
var frame = ByteWriter(); frame.u8(3); frame.u8(0); frame.u16be(UInt16(cr.count + 4)); frame.append(cr.bytes)
try t.write(frame.bytes)
guard let firstPDU = try? t.readPDU(), case .tpkt(let cc) = firstPDU, cc.count >= 19 else {
    fail("no connection confirm (server refused the connection; locked out?)")
}
if cc[11] == 0x03 { fail("server refused negotiation, failure code \(cc[15])") }
var selected = ByteReader(cc, offset: 15)
let selectedProtocol = try selected.u32le()
step("negotiated security protocol 0x\(String(selectedProtocol, radix: 16))")

let serverPublicKey = try t.startClientTLS()
step("TLS established")

// MARK: CredSSP

func tsRequest(version: Int64 = 6, token: [UInt8]? = nil, authInfo: [UInt8]? = nil, pubKeyAuth: [UInt8]? = nil, nonce: [UInt8]? = nil) -> [UInt8] {
    var items = [ASN1.context(0, ASN1.integer(version))]
    if let token { items.append(ASN1.context(1, ASN1.sequence([ASN1.sequence([ASN1.context(0, ASN1.octetString(token))])]))) }
    if let authInfo { items.append(ASN1.context(2, ASN1.octetString(authInfo))) }
    if let pubKeyAuth { items.append(ASN1.context(3, ASN1.octetString(pubKeyAuth))) }
    if let nonce { items.append(ASN1.context(5, ASN1.octetString(nonce))) }
    return ASN1.sequence(items)
}

if selectedProtocol & 0x0A != 0 {
    let ntlm = NTLMClient(user: opts.user, domain: opts.domain, password: opts.password)
    let neg = ntlm.negotiate()
    try t.write(tsRequest(token: neg))
    let r1 = try CredSSPServer.parse(t.readDER())
    guard let challenge = r1.negoToken else { fail("no NTLM challenge") }
    let nonce = Hash.random(32)
    let auth = try ntlm.authenticate(challenge: challenge, negotiate: neg)
    let binding = Hash.sha256(CredSSPServer.clientServerMagic + nonce + serverPublicKey)
    try t.write(tsRequest(token: auth, pubKeyAuth: ntlm.wrap(binding), nonce: nonce))
    let r2 = try CredSSPServer.parse(t.readDER())
    if let e = r2.errorCode { fail(String(format: "server rejected credentials (NTSTATUS 0x%08X)", e)) }
    guard let spk = r2.pubKeyAuth else { fail("no server pubKeyAuth") }
    guard try ntlm.unwrap(spk) == Hash.sha256(CredSSPServer.serverClientMagic + nonce + serverPublicKey) else {
        fail("server public key binding mismatch")
    }
    let creds = ASN1.sequence([
        ASN1.context(0, ASN1.integer(1)),
        ASN1.context(1, ASN1.octetString(ASN1.sequence([
            ASN1.context(0, ASN1.octetString(opts.domain.utf16leBytes)),
            ASN1.context(1, ASN1.octetString(opts.user.utf16leBytes)),
            ASN1.context(2, ASN1.octetString(opts.password.utf16leBytes)),
        ]))),
    ])
    try t.write(tsRequest(authInfo: ntlm.wrap(creds)))
    if selectedProtocol & 0x08 != 0 {
        let result = try t.readExact(4)
        guard result == [0, 0, 0, 0] else { fail("early user authorization denied") }
    }
    step("NLA (CredSSP v6 / NTLMv2) authenticated")
}

// MARK: MCS connect

// Six channels, like mstsc, so channel-ID allocation edge cases are exercised.
let channels = ["rdpdr", "rdpsnd", "cliprdr", opts.remoteApp != nil ? "rail" : "probe1", "probe2", "drdynvc"]
var blocks = ByteWriter()
do {
    var core = ByteWriter()
    core.u32le(0x000A_0007); core.u16le(UInt16(opts.width)); core.u16le(UInt16(opts.height))
    core.u16le(0xCA01); core.u16le(0xAA03); core.u32le(0x409); core.u32le(22_621)
    var name = Array("RDPETE-PROBE".utf16leBytes.prefix(30)); name += [UInt8](repeating: 0, count: 32 - name.count)
    core.append(name)
    core.u32le(4); core.u32le(0); core.u32le(12); core.zeros(64)
    core.u16le(0xCA01); core.u16le(1); core.u32le(0); core.u16le(24); core.u16le(0x000F)
    core.u16le(0x0001 | 0x0002 | (opts.gfx ? 0x0100 : 0))
    core.zeros(64); core.u8(6); core.u8(0); core.u32le(selectedProtocol)
    core.u32le(0); core.u32le(0); core.u16le(0); core.u32le(100); core.u32le(100)
    blocks.u16le(0xC001); blocks.u16le(UInt16(core.count + 4)); blocks.append(core.bytes)
    blocks.u16le(0xC002); blocks.u16le(12); blocks.u32le(0); blocks.u32le(0)
    blocks.u16le(0xC003); blocks.u16le(UInt16(8 + channels.count * 12)); blocks.u32le(UInt32(channels.count))
    for c in channels {
        var n = Array(c.utf8); n += [UInt8](repeating: 0, count: 8 - n.count)
        blocks.append(n); blocks.u32le(0x8000_0000)
    }
}
var gccInner = ByteWriter()
gccInner.append([0x00, 0x08, 0x00, 0x10, 0x00, 0x01, 0xC0, 0x00]); gccInner.append(Array("Duca".utf8))
PER.writeLength(&gccInner, blocks.count); gccInner.append(blocks.bytes)
var gcc = ByteWriter(); gcc.append([0x00, 0x05, 0x00, 0x14, 0x7C, 0x00, 0x01]); PER.writeLength(&gcc, gccInner.count); gcc.append(gccInner.bytes)
func params(_ v: [Int64]) -> [UInt8] { ASN1.sequence(v.map { ASN1.integer($0) }) }
let ciBody = ASN1.octetString([1]) + ASN1.octetString([1]) + ASN1.boolean(true)
    + params([34, 2, 0, 1, 0, 1, 65535, 2]) + params([1, 1, 1, 1, 0, 1, 1056, 2]) + params([65535, 64535, 65535, 1, 0, 1, 65535, 2])
    + ASN1.octetString(gcc.bytes)
try t.write(X224.data([0x7F, 0x65] + ASN1.length(ciBody.count) + ciBody))

func readMCS() throws -> [UInt8] {
    while true {
        switch try t.readPDU() {
        case .tpkt(let f):
            guard let p = try X224.payload(ofDataFrame: f) else { fail("server sent X.224 disconnect") }
            return p
        case .fastPath(let p):
            handleFastPath(p)
        }
    }
}

let response = try readMCS()
guard response.starts(with: [0x7F, 0x66]) else { fail("expected MCS Connect-Response") }
guard let mcdn = (0..<(response.count - 4)).first(where: { Array(response[$0..<$0 + 4]) == Array("McDn".utf8) }) else { fail("no server data") }
var sr = ByteReader(response, offset: mcdn + 4)
let sdLen = try PER.readLength(&sr)
var sd = try sr.sub(sdLen)
var channelIDs: [String: UInt16] = [:]
while sd.remaining >= 4 {
    let type = try sd.u16le(), len = Int(try sd.u16le())
    var b = try sd.sub(len - 4)
    if type == 0x0C01 {
        _ = try b.u32le()
        let echoed = try b.u32le()
        guard echoed == requested else {
            fail("server core data echoes protocols 0x\(String(echoed, radix: 16)), client requested 0x\(String(requested, radix: 16)) (clients treat this as a downgrade)")
        }
    }
    if type == 0x0C03 {
        _ = try b.u16le()
        let n = Int(try b.u16le())
        for i in 0..<n { channelIDs[channels[i]] = try b.u16le() }
    }
}
step("MCS connect: channels \(channelIDs.sorted { $0.value < $1.value }.map { "\($0.key)=\($0.value)" }.joined(separator: " "))")

try t.write(X224.data([0x04, 0x01, 0x00, 0x01, 0x00]))
try t.write(X224.data([0x28]))
let auc = try readMCS()
guard auc.first == 0x2E, auc.count >= 4 else { fail("expected Attach User Confirm") }
let userID = UInt16(auc[2]) << 8 | UInt16(auc[3]) + 1001
if channelIDs.values.contains(userID) { fail("user channel \(userID) collides with a static channel ID") }
for ch in [userID, MCS.ioChannelID] + channelIDs.values.sorted() {
    var j = ByteWriter(); j.u8(0x38); j.u16be(userID - 1001); j.u16be(ch)
    try t.write(X224.data(j.bytes))
    let jc = try readMCS()
    guard jc.first == 0x3E, jc[1] == 0 else { fail("channel join \(ch) refused") }
}
step("attached as user \(userID), joined \(channelIDs.count + 2) channels")

func sendData(_ channel: UInt16, _ data: [UInt8]) throws {
    var w = ByteWriter(); w.u8(0x64); w.u16be(userID - 1001); w.u16be(channel); w.u8(0x70)
    PER.writeLength(&w, data.count); w.append(data)
    try t.write(X224.data(w.bytes))
}

// Client Info
var info = ByteWriter()
info.u16le(0x0040); info.u16le(0)
info.u32le(0); info.u32le(0x0001 | 0x0002 | 0x0008 | 0x0010 | 0x0020 | 0x0040 | 0x0100 | (opts.remoteApp != nil ? 0x8000 : 0))
let dom = opts.domain.utf16leBytes, usr = opts.user.utf16leBytes, pw = opts.password.utf16leBytes
let shell = opts.shell.utf16leBytes
info.u16le(UInt16(dom.count)); info.u16le(UInt16(usr.count)); info.u16le(UInt16(pw.count)); info.u16le(UInt16(shell.count)); info.u16le(0)
for s in [dom, usr, pw, shell, []] { info.append(s); info.u16le(0) }
let addr = "127.0.0.1".utf16leBytes + [0, 0]
info.u16le(2); info.u16le(UInt16(addr.count)); info.append(addr)
let dir = "C:\\probe".utf16leBytes + [0, 0]
info.u16le(UInt16(dir.count)); info.append(dir)
info.zeros(172); info.u32le(0); info.u32le(0); info.u16le(0)
try sendData(MCS.ioChannelID, info.bytes)

// MARK: Session

struct Indication { var channel: UInt16; var data: [UInt8] }

func parseIndication(_ p: [UInt8]) throws -> Indication? {
    var r = ByteReader(p)
    let c = try r.u8()
    if c >> 2 == 8 { fail("server sent Disconnect Provider Ultimatum") }
    guard c >> 2 == 26 else { return nil }
    _ = try r.u16be()
    let ch = try r.u16be()
    _ = try r.u8()
    let len = try PER.readLength(&r)
    return Indication(channel: ch, data: try r.bytes(len))
}

func shareData(_ type: UInt8, _ body: [UInt8]) -> [UInt8] {
    var w = ByteWriter()
    w.u16le(UInt16(body.count + 18)); w.u16le(0x17); w.u16le(userID)
    w.u32le(ShareControl.shareID); w.u8(0); w.u8(1); w.u16le(UInt16(body.count + 4)); w.u8(type); w.u8(0); w.u16le(0)
    w.append(body)
    return w.bytes
}

var pointerUpdates = 0
var bitmapUpdates = 0

func handleFastPath(_ p: [UInt8]) {
    var r = ByteReader(p)
    _ = try? r.u8()
    guard let b1 = try? r.u8() else { return }
    if b1 & 0x80 != 0 { _ = try? r.u8() }
    while r.remaining >= 3 {
        guard let h = try? r.u8(), let size = try? r.u16le(), (try? r.skip(Int(size))) != nil else { return }
        switch h & 0x0F {
        case 0:
            let start = r.offset - Int(size)
            parseOrders(Array(p[start..<start + Int(size)]))
        case 1: bitmapUpdates += 1
        case 9, 10, 11, 12: pointerUpdates += 1
        default: break
        }
    }
}

// RemoteApp state
var railWindows: [UInt32: (title: String, w: Int, h: Int, popup: Bool)] = [:]
var railArcCompleted = false
var railExecResult: UInt16?
var surfaceWindowMaps: [UInt64: (Int, Int)] = [:]
var surfaceCopies = 0
var railIcons = 0

func parseOrders(_ data: [UInt8]) {
    var r = ByteReader(data)
    guard let n = try? r.u16le() else { return }
    for _ in 0..<n {
        let start = r.offset
        guard let cf = try? r.u8(), cf == 0x2E, let size = try? r.u16le(), let fields = try? r.u32le() else { return }
        var b = ByteReader(data, offset: r.offset, end: min(data.count, start + Int(size)))
        if fields & WindowOrders.typeDesktop != 0 {
            if fields & WindowOrders.desktopArcCompleted != 0 { railArcCompleted = true }
        } else if fields & WindowOrders.typeWindow != 0, let id = try? b.u32le() {
            if fields & WindowOrders.stateDeleted != 0 {
                railWindows[id] = nil
            } else if fields & WindowOrders.icon != 0 {
                railIcons += 1
            } else {
                _ = try? b.u32le()                         // owner
                let style = (try? b.u32le()) ?? 0; _ = try? b.u32le()
                _ = try? b.u8()
                let tl = Int((try? b.u16le()) ?? 0)
                let title = String(utf16le: (try? b.bytes(tl)) ?? [])
                // Walk the optional fields in spec order (MS-RDPERP 2.2.1.3.1.2.1) to reach WindowSize.
                var w = 0, h = 0
                if fields & WindowOrders.fieldClientOffset != 0 { try? b.skip(8) }
                if fields & WindowOrders.fieldClientSize != 0 { w = Int((try? b.u32le()) ?? 0); h = Int((try? b.u32le()) ?? 0) }
                if fields & WindowOrders.fieldResizeMarginX != 0 { try? b.skip(8) }
                if fields & WindowOrders.fieldResizeMarginY != 0 { try? b.skip(8) }
                if fields & WindowOrders.fieldRPContent != 0 { try? b.skip(1) }
                if fields & WindowOrders.fieldRootParent != 0 { try? b.skip(4) }
                if fields & WindowOrders.fieldWndOffset != 0 { try? b.skip(8) }
                if fields & WindowOrders.fieldClientDelta != 0 { try? b.skip(8) }
                if fields & WindowOrders.fieldWndSize != 0 { w = Int((try? b.u32le()) ?? 0); h = Int((try? b.u32le()) ?? 0) }
                railWindows[id] = (title, w, h, style & WindowOrders.wsSysMenu == 0)
            }
        }
        r = ByteReader(data, offset: start + Int(size))
    }
}

var demandActive: (Int, Int)?
var reassembly: [UInt16: [UInt8]] = [:]

func sendStatic(_ name: String, _ message: [UInt8]) throws {
    guard let ch = channelIDs[name] else { return }
    for chunk in StaticChannel.chunks(message) { try sendData(ch, chunk) }
}

// DVC + EGFX state
var egfxID: UInt32?
var dispID: UInt32?
let dvc = DVC.Parser()
var framesDecoded = 0
var framesReceived = 0
var surface: (Int, Int) = (0, 0)
var resetSizes: [(Int, Int)] = []
var codecs = Set<UInt16>()
var lastImage: CGImage?
var decoder: H264Decoder?
var resized = false
var resizeAt: Int = 10
var bytesH264 = 0
var bytesPlanar = 0
let started = Date()

func sendDVCData(_ id: UInt32, _ msg: [UInt8]) throws {
    for pdu in DVC.dataPDUs(channelID: id, msg) { try sendStatic("drdynvc", pdu) }
}

func egfxPDU(_ cmd: UInt16, _ body: [UInt8]) -> [UInt8] {
    var w = ByteWriter(); w.u16le(cmd); w.u16le(0); w.u32le(UInt32(body.count + 8)); w.append(body); return w.bytes
}

func handleEGFX(_ message: [UInt8]) throws {
    // RDP_SEGMENTED_DATA (uncompressed segments only)
    var r = ByteReader(message)
    var payload: [UInt8] = []
    let desc = try r.u8()
    if desc == 0xE0 {
        let flags = try r.u8()
        guard flags & 0x20 == 0 else { fail("compressed ZGFX not supported by probe") }
        payload = r.rest()
    } else if desc == 0xE1 {
        let n = Int(try r.u16le()); _ = try r.u32le()
        for _ in 0..<n {
            let size = Int(try r.u32le())
            var seg = try r.sub(size)
            let flags = try seg.u8()
            guard flags & 0x20 == 0 else { fail("compressed ZGFX not supported by probe") }
            payload += seg.rest()
        }
    } else { fail("bad ZGFX descriptor 0x\(String(desc, radix: 16))") }

    var p = ByteReader(payload)
    while p.remaining >= 8 {
        let cmd = try p.u16le(); _ = try p.u16le(); let len = Int(try p.u32le())
        var b = try p.sub(len - 8)
        switch cmd {
        case 0x0013:
            let v = try b.u32le()
            step(String(format: "EGFX caps confirmed: version 0x%08X", v))
        case 0x000E:
            let w = Int(try b.u32le()), h = Int(try b.u32le())
            resetSizes.append((w, h))
            step("EGFX reset graphics \(w)x\(h)")
        case 0x0009:
            _ = try b.u16le()
            surface = (Int(try b.u16le()), Int(try b.u16le()))
            canvas = Canvas(width: surface.0, height: surface.1)
            decoder = nil
        case 0x0001:
            _ = try b.u16le()
            let codec = try b.u16le(); _ = try b.u8()
            let l = Int(try b.u16le()), tp = Int(try b.u16le()), rt = Int(try b.u16le()), bt = Int(try b.u16le())
            let len = Int(try b.u32le())
            let data = try b.bytes(len)
            codecs.insert(codec)
            if codec == 0x000B {
                var m = ByteReader(data)
                let n = Int(try m.u32le())
                try m.skip(n * 10)
                let annexB = m.rest()
                bytesH264 += annexB.count
                if decoder == nil { decoder = H264Decoder() }
                if let img = decoder?.decode(annexB) { lastImage = img; framesDecoded += 1 }
            } else if codec == 0x0000 {
                canvas?.blit(data, x: l, y: tp, width: rt - l, height: bt - tp)
            } else if codec == 0x000A {
                bytesPlanar += data.count
                canvas?.blit(try Planar.decode(data, width: rt - l, height: bt - tp), x: l, y: tp, width: rt - l, height: bt - tp)
            }
        case 0x0015:
            _ = try b.u16le()
            let wid = try b.u64le()
            surfaceWindowMaps[wid] = (Int(try b.u32le()), Int(try b.u32le()))
        case 0x0018:
            _ = try b.u16le()
            let wid = try b.u64le()
            let mw = Int(try b.u32le()), mh = Int(try b.u32le()), tw = Int(try b.u32le()), th = Int(try b.u32le())
            surfaceWindowMaps[wid] = (mw, mh)
            step(String(format: "window 0x%llX surface %dx%d stretched to %dx%d", wid, mw, mh, tw, th))
        case 0x0005:
            surfaceCopies += 1
        case 0x000C:
            let fid = try b.u32le()
            framesReceived += 1
            if codecs.contains(0x0000) || codecs.contains(0x000A), let c = canvas { lastImage = c.image(); framesDecoded += 1 }
            var ack = ByteWriter(); ack.u32le(0); ack.u32le(fid); ack.u32le(UInt32(framesReceived))
            try sendDVCData(egfxID!, egfxPDU(0x000D, ack.bytes))
        default:
            break
        }
    }
}

/// Composites uncompressed EGFX tiles into a full surface.
struct Canvas {
    let width: Int, height: Int
    var pixels: [UInt8]
    init(width: Int, height: Int) { self.width = width; self.height = height; pixels = [UInt8](repeating: 0, count: width * height * 4) }
    mutating func blit(_ px: [UInt8], x: Int, y: Int, width w: Int, height h: Int) {
        guard px.count >= w * h * 4, x + w <= width, y + h <= height else { return }
        for row in 0..<h {
            let dst = ((y + row) * width + x) * 4
            pixels.replaceSubrange(dst..<dst + w * 4, with: px[(row * w * 4)..<((row + 1) * w * 4)])
        }
    }
    func image() -> CGImage? { uncompressedImage(pixels, width: width, height: height) }
}
var canvas: Canvas?

func uncompressedImage(_ px: [UInt8], width: Int, height: Int) -> CGImage? {
    guard px.count >= width * height * 4, let provider = CGDataProvider(data: Data(px) as CFData) else { return nil }
    return CGImage(width: width, height: height, bitsPerComponent: 8, bitsPerPixel: 32, bytesPerRow: width * 4,
                   space: CGColorSpaceCreateDeviceRGB(),
                   bitmapInfo: CGBitmapInfo(rawValue: CGImageAlphaInfo.noneSkipFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue),
                   provider: provider, decode: nil, shouldInterpolate: false, intent: .defaultIntent)
}

func handleDVC(_ pdu: [UInt8]) throws {
    switch try dvc.parse(pdu) {
    case .capabilities(let v):
        step("drdynvc capabilities v\(v)")
        try sendStatic("drdynvc", [0x50, 0x00, 0x03, 0x00])
    case .createResponse:
        break
    case let .data(id, msg):
        if id == egfxID { try handleEGFX(msg) }
    case .close, .ignored:
        break
    }
}

/// The DVC parser decodes responses, but servers send Create *requests*; parse those directly.
func handleDrdynvc(_ msg: [UInt8]) throws {
    guard let h = msg.first else { return }
    if h >> 4 == 0x01 {
        let id = UInt32(msg[1])
        let name = String(decoding: msg[2...].prefix { $0 != 0 }, as: UTF8.self)
        step("server opened dynamic channel \(id) \(name)")
        try sendStatic("drdynvc", [0x10, UInt8(id), 0, 0, 0, 0])
        if name == EGFX.channelName {
            egfxID = id
            var caps = ByteWriter()
            if opts.avc {
                caps.u16le(2)
                caps.u32le(EGFX.version107); caps.u32le(4); caps.u32le(opts.scaledMap ? 0 : EGFX.flagScaledMapDisable)
                caps.u32le(EGFX.version81); caps.u32le(4); caps.u32le(EGFX.flagAVC420Enabled)
            } else {
                caps.u16le(1)
                caps.u32le(EGFX.version8); caps.u32le(4); caps.u32le(0)
            }
            try sendDVCData(id, egfxPDU(0x0012, caps.bytes))
        } else if name == DisplayControl.channelName {
            dispID = id
        }
        return
    }
    try handleDVC(msg)
}

func requestResize(_ w: Int, _ h: Int) throws {
    guard let id = dispID else { print("  ! server did not open Display Control; cannot resize"); return }
    var m = ByteWriter()
    m.u32le(2); m.u32le(16 + 40); m.u32le(40); m.u32le(1)
    m.u32le(1); m.i32le(0); m.i32le(0); m.u32le(UInt32(w)); m.u32le(UInt32(h))
    m.u32le(0); m.u32le(0); m.u32le(0); m.u32le(100); m.u32le(100)
    try sendDVCData(id, m.bytes)
    step("requested resize to \(w)x\(h)")
}

func handleRAIL(_ msg: [UInt8]) throws {
    guard msg.count >= 4 else { return }
    let type = UInt16(msg[0]) | UInt16(msg[1]) << 8
    switch type {
    case 0x0005:
        step("RemoteApp handshake received")
        var hs = ByteWriter(); hs.u16le(0x0005); hs.u16le(8); hs.u32le(0x1DB0)
        try sendStatic("rail", hs.bytes)
        var st = ByteWriter(); st.u16le(0x000B); st.u16le(8); st.u32le(0)
        try sendStatic("rail", st.bytes)
        let prog = (opts.remoteApp ?? "").utf16leBytes
        var ex = ByteWriter(); ex.u16le(0x0001); ex.u16le(UInt16(12 + prog.count)); ex.u16le(0)
        ex.u16le(UInt16(prog.count)); ex.u16le(0); ex.u16le(0); ex.append(prog)
        try sendStatic("rail", ex.bytes)
        step("sent Exec \(opts.remoteApp ?? "")")
        // SPI_SETWORKAREA, as mstsc sends.
        var wa = ByteWriter(); wa.u16le(0x0003); wa.u16le(16); wa.u32le(0x002F)
        wa.i16le(0); wa.i16le(0); wa.i16le(Int16(opts.width)); wa.i16le(Int16(opts.height))
        try sendStatic("rail", wa.bytes)
    case 0x0080:
        var r = ByteReader(msg, offset: 4)
        _ = try r.u16le()
        railExecResult = try r.u16le()
        step("Exec result: \(railExecResult!)")
        if opts.expectExecFailure {
            if railExecResult != 0 { print("PASS"); exit(0) }
            fail("program was accepted but a refusal was expected")
        }
        if railExecResult != 0 { fail("server refused the program (result \(railExecResult!))") }
    default:
        break
    }
}

func handleRDPSND(_ msg: [UInt8]) throws {
    guard msg.first == 0x07 else {
        if msg.first == 0x06 { try sendStatic("rdpsnd", [0x06, 0, 4, 0, msg[4], msg[5], 0, 0]); step("rdpsnd training answered") }
        return
    }
    // Answer with one PCM 48 kHz stereo format, version 8.
    var b = ByteWriter()
    b.u32le(0x1); b.u32le(0); b.u32le(0); b.u16le(0); b.u16le(1); b.u8(0); b.u16le(8); b.u8(0)
    b.u16le(1); b.u16le(2); b.u32le(48_000); b.u32le(192_000); b.u16le(4); b.u16le(16); b.u16le(0)
    var w = ByteWriter(); w.u8(0x07); w.u8(0); w.u16le(UInt16(b.count)); w.append(b.bytes)
    try sendStatic("rdpsnd", w.bytes)
    step("rdpsnd formats exchanged")
}

func handleRDPDR(_ msg: [UInt8]) throws {
    guard msg.count >= 4 else { return }
    let pid = UInt16(msg[2]) | UInt16(msg[3]) << 8
    if pid == 0x496E {
        var w = ByteWriter(); w.u16le(0x4472); w.u16le(0x4343); w.u16le(1); w.u16le(0x000C); w.u32le(1)
        try sendStatic("rdpdr", w.bytes)
        var n = ByteWriter(); n.u16le(0x4472); n.u16le(0x434E); n.u32le(1); n.u32le(0)
        let cn = "PROBE".utf16leBytes + [0, 0]; n.u32le(UInt32(cn.count)); n.append(cn)
        try sendStatic("rdpdr", n.bytes)
    } else if pid == 0x5350 {
        var w = ByteWriter(); w.u16le(0x4472); w.u16le(0x4350); w.u16le(0); w.u16le(0)
        try sendStatic("rdpdr", w.bytes)
    } else if pid == 0x554C {
        step("rdpdr handshake complete (user logged on)")
    }
}

var active = false
func finished() -> Bool {
    if opts.remoteApp != nil {
        let content = egfxID == nil ? bitmapUpdates >= opts.frames : (!surfaceWindowMaps.isEmpty && surfaceCopies >= opts.frames)
        return (railExecResult ?? 0) == 0 && !railWindows.isEmpty && content
    }
    if !opts.gfx { return bitmapUpdates >= max(1, opts.frames) }
    let needResizeFrames = opts.resize == nil || resetSizes.count >= 2 && framesReceived >= resizeAt + 5
    return framesReceived >= opts.frames && needResizeFrames && active
}
while !finished() {
    let p: [UInt8]
    do {
        switch try t.readPDU() {
        case .fastPath(let fp): handleFastPath(fp); continue
        case .tpkt(let f):
            guard let payload = try X224.payload(ofDataFrame: f) else { fail("server sent X.224 disconnect") }
            p = payload
        }
    } catch { fail("connection ended: \(error)") }
    guard let ind = try parseIndication(p) else { continue }
    if ind.channel == MCS.ioChannelID {
        var r = ByteReader(ind.data)
        let total = Int(try r.u16le())
        if total == 0x80 || ind.data.count >= 4 && ind.data[0] == 0x80 && ind.data[1] == 0x00 {
            step("licensing: server reports valid client")
            continue
        }
        let type = try r.u16le() & 0x0F
        _ = try r.u16le()
        if type == 1 {
            _ = try r.u32le(); let ls = Int(try r.u16le()); _ = try r.u16le(); try r.skip(ls)
            let n = Int(try r.u16le()); _ = try r.u16le()
            for _ in 0..<n {
                let ct = try r.u16le(), cl = Int(try r.u16le())
                var cb = try r.sub(cl - 4)
                if ct == 2 { try cb.skip(8); demandActive = (Int(try cb.u16le()), Int(try cb.u16le())) }
            }
            step("demand active: desktop \(demandActive!.0)x\(demandActive!.1)")
            // Confirm Active
            var caps: [[UInt8]] = []
            func cap(_ type: UInt16, _ body: [UInt8]) { var w = ByteWriter(); w.u16le(type); w.u16le(UInt16(body.count + 4)); w.append(body); caps.append(w.bytes) }
            var g = ByteWriter(); g.u16le(1); g.u16le(3); g.u16le(0x200); g.u16le(0); g.u16le(0); g.u16le(0x0405); g.u16le(0); g.u16le(0); g.u16le(0); g.u8(1); g.u8(1)
            cap(1, g.bytes)
            var bm = ByteWriter(); bm.u16le(32); bm.u16le(1); bm.u16le(1); bm.u16le(1); bm.u16le(UInt16(demandActive!.0)); bm.u16le(UInt16(demandActive!.1))
            bm.u16le(0); bm.u16le(1); bm.u16le(1); bm.u8(0); bm.u8(0); bm.u16le(1); bm.u16le(0)
            cap(2, bm.bytes)
            var inp = ByteWriter(); inp.u16le(0x0001 | 0x0004 | 0x0008 | 0x0010 | 0x0020); inp.u16le(0); inp.u32le(0x409); inp.u32le(4); inp.u32le(0); inp.u32le(12); inp.zeros(64)
            cap(13, inp.bytes)
            var ptr = ByteWriter(); ptr.u16le(1); ptr.u16le(25); ptr.u16le(25); cap(8, ptr.bytes)
            var vc = ByteWriter(); vc.u32le(0); vc.u32le(1600); cap(20, vc.bytes)
            var mf = ByteWriter(); mf.u32le(0x0010_0000); cap(26, mf.bytes)
            var lp = ByteWriter(); lp.u16le(3); cap(27, lp.bytes)
            if opts.remoteApp != nil {
                var rc = ByteWriter(); rc.u32le(0x1); cap(23, rc.bytes)
                var wc = ByteWriter(); wc.u32le(2); wc.u8(3); wc.u16le(12); cap(24, wc.bytes)
            }
            let src = Array("MSTSC".utf8) + [0]
            var ca = ByteWriter()
            ca.u32le(ShareControl.shareID); ca.u16le(1002); ca.u16le(UInt16(src.count))
            ca.u16le(UInt16(caps.reduce(4) { $0 + $1.count })); ca.append(src)
            ca.u16le(UInt16(caps.count)); ca.u16le(0); for c in caps { ca.append(c) }
            var sc = ByteWriter(); sc.u16le(UInt16(ca.count + 6)); sc.u16le(0x13); sc.u16le(userID); sc.append(ca.bytes)
            try sendData(MCS.ioChannelID, sc.bytes)
            var sync = ByteWriter(); sync.u16le(1); sync.u16le(1002)
            try sendData(MCS.ioChannelID, shareData(31, sync.bytes))
            try sendData(MCS.ioChannelID, shareData(20, [4, 0, 0, 0, 0, 0, 0, 0]))
            try sendData(MCS.ioChannelID, shareData(20, [1, 0, 0, 0, 0, 0, 0, 0]))
            try sendData(MCS.ioChannelID, shareData(39, [0, 0, 0, 0, 3, 0, 0x32, 0]))
        } else if type == 7 {
            _ = try r.u32le(); _ = try r.u8(); _ = try r.u8(); _ = try r.u16le()
            let pduType2 = try r.u8()
            switch pduType2 {
            case 40:
                active = true
                step("connection finalized (font map received); session active")
                // Exercise fast-path input: a mouse move and a key press/release.
                var fp = ByteWriter()
                fp.u8(3 << 2); fp.u8(0)
                fp.u8(1 << 5); fp.u16le(0x0800); fp.u16le(10); fp.u16le(10)
                fp.u8(0 << 5); fp.u8(0x1E)
                fp.u8(0 << 5 | 1); fp.u8(0x1E)
                var bytes = fp.bytes; bytes[1] = UInt8(bytes.count)
                try t.write(bytes)
            case 47:
                try r.skip(3)
                let code = try r.u32le()
                if code != 0 { print("  ! server error info 0x\(String(code, radix: 16))") }
            case 38:
                step("logon notification received")
            default:
                break
            }
        }
        continue
    }
    guard let name = channelIDs.first(where: { $0.value == ind.channel })?.key else { continue }
    var cr2 = ByteReader(ind.data)
    _ = try cr2.u32le(); let flags = try cr2.u32le()
    if flags & 1 != 0 { reassembly[ind.channel] = [] }
    reassembly[ind.channel, default: []] += cr2.rest()
    guard flags & 2 != 0, let msg = reassembly.removeValue(forKey: ind.channel) else { continue }
    switch name {
    case "drdynvc": try handleDrdynvc(msg)
    case "rdpsnd": try handleRDPSND(msg)
    case "rdpdr": try handleRDPDR(msg)
    case "rail": try handleRAIL(msg)
    default: break
    }

    if let (w, h) = opts.resize, !resized, framesReceived >= resizeAt {
        resized = true
        try requestResize(w, h)
    }
}

let elapsed = Date().timeIntervalSince(started)
step("received \(framesReceived) frames, decoded \(framesDecoded), codecs \(codecs.map { String(format: "0x%04X", $0) }), " +
     String(format: "%.1f fps, %.2f Mbit/s H.264", Double(framesReceived) / elapsed, Double(bytesH264) * 8 / elapsed / 1e6) +
     (bytesPlanar > 0 ? ", \(bytesPlanar / 1024) KB planar" : ""))
if pointerUpdates > 0 { step("pointer updates: \(pointerUpdates)") }
if opts.remoteApp != nil {
    for (id, win) in railWindows.sorted(by: { $0.key < $1.key }) {
        step(String(format: "RemoteApp window 0x%X \"%@\" %dx%d%@", id, win.title, win.w, win.h, win.popup ? " (popup)" : ""))
    }
    step("surfaces mapped to windows: \(surfaceWindowMaps.count), surface copies: \(surfaceCopies), icons: \(railIcons)")
    guard surfaceWindowMaps.keys.allSatisfy({ railWindows[UInt32($0)] != nil }) else { fail("a surface is mapped to an unknown window") }
}
if let (w, h) = opts.resize {
    guard let last = resetSizes.last, last.0 == w || last.0 <= w, resetSizes.count >= 2 else { fail("resize to \(w)x\(h) not observed (resets: \(resetSizes))") }
    step("resize honoured: \(last.0)x\(last.1)")
}
if bitmapUpdates > 0 { step("bitmap updates: \(bitmapUpdates)") }
if framesDecoded == 0 && bitmapUpdates == 0 && opts.remoteApp == nil { fail("no frames could be decoded") }
if let out = opts.out, let img = lastImage {
    let url = URL(fileURLWithPath: out)
    if let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) {
        CGImageDestinationAddImage(dest, img, nil)
        CGImageDestinationFinalize(dest)
        step("saved last frame (\(img.width)x\(img.height)) to \(out)")
    }
}
var dpu = ByteWriter(); dpu.append(MCS.disconnectProviderUltimatum())
try? t.write(X224.data(dpu.bytes))
if opts.expectRefusal { fail("session was accepted but a refusal was expected") }
print("PASS")
exit(0)

// MARK: H.264 decoding

final class H264Decoder {
    private var session: VTDecompressionSession?
    private var format: CMVideoFormatDescription?
    private var last: CGImage?

    func decode(_ annexB: [UInt8]) -> CGImage? {
        var nals: [[UInt8]] = []
        var i = 0
        var start = -1
        while i + 3 <= annexB.count {
            if annexB[i] == 0 && annexB[i + 1] == 0 && (annexB[i + 2] == 1 || (i + 3 < annexB.count && annexB[i + 2] == 0 && annexB[i + 3] == 1)) {
                if start >= 0 { nals.append(Array(annexB[start..<i])) }
                i += annexB[i + 2] == 1 ? 3 : 4
                start = i
            } else { i += 1 }
        }
        if start >= 0 { nals.append(Array(annexB[start...])) }
        let sps = nals.first { ($0.first ?? 0) & 0x1F == 7 }
        let pps = nals.first { ($0.first ?? 0) & 0x1F == 8 }
        if let sps, let pps {
            var fmt: CMVideoFormatDescription?
            sps.withUnsafeBufferPointer { s in pps.withUnsafeBufferPointer { p in
                let ptrs = [s.baseAddress!, p.baseAddress!]
                let sizes = [sps.count, pps.count]
                CMVideoFormatDescriptionCreateFromH264ParameterSets(allocator: nil, parameterSetCount: 2, parameterSetPointers: ptrs,
                                                                   parameterSetSizes: sizes, nalUnitHeaderLength: 4, formatDescriptionOut: &fmt)
            } }
            if let fmt, format == nil || !CMFormatDescriptionEqual(fmt, otherFormatDescription: format!) {
                format = fmt
                if let s = session { VTDecompressionSessionInvalidate(s) }
                let attrs: [String: Any] = [kCVPixelBufferPixelFormatTypeKey as String: kCVPixelFormatType_32BGRA]
                VTDecompressionSessionCreate(allocator: nil, formatDescription: fmt, decoderSpecification: nil,
                                             imageBufferAttributes: attrs as CFDictionary, outputCallback: nil, decompressionSessionOut: &session)
            }
        }
        guard let session, let format else { return nil }
        var avcc: [UInt8] = []
        for n in nals where ![7, 8].contains((n.first ?? 0) & 0x1F) {
            let l = UInt32(n.count)
            avcc += [UInt8(l >> 24), UInt8((l >> 16) & 0xFF), UInt8((l >> 8) & 0xFF), UInt8(l & 0xFF)] + n
        }
        guard !avcc.isEmpty else { return nil }
        var block: CMBlockBuffer?
        CMBlockBufferCreateWithMemoryBlock(allocator: nil, memoryBlock: nil, blockLength: avcc.count, blockAllocator: nil,
                                           customBlockSource: nil, offsetToData: 0, dataLength: avcc.count, flags: 0, blockBufferOut: &block)
        guard let block else { return nil }
        CMBlockBufferReplaceDataBytes(with: avcc, blockBuffer: block, offsetIntoDestination: 0, dataLength: avcc.count)
        var sb: CMSampleBuffer?
        var size = avcc.count
        CMSampleBufferCreateReady(allocator: nil, dataBuffer: block, formatDescription: format, sampleCount: 1, sampleTimingEntryCount: 0,
                                  sampleTimingArray: nil, sampleSizeEntryCount: 1, sampleSizeArray: &size, sampleBufferOut: &sb)
        guard let sb else { return nil }
        var result: CGImage?
        let st = VTDecompressionSessionDecodeFrame(session, sampleBuffer: sb, flags: [], infoFlagsOut: nil) { status, _, image, _, _ in
            guard status == noErr, let image else { return }
            var cg: CGImage?
            VTCreateCGImageFromCVPixelBuffer(image, options: nil, imageOut: &cg)
            result = cg
        }
        if st != noErr { print("  ! decode error \(st)") }
        if let result { last = result }
        return result
    }
}
