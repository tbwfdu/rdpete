# ProRDP 1.0.0-beta.6: architecture notes

Static inspection only (bundle layout, `otool -L`, `codesign`, `strings`, Swift class-name demangling). Nothing was decompiled or run. Items marked *inferred* come from identifiers and help text, not from code.

## Shape of the product

- One universal (arm64 + x86_64) Swift binary, 15.5 MB, macOS 15+, menu-bar app (`LSUIElement`), hardened runtime, Developer ID signed, no entitlements file.
- **No third-party native libraries.** No FreeRDP, OpenSSL, x264, libjpeg or Rust crates. The whole RDP stack is written in Swift against Apple frameworks. (One identifier, `padsLikeFreeRDP`, suggests FreeRDP was used as a test client.)
- Swift modules seen: `ProRDPApp` (UI, licensing, updater), `RDPServer` (sessions, macOS integration), `RDPCore` (protocol encoders such as `ProgressiveEncoder`, `RemoteFXTile`).

## Protocol layers implemented (from MS-RDP* identifiers)

| Layer | Evidence in strings | Spec |
|---|---|---|
| TPKT / X.224 / MCS / GCC | `TPKT`, `MCSConnectInitial`, `MCSDomainPDU`, `csCore::keyboardLayout`, `ShareControlHeader` | MS-RDPBCGR |
| Fast-Path input | `FastPathInput`, `scancode`, `ScancodeMap` | MS-RDPBCGR |
| TLS | `TLSChannel`, keychain identity, `--reset-identity` | MS-RDPBCGR 5.4.5 |
| NLA: CredSSP + NTLMv2 | `CredSSPServer`, `NTLMChallengeMessage`, binding hashes | MS-CSSP, MS-NLMP |
| Dynamic channels | `DYNVC_*`, soft-sync | MS-RDPEDYC |
| Graphics pipeline | `EGFX`, `rdpgfxHeader`, `AVC420`, `allowAVC444`, ZGFX | MS-RDPEGFX |
| Codecs | H.264 via VideoToolbox; RemoteFX Progressive on CPU fallback | MS-RDPEGFX, MS-RDPRFX |
| UDP transport | `RDPUDP_ACK_VECTOR_HEADER`, `FECHeader`, multitransport, DTLS | MS-RDPEUDP, MS-RDPEMT |
| Clipboard incl. files | `CLIPRDR_FILELIST`, `FileContents` | MS-RDPECLIP |
| Audio out | `rdpsnd`, `AUDIO_FORMAT` | MS-RDPEA |
| Display Control (resize, multi-mon) | `MonitorLayout`, Display Control channel | MS-RDPEDISP |
| Pointer | `PointerShape`, `largePointer` | MS-RDPBCGR |
| Licensing PDU | `LicenseErrorPDU` (the "no license" shortcut) | MS-RDPELE |
| Entra ID / WebAuthn | `EntraTokenService`, `WebAuthnBridge` | MS-RDPEAAD, MS-RDPEWA |

## macOS integration (the parts that are not "just RDP")

| Need | API used | Notes |
|---|---|---|
| Screen capture | ScreenCaptureKit (`SCStream`, `SCShareableContent`) | Screen Recording permission |
| Session-sized display | **`CGVirtualDisplay`** (private CoreGraphics SPI) | Creates a virtual monitor at the client's resolution/HiDPI scale; multi-monitor via one display per client monitor (*inferred*: they hit a "two CGVirtualDisplays per process" limit) |
| Video encode | VideoToolbox `VTCompressionSession`, low-latency H.264, `CVPixelBufferPool` | Default 60 Mbit/s, 30 fps, 2 frames in flight |
| Input injection | `CGEventSource` / `CGEvent` | Accessibility permission |
| Cursor shape | `PointerWatcher`, `CGSCurrentCursorSeed` (private SPI) | Polls cursor seed, sends pointer updates |
| Audio capture | ScreenCaptureKit `capturesAudio`, `AVAudioConverter` resample | Optionally mutes the Mac |
| macOS-account auth | OpenDirectory `verifyPassword:error:` | Hence "NLA off unless a password is stored": NTLM needs the NT hash, which macOS will not give you |
| Login item / helper | ServiceManagement | |
| Keep awake | IOKit power assertions | |
| Transport | Network.framework; DTLS for UDP lossy channel via a **loopback DTLS proxy** (`DTLSLoopbackProxy`) | *inferred*: Network.framework can't run DTLS over a custom framed transport, so RDPEUDP payloads are relayed to a local DTLS listener |

### Session modes
- `mirror`: share an existing physical screen, fixed size.
- `extended`: add a virtual display alongside physical ones.
- `control` (default): virtual display sized to the client, physical screens folded in and blanked.

All three share the **logged-in console user's session**. This is not a multi-user terminal server; macOS has no supported way to run a second independent GUI session.

## Unknowns
- Exact NTLM/CredSSP state machine, EGFX frame pacing and ack handling, RDPEUDP congestion control: would need decompilation.
- How `CGVirtualDisplay` is invoked (selector names are visible, argument values are not).
- Whether a privileged helper exists for pre-login (login window) access. No LaunchDaemon plist is bundled; `PreAuth*` classes render a sign-in screen *inside* the RDP session before handing over the desktop.
