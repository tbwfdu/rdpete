# RDPete

An RDP server for macOS, written from Microsoft's open protocol specifications in Swift with no third-party dependencies. It runs as a menu-bar app (or headless) and lets standard RDP clients (Windows `mstsc`, Microsoft Windows App on macOS/iOS/Android, FreeRDP) control your Mac.

## Features

| Area | What you get |
|---|---|
| Security | TLS 1.2 (self-signed or your own PKCS#12), NLA via CredSSP v2-v6 with NTLMv2, raw or SPNEGO-wrapped; public-key binding (MITM protection); downgrade check; 5-strike lockout per IP; handshake timeout |
| Video | Graphics Pipeline (MS-RDPEGFX) with hardware H.264 (AVC420) via VideoToolbox, low-latency rate control, frame-acknowledge flow control; uncompressed EGFX fallback; legacy bitmap updates for clients without EGFX |
| Display | Virtual display sized to the client (HiDPI aware) via `CGVirtualDisplay`; live resize when you resize the client window (MS-RDPEDISP); or mirror a physical screen |
| Input | Keyboard (scancode map incl. ISO/JIS keys, Unicode input), mouse with double/triple click, drag, wheel and horizontal wheel, extra buttons; Ctrl/⌘ mapping per client OS |
| Pointer | Native cursor shapes (incl. large/Retina cursors) drawn by the client, with caching |
| Audio | System audio to the client (rdpsnd, PCM 48 kHz / 44.1 kHz) |
| Clipboard | Text and images, both directions (cliprdr) |
| Sessions | One active session; a new authenticated login takes over (the old client is told why); the display is woken and kept awake while connected |
| Privacy | This Mac's screens go dark during a session; using its own keyboard or mouse locks it; it locks itself a set time after the session ends (cancelled if you reconnect) |
| Locked Mac | The client sees a "locked" screen instead of the desktop and can type the Mac password to unlock; optionally RDPete unlocks with the session password at connect (only if it is the Mac login password). Refuses sessions while another user has the screen |
| RemoteApp | Mac app windows appear as native windows on the client (MS-RDPERP), with taskbar buttons, icons, popups and a menu strip; launched via `remoteapplicationprogram` in an .rdp file |
| Published app | Show one app instead of the desktop: it is launched, kept frontmost and maximized, other apps are hidden and left out of the picture, app-switching shortcuts are blocked, and quitting it ends the session. Set one for everyone, or let clients pick from an allowed list with the .rdp `alternate shell` setting |

## Screenshots

The menu bar menu starts and stops the server, copies the address and opens Settings.

<img src="docs/screenshots/001-menu-bar-menu.png" width="520" alt="RDPete menu bar menu">

Settings, General: server status, port, who can connect and session options.

<img src="docs/screenshots/002-settings-general.png" width="620" alt="RDPete settings, General page">

Settings, Security: the RDP user name and password, and network-level authentication.

<img src="docs/screenshots/003-settings-security.png" width="620" alt="RDPete settings, Security page">

Settings, Display: virtual display, resolution and video quality.

<img src="docs/screenshots/004-settings-display.png" width="620" alt="RDPete settings, Display page">

Settings, Permissions: Screen Recording and Accessibility must both be granted before a session works.

<img src="docs/screenshots/005-settings-permissions.png" width="620" alt="RDPete settings, Permissions page">

(The screenshots use example values only.)

## Requirements

- macOS 15 or later (Apple silicon or Intel)
- Xcode 16+ / Swift 6 toolchain to build

## Build and install

```bash
scripts/build-app.sh
ditto build/RDPete.app /Applications/RDPete.app
open /Applications/RDPete.app
```

The app is signed with the Developer ID certificate also used for Outpost (`Developer ID Application: Peter Lindley (ZV33P8H324)`), with the hardened runtime and a secure timestamp. Because the identity is stable, macOS keeps the permissions you grant across rebuilds. Override with `RDPETE_SIGN_IDENTITY` (`-` for ad-hoc), or set `RDPETE_NO_TIMESTAMP=1` to build offline.

`swift build` and `swift test` also work for development. `scripts/dev-build.sh` builds with `swiftc` directly when SwiftPM is unavailable.

## First run

1. RDPete opens its Settings window. On **Security**, set the password clients will log in with (by default it must match your macOS login password; untick that to use a separate one). Only an NTLM hash is stored, in your keychain.
2. On **Permissions**, grant **Screen Recording** and **Accessibility**. macOS may need RDPete restarted after granting Screen Recording.
3. The server listens on port 3389. **Copy Address** in the menu gives you the host name.

Under **General**, **Listen on** limits connections to one network interface (Ethernet, Wi-Fi, a VPN, or this Mac only), and **IP versions** picks IPv4, IPv6 or both. The web page follows the same settings. A chosen interface keeps working when its address changes; if it is missing when the server starts, the server reports an error instead of listening everywhere.

## Connecting

- **Windows App (Mac/iPad/iPhone)** or **mstsc**: add a PC with your Mac's host name or IP, user name = your Mac short user name. Accept the certificate prompt; RDPete shows the SHA-256 fingerprint under Security so you can verify it.
- **FreeRDP**: `sdl-freerdp3 /v:mac.local /u:you /p:'…' /gfx:AVC420 /dynamic-resolution /sound /clipboard`

Resizing the client window resizes the Mac's virtual display. With a Retina client set to 150% scaling or more, RDPete serves a HiDPI desktop.

## Display modes

| Mode | Behaviour |
|---|---|
| Virtual (default) | A virtual display at the client's size becomes the main screen; physical screens mirror it so every window is reachable. The local screen shows the session. |
| Extend | A virtual display is added next to the physical screens. |
| Mirror | Shares an existing screen at its own resolution (no resize). |

The virtual display and any mirroring are removed when the session ends or RDPete quits.

## Privacy and locking

Settings ▸ Privacy. Defaults: screens dark during sessions, lock on local keyboard/mouse use, lock 30 s after a session ends, auto-unlock on.

The screens are darkened by setting each physical display's gamma table to black. What the client sees is unaffected, and macOS restores normal gamma if RDPete quits or crashes. Someone at the Mac can still type their password blind; with "lock on local use" on, the first key or click locks it.

## Publishing a single app

Settings ▸ Apps. Either set **Published app** (every session shows that app), or add apps to **Apps clients may request** and pick one per connection with a line in the client's .rdp file:

```
alternate shell:s:Safari
```

The value is an app name or bundle ID. A request for an app that is not listed is refused. Windows shell paths such as `explorer.exe` are ignored, so ordinary .rdp files still get the desktop.

In this mode the client shows one window containing the app (maximized, with the Mac's menu bar). For separate native windows, use RemoteApp.

## RemoteApp

Each window of the app becomes its own window on the client's desktop, with a taskbar button and icon. The app's Mac menus appear as a slim strip at the top-left of the screen, and menus and popups open as their own windows. Title bars are the Mac's: drag them to move a window, use the Mac's buttons, or close, minimise and maximise from the Windows taskbar.

The app must be allowed under Settings ▸ Apps (or be the Published app). Save this as an .rdp file on the Windows PC and open it:

```
full address:s:mac.mini
username:s:you
remoteapplicationmode:i:1
remoteapplicationprogram:s:||Calculator
remoteapplicationname:s:Calculator
disableremoteappcapscheck:i:1
```

`remoteapplicationprogram` takes an app name or bundle ID (the `||` prefix is optional). Closing the app's last window, or quitting it, ends the session. Dragging a title bar or a window edge is handed to the client (local move and resize), so windows follow the mouse smoothly. One monitor is used: windows live on the client's primary monitor.

### Signed .rdp files

RDPete makes its own .rdp files, signed with a publisher certificate it generates and keeps (next to the TLS certificate in `~/Library/Application Support/RDPete`). Under Settings ▸ Apps:

- **Export .rdp** beside an allowed app writes a RemoteApp file, or one for a full session that shows only that app. **Export Desktop .rdp…** writes one for the desktop. **Address in .rdp files** sets the host name the files connect to (default: this Mac's host name).
- **Export Windows Trust Script…** writes `Trust-RDPete-Publisher.ps1`, which has the certificate built in. Run it once on each Windows PC in an Administrator PowerShell. It adds the certificate to the Local Machine Trusted Root store and adds its thumbprint to the `TrustedCertThumbprints` policy, keeping any thumbprints already there. It asks before each change. Add `-WhatIf` to see the changes without making them, or `-Remove` to undo them:

```
powershell -ExecutionPolicy Bypass -File C:\Temp\Trust-RDPete-Publisher.ps1 -WhatIf
```

```
powershell -ExecutionPolicy Bypass -File C:\Temp\Trust-RDPete-Publisher.ps1
```

- **Export Certificate…** writes the public certificate (`.cer`) for other ways of deploying it, such as Group Policy or MDM. Put it in Trusted Root Certification Authorities and add the thumbprint shown in Settings to `TrustedCertThumbprints`.

After that, mstsc opens RDPete's .rdp files without the "Unknown remote connection" warning. Editing a signed file breaks its signature, so export it again instead. **New Publisher Certificate…** replaces the certificate; PCs then need the new trust script.

The private key never leaves the Mac. A PC that trusts the certificate accepts any .rdp file this Mac signs.

From the command line:

```bash
/Applications/RDPete.app/Contents/MacOS/RDPete --export-rdp Safari --out ~/Desktop/Safari.rdp
/Applications/RDPete.app/Contents/MacOS/RDPete --export-publisher ~/Desktop/RDPete-trust
```

### Web page

Turn on **Publish the apps on a web page** under Settings ▸ Apps (or run with `--web-portal`). RDPete then also serves `https://<mac>:8443/` (the port is configurable), and **Open Web Page** appears in the menu. After logging in with the RDPete user name and password, the page lists the apps clients may request, with their icons. Each app has an **Open** link (RemoteApp) and a **Full session** link, which download a freshly signed .rdp file. There are also a desktop link, the trust script and the certificate, so a new PC can be set up from the browser alone.

- **Login:** HTTP Basic over TLS. It is checked against the same stored password hash as RDP, and failed logins count towards the same 5-strike lockout.
- **Address in the .rdp files:** the address the browser used, unless **Address in .rdp files** is set.
- **Browser warning:** the page uses the RDP server's TLS certificate. A browser warns about the self-signed one; compare the SHA-256 at the bottom of the page with the one under Security.
- **Exposure:** it opens a second port. Leave it off if the Mac is reachable from networks you don't trust.

### Subscribing (RemoteApp and Desktop Connections, Windows App)

With the web page on, RDPete also serves a RemoteApp and Desktop Connections feed (MS-TSWP) at `https://<mac>:8443/RDWeb/Feed/webfeed.aspx`. The page shows the URL, and so does Settings ▸ Apps. The feed lists every app clients may request as a RemoteApp, plus the desktop, each with its icon and a signed .rdp file. Subscribed clients pick up changes when they refresh (Windows does this daily).

- **Windows:**
  1. Run the trust script. It now also trusts RDPete's self-signed TLS certificate, which Windows requires before it subscribes.
  2. Open Control Panel ▸ RemoteApp and Desktop Connections ▸ Access RemoteApp and desktops, and enter the feed URL.
  3. Log in with the RDPete user name and password. The apps appear in the Start menu under Work Resources.
- **Windows App on Mac, iPad or iPhone:**
  1. Download the server certificate from the web page and trust it. On a Mac, open it in Keychain Access and set it to Always Trust.
  2. Choose + ▸ Add Workspace and enter the feed URL.
  3. Log in with the RDPete user name and password.

How login works for these clients:

- They log in with NTLM over HTTPS, the only scheme Windows App handles, using the same password as RDP.
- Windows then uses the feed's login ticket (an `.ASPXAUTH` cookie). Tickets last 7 days or until RDPete restarts.
- Failed logins count towards the RDP lockout.

The certificate must match the address the clients use. If you set **Address in .rdp files**, click **Generate New Self-Signed Certificate** under Security so that address is added to it, then run the trust script again.

`scripts/sign-rdp.ps1` is still there for signing .rdp files on a Windows PC with a certificate of your own.

## Command line

`RDPete --help` lists everything. Common uses:

```bash
/Applications/RDPete.app/Contents/MacOS/RDPete --set-password
/Applications/RDPete.app/Contents/MacOS/RDPete --check-permissions
/Applications/RDPete.app/Contents/MacOS/RDPete --headless --verbose
/Applications/RDPete.app/Contents/MacOS/RDPete --headless --web-portal
/Applications/RDPete.app/Contents/MacOS/RDPete --headless --interface en0 --ip 4
```

### Self-test with the probe client

`rdpete-probe` is a minimal RDP client that runs the whole handshake (TLS, NLA, MCS, capabilities, graphics pipeline), decodes H.264 frames with VideoToolbox, tests resize, and saves a frame:

```bash
/Applications/RDPete.app/Contents/MacOS/rdpete-probe -u you -p 'password' --resize 1280x720 --out /tmp/frame.png localhost
```

For protocol work without any permissions, run the server with `--test-pattern`, which serves a synthetic animated image.

## Troubleshooting

- **Logs:** menu ▸ Show Log File (`~/Library/Logs/RDPete/rdpete.log`); enable Verbose logging in Settings for detail.
- **Client says the server requires NLA / refuses:** no password is set. Set one under Security, or turn off "Require NLA" and configure the client for TLS-only (`enablecredsspsupport:i:0` in an .rdp file).
- **Black screen:** Screen Recording permission missing, or granted to an older build. Remove RDPete from the list in System Settings and add it again.
- **Mouse/keyboard do nothing:** Accessibility permission (same fix).
- **Locked out:** five failed logons from one address block it for five minutes.

## Limitations

- One session at a time, showing the logged-in user's desktop. macOS has no supported way to run a second independent GUI session, and RDPete cannot log in at the login window.
- At the lock screen the client sees a placeholder, not the real lock screen; type the password blind (or use auto-unlock).
- Not implemented: UDP transport, AVC444, drive/printer/smart-card redirection, file copy over the clipboard, microphone input, multiple client monitors (the primary monitor is used).
- Uses the private `CGVirtualDisplay` API and SecureTransport (deprecated but functional, TLS 1.2). A future macOS could change either.

## Layout

```
Sources/RDPCore     protocol (pure Swift, unit tested): X.224, MCS/GCC, capabilities, fast-path,
                    NTLM/CredSSP/SPNEGO, static + dynamic channels, EGFX, rdpsnd, cliprdr, rdpdr
Sources/RDPServer   macOS side: TLS transport, connection state machine, ScreenCaptureKit,
                    VideoToolbox, CGVirtualDisplay, CGEvent input, pointer, audio, clipboard
Sources/RDPete      menu-bar app, settings UI, command line
Sources/RDPProbe    rdpete-probe test client
Tests/RDPCoreTests  includes MS-NLMP test vectors
```

## License

Released under the [MIT License](LICENSE). Use is also subject to the Omnissa Flings License Agreement.
