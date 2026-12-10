#!/bin/bash
# Builds build/RDPete.app (release) and signs it.
#
#   scripts/build-app.sh            build with SwiftPM
#   scripts/build-app.sh --dev      build with scripts/dev-build.sh (no SwiftPM)
#
# Signing: the same Developer ID certificate Outpost uses, with the hardened runtime and a
# secure timestamp. A stable identity keeps macOS privacy permissions (Screen Recording,
# Accessibility) valid across rebuilds.
#   RDPETE_SIGN_IDENTITY   override the identity ("-" for ad-hoc)
#   RDPETE_NO_TIMESTAMP=1  skip the timestamp (offline builds)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP="$ROOT/build/RDPete.app"
VERSION="$(cat "$ROOT/VERSION" 2>/dev/null || echo 1.0.0)"

if [ "${1:-}" = "--dev" ]; then
    RDPETE_BUILD_DIR="$ROOT/build/dev-release" "$ROOT/scripts/dev-build.sh" release
    BIN="$ROOT/build/dev-release"
else
    (cd "$ROOT" && swift build -c release --product RDPete && swift build -c release --product rdpete-probe)
    BIN="$(cd "$ROOT" && swift build -c release --show-bin-path)"
fi

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN/RDPete" "$APP/Contents/MacOS/RDPete"
cp "$BIN/rdpete-probe" "$APP/Contents/MacOS/rdpete-probe"
cp "$ROOT/Packaging/AppIcon.icns" "$APP/Contents/Resources/AppIcon.icns"

cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key><string>com.rdpete.server</string>
    <key>CFBundleName</key><string>RDPete</string>
    <key>CFBundleDisplayName</key><string>RDPete</string>
    <key>CFBundleExecutable</key><string>RDPete</string>
    <key>CFBundleIconFile</key><string>AppIcon</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VERSION</string>
    <key>CFBundleVersion</key><string>$VERSION</string>
    <key>LSMinimumSystemVersion</key><string>15.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSScreenCaptureUsageDescription</key><string>RDPete shares this screen with your remote desktop client.</string>
</dict>
</plist>
EOF

IDENTITY="${RDPETE_SIGN_IDENTITY:-Developer ID Application: Peter Lindley (ZV33P8H324)}"
SIGN_OPTS=(--force --sign "$IDENTITY")
if [ "$IDENTITY" != "-" ]; then
    if ! security find-identity -v -p codesigning | grep -qF "\"$IDENTITY\""; then
        echo "Signing identity not found in the keychain: $IDENTITY" >&2
        echo "Set RDPETE_SIGN_IDENTITY (or \"-\" for ad-hoc)." >&2
        exit 1
    fi
    SIGN_OPTS+=(--options runtime)
    [ "${RDPETE_NO_TIMESTAMP:-}" = "1" ] || SIGN_OPTS+=(--timestamp)
fi
echo "Signing with: $IDENTITY"
codesign "${SIGN_OPTS[@]}" "$APP/Contents/MacOS/rdpete-probe"
codesign "${SIGN_OPTS[@]}" --identifier com.rdpete.server "$APP"
codesign --verify --strict --verbose=1 "$APP"
echo "Built $APP"
echo "Install with: ditto \"$APP\" /Applications/RDPete.app"
