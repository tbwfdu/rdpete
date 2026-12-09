#!/usr/bin/env bash
# Builds RDPete.app with scripts/build-app.sh, optionally notarises and staples it, and zips it.
#
#   SIGN_ID         Developer ID Application identity. Default: build-app.sh's own default (the Developer ID
#                   certificate). "-" signs ad hoc, for local testing only; that build cannot be notarised.
#   NOTARY_PROFILE  notarytool keychain profile. Set to notarise and staple.
#
# Output: build/RDPete.app and build/RDPete-<version>.zip (the zip to publish as a GitHub release).
# Run it in a Terminal on the Mac itself: signing needs the login keychain.
set -euo pipefail
cd "$(dirname "$0")/.."

APP="build/RDPete.app"
VERSION="$(cat VERSION 2>/dev/null || echo 1.0.0)"

echo "==> Building and signing RDPete $VERSION"
if [[ -n "${SIGN_ID:-}" ]]; then
  RDPETE_SIGN_IDENTITY="$SIGN_ID" scripts/build-app.sh
else
  scripts/build-app.sh
fi

if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  if [[ "${SIGN_ID:-}" == "-" ]]; then
    echo "Notarisation needs a Developer ID Application identity; SIGN_ID is '-'." >&2
    exit 1
  fi
  echo "==> Notarising"
  ditto -c -k --keepParent "$APP" "build/RDPete-notarise.zip"
  xcrun notarytool submit "build/RDPete-notarise.zip" --keychain-profile "$NOTARY_PROFILE" --wait
  rm -f "build/RDPete-notarise.zip"
  xcrun stapler staple "$APP"
  xcrun stapler validate "$APP"
  spctl --assess --type execute --verbose=2 "$APP"
fi

# Zip last, so a notarised build ships with its ticket stapled.
ZIP="build/RDPete-$VERSION.zip"
rm -f "$ZIP"
ditto -c -k --keepParent "$APP" "$ZIP"
echo "==> Done: $APP"
echo "    $ZIP"
