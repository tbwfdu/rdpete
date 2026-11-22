#!/bin/bash
# Builds RDPete with swiftc directly (no SwiftPM). Useful in restricted environments
# where SwiftPM cannot write its build database. Normal builds should use:
#   swift build -c release
#
# Usage: scripts/dev-build.sh [debug|release] [test]
set -euo pipefail

CONFIG="${1:-debug}"
RUN_TESTS="${2:-}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${RDPETE_BUILD_DIR:-$ROOT/build/dev-$CONFIG}"
mkdir -p "$OUT"
export CLANG_MODULE_CACHE_PATH="${CLANG_MODULE_CACHE_PATH:-$OUT/ModuleCache}"

SDK="$(xcrun --show-sdk-path 2>/dev/null)"
TARGET="$(uname -m)-apple-macosx15.0"
if [ "$CONFIG" = "release" ]; then OPT=(-O -whole-module-optimization); else OPT=(-Onone -g); fi
COMMON=(-sdk "$SDK" -target "$TARGET" -swift-version 5 -disable-sandbox -module-cache-path "$CLANG_MODULE_CACHE_PATH" "${OPT[@]}")

srcs() { find "$1" -name '*.swift' | sort; }

# CPrivate: header-only Objective-C module.
mkdir -p "$OUT/CPrivate"
cat > "$OUT/CPrivate/module.modulemap" <<EOF
module CPrivate {
    header "$ROOT/Sources/CPrivate/include/CPrivate.h"
    export *
}
EOF

echo "== RDPCore"
swiftc "${COMMON[@]}" -parse-as-library -enable-testing -module-name RDPCore \
    -emit-library -static -emit-module -emit-module-path "$OUT/RDPCore.swiftmodule" \
    -o "$OUT/libRDPCore.a" $(srcs "$ROOT/Sources/RDPCore")

echo "== RDPServer"
swiftc "${COMMON[@]}" -parse-as-library -enable-testing -module-name RDPServer -I "$OUT" -I "$OUT/CPrivate" \
    -emit-library -static -emit-module -emit-module-path "$OUT/RDPServer.swiftmodule" \
    -o "$OUT/libRDPServer.a" $(srcs "$ROOT/Sources/RDPServer")

echo "== RDPete"
swiftc "${COMMON[@]}" -module-name RDPete -I "$OUT" -I "$OUT/CPrivate" \
    -L "$OUT" -lRDPServer -lRDPCore \
    -o "$OUT/RDPete" $(srcs "$ROOT/Sources/RDPete")

echo "== rdpete-probe"
swiftc "${COMMON[@]}" -module-name RDPProbe -I "$OUT" -I "$OUT/CPrivate" \
    -L "$OUT" -lRDPServer -lRDPCore \
    -o "$OUT/rdpete-probe" $(srcs "$ROOT/Sources/RDPProbe")

if [ "$RUN_TESTS" = "test" ]; then
    echo "== RDPCoreTests"
    PLAT="$(xcrun --show-sdk-platform-path)"
    BUNDLE="$OUT/RDPCoreTests.xctest"
    mkdir -p "$BUNDLE/Contents/MacOS"
    swiftc -sdk "$SDK" -target "$TARGET" -swift-version 5 -module-cache-path "$CLANG_MODULE_CACHE_PATH" -Onone -g \
        -module-name RDPCoreTests -I "$OUT" -L "$OUT" -lRDPCore \
        -F "$PLAT/Developer/Library/Frameworks" -I "$PLAT/Developer/usr/lib" -L "$PLAT/Developer/usr/lib" \
        -Xlinker -bundle -Xlinker -rpath -Xlinker "$PLAT/Developer/Library/Frameworks" \
        -Xlinker -rpath -Xlinker "$PLAT/Developer/usr/lib" \
        -framework XCTest -o "$BUNDLE/Contents/MacOS/RDPCoreTests" $(srcs "$ROOT/Tests/RDPCoreTests")
    xcrun xctest "$BUNDLE"

    echo "== RDPServerTests"
    SBUNDLE="$OUT/RDPServerTests.xctest"
    mkdir -p "$SBUNDLE/Contents/MacOS"
    swiftc -sdk "$SDK" -target "$TARGET" -swift-version 5 -disable-sandbox -module-cache-path "$CLANG_MODULE_CACHE_PATH" -Onone -g \
        -module-name RDPServerTests -I "$OUT" -I "$OUT/CPrivate" -L "$OUT" -lRDPServer -lRDPCore \
        -F "$PLAT/Developer/Library/Frameworks" -I "$PLAT/Developer/usr/lib" -L "$PLAT/Developer/usr/lib" \
        -Xlinker -bundle -Xlinker -rpath -Xlinker "$PLAT/Developer/Library/Frameworks" \
        -Xlinker -rpath -Xlinker "$PLAT/Developer/usr/lib" \
        -framework XCTest -o "$SBUNDLE/Contents/MacOS/RDPServerTests" $(srcs "$ROOT/Tests/RDPServerTests")
    xcrun xctest "$SBUNDLE"
fi
echo "built: $OUT/RDPete"
