#!/usr/bin/env bash
# Builds the HandySwarm desktop app with plain Go (no Wails CLI needed).
#   ./build.sh            native build into desktop/bin/
#   ./build.sh windows    cross-compile skeinworks-desktop.exe
#   ./build.sh darwin     cross-compile macOS binaries (bundle them on a Mac)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
ROOT=$(cd .. && pwd)
mkdir -p bin

# Build the real web UI so a bundled skein-node can serve it with -dist.
if [ -d "$ROOT/frontend" ] && command -v npm >/dev/null; then
  (cd "$ROOT/frontend" && npm run build:go)
fi
VERSION=$(cat "$ROOT/VERSION" 2>/dev/null || echo dev)
LDFLAGS="-s -w -X main.version=$VERSION"
BUILD=$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || true)
if [ -n "$BUILD" ]; then
  if [ -n "$(git -C "$ROOT" status --porcelain --untracked-files=no 2>/dev/null)" ]; then BUILD="$BUILD-dirty"; fi
  LDFLAGS="$LDFLAGS -X main.build=$BUILD"
fi

# The engine must carry the embedded tailnet node. A tagless build exits at once
# with "the embedded tailnet node is not built into this binary".
ENGINE_TAGS="${ENGINE_TAGS-tsnet}"
if [ -z "$ENGINE_TAGS" ]; then
  echo "ENGINE_TAGS is empty: refusing to build a tagless handyswarm-engine" >&2
  exit 2
fi

# build_engine GOOS GOARCH OUT
build_engine() {
  (cd "$ROOT/backend" && CGO_ENABLED=0 GOOS="$1" GOARCH="$2" go build -tags "$ENGINE_TAGS" -trimpath -ldflags "$LDFLAGS" -o "$3" ./cmd/skein-node)
  check_engine "$3"
}

# check_engine FILE: fail unless the binary records the requested engine tags.
check_engine() {
  local info
  info=$(go version -m "$1" 2>/dev/null || true)
  if ! printf '%s
' "$info" | grep -Eq "build[[:space:]]+-tags=([^,[:space:]]*,)*${ENGINE_TAGS}(,|$)" && \
     ! printf '%s
' "$info" | grep -q -- "-tags=${ENGINE_TAGS}"; then
    echo "engine $1 was built without -tags ${ENGINE_TAGS}; refusing to ship it" >&2
    printf '%s
' "$info" | grep -- '-tags=' >&2 || true
    exit 1
  fi
  echo "engine $1: tags ${ENGINE_TAGS} verified"
}

set -- "${1:-native}"
case "$1" in
  native|linux)
    TAGS=""
    [ "$(uname -s)" = "Linux" ] && TAGS="-tags purego"
    go build $TAGS -trimpath -ldflags "$LDFLAGS" -o bin/HandySwarm .
    build_engine "$(go env GOOS)" "$(go env GOARCH)" "$PWD/bin/handyswarm-engine"
    if [ "$1" = linux ]; then
      bash build/package-linux.sh "$VERSION" "$ROOT"
    fi
    ;;
  windows)
    # Embed a version resource, the asInvoker manifest, and the app icon.
    # Unsigned Go GUI binaries without these resources are a common machine-learning
    # false-positive pattern. Keep symbols on the desktop exe (no -s -w).
    (cd "$ROOT/tools/winresgen" && go build -o /tmp/hs-winresgen .)
    ICO="$PWD/build/windows/handyswarm.ico"
    /tmp/hs-winresgen "$PWD/build/windows/skeinworks-desktop.manifest" "$ICO" "$PWD/rsrc_windows_amd64.syso"
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-H windowsgui -X main.version=$VERSION" -o bin/HandySwarm.exe .
    # The engine and the Go installer download are files people can see in
    # Explorer, so they carry the same HandySwarm icon.
    /tmp/hs-winresgen - "$ICO" "$ROOT/backend/cmd/skein-node/rsrc_windows_amd64.syso" "HandySwarm engine" "handyswarm-engine.exe"
    build_engine windows amd64 "$PWD/bin/handyswarm-engine.exe"
    /tmp/hs-winresgen - "$ICO" "$PWD/build/windows/installer/rsrc_windows_amd64.syso" "HandySwarm setup" "HandySwarm-setup.exe"
    bash build/package-windows.sh "$VERSION" "$ROOT"
    ;;
  darwin)
    CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -tags purego -trimpath -ldflags "$LDFLAGS" -o bin/skeinworks-desktop-darwin-arm64 .
    CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -tags purego -trimpath -ldflags "$LDFLAGS" -o bin/skeinworks-desktop-darwin-amd64 .
    # Assemble HandySwarm.app for Apple Silicon. The executable name matches
    # CFBundleExecutable. The engine and the web UI sit beside it / in Resources.
    APP=bin/HandySwarm.app
    mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/dist"
    cp bin/skeinworks-desktop-darwin-arm64 "$APP/Contents/MacOS/HandySwarm"
    chmod +x "$APP/Contents/MacOS/HandySwarm"
    cp build/darwin/Info.plist "$APP/Contents/Info.plist"
    if command -v python3 >/dev/null 2>&1 && python3 -c 'import PIL' >/dev/null 2>&1; then
      python3 build/darwin/make_icns.py build/darwin/icon.icns
    fi
    cp build/darwin/icon.icns "$APP/Contents/Resources/icon.icns"
    if [ -d "$ROOT/backend/cmd/skein-node" ]; then
      build_engine darwin arm64 "$ROOT/desktop/$APP/Contents/MacOS/handyswarm-engine"
    fi
    if [ -d "$ROOT/frontend/dist" ]; then
      cp -R "$ROOT/frontend/dist/." "$APP/Contents/Resources/dist/"
    fi
    # Settings beside the executable: start the bundled engine and serve the bundled UI.
    # State lives in the user's Application Support folder, which is writable.
    cat > "$APP/Contents/MacOS/desktop.json" <<JSON
{
  "node": {
    "state": "HandySwarm/state",
    "socket": "HandySwarm/state/run/node.sock",
    "signing_host": "handyswarm.local",
    "dist": "../Resources/dist",
    "port": 0
  },
  "device_tier": "personal"
}
JSON
    if command -v codesign >/dev/null 2>&1; then
      codesign --force --deep --sign - "$APP"
      codesign --verify --deep --strict "$APP"
      echo "macOS app bundle signed ad hoc: $APP"
    else
      echo "macOS app bundle: $APP (not signed here). On a Mac run: codesign --force --deep --sign - $APP"
    fi
    ;;
  *) echo "usage: build.sh [native|linux|windows|darwin]" >&2; exit 2 ;;
esac
ls -la bin
