#!/usr/bin/env bash
# dev-clickthrough.sh: the single-machine passkey click-through on the development node (devnode build).
#
# Nothing here listens on a network address: the node's signing page listens on 127.0.0.1 and is reached as
# http://skein.localhost:<port> (browsers resolve names under .localhost to this machine and treat them as secure
# contexts, so passkeys work without a certificate); the GUI listens on 127.0.0.1:8787 and is opened as http://gui.localhost:8787. Development builds only:
# the devnode node and the GUI's -dev-peer flag are not compiled into release builds.
#
# Steps (each long-running one in its own terminal, in this order):
#   tools/dev-clickthrough.sh build     # frontend (build:devnode) and skein-node with -tags devnode
#   tools/dev-clickthrough.sh init      # household setup: sheet words, owner passkey on the setup page, genesis
#   tools/dev-clickthrough.sh serve     # the node: socket API, signing page, and web GUI (leave running)
#   tools/dev-clickthrough.sh open      # prints and opens the GUI address
#   tools/dev-clickthrough.sh recover   # sheet recovery against the running node (terminal plus the recovery page)
#   tools/dev-clickthrough.sh reset     # removes the development state (asks first)
#
# Environment: SKEIN_DEV_DIR (default ~/.skein-dev), SKEIN_DEV_PORT (signing page port, default 8443),
# SKEIN_DEV_GUI (GUI address, default 127.0.0.1:8787).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
DEV=${SKEIN_DEV_DIR:-$HOME/.skein-dev}
PORT=${SKEIN_DEV_PORT:-8443}
GUI=${SKEIN_DEV_GUI:-127.0.0.1:8787}
HOST=skein.localhost:$PORT
# The GUI listens on $GUI but is opened as gui.localhost: the node accepts a plain-http GUI origin only for localhost
# names (devnode builds), never an IP literal.
GUI_URL=http://gui.localhost:${GUI##*:}/
STATE=$DEV/node
RUN=$STATE/run
SOCK=$RUN/node.sock
BIN=$DEV/bin
# The devnode loopback node answers every caller with this tailnet id; the first device init enrols is bound to it,
# and its node id is "dev-" plus the first 8 bytes of the id's SHA-256 in hex.
DEV_TAILNET=devnode-client
dev_node_id() { printf 'dev-%s' "$(printf '%s' "$DEV_TAILNET" | sha256sum | cut -c1-16)"; }

need() { command -v "$1" >/dev/null || { echo "missing: $1" >&2; exit 1; }; }

case "${1:-}" in
build)
  need go; need npm
  mkdir -p "$BIN"
  (cd "$ROOT/frontend" && npm run build:devnode)
  (cd "$ROOT/backend" && CGO_ENABLED=0 go build -tags devnode -o "$BIN/skein-node" ./cmd/skein-node)
  echo "built into $BIN"
  ;;
init)
  [ -x "$BIN/skein-node" ] || { echo "run: $0 build" >&2; exit 1; }
  mkdir -p "$STATE"; chmod 0700 "$DEV" "$STATE"
  cat <<EOF
Household setup on the development node.
 1. "auth key:" - the development node accepts any text (type dev); nothing is stored.
 2. The sheet words print here: write them down, then type back the ones it asks for.
 3. Open http://$HOST/init in Chrome or Edge on THIS machine and create the owner passkey when the page asks.
 4. Press Continue on the page when this terminal says so, and sign with the passkey.
 5. Type stored when the sheet is stored. The page then signs the first device (this browser).
EOF
  exec "$BIN/skein-node" init -state "$STATE" -signing-host "$HOST" -allow-unlisted-terminal
  ;;
serve)
  [ -d "$STATE" ] || { echo "run: $0 init" >&2; exit 1; }
  mkdir -p "$RUN" "$DEV/gui"; chmod 0750 "$RUN"; chmod 0700 "$DEV/gui"
  exec "$BIN/skein-node" serve -state "$STATE" -socket "$SOCK" -signing-host "$HOST" -allow-uid "$(id -u)" -gui-listen "$GUI" -dist "$ROOT/frontend/dist" -gui-db "$DEV/gui/skein.db"
  ;;
open)
  url="$GUI_URL"
  echo "GUI: $url   (passkey sign-in opens a popup on http://$HOST)"
  if command -v xdg-open >/dev/null; then xdg-open "$url" >/dev/null 2>&1 || true; fi
  ;;
recover)
  [ -S "$SOCK" ] || { echo "start the node first: $0 serve" >&2; exit 1; }
  cat <<EOF
Sheet recovery on the development node (the node must be serving).
 1. Type the 34 sheet words when asked.
 2. Open the recovery address it prints (http://$HOST/recover/...) in the same browser and create the new passkey.
 3. Sign in to the GUI again with the new passkey.
EOF
  exec "$BIN/skein-node" recover -sheet -socket "$SOCK" -allow-unlisted-terminal
  ;;
smoke)
  # Headless browser check of the running development GUI, using the Go rod runner.
  [ -n "$GUI_URL" ] || exit 1
  (cd "$ROOT/tools/e2e-rod" && CGO_ENABLED=0 go run . -mode smoke -url "$GUI_URL")
  ;;
reset)
  read -r -p "Remove $DEV (development household, keys and GUI database)? type yes: " a
  if [ "$a" = yes ]; then rm -rf -- "$DEV"; echo removed; fi
  ;;
*)
  sed -n '2,20p' "$0"; exit 2
  ;;
esac
