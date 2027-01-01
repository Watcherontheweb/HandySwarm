#!/bin/sh
set -eu
PAYLOAD=0

usage() {
  cat <<'EOF'
Usage: install.sh [--prefix DIR] [--help]
  --prefix DIR  Install prefix (default: $HOME/.local/share/HandySwarm)
  --help        Show this help
EOF
}

if [ "$PAYLOAD" = "1" ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT HUP INT TERM
  offset=$(LC_ALL=C awk '/^__HANDYSWARM_PAYLOAD__$/ {print len+length($0)+1; exit} {len+=length($0)+1}' "$0")
  if [ -z "$offset" ]; then
    echo "error: payload marker not found" >&2
    exit 1
  fi
  tail -c +$((offset+1)) "$0" | tar -xzf - -C "$tmp"
  rc=0
  sh "$tmp/HandySwarm/install.sh" "$@" || rc=$?
  exit "$rc"
fi

prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)
      shift
      if [ -z "$1" ]; then
        echo "error: --prefix requires a directory" >&2
        exit 2
      fi
      prefix="$1"
      shift
      ;;
    --prefix=*)
      prefix="${1#--prefix=}"
      shift
      ;;
    --help)
      usage
      exit 0
      ;;
    --*)
      echo "error: unknown option $1" >&2
      exit 2
      ;;
    *)
      echo "error: unexpected argument $1" >&2
      exit 2
      ;;
  esac
done

src=$(dirname "$0")
if [ -z "$prefix" ]; then
  prefix="$HOME/.local/share/HandySwarm"
fi

if [ -z "$prefix" ]; then
  echo "error: prefix is empty" >&2
  exit 1
fi

for f in HandySwarm handyswarm-engine icon.png; do
  if [ ! -f "$src/$f" ]; then
    echo "error: missing file $src/$f" >&2
    exit 1
  fi
done
if [ ! -d "$src/dist" ]; then
  echo "error: missing directory $src/dist" >&2
  exit 1
fi

# Stop a running HandySwarm (and its engine) started from this install folder
# before replacing its files. Sends a normal quit request first; if the app is
# still running after 10 seconds, stops it. Other copies are not touched.
running_pids() {
  for d in /proc/[0-9]*; do
    exe=$(readlink "$d/exe" 2>/dev/null) || continue
    exe=${exe% (deleted)}
    case "$exe" in
      "$prefix/HandySwarm"|"$prefix/handyswarm-engine") echo "${d#/proc/}" ;;
    esac
  done
}

stop_running() {
  pids=$(running_pids)
  [ -n "$pids" ] || return 0
  echo "Closing the running HandySwarm..."
  for pid in $pids; do kill -TERM "$pid" 2>/dev/null || true; done
  i=0
  while [ $i -lt 20 ]; do
    [ -z "$(running_pids)" ] && return 0
    sleep 0.5
    i=$((i+1))
  done
  for pid in $(running_pids); do kill -KILL "$pid" 2>/dev/null || true; done
  sleep 1
  if [ -n "$(running_pids)" ]; then
    echo "error: HandySwarm is still running from $prefix. Quit it and run the installer again." >&2
    exit 1
  fi
}

mkdir -p "$prefix"
prefix=$(cd "$prefix" && pwd)
stop_running


cp "$src/HandySwarm" "$prefix/HandySwarm"
cp "$src/handyswarm-engine" "$prefix/handyswarm-engine"
cp "$src/icon.png" "$prefix/icon.png"
if [ -f "$src/uninstall.sh" ]; then
  cp "$src/uninstall.sh" "$prefix/uninstall.sh"
  chmod +x "$prefix/uninstall.sh"
fi
for f in README.md USER-GUIDE.md RELEASE-NOTES.md; do
  if [ -f "$src/$f" ]; then cp "$src/$f" "$prefix/$f"; fi
done
if [ -d "$src/icons" ]; then
  mkdir -p "$prefix/icons"
  cp "$src/icons/"*.png "$prefix/icons/"
fi
mkdir -p "$prefix/dist"
cp -R "$src/dist/." "$prefix/dist/"
for f in LICENSE NOTICE; do
  if [ -f "$src/$f" ]; then
    cp "$src/$f" "$prefix/$f"
  fi
done
if [ -d "$src/licenses" ]; then
  mkdir -p "$prefix/licenses"
  chmod u+w "$prefix/licenses/"LICENSE-* 2>/dev/null || true
  cp -f "$src/licenses/"LICENSE-* "$prefix/licenses/"
fi

chmod +x "$prefix/HandySwarm" "$prefix/handyswarm-engine"

xdg_config="${XDG_CONFIG_HOME:-$HOME/.config}"
xdg_data="${XDG_DATA_HOME:-$HOME/.local/share}"

engine="$prefix/handyswarm-engine"
dist="$prefix/dist"

esc_engine=$(printf '%s' "$engine" | sed 's/\\/\\\\/g; s/"/\\"/g')
esc_dist=$(printf '%s' "$dist" | sed 's/\\/\\\\/g; s/"/\\"/g')

settings_dir="$xdg_config/SkeinWorks"
state_dir="$settings_dir/node-state"
esc_state=$(printf '%s' "$state_dir" | sed 's/\\/\\\\/g; s/"/\\"/g')
esc_socket=$(printf '%s' "$state_dir/run/node.sock" | sed 's/\\/\\\\/g; s/"/\\"/g')
mkdir -p "$settings_dir"
settings="$settings_dir/desktop.json"

if [ -e "$settings" ]; then
  echo "settings file $settings already exists; leaving unchanged"
else
  cat > "$settings" <<EOF
{"node":{"binary":"$esc_engine","dist":"$esc_dist","state":"$esc_state","socket":"$esc_socket","signing_host":"localhost"},"device_tier":"personal","background_mode":false,"quit_policy":"allowed","start_hidden":false}
EOF
fi

desktop_quote() {
  printf '"%s"' "$1"
}

apps="$xdg_data/applications"
mkdir -p "$apps"
# Install each PNG size into the user's icon theme so menus pick a crisp size.
if [ -d "$prefix/icons" ]; then
  for png in "$prefix/icons/"*.png; do
    size=$(basename "$png" .png)
    case "$size" in
      ''|*[!0-9]*) continue ;;
    esac
    mkdir -p "$xdg_data/icons/hicolor/${size}x${size}/apps"
    cp "$png" "$xdg_data/icons/hicolor/${size}x${size}/apps/handyswarm.png"
  done
fi

icon_ref="$prefix/icon.png"
if [ -f "$xdg_data/icons/hicolor/256x256/apps/handyswarm.png" ]; then
  icon_ref="handyswarm"
fi

desktop_entry="$apps/handyswarm.desktop"
cat > "$desktop_entry" <<EOF
[Desktop Entry]
Type=Application
Name=HandySwarm
Comment=HandySwarm desktop app
Exec=$(desktop_quote "$prefix/HandySwarm")
Icon=$icon_ref
Terminal=false
Categories=Network;Utility;
StartupWMClass=skeinworks-desktop
EOF

echo "installed HandySwarm to $prefix"
