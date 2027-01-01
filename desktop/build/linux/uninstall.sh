#!/bin/sh
# Uninstalls the HandySwarm desktop app for this user.
# Your account, settings and data are kept, so reinstalling later brings them back.
set -eu

usage() {
  cat <<'USAGE'
Usage: uninstall.sh [--prefix DIR] [--help]
  --prefix DIR  Install folder to remove (default: the folder this script is in,
                normally $HOME/.local/share/HandySwarm)
  --help        Show this help
USAGE
}

prefix=""
while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) shift; [ $# -gt 0 ] || { echo "error: --prefix needs a folder" >&2; exit 2; }; prefix="$1"; shift ;;
    --prefix=*) prefix="${1#--prefix=}"; shift ;;
    --help) usage; exit 0 ;;
    *) echo "error: unexpected argument $1" >&2; exit 2 ;;
  esac
done

if [ -z "$prefix" ]; then
  prefix=$(dirname "$0")
fi
if [ ! -d "$prefix" ]; then
  echo "HandySwarm is not installed in $prefix; nothing to do."
  exit 0
fi
prefix=$(cd "$prefix" && pwd)
if [ ! -f "$prefix/HandySwarm" ] && [ ! -f "$prefix/handyswarm-engine" ]; then
  echo "error: $prefix does not look like a HandySwarm install folder; nothing was removed." >&2
  exit 1
fi

# Close a running HandySwarm started from this folder.
running_pids() {
  for d in /proc/[0-9]*; do
    exe=$(readlink "$d/exe" 2>/dev/null) || continue
    exe=${exe% (deleted)}
    case "$exe" in
      "$prefix/HandySwarm"|"$prefix/handyswarm-engine") echo "${d#/proc/}" ;;
    esac
  done
}
pids=$(running_pids)
if [ -n "$pids" ]; then
  echo "Closing the running HandySwarm..."
  for pid in $pids; do kill -TERM "$pid" 2>/dev/null || true; done
  i=0
  while [ $i -lt 20 ] && [ -n "$(running_pids)" ]; do sleep 0.5; i=$((i+1)); done
  for pid in $(running_pids); do kill -KILL "$pid" 2>/dev/null || true; done
  sleep 1
  if [ -n "$(running_pids)" ]; then
    echo "error: HandySwarm is still running from $prefix. Quit it and run the uninstaller again." >&2
    exit 1
  fi
fi

xdg_config="${XDG_CONFIG_HOME:-$HOME/.config}"
xdg_data="${XDG_DATA_HOME:-$HOME/.local/share}"

# Menu entry and start-at-login entry, only if they point at this install.
for entry in "$xdg_data/applications/handyswarm.desktop" "$xdg_config/autostart/skeinworks-desktop.desktop" "$xdg_config/autostart/handyswarm.desktop"; do
  if [ -f "$entry" ] && grep -Fq "$prefix/HandySwarm" "$entry"; then
    rm -f "$entry"
  fi
done
for size in 16 24 32 48 64 128 256 512; do
  rm -f "$xdg_data/icons/hicolor/${size}x${size}/apps/handyswarm.png"
done

# Move the program folder aside instead of erasing it, so nothing is lost by mistake.
stamp=$(date +%Y%m%d-%H%M%S)
aside="$prefix.uninstalled-$stamp"
case "$prefix" in
  "$HOME"|"$HOME/"|/) echo "error: refusing to remove $prefix" >&2; exit 1 ;;
esac
cd "$HOME"
mv "$prefix" "$aside"
echo "HandySwarm was uninstalled. The program files were moved to $aside"
echo "Your account, settings and data were kept."
