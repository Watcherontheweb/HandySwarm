#!/bin/bash
set -euo pipefail

VERSION="$1"
ROOT="$2"

if [ -z "$VERSION" ] || [ -z "$ROOT" ]; then
  echo "usage: package-linux.sh VERSION ROOT" >&2
  exit 2
fi

ROOT="$(cd "$ROOT" && pwd)"

if [ -z "$ROOT" ]; then
  echo "error: invalid ROOT" >&2
  exit 1
fi

if [ ! -f bin/HandySwarm ]; then
  echo "error: missing bin/HandySwarm" >&2
  exit 1
fi
if [ ! -f bin/handyswarm-engine ]; then
  echo "error: missing bin/handyswarm-engine" >&2
  exit 1
fi
if [ ! -f assets/icon.png ]; then
  echo "error: missing assets/icon.png" >&2
  exit 1
fi
if [ ! -d "$ROOT/frontend/dist" ]; then
  echo "error: missing $ROOT/frontend/dist" >&2
  exit 1
fi
if [ ! -f "$ROOT/LICENSE" ]; then
  echo "error: missing $ROOT/LICENSE" >&2
  exit 1
fi
if [ ! -f "$ROOT/NOTICE" ]; then
  echo "error: missing $ROOT/NOTICE" >&2
  exit 1
fi
if [ ! -f build/linux/install.sh ]; then
  echo "error: missing build/linux/install.sh" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

staging="$tmp/HandySwarm"
mkdir -p "$staging"

cp -p bin/HandySwarm "$staging/HandySwarm"
cp -p bin/handyswarm-engine "$staging/handyswarm-engine"
cp -R "$ROOT/frontend/dist" "$staging/dist"
cp -p assets/icon.png "$staging/icon.png"
if [ -d build/linux/icons ]; then
  mkdir -p "$staging/icons"
  cp -p build/linux/icons/*.png "$staging/icons/"
fi
cp -p build/linux/install.sh "$staging/install.sh"
cp -p build/linux/uninstall.sh "$staging/uninstall.sh"
for f in README.md RELEASE-NOTES.md; do
  if [ -f "$ROOT/$f" ]; then cp -p "$ROOT/$f" "$staging/$f"; fi
done
if [ -f "$ROOT/docs/USER-GUIDE.md" ]; then cp -p "$ROOT/docs/USER-GUIDE.md" "$staging/USER-GUIDE.md"; fi
cp -p "$ROOT/LICENSE" "$staging/LICENSE"
cp -p "$ROOT/NOTICE" "$staging/NOTICE"
if [ -d "$ROOT/licenses" ]; then mkdir -p "$staging/licenses"; cp -p "$ROOT/licenses/"LICENSE-* "$staging/licenses/"; fi

chmod +x "$staging/HandySwarm" "$staging/handyswarm-engine" "$staging/install.sh"

VERSION="$VERSION" ROOT="$ROOT" python3 - "$staging" <<'PY'
import os, subprocess, sys
from pathlib import Path
staging=Path(sys.argv[1])
version=os.environ["VERSION"]
archive=Path("bin")/("HandySwarm-"+version+"-linux-x86_64.tar.gz")
installer=Path("bin")/("HandySwarm-"+version+"-linux-x86_64-installer.sh")
# Store root as the owner so the build account's user name is not shipped.
subprocess.run(["tar","--owner=0","--group=0","--numeric-owner","-czf",str(archive.resolve()),"-C",str(staging.parent),"HandySwarm"],check=True)
src=Path("build/linux/install.sh").read_bytes()
if b"\nPAYLOAD=0\n" not in src:
    raise SystemExit("error: PAYLOAD=0 line not found")
src=src.replace(b"\nPAYLOAD=0\n",b"\nPAYLOAD=1\n",1)
installer.write_bytes(src+b"__HANDYSWARM_PAYLOAD__\n"+archive.read_bytes())
installer.chmod(0o755)
print("built",archive)
print("built",installer)
PY
