#!/usr/bin/env bash
set -euo pipefail
VERSION="$1"
ROOT="$2"
# The payload is appended to a small Go installer, so compiling desktop tests
# does not require a previously generated archive.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-H windowsgui -X main.version=$VERSION" -o "$stage/setup.exe" ./build/windows/installer
python3 - "$ROOT" "$stage/setup.exe" "bin/HandySwarm-$VERSION-windows-x86_64.exe" <<'PY'
import os, struct, sys, zipfile
from pathlib import Path
root, stub, output = map(Path, sys.argv[1:])
archive=stub.parent/'payload.zip'
with zipfile.ZipFile(archive,'w',zipfile.ZIP_DEFLATED) as z:
    for src,dst in [(Path('bin/HandySwarm.exe'),'HandySwarm.exe'),(Path('bin/handyswarm-engine.exe'),'handyswarm-engine.exe'),(root/'LICENSE','LICENSE'),(root/'NOTICE','NOTICE')]+[(p,'licenses/'+p.name) for p in sorted((root/'licenses').glob('LICENSE-*'))]:
        z.write(src,dst)
    dist=root/'frontend'/'dist'
    if not (dist/'index.html').is_file():
        raise SystemExit('web UI is missing')
    for base,dirs,files in os.walk(dist):
        dirs.sort()
        for name in sorted(files):
            p=Path(base)/name
            z.write(p,'dist/'+p.relative_to(dist).as_posix())
data=archive.read_bytes()
output.write_bytes(stub.read_bytes()+data+struct.pack('<Q',len(data))+b'HSINST01')
print('built',output)
PY

if [ -z "${MAKENSIS:-}" ]; then
  if command -v makensis >/dev/null 2>&1; then
    MAKENSIS=$(command -v makensis)
  elif [ -x $HOME/ai-swarm/tools/nsis/root/usr/bin/makensis ]; then
    MAKENSIS=$HOME/ai-swarm/tools/nsis/root/usr/bin/makensis
    export NSISDIR="${NSISDIR:-$HOME/ai-swarm/tools/nsis/root/usr/share/nsis}"
  fi
fi
if [ -n "${MAKENSIS:-}" ]; then
  nsis_stage="$stage/nsis"
  mkdir -p "$nsis_stage/dist"
  cp bin/HandySwarm.exe bin/handyswarm-engine.exe "$nsis_stage/"
  cp build/windows/handyswarm.ico "$nsis_stage/handyswarm.ico"
  cp "$ROOT/LICENSE" "$ROOT/NOTICE" "$nsis_stage/"
mkdir -p "$nsis_stage/licenses"
cp "$ROOT/licenses/"LICENSE-* "$nsis_stage/licenses/"
  cp -R "$ROOT/frontend/dist/." "$nsis_stage/dist/"
  "$MAKENSIS" -V2 -DVERSION="$VERSION" -DSTAGE="$nsis_stage" -DOUTFILE="$PWD/bin/HandySwarm-$VERSION-windows-x86_64-setup.exe" build/windows/handyswarm.nsi
  echo "built bin/HandySwarm-$VERSION-windows-x86_64-setup.exe"
else
  echo "makensis not found; NSIS setup was not built" >&2
  exit 1
fi
