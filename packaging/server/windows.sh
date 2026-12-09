#!/usr/bin/env bash
# Windows installer of OpenVNC CentralServer (corporate gateway). Usage: windows.sh VERSION DIST
set -euo pipefail
VER="$1"; DIST="$(mkdir -p "$2" && cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
source packaging/arch.sh
ISCC="${ISCC:-$LOCALAPPDATA/Programs/Inno Setup 6/ISCC.exe}"
[ -x "$ISCC" ] || ISCC="/c/Program Files (x86)/Inno Setup 6/ISCC.exe"
[ -x "$ISCC" ] || { echo "Inno Setup 6 not found (set ISCC)"; exit 1; }

cargo build --release --locked -p openvnc-server
TGT="${CARGO_TARGET_DIR:-$ROOT/target}"
ARCH="$(pkg_arch)"
MSYS2_ARG_CONV_EXCL="*" MSYS_NO_PATHCONV=1 "$ISCC" -Q "/DAppVersion=$VER" "/DAppArch=$ARCH" "/DBinDir=$(cygpath -w "$TGT/release")" "/O$(cygpath -w "$DIST")" \
  packaging/server/windows.iss
ls -la "$DIST/OpenVNC-CentralServer-$VER-windows-$ARCH.exe"
