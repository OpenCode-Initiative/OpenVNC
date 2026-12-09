#!/usr/bin/env bash
# Builds the macOS .dmg on a remote Mac over SSH, from the local working
# tree (including uncommitted changes), and brings the .dmg back.
#
# Usage: packaging/macos/build-remote.sh 0.4.3 [--release]
#   --release  attaches the .dmg to the vVERSION GitHub release (gh release upload)
#
# Configuration (environment variables or packaging/macos/remote.env, not versioned):
#   MAC_HOST    user@ip of the VM
#   MAC_KEY     SSH key (default ~/.ssh/openvnc_mac)
#   MAC_SRC     source directory on the Mac
#   MAC_SCRIPT  build script on the Mac (receives the version)
#   MAC_OUT     directory where the Mac writes the .dmg
#   MAC_ARCH    architecture in the .dmg name: x86_64 (default), arm64 or universal
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
[ -f "$ROOT/packaging/macos/remote.env" ] && . "$ROOT/packaging/macos/remote.env"

VER="${1:?specify the version, e.g. 0.4.3}"
RELEASE="${2:-}"
: "${MAC_HOST:?set MAC_HOST}" "${MAC_SRC:?set MAC_SRC}" "${MAC_SCRIPT:?set MAC_SCRIPT}" "${MAC_OUT:?set MAC_OUT}"
MAC_KEY="${MAC_KEY:-$HOME/.ssh/openvnc_mac}"
SSH=(ssh -i "$MAC_KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$MAC_HOST")
DMG="OpenVNC-$VER-macos-${MAC_ARCH:-x86_64}.dmg"
DEST="${DEST:-$HOME/Downloads}"

echo "==> sending source to $MAC_HOST:$MAC_SRC"
cd "$ROOT"
# tracked files + untracked files that are not ignored (honors .gitignore)
git ls-files -z --cached --others --exclude-standard \
  | tar --null -T - -czf - \
  | "${SSH[@]}" "mkdir -p '$MAC_SRC' && cd '$MAC_SRC' && tar -xzf -"

echo "==> building and packaging $DMG on the Mac"
"${SSH[@]}" "bash \"$MAC_SCRIPT\" \"$VER\""

mkdir -p "$DEST"
echo "==> downloading $DMG to $DEST"
scp -i "$MAC_KEY" -o BatchMode=yes "$MAC_HOST:$MAC_OUT/$DMG" "$DEST/$DMG"
ls -la "$DEST/$DMG"

if [ "$RELEASE" = "--release" ]; then
  echo "==> attaching to release v$VER"
  gh release upload "v$VER" "$DEST/$DMG" --clobber
fi
echo "ok"
