#!/usr/bin/env bash
# x86_64 AppImage of OpenVNC Host and Viewer, built from the .tar.gz produced by build.sh.
# The AppImage opens the client; "OpenVNC.AppImage server" or "... config" opens the others.
# Usage: appimage.sh VERSION DIST   (requires appimagetool on PATH or in APPIMAGETOOL)
set -euo pipefail
VER="$1"; DIST="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOOL="${APPIMAGETOOL:-appimagetool}"
TGZ="$DIST/OpenVNC-Host-and-Viewer-$VER-linux-x86_64.tar.gz"
[ -f "$TGZ" ] || { echo "missing $TGZ (run build.sh first)"; exit 1; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
tar -xzf "$TGZ" -C "$W"
A="$W/OpenVNC.AppDir"; mkdir -p "$A/usr/bin"
install -m755 "$W/OpenVNC-Host-and-Viewer-$VER-linux-x86_64"/openvnc-* "$A/usr/bin/"
install -m644 "$ROOT/assets/brand/openvnc-256.png" "$A/openvnc.png"
cat > "$A/openvnc.desktop" <<D
[Desktop Entry]
Type=Application
Name=OpenVNC Viewer Client
Exec=openvnc-desktop
Icon=openvnc
Categories=Network;RemoteAccess;
D
cat > "$A/AppRun" <<'R'
#!/bin/sh
D="$(dirname "$(readlink -f "$0")")/usr/bin"
case "${1:-}" in
  server) shift; exec "$D/openvnc-host" "$@" ;;
  config) shift; exec "$D/openvnc-config" "$@" ;;
  *) exec "$D/openvnc-desktop" "$@" ;;
esac
R
chmod 755 "$A/AppRun"
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$A" "$DIST/OpenVNC-Host-and-Viewer-$VER-linux-x86_64.AppImage"
ls -la "$DIST/OpenVNC-Host-and-Viewer-$VER-linux-x86_64.AppImage"
