#!/usr/bin/env bash
# AppImage x86_64 do cliente a partir do .tar.gz gerado por build.sh.
# O AppImage abre o cliente; "OpenVNC.AppImage server" ou "... config" abre os outros.
# Uso: appimage.sh VERSAO DIST   (exige appimagetool no PATH ou em APPIMAGETOOL)
set -euo pipefail
VER="$1"; DIST="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TOOL="${APPIMAGETOOL:-appimagetool}"
TGZ="$DIST/openvnc-$VER-linux-x86_64.tar.gz"
[ -f "$TGZ" ] || { echo "falta $TGZ (rode build.sh antes)"; exit 1; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
tar -xzf "$TGZ" -C "$W"
A="$W/OpenVNC.AppDir"; mkdir -p "$A/usr/bin"
install -m755 "$W/openvnc-$VER-linux-x86_64"/openvnc-* "$A/usr/bin/"
install -m644 "$ROOT/assets/brand/openvnc-256.png" "$A/openvnc.png"
cat > "$A/openvnc.desktop" <<D
[Desktop Entry]
Type=Application
Name=OpenVNC
Exec=openvnc-desktop
Icon=openvnc
Categories=Network;RemoteAccess;
D
cat > "$A/AppRun" <<'R'
#!/bin/sh
D="$(dirname "$(readlink -f "$0")")/usr/bin"
case "${1:-}" in
  server) shift; exec "$D/openvnc-server" "$@" ;;
  config) shift; exec "$D/openvnc-config" "$@" ;;
  *) exec "$D/openvnc-desktop" "$@" ;;
esac
R
chmod 755 "$A/AppRun"
ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$A" "$DIST/OpenVNC-$VER-linux-x86_64.AppImage"
ls -la "$DIST/OpenVNC-$VER-linux-x86_64.AppImage"
