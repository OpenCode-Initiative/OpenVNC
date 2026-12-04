#!/usr/bin/env bash
# OpenVNC Central Server for Linux x86_64: .tar.gz, .deb (container) and .AppImage.
# Usage: linux.sh VERSION DIST   (podman or docker; appimagetool for the AppImage)
set -euo pipefail
VER="$1"; mkdir -p "$2"; DIST="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENGINE="${ENGINE:-$(command -v podman || command -v docker || true)}"
[ -n "$ENGINE" ] || { echo "podman or docker is required for the Linux build"; exit 1; }
IMG=openvnc-linux-build

"$ENGINE" build -q -t "$IMG" -f "$ROOT/packaging/linux/Containerfile" "$ROOT/packaging/linux"
"$ENGINE" volume create openvnc-linux-target >/dev/null 2>&1 || true
"$ENGINE" volume create openvnc-cargo-registry >/dev/null 2>&1 || true

INNER='mkdir -p /work && tar -xf - -C /work && bash /work/packaging/server/linux-package.sh >&2 && tar -C /out -cf - .'
cd "$ROOT"
git ls-files -z --cached --others --exclude-standard \
  | tar --null -T - -cf - \
  | MSYS_NO_PATHCONV=1 "$ENGINE" run --rm -i \
      -v openvnc-linux-target:/target \
      -v openvnc-cargo-registry:/usr/local/cargo/registry \
      -e CARGO_TARGET_DIR=/target -e VER="$VER" \
      "$IMG" bash -c "$INNER" \
  | tar -xf - -C "$DIST"

TOOL="${APPIMAGETOOL:-appimagetool}"
if command -v "$TOOL" >/dev/null; then
  W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT
  tar -xzf "$DIST/OpenVNC-Central-Server-$VER-linux-x86_64.tar.gz" -C "$W"
  A="$W/OpenVNCServer.AppDir"; mkdir -p "$A/usr/bin"
  install -m755 "$W/OpenVNC-Central-Server-$VER-linux-x86_64/openvnc-server" "$A/usr/bin/"
  install -m644 "$ROOT/assets/brand/openvnc-256.png" "$A/openvnc.png"
  cat > "$A/openvnc-server.desktop" <<D
[Desktop Entry]
Type=Application
Name=OpenVNC Central Server
Exec=openvnc-server
Icon=openvnc
Terminal=true
Categories=Network;
D
  printf '#!/bin/sh\nexec "$(dirname "$(readlink -f "$0")")/usr/bin/openvnc-server" "$@"\n' > "$A/AppRun"
  chmod 755 "$A/AppRun"
  ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" --no-appstream "$A" "$DIST/OpenVNC-Central-Server-$VER-linux-x86_64.AppImage"
else
  echo "appimagetool not found: no AppImage"
fi
ls -la "$DIST"/OpenVNC-Central-Server-"$VER"-*
