#!/usr/bin/env bash
# Runs inside the container: builds and produces .tar.gz and .deb in /out.
set -euo pipefail
source /work/packaging/arch.sh
: "${VER:?}"
mkdir -p /out
cd /work
cargo build --release --locked -p openvnc-desktop -p openvnc-host -p openvnc-config \
  --features openvnc-host/wayland
R="$CARGO_TARGET_DIR/release"
# without it the host cannot capture Wayland sessions, the default on most desktops
readelf -d "$R/openvnc-host" | grep -q 'libpipewire-0\.3' \
  || { echo "openvnc-host was built without Wayland support"; exit 1; }
BINS="openvnc-desktop openvnc-host openvnc-config"
ARCH="$(pkg_arch)"

# .tar.gz
T="OpenVNC-$VER-linux-$ARCH"; rm -rf "/tmp/$T"; mkdir -p "/tmp/$T"
for b in $BINS; do install -m755 "$R/$b" "/tmp/$T/"; done
cp LICENSE* README* "/tmp/$T/" 2>/dev/null || true
tar -C /tmp -czf "/out/$T.tar.gz" "$T"

# .deb
P=/tmp/deb; rm -rf "$P"; mkdir -p "$P/DEBIAN" "$P/usr/bin" "$P/usr/share/applications" "$P/usr/share/icons/hicolor/256x256/apps"
for b in $BINS; do install -m755 "$R/$b" "$P/usr/bin/"; done
install -m644 assets/brand/openvnc-256.png "$P/usr/share/icons/hicolor/256x256/apps/openvnc.png"
desk() { cat > "$P/usr/share/applications/$1.desktop" <<D
[Desktop Entry]
Type=Application
Name=$2
Exec=$1
Icon=openvnc
Categories=Network;RemoteAccess;
D
}
desk openvnc-desktop "OpenVNC Viewer Client"
desk openvnc-config "OpenVNC Config"
cat > "$P/DEBIAN/control" <<C
Package: openvnc
Version: $VER
Section: net
Priority: optional
Architecture: $(deb_arch "$ARCH")
Maintainer: Ferrazio <contact@ferrazio.com>
Depends: libc6, libx11-6, libxcb1, libxkbcommon0, libgl1, libpipewire-0.3-0, debconf | debconf-2.0
Description: OpenVNC, VNC-compatible remote access
 OpenVNC Host and Viewer: the viewer, the host and the configuration tool.
C
cp packaging/linux/deb/templates packaging/linux/deb/config packaging/linux/deb/postinst \
  packaging/linux/deb/postrm "$P/DEBIAN/"
chmod 644 "$P/DEBIAN/templates"
chmod 755 "$P/DEBIAN/config" "$P/DEBIAN/postinst" "$P/DEBIAN/postrm"
dpkg-deb --root-owner-group --build "$P" "/out/OpenVNC-${VER}-linux-${ARCH}.deb"
