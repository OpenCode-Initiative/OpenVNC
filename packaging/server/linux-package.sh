#!/usr/bin/env bash
# Runs inside the build container: OpenVNC Central Server .tar.gz and .deb in /out.
set -euo pipefail
: "${VER:?}"
mkdir -p /out
cd /work
cargo build --release --locked -p openvnc-server
BIN="$CARGO_TARGET_DIR/release/openvnc-server"

T="OpenVNC-Central-Server-$VER-linux-x86_64"; rm -rf "/tmp/$T"; mkdir -p "/tmp/$T"
install -m755 "$BIN" "/tmp/$T/"
cp LICENSE* packaging/server/openvnc-server.service "/tmp/$T/"
tar -C /tmp -czf "/out/$T.tar.gz" "$T"

P=/tmp/server-deb; rm -rf "$P"
mkdir -p "$P/DEBIAN" "$P/usr/bin" "$P/lib/systemd/system" "$P/etc/openvnc-server"
install -m755 "$BIN" "$P/usr/bin/"
install -m644 packaging/server/openvnc-server.service "$P/lib/systemd/system/"
cat > "$P/etc/openvnc-server/server.toml" <<C
# OpenVNC Server. Only this computer can reach it by default.
listen = "127.0.0.1:5899"
issuer = "https://127.0.0.1:5899"
state_dir = "/var/lib/openvnc-server"
C
echo /etc/openvnc-server/server.toml > "$P/DEBIAN/conffiles"
cat > "$P/DEBIAN/control" <<C
Package: openvnc-server
Version: $VER
Section: net
Priority: optional
Architecture: amd64
Maintainer: OpenCode Initiative
Depends: libc6, adduser
Description: OpenVNC Server
 Management server of OpenVNC: users, machines, permissions and tickets.
C
cat > "$P/DEBIAN/postinst" <<'C'
#!/bin/sh
set -e
getent passwd openvnc-server >/dev/null || adduser --system --group --no-create-home openvnc-server
install -d -o openvnc-server -g openvnc-server -m 0700 /var/lib/openvnc-server
chown -R openvnc-server:openvnc-server /etc/openvnc-server
su -s /bin/sh openvnc-server -c "openvnc-server --config /etc/openvnc-server/server.toml init" >/dev/null
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now openvnc-server
  systemctl restart openvnc-server
fi
C
cat > "$P/DEBIAN/prerm" <<'C'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  systemctl disable --now openvnc-server || true
fi
C
chmod 755 "$P/DEBIAN/postinst" "$P/DEBIAN/prerm"
dpkg-deb --root-owner-group --build "$P" "/out/OpenVNC-Central-Server-${VER}-linux-amd64.deb"
