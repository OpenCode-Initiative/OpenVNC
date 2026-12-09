#!/bin/bash
# OpenVNC CentralServer (corporate gateway) for macOS: universal binary and launchd service in a .dmg.
# Usage: macos.sh VERSION   (SRC, OUT and ST as in packaging/macos/build-dmg.sh)
set -euo pipefail
V="${1:?usage: macos.sh VERSION}"
SRC="${SRC:-$PWD}"; OUT="${OUT:-$SRC/dist}"; ST="${ST:-$SRC/target/server-stage}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
cd "$SRC"
TGT="${CARGO_TARGET_DIR:-$SRC/target}"
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  cargo build --release --locked --target "$t" -p openvnc-server
done
rm -rf "$ST"; mkdir -p "$ST"
lipo -create "$TGT/aarch64-apple-darwin/release/openvnc-server" \
  "$TGT/x86_64-apple-darwin/release/openvnc-server" -output "$ST/openvnc-server"
codesign --force -s - "$ST/openvnc-server"
cat > "$ST/install.command" <<'I'
#!/bin/sh
# Installs OpenVNC CentralServer as a system service.
set -e
here="$(cd "$(dirname "$0")" && pwd)"
data="/Library/Application Support/OpenVNC Server"
sudo install -d -m 755 /usr/local/bin
sudo install -m 755 "$here/openvnc-server" /usr/local/bin/openvnc-server
sudo install -d -m 700 "$data"
[ -f "$data/server.toml" ] || printf 'listen = "127.0.0.1:5899"\nissuer = "https://127.0.0.1:5899"\nstate_dir = "state"\n' |
  sudo tee "$data/server.toml" >/dev/null
sudo /usr/local/bin/openvnc-server --config "$data/server.toml" init
sudo install -m 644 "$here/org.opencode-initiative.openvnc-server.plist" /Library/LaunchDaemons/
sudo launchctl bootout system/org.opencode-initiative.openvnc-server 2>/dev/null || true
sudo launchctl bootstrap system /Library/LaunchDaemons/org.opencode-initiative.openvnc-server.plist
printf 'Allow incoming connections to OpenVNC CentralServer in the macOS firewall? [y/N] '
read -r answer || answer=n
case "$answer" in
  [Yy]*)
    fw=/usr/libexec/ApplicationFirewall/socketfilterfw
    sudo "$fw" --add /usr/local/bin/openvnc-server
    sudo "$fw" --unblockapp /usr/local/bin/openvnc-server ;;
esac
echo "OpenVNC CentralServer is running on https://127.0.0.1:5899"
I
chmod 755 "$ST/install.command"
cat > "$ST/org.opencode-initiative.openvnc-server.plist" <<'P'
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>
<key>Label</key><string>org.opencode-initiative.openvnc-server</string>
<key>ProgramArguments</key><array><string>/usr/local/bin/openvnc-server</string><string>--config</string><string>/Library/Application Support/OpenVNC Server/server.toml</string><string>serve</string></array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>
</dict></plist>
P
D="$OUT/OpenVNC-CentralServer-$V-macos-universal.dmg"; rm -f "$D"
hdiutil create -volname "OpenVNC CentralServer $V" -srcfolder "$ST" -ov -format UDZO "$D" >/dev/null
hdiutil verify "$D" >/dev/null
echo "$D"
