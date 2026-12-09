#!/bin/bash
# Usage: build-dmg.sh VERSION
#   Default (remote Mac): source in ~/openvnc-build/src, output in ~/openvnc-build/out.
#   Optional variables:
#     SRC, OUT, ST   source, output and staging directories
#     UNIVERSAL=1    builds universal binaries (Apple Silicon + Intel) with lipo
set -euo pipefail
V="${1:?usage: build-dmg.sh VERSION}"
[ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
export PATH="$HOME/.cargo/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
SRC="${SRC:-$HOME/openvnc-build/src}"; OUT="${OUT:-$HOME/openvnc-build/out}"; ST="${ST:-$HOME/openvnc-build/stage}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
cd "$SRC"
PKGS=(-p openvnc-desktop -p openvnc-host -p openvnc-config)
BINS="openvnc-desktop openvnc-host openvnc-config"
TGT="${CARGO_TARGET_DIR:-$SRC/target}"
if [ "${UNIVERSAL:-}" = 1 ]; then
  ARCH=universal
  cargo build --release --locked --target aarch64-apple-darwin "${PKGS[@]}"
  cargo build --release --locked --target x86_64-apple-darwin "${PKGS[@]}"
  R="$TGT/universal"; mkdir -p "$R"
  for b in $BINS; do
    lipo -create "$TGT/aarch64-apple-darwin/release/$b" "$TGT/x86_64-apple-darwin/release/$b" -output "$R/$b"
  done
else
  source "$SRC/packaging/arch.sh"; ARCH="$(pkg_arch)"
  cargo build --release "${PKGS[@]}"
  R="$TGT/release"
fi
rm -rf "$ST"; mkdir -p "$ST"
# .icns icon from the brand PNG
IS="$ST/openvnc.iconset"; mkdir -p "$IS"
for s in 16 32 128 256 512; do
  sips -z $s $s assets/brand/openvnc-512.png --out "$IS/icon_${s}x${s}.png" >/dev/null
  d=$((s*2)); [ $d -le 512 ] && sips -z $d $d assets/brand/openvnc-512.png --out "$IS/icon_${s}x${s}@2x.png" >/dev/null
done
cp assets/brand/openvnc-512.png "$IS/icon_256x256@2x.png"
iconutil -c icns "$IS" -o "$ST/openvnc.icns"; rm -rf "$IS"
mk() { # app_name binary id
  local A="$ST/$1.app"; mkdir -p "$A/Contents/MacOS" "$A/Contents/Resources"; cp "$R/$2" "$A/Contents/MacOS/"
  cp "$ST/openvnc.icns" "$A/Contents/Resources/openvnc.icns"
  cat > "$A/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$2</string><key>CFBundleIdentifier</key><string>org.opencode-initiative.$3</string>
<key>CFBundleIconFile</key><string>openvnc</string><key>CFBundleName</key><string>$1</string><key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>$V</string><key>CFBundleVersion</key><string>$V</string>
<key>LSMinimumSystemVersion</key><string>11.0</string><key>NSHighResolutionCapable</key><true/>
<key>NSScreenCaptureUsageDescription</key><string>OpenVNC Host needs to capture the screen in order to share it.</string>
<key>NSLocalNetworkUsageDescription</key><string>OpenVNC uses the local network to find computers and to connect to them.</string>
<key>NSAppleEventsUsageDescription</key><string>OpenVNC needs to control the keyboard and mouse remotely.</string>
</dict></plist>
P
  codesign --force --deep -s - "$A"
}
mk "OpenVNC" openvnc-desktop desktop
mk "OpenVNC Host" openvnc-host host
mk "OpenVNC Config" openvnc-config config
rm -f "$ST/openvnc.icns"
ln -s /Applications "$ST/Applications"
D="$OUT/OpenVNC-$V-macos-$ARCH.dmg"; rm -f "$D"
hdiutil create -volname "OpenVNC $V" -srcfolder "$ST" -ov -format UDZO "$D" >/dev/null
hdiutil verify "$D" >/dev/null
echo "$D"
