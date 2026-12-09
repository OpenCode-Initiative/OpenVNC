#!/usr/bin/env bash
# Android App Bundle (.aab) for Google Play. Usage: build-aab.sh VERSION DIST
#
# Google Play takes a bundle, not an APK. This builds the client again for
# arm64 only, with a manifest that declares code (a tiny dex is added, Play
# rejects bundles without one), converts the APK into a bundle module and signs
# the bundle with the upload key.
#
# Needs: cargo-apk, ANDROID_HOME (platform 36 and build-tools 36.0.0),
# ANDROID_NDK_ROOT, javac, jarsigner, BUNDLETOOL (path of bundletool-all.jar)
# and the upload key in CARGO_APK_RELEASE_KEYSTORE /
# CARGO_APK_RELEASE_KEYSTORE_PASSWORD (alias in ANDROID_KEY_ALIAS, default
# "upload"). The key must be the upload key registered in the Play Console.
set -euo pipefail
VER="$1"; DIST="$(mkdir -p "$2" && cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
BT="$SDK/build-tools/36.0.0"
JAR="$SDK/platforms/android-36/android.jar"
ALIAS="${ANDROID_KEY_ALIAS:-upload}"
[ -n "$SDK" ] || { echo "set ANDROID_HOME" >&2; exit 1; }
[ -x "$BT/aapt2" ] && [ -x "$BT/d8" ] || { echo "install build-tools;36.0.0" >&2; exit 1; }
[ -f "$JAR" ] || { echo "install platforms;android-36" >&2; exit 1; }
[ -f "${BUNDLETOOL:-}" ] || { echo "set BUNDLETOOL to the bundletool-all jar" >&2; exit 1; }
[ -f "${CARGO_APK_RELEASE_KEYSTORE:-}" ] || { echo "set CARGO_APK_RELEASE_KEYSTORE (upload key)" >&2; exit 1; }

# Play-only manifest changes, undone on exit
MAN="$ROOT/clients/android/Cargo.toml"
cp "$MAN" "$MAN.aab-orig"
trap 'mv -f "$MAN.aab-orig" "$MAN"' EXIT
sed -i -E 's/^build_targets = .*/build_targets = ["aarch64-linux-android"]/' "$MAN"
grep -q '^has_code' "$MAN" || sed -i 's/^allow_backup = false$/allow_backup = false\nhas_code = true/' "$MAN"
grep -q '^has_code = true' "$MAN" || { echo "could not set has_code in $MAN" >&2; exit 1; }

W="$(mktemp -d)"
trap 'mv -f "$MAN.aab-orig" "$MAN"; rm -rf "$W"' EXIT
bash "$ROOT/packaging/android/build.sh" "$VER" "$W/apk"
APK="$W/apk/OpenVNC-$VER-android-universal.apk"

# APK -> bundle module (proto resources, manifest under manifest/)
"$BT/aapt2" convert --output-format proto -o "$W/proto.apk" "$APK"
mkdir -p "$W/x" "$W/base/manifest" "$W/base/dex"
(cd "$W/x" && unzip -q "$W/proto.apk")
mv "$W/x/AndroidManifest.xml" "$W/base/manifest/"
mv "$W/x/resources.pb" "$W/base/"
for d in res lib assets; do [ -d "$W/x/$d" ] && mv "$W/x/$d" "$W/base/"; done

# the dex that backs has_code = true
mkdir -p "$W/j/org/opencode/openvnc" "$W/j/c"
printf 'package org.opencode.openvnc;\npublic final class Keep { private Keep() {} }\n' \
  > "$W/j/org/opencode/openvnc/Keep.java"
javac --release 8 -cp "$JAR" -d "$W/j/c" "$W/j/org/opencode/openvnc/Keep.java"
"$BT/d8" --release --min-api 26 --output "$W/base/dex" "$W/j/c/org/opencode/openvnc/Keep.class"

(cd "$W/base" && zip -qr "$W/base.zip" .)
OUT="$DIST/OpenVNC-$VER-android-universal.aab"
java -jar "$BUNDLETOOL" build-bundle --modules="$W/base.zip" --output="$OUT" --overwrite
jarsigner -keystore "$CARGO_APK_RELEASE_KEYSTORE" \
  -storepass:env CARGO_APK_RELEASE_KEYSTORE_PASSWORD \
  -keypass:env CARGO_APK_RELEASE_KEYSTORE_PASSWORD "$OUT" "$ALIAS" >/dev/null
jarsigner -verify "$OUT" | tail -1
java -jar "$BUNDLETOOL" dump manifest --bundle="$OUT" \
  | grep -oE '(package|versionCode|versionName|targetSdkVersion|hasCode)="[^"]*"'
echo "$OUT"
