#!/usr/bin/env bash
# Android APK of the client. Usage: build.sh VERSION DIST
set -euo pipefail
VER="$1"; DIST="$(mkdir -p "$2" && cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ ! -f "$ROOT/clients/android/Cargo.toml" ]; then
  echo "WARNING android: Android client (clients/android) does not exist yet; skipping."
  exit 0
fi
command -v cargo-apk >/dev/null || { echo "install it: cargo install cargo-apk"; exit 1; }
[ -n "${ANDROID_NDK_ROOT:-}" ] || { echo "set ANDROID_NDK_ROOT (install the NDK with the SDK Manager)"; exit 1; }
# Signing: to publish, set CARGO_APK_RELEASE_KEYSTORE and
# CARGO_APK_RELEASE_KEYSTORE_PASSWORD with the company key. Without them the APK
# is signed with the default Android debug key (for testing only).
if [ -z "${CARGO_APK_RELEASE_KEYSTORE:-}" ]; then
  KS="$HOME/.android/debug.keystore"
  if [ ! -f "$KS" ]; then
    mkdir -p "$HOME/.android"
    keytool -genkeypair -keystore "$KS" -storepass android -keypass android       -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000       -dname "CN=Android Debug,O=Android,C=US" >/dev/null
  fi
  echo "WARNING android: signing with the debug key ($KS)."
  export CARGO_APK_RELEASE_KEYSTORE="$KS" CARGO_APK_RELEASE_KEYSTORE_PASSWORD=android
fi
# 16 KB memory pages (required by Google Play for apps targeting Android 15+)
export RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384"
cd "$ROOT/clients/android"
cargo apk build --release
mkdir -p "$DIST"
cp "${CARGO_TARGET_DIR:-$ROOT/target}"/release/apk/OpenVNC.apk "$DIST/OpenVNC-$VER-android-universal.apk"
