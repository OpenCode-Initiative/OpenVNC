#!/usr/bin/env bash
# Writes the release version into the workspace, so every binary reports it.
# Usage: set-version.sh VERSION
# Edits Cargo.toml and Cargo.lock directly (the builds use --locked).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
NEW="$1"
[[ "$NEW" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "invalid version: $NEW" >&2; exit 1; }
OLD="$(sed -n -E '/^\[workspace\.package\]/,/^version/s/^version = "([^"]+)".*/\1/p' Cargo.toml)"
[ -n "$OLD" ] || { echo "workspace version not found" >&2; exit 1; }
O="${OLD//./\.}"
# the workspace version and the internal path dependencies
sed -E -e "s/^version = \"$O\"/version = \"$NEW\"/" \
  -e "/path = \"core\/crates\//s/version = \"$O\"/version = \"$NEW\"/" Cargo.toml > Cargo.toml.new
mv Cargo.toml.new Cargo.toml
# the APK crate keeps a literal version (cargo-apk reads it for versionName)
A=clients/android/Cargo.toml
sed -E "s/^version = \"$O\"/version = \"$NEW\"/" "$A" > "$A.new"
mv "$A.new" "$A"
# lock entries of the crates that follow the workspace version
awk -v old="version = \"$OLD\"" -v new="version = \"$NEW\"" '
  /^name = / { ours = ($0 ~ /^name = "openvnc-/) }
  ours && index($0, old) == 1 { sub(old, new) }
  { print }' Cargo.lock > Cargo.lock.new
mv Cargo.lock.new Cargo.lock
echo "version $OLD -> $NEW"
