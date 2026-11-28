#!/usr/bin/env bash
# iOS IPA of the client, built on the remote Mac (requires full Xcode and an Apple Developer account).
# Usage: build.sh VERSION DIST
set -euo pipefail
VER="$1"; DIST="$2"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
if [ ! -d "$ROOT/clients/ios" ]; then
  echo "WARNING ios: iOS client (clients/ios) does not exist yet; skipping."
  exit 0
fi
echo "ios: remote build not implemented yet (requires full Xcode on the Mac and a distribution certificate)."
exit 1
