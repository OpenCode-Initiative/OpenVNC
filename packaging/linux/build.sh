#!/usr/bin/env bash
# Linux packages (x86_64 or arm64, the architecture of this machine) (.tar.gz and .deb), built in a container (podman or docker).
# Usage: build.sh VERSION DIST
set -euo pipefail
VER="$1"; mkdir -p "$2"; DIST="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ENGINE="${ENGINE:-$(command -v podman || command -v docker || true)}"
[ -n "$ENGINE" ] || { echo "podman or docker is required for the Linux build"; exit 1; }
IMG=openvnc-linux-build

"$ENGINE" build -q -t "$IMG" -f "$ROOT/packaging/linux/Containerfile" "$ROOT/packaging/linux"
# the target dir lives in a named volume: incremental builds and no Linux target/ on Windows
"$ENGINE" volume create openvnc-linux-target >/dev/null 2>&1 || true
"$ENGINE" volume create openvnc-cargo-registry >/dev/null 2>&1 || true

# the source goes in through stdin and the packages come back through stdout (works even
# when the podman/docker VM cannot see the project's disk)
INNER='mkdir -p /work && tar -xf - -C /work && bash /work/packaging/linux/package.sh >&2 && tar -C /out -cf - .'
cd "$ROOT"
git ls-files -z --cached --others --exclude-standard \
  | tar --null -T - -cf - \
  | MSYS_NO_PATHCONV=1 "$ENGINE" run --rm -i \
      -v openvnc-linux-target:/target \
      -v openvnc-cargo-registry:/usr/local/cargo/registry \
      -e CARGO_TARGET_DIR=/target -e VER="$VER" \
      "$IMG" bash -c "$INNER" \
  | tar -xf - -C "$DIST"
ls -la "$DIST"/OpenVNC-"$VER"-linux-*
