#!/usr/bin/env bash
# Architecture token used in package file names: x86_64 or arm64.
# Sourced by the packaging scripts. PKG_ARCH overrides the detection; otherwise
# the Rust host target wins (right on Windows on ARM under emulated shells),
# then uname -m.
pkg_arch() {
  local a="${PKG_ARCH:-}"
  if [ -z "$a" ] && command -v rustc >/dev/null 2>&1; then
    a="$(rustc -vV | sed -n 's/^host: \([^-]*\)-.*/\1/p')"
  fi
  [ -n "$a" ] || a="$(uname -m)"
  case "$a" in
    x86_64|amd64|x64) echo x86_64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "unsupported architecture: $a" >&2; return 1 ;;
  esac
}
# Debian architecture name for a pkg_arch token.
deb_arch() { case "$1" in x86_64) echo amd64 ;; arm64) echo arm64 ;; esac; }
# appimagetool architecture name for a pkg_arch token.
appimage_arch() { case "$1" in x86_64) echo x86_64 ;; arm64) echo aarch64 ;; esac; }
