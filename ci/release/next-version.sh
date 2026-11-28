#!/usr/bin/env bash
# Computes the next version from the commits since the last vX.Y.Z tag.
# Usage: next-version.sh [REV]   (default HEAD). Prints "VERSION LEVEL".
#  - No previous tag: uses the VERSION file.
#  - No conventional commit at all: patch.
#  - If the VERSION file is greater than the computed version, it wins
#    (manual way to jump to a specific version).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
source ci/release/conventional.sh
REV="${1:-HEAD}"
FILEV="$(tr -d '[:space:]' < VERSION)"
LAST="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --merged "$REV" | sed 's/^v//' | sort -V | tail -1)"
if [ -z "$LAST" ]; then echo "$FILEV initial"; exit 0; fi
LEVEL=none
while IFS= read -r -d $'\x1e' C; do
  [ -n "${C//[$'\n']/}" ] || continue
  C="${C#$'\n'}"; H="${C%%$'\n'*}"; B="${C#*$'\n'}"; [ "$B" = "$C" ] && B=""
  L="$(cc_level "$H" "$B")"
  case "$L" in
    major) LEVEL=major ;;
    minor) [ "$LEVEL" = major ] || LEVEL=minor ;;
    patch) [ "$LEVEL" = none ] && LEVEL=patch ;;
  esac
done < <(git log --no-merges --format='%B%x1e' "v$LAST..$REV")
[ "$LEVEL" = none ] && LEVEL=patch
IFS=. read -r MA MI PA <<< "$LAST"
case "$LEVEL" in
  major) if [ "$MA" = 0 ]; then MI=$((MI+1)); PA=0; else MA=$((MA+1)); MI=0; PA=0; fi ;;
  minor) MI=$((MI+1)); PA=0 ;;
  patch) PA=$((PA+1)) ;;
esac
NEXT="$MA.$MI.$PA"
if [ "$(printf '%s\n%s\n' "$NEXT" "$FILEV" | sort -V | tail -1)" = "$FILEV" ] && [ "$FILEV" != "$NEXT" ] \
   && ! git rev-parse -q --verify "refs/tags/v$FILEV" >/dev/null; then
  NEXT="$FILEV"; LEVEL=manual
fi
echo "$NEXT $LEVEL"
