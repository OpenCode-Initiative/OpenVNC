#!/usr/bin/env bash
# Notas da release agrupadas por tipo de commit. Uso: notes.sh VERSAO [REV]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"; cd "$ROOT"
source ci/release/conventional.sh
VER="$1"; REV="${2:-HEAD}"
LAST="$(git tag -l 'v[0-9]*.[0-9]*.[0-9]*' --merged "$REV" | grep -vx "v$VER" | sed 's/^v//' | sort -V | tail -1 || true)"
RANGE="$REV"; [ -n "$LAST" ] && RANGE="v$LAST..$REV"
declare -A SEC=([break]="" [feat]="" [fix]="" [perf]="" [other]="")
while IFS=$'\x1f' read -r -d $'\x1e' SHA H B; do
  SHA="${SHA#$'\n'}"; [ -n "$SHA" ] || continue
  line="- $H (${SHA:0:7})"$'\n'
  if [[ "$H" =~ $CC_RE ]]; then
    T="${BASH_REMATCH[1]}"
    if [ "$(cc_level "$H" "$B")" = major ]; then SEC[break]+="$line"; fi
    case "$T" in feat|fix|perf) SEC[$T]+="$line" ;; *) SEC[other]+="$line" ;; esac
  else
    SEC[other]+="$line"
  fi
done < <(git log --no-merges --format='%H%x1f%s%x1f%b%x1e' "$RANGE")
out() { [ -n "${SEC[$1]}" ] && printf '### %s\n\n%s\n' "$2" "${SEC[$1]}"; return 0; }
echo "## OpenVNC $VER"; echo
out break "Mudancas incompativeis"
out feat "Novidades"
out fix "Correcoes"
out perf "Desempenho"
out other "Outras mudancas"
[ -n "$LAST" ] && echo "Comparacao: https://github.com/${GITHUB_REPOSITORY:-OpenCode-Initiative/OpenVNC}/compare/v$LAST...v$VER"
