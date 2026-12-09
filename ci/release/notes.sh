#!/usr/bin/env bash
# Release notes grouped by commit type. Usage: notes.sh VERSION [REV]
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
cat <<D
### Downloads

| File | What it is |
|---|---|
| \`OpenVNC-$VER-<os>-<arch>.<ext>\` | **OpenVNC**: the viewer, the host (shares this computer's screen) and the configuration tool. Everyone needs it. |
| \`OpenVNC-CentralServer-$VER-<os>-<arch>.<ext>\` | **OpenVNC CentralServer**: the corporate gateway. Connects to Active Directory and centralizes users, machines, access permissions and audit. Optional: companies install it once, on a server. |

\`<os>\` is \`windows\`, \`linux\`, \`macos\` or \`android\`; \`<arch>\` is \`x86_64\`, \`arm64\` or \`universal\`. Check the files against \`SHA256SUMS.txt\`.

D
out break "Breaking changes"
out feat "Features"
out fix "Bug fixes"
out perf "Performance"
out other "Other changes"
[ -n "$LAST" ] && echo "Full diff: https://github.com/${GITHUB_REPOSITORY:-OpenCode-Initiative/OpenVNC}/compare/v$LAST...v$VER"
