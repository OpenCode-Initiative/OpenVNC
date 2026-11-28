#!/usr/bin/env bash
# Validates Conventional Commits. Usage:
#   lint-commits.sh BASE HEAD     validates the commits in the range (no merges)
#   lint-commits.sh --msg FILE    validates one message (commit-msg hook)
#   PR_TITLE="..." lint-commits.sh --title
set -euo pipefail
source "$(dirname "$0")/conventional.sh"
usage() {
  echo "Expected format: type(optional scope): description"
  echo "  types: ${CC_TYPES//|/, }"
  echo "  examples: 'feat(central): Kerberos login'  'fix: correct TLS pin check'  'feat!: new protocol'"
}
case "${1:-}" in
  --msg)
    H="$(grep -v '^#' "$2" | head -1)"
    [[ "$H" =~ ^(Merge|Revert\ \"|fixup!|squash!) ]] && exit 0
    cc_valid "$H" || { echo "commit message does not follow the convention: $H"; usage; exit 1; } ;;
  --title)
    cc_valid "${PR_TITLE:-}" || { echo "::error::PR title does not follow the convention: ${PR_TITLE:-}"; usage; exit 1; } ;;
  *)
    BAD=0
    while IFS=$'\x1f' read -r SHA H; do
      if ! cc_valid "$H"; then echo "::error::commit ${SHA:0:7} does not follow the convention: $H"; BAD=1; fi
    done < <(git log --no-merges --format='%H%x1f%s' "$1..$2")
    [ "$BAD" = 0 ] || { usage; exit 1; }
    echo "all commits follow Conventional Commits" ;;
esac
