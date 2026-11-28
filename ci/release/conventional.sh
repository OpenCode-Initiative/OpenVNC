#!/usr/bin/env bash
# The project's Conventional Commits rules (https://www.conventionalcommits.org).
#   type(optional scope)!: description
# Types: feat fix perf refactor docs style test build ci chore revert
#   feat               -> minor
#   fix, perf, others  -> patch
#   "!" in the header or "BREAKING CHANGE:" in the body -> major
# While the version is 0.x, a breaking change bumps the minor (0.8.x -> 0.9.0),
# as SemVer prescribes for initial versions.
CC_TYPES='feat|fix|perf|refactor|docs|style|test|build|ci|chore|revert'
CC_RE="^(${CC_TYPES})(\([a-zA-Z0-9._/-]+\))?(!)?: .+"
cc_valid() { [[ "$1" =~ $CC_RE ]]; }
# Level of a commit from its header ($1) and body ($2): major|minor|patch|none
cc_level() {
  local h="$1" b="${2:-}"
  [[ "$h" =~ $CC_RE ]] || { echo none; return; }
  if [ -n "${BASH_REMATCH[3]}" ] || grep -qE '^BREAKING[ -]CHANGE: ' <<< "$b"; then echo major; return; fi
  case "${BASH_REMATCH[1]}" in feat) echo minor ;; *) echo patch ;; esac
}
