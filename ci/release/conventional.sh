#!/usr/bin/env bash
# Regras de Conventional Commits do projeto (https://www.conventionalcommits.org).
#   tipo(escopo opcional)!: descricao
# Tipos: feat fix perf refactor docs style test build ci chore revert
#   feat               -> minor
#   fix, perf, demais  -> patch
#   "!" no cabecalho ou "BREAKING CHANGE:" no corpo -> major
# Enquanto a versao for 0.x, uma quebra sobe o minor (0.8.x -> 0.9.0), como
# manda o SemVer para versoes iniciais.
CC_TYPES='feat|fix|perf|refactor|docs|style|test|build|ci|chore|revert'
CC_RE="^(${CC_TYPES})(\([a-zA-Z0-9._/-]+\))?(!)?: .+"
cc_valid() { [[ "$1" =~ $CC_RE ]]; }
# Nivel de um commit a partir do cabecalho ($1) e do corpo ($2): major|minor|patch|none
cc_level() {
  local h="$1" b="${2:-}"
  [[ "$h" =~ $CC_RE ]] || { echo none; return; }
  if [ -n "${BASH_REMATCH[3]}" ] || grep -qE '^BREAKING[ -]CHANGE: ' <<< "$b"; then echo major; return; fi
  case "${BASH_REMATCH[1]}" in feat) echo minor ;; *) echo patch ;; esac
}
