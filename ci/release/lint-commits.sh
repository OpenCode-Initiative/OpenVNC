#!/usr/bin/env bash
# Valida Conventional Commits. Uso:
#   lint-commits.sh BASE HEAD     valida os commits do intervalo (sem merges)
#   lint-commits.sh --msg ARQ     valida uma mensagem (hook commit-msg)
#   PR_TITLE="..." lint-commits.sh --title
set -euo pipefail
source "$(dirname "$0")/conventional.sh"
ajuda() {
  echo "Formato esperado: tipo(escopo opcional): descricao"
  echo "  tipos: ${CC_TYPES//|/, }"
  echo "  exemplos: 'feat(central): login por Kerberos'  'fix: corrige pin no TLS'  'feat!: novo protocolo'"
}
case "${1:-}" in
  --msg)
    H="$(grep -v '^#' "$2" | head -1)"
    [[ "$H" =~ ^(Merge|Revert\ \"|fixup!|squash!) ]] && exit 0
    cc_valid "$H" || { echo "mensagem de commit fora do padrao: $H"; ajuda; exit 1; } ;;
  --title)
    cc_valid "${PR_TITLE:-}" || { echo "::error::titulo do PR fora do padrao: ${PR_TITLE:-}"; ajuda; exit 1; } ;;
  *)
    BAD=0
    while IFS=$'\x1f' read -r SHA H; do
      if ! cc_valid "$H"; then echo "::error::commit ${SHA:0:7} fora do padrao: $H"; BAD=1; fi
    done < <(git log --no-merges --format='%H%x1f%s' "$1..$2")
    [ "$BAD" = 0 ] || { ajuda; exit 1; }
    echo "todos os commits seguem Conventional Commits" ;;
esac
