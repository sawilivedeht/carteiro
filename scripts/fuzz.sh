#!/usr/bin/env bash
# Roda todos os alvos de fuzzing do projeto, um de cada vez.
# Uso: scripts/fuzz.sh [duração por alvo, padrão 60s]
set -euo pipefail
dur="${1:-60s}"
cd "$(dirname "$0")/.."
fail=0
while IFS= read -r pkg; do
  for f in $(go test -list '^Fuzz' "$pkg" 2>/dev/null | grep '^Fuzz' || true); do
    echo ">> $pkg $f ($dur)"
    if ! go test "$pkg" -run '^$' -fuzz "^${f}\$" -fuzztime "$dur"; then
      echo "!! falhou: $pkg $f"
      fail=1
    fi
  done
done < <(go list ./...)
exit "$fail"
