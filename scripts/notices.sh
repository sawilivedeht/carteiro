#!/usr/bin/env bash
# Gera THIRD_PARTY_NOTICES.md: módulos que entram no binário, com a licença
# completa de cada um (MIT e BSD exigem o aviso junto com o binário).
#
# Uso: scripts/notices.sh > THIRD_PARTY_NOTICES.md
set -euo pipefail
cd "$(dirname "$0")/.."

mods="$(go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/carteiro | sort -u)"

kind() {
	if grep -qi 'Apache License' "$1"; then
		echo "Apache-2.0"
	elif grep -qi 'Mozilla Public License' "$1"; then
		echo "MPL-2.0"
	elif grep -qi 'Permission is hereby granted, free of charge' "$1"; then
		echo "MIT"
	elif grep -qi 'Redistribution and use in source and binary forms' "$1"; then
		if grep -qi 'Neither the name' "$1"; then echo "BSD-3-Clause"; else echo "BSD-2-Clause"; fi
	else
		echo "conferir"
	fi
}

licfile() {
	find "$1" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' -o -iname 'COPYING*' \) | sort | head -1
}

echo "# Avisos de terceiros"
echo
echo "O Carteiro (AGPL-3.0-or-later) inclui no binário os módulos abaixo. Gerado por \`scripts/notices.sh\`."
echo
echo "| Módulo | Versão | Licença |"
echo "| --- | --- | --- |"
while read -r path version dir; do
	f="$(licfile "$dir")"
	if [[ -n "$f" ]]; then k="$(kind "$f")"; else k="conferir"; fi
	echo "| \`$path\` | $version | $k |"
done <<<"$mods"
echo
echo "A biblioteca padrão e o runtime do Go também entram no binário (BSD-3-Clause, The Go Authors)."
while read -r path version dir; do
	f="$(licfile "$dir")"
	[[ -n "$f" ]] || continue
	echo
	echo "## $path $version"
	echo
	echo '```text'
	tr -d '\r' <"$f"
	echo
	echo '```'
done <<<"$mods"
