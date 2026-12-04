#!/bin/sh
set -eu
: > "$CARTEIRO_TEST_OUT"
for arg in "$@"; do
	printf '%s\n' "$arg" >> "$CARTEIRO_TEST_OUT"
done
