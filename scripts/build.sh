#!/usr/bin/env bash
# Gera os binários de release em dist/ e o SHA256SUMS.
#
#   dist/carteiro-linux-amd64   notebook (systemd de usuário)
#   dist/carteiro-linux-arm64   celulares/placas de 64 bits
#   dist/carteiro-linux-armv7   celulares e Termux de 32 bits (estático; o
#                               runit precisa de TERMUX_EXEC__SYSTEM_LINKER_EXEC__MODE=disable)
#   dist/carteiro-android-armv7 PIE para Termux, só quando ANDROID_NDK_HOME
#                               existir (cgo apenas para linkar; o código é Go puro)
#
# Uso: scripts/build.sh            (todos os alvos)
#      OUT=outro/dir scripts/build.sh
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="${OUT:-dist}"
PKG="./cmd/carteiro"
VERSION="$(git describe --always --dirty 2>/dev/null || echo dev)"
LDFLAGS="-s -w -X main.version=${VERSION}"

mkdir -p "$OUT"
rm -f "$OUT"/carteiro-* "$OUT"/SHA256SUMS

build() {
	local name="$1"
	shift
	echo ">> $name ($VERSION)"
	env "$@" go build -trimpath -ldflags "$LDFLAGS" -o "$OUT/$name" "$PKG"
}

build carteiro-linux-amd64 CGO_ENABLED=0 GOOS=linux GOARCH=amd64
build carteiro-linux-arm64 CGO_ENABLED=0 GOOS=linux GOARCH=arm64
build carteiro-linux-armv7 CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7

if [[ -n "${ANDROID_NDK_HOME:-}" && -d "${ANDROID_NDK_HOME}" ]]; then
	host_tag="linux-x86_64"
	case "$(uname -s)" in
	Darwin) host_tag="darwin-x86_64" ;;
	esac
	cc="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host_tag/bin/armv7a-linux-androideabi24-clang"
	if [[ -x "$cc" ]]; then
		echo ">> carteiro-android-armv7 ($VERSION, NDK)"
		env CGO_ENABLED=1 GOOS=android GOARCH=arm GOARM=7 CC="$cc" \
			go build -trimpath -buildmode=pie -ldflags "$LDFLAGS" -o "$OUT/carteiro-android-armv7" "$PKG"
	else
		# Com o NDK presente, sair sem o binário seria uma release incompleta.
		echo "!! ANDROID_NDK_HOME definido, mas $cc não existe" >&2
		exit 1
	fi
else
	echo ".. ANDROID_NDK_HOME ausente: sem o alvo android-armv7 (PIE)"
fi

(
	cd "$OUT"
	sha256sum carteiro-* >SHA256SUMS
)
echo ">> pronto:"
cat "$OUT/SHA256SUMS"
