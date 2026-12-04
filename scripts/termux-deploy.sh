#!/usr/bin/env bash
# Copia o binário Android ARMv7 para um celular com Termux (por SSH), instala o serviço
# runit de deploy/termux e reinicia o daemon com sv restart carteiro.
#
# Uso: scripts/termux-deploy.sh <host>   (o host SSH do celular)
set -euo pipefail

HOST="${1:?uso: scripts/termux-deploy.sh <host>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/dist/carteiro-android-armv7"
RUN_SCRIPT="$ROOT/deploy/termux/run"
LOG_SCRIPT="$ROOT/deploy/termux/log/run"

if [ ! -f "$BIN" ]; then
    echo "erro: binário não encontrado em $BIN" >&2
    echo "compile primeiro com: ANDROID_NDK_HOME=<ndk> scripts/build.sh" >&2
    exit 1
fi
if [ ! -f "$RUN_SCRIPT" ] || [ ! -f "$LOG_SCRIPT" ]; then
    echo "erro: arquivos de serviço ausentes em $ROOT/deploy/termux" >&2
    exit 1
fi

echo "==> Preparando diretórios em ${HOST}"
ssh "$HOST" '
    set -eu
    mkdir -p "$HOME/bin" "$PREFIX/var/service/carteiro/log"
    chmod 700 "$HOME/bin"
'

echo "==> Copiando binário dist/carteiro-android-armv7 e serviço runit para ${HOST}"
scp "$BIN" "${HOST}:bin/carteiro-android-armv7.new"
scp "$RUN_SCRIPT" "${HOST}:bin/.carteiro-run.new"
scp "$LOG_SCRIPT" "${HOST}:bin/.carteiro-log-run.new"

echo "==> Instalando atomicamente e reiniciando serviço carteiro em ${HOST}"
ssh "$HOST" '
    set -eu
    chmod 755 "$HOME/bin/carteiro-android-armv7.new"
    mv -f "$HOME/bin/carteiro-android-armv7.new" "$HOME/bin/carteiro-android-armv7"
    ln -sf "$HOME/bin/carteiro-android-armv7" "$HOME/bin/carteiro"

    chmod 755 "$HOME/bin/.carteiro-run.new" "$HOME/bin/.carteiro-log-run.new"
    mv -f "$HOME/bin/.carteiro-run.new" "$PREFIX/var/service/carteiro/run"
    mv -f "$HOME/bin/.carteiro-log-run.new" "$PREFIX/var/service/carteiro/log/run"

    if command -v sv-enable >/dev/null 2>&1; then
        sv-enable carteiro || true
    fi
    sv restart carteiro
    sv status carteiro || true
'

echo "Deploy concluído em ${HOST}."
