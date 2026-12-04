package app

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/term"
)

// SetupTokenFile é o arquivo (0600, no diretório de dados) com o token de
// primeiro uso exigido por POST /configurar. Ele prova que quem configura o
// cofre pela web tem acesso ao aparelho (shell/Termux), e não é só alguém na
// rede que chegou primeiro.
const SetupTokenFile = "setup-token"

// prepareSetupToken devolve o token de primeiro uso. Com o cofre já
// inicializado, apaga o arquivo e devolve "". Senão, reutiliza o token do
// arquivo (reinícios mantêm o mesmo) ou gera um novo de 32 bytes.
//
// O token nunca vai para o log: além do arquivo, ele só é mostrado quando o
// stderr é um terminal interativo (no runit/Termux o stderr vai para o svlogd).
func prepareSetupToken(dataDir string, initialized bool) (string, error) {
	path := filepath.Join(dataDir, SetupTokenFile)
	if initialized {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("app: remover token de primeiro uso: %w", err)
		}
		return "", nil
	}
	// #nosec G304 -- caminho fixo dentro do diretório de dados do programa
	if b, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(b)); len(tok) == 64 {
			if _, err := hex.DecodeString(tok); err == nil {
				announceSetupToken(path, tok)
				return tok, nil
			}
		}
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("app: gerar token de primeiro uso: %w", err)
	}
	tok := hex.EncodeToString(raw)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(tok+"\n"), 0o600); err != nil {
		return "", fmt.Errorf("app: gravar token de primeiro uso: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("app: gravar token de primeiro uso: %w", err)
	}
	announceSetupToken(path, tok)
	return tok, nil
}

func announceSetupToken(path, tok string) {
	if !term.IsTerminal(int(os.Stderr.Fd())) {
		return
	}
	fmt.Fprintf(os.Stderr, "\nPrimeiro uso pela web: abra /configurar e informe o token abaixo.\n"+
		"  token: %s\n  (também em %s; ou use `carteiro init` no terminal)\n\n", tok, path)
}
