package platform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrInsecurePerm indica um arquivo ou diretório acessível por grupo ou outros.
var ErrInsecurePerm = errors.New("permissões inseguras")

// EnsurePrivateDir cria o diretório (e os pais que faltarem) com modo 0700.
// Um diretório que já existe não tem o modo alterado: use CheckPrivate para
// recusar diretórios legíveis por outros (o daemon não "conserta" sozinho).
func EnsurePrivateDir(path string) error {
	if path == "" {
		return errors.New("platform: caminho vazio")
	}
	fi, err := os.Stat(path)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return fmt.Errorf("platform: %s existe e não é um diretório", path)
		}
		return nil
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	// O umask pode ter tirado bits, nunca acrescentado; o Chmod garante 0700
	// mesmo quando o umask do processo não é 077.
	// #nosec G302 -- diretório privado: 0700 é o mínimo para entrar nele
	return os.Chmod(path, 0o700)
}

// CheckPrivate devolve erro (ErrInsecurePerm) se o caminho for legível,
// gravável ou executável por grupo ou outros, ou se pertencer a outro usuário.
func CheckPrivate(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		want := "0600"
		if fi.IsDir() {
			want = "0700"
		}
		return fmt.Errorf("%w em %s: %04o (esperado %s; corrija com chmod %s)",
			ErrInsecurePerm, path, perm, want, want[1:])
	}
	return checkOwner(path, fi)
}

// WritePrivateFile grava um arquivo com modo 0600.
func WritePrivateFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
