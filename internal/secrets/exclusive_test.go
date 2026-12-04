package secrets

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestWriteExclusiveDirect cobre o caminho usado no Android, onde o SELinux
// nega hard links no diretório de dados e o vault.json é criado com O_EXCL.
func TestWriteExclusiveDirect(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.json")
	if err := writeExclusiveDirect(path, []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("conteúdo = %q, err = %v", got, err)
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("permissão = %v, err = %v", st.Mode().Perm(), err)
	}
	// Nunca sobrescreve um cofre existente.
	if err := writeExclusiveDirect(path, []byte("outro")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("segunda gravação: err = %v, quer os.ErrExist", err)
	}
	got, _ = os.ReadFile(path)
	if string(got) != `{"v":1}` {
		t.Fatalf("cofre sobrescrito: %q", got)
	}
}
