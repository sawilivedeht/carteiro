package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareSetupToken(t *testing.T) {
	dir := t.TempDir()
	tok, err := prepareSetupToken(dir, false)
	if err != nil || len(tok) != 64 {
		t.Fatalf("token = %q, err = %v", tok, err)
	}
	st, err := os.Stat(filepath.Join(dir, SetupTokenFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("permissão = %v, quer 0600", st.Mode().Perm())
	}
	// Reinício reaproveita o mesmo token.
	again, err := prepareSetupToken(dir, false)
	if err != nil || again != tok {
		t.Fatalf("reinício gerou outro token: %q != %q (%v)", again, tok, err)
	}
	// Cofre inicializado: arquivo some e o token fica vazio.
	gone, err := prepareSetupToken(dir, true)
	if err != nil || gone != "" {
		t.Fatalf("inicializado: token = %q, err = %v", gone, err)
	}
	if _, err := os.Stat(filepath.Join(dir, SetupTokenFile)); !os.IsNotExist(err) {
		t.Fatalf("arquivo do token não foi removido: %v", err)
	}
}
