package secrets

import (
	"errors"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func TestVaultResetPassphraseWithRecovery(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)
	oldPass, newPass := []byte("FAKE-ESQUECIDA-1"), []byte("FAKE-NOVA-2")

	if err := v.ResetPassphraseWithRecovery("AAAA", newPass); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("cofre inexistente: %v", err)
	}
	rec, err := v.Init(oldPass)
	testkit.Must(t, err)
	testkit.Must(t, v.PutSecret(ctx, "test:recupera", []byte("FAKE-DADO")))
	v.Lock()

	bad := "A" + rec[1:]
	if bad == rec {
		bad = "B" + rec[1:]
	}
	for _, code := range []string{"", "AAAA-BBBB", bad} {
		if err := v.ResetPassphraseWithRecovery(code, newPass); !errors.Is(err, ErrInvalidRecoveryCode) {
			t.Fatalf("código %d caracteres: %v", len(code), err)
		}
	}
	if err := v.ResetPassphraseWithRecovery(rec, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("senha nova vazia: %v", err)
	}
	// Nenhuma tentativa recusada pode ter mudado a senha.
	testkit.Must(t, v.Unlock(oldPass))
	v.Lock()

	messy := "  " + strings.ToLower(strings.ReplaceAll(rec, "-", " ")) + "\n"
	testkit.Must(t, v.ResetPassphraseWithRecovery(messy, newPass))
	v.Lock()
	if err := v.Unlock(oldPass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("senha antiga ainda abre: %v", err)
	}
	testkit.Must(t, v.Unlock(newPass))
	got, err := v.GetSecret(ctx, "test:recupera")
	testkit.Must(t, err)
	if string(got) != "FAKE-DADO" {
		t.Fatalf("segredo após trocar a senha = %q", got)
	}
	v.Lock()
	testkit.Must(t, v.UnlockRecovery(rec)) // o código continua valendo
}
