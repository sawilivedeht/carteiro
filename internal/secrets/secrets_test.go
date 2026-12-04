package secrets

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func openTestVault(t *testing.T) (*Vault, string) {
	t.Helper()
	db := testkit.TempDB(t, Migrations())
	dir := filepath.Join(t.TempDir(), "vault")
	v, err := Open(dir, db)
	testkit.Must(t, err)
	return v, dir
}

func TestVaultInitUnlockLock(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)

	if v.Initialized() {
		t.Fatal("cofre novo não deveria estar inicializado")
	}
	if !v.Locked() {
		t.Fatal("cofre novo deveria começar bloqueado")
	}
	var nilVault *Vault
	if !nilVault.Locked() {
		t.Fatal("cofre nil deve contar como bloqueado")
	}
	if _, err := v.Init(nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("Init com senha vazia: %v", err)
	}

	pass := []byte("FAKE-VAULT-PASS-123")
	rec, err := v.Init(pass)
	testkit.Must(t, err)
	if !v.Initialized() {
		t.Fatal("Initialized deveria ser true após Init")
	}
	if v.Locked() {
		t.Fatal("cofre deveria estar desbloqueado logo após Init")
	}
	if rec == "" {
		t.Fatal("código de recuperação vazio")
	}

	// Segundo Init deve falhar.
	if _, err := v.Init(pass); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("segundo Init: %v, esperado ErrAlreadyInitialized", err)
	}

	// Grava segredo, trava, destrava e lê novamente.
	secret := []byte("FAKE-SECRET-PAYLOAD-42")
	testkit.Must(t, v.PutSecret(ctx, "account:1:password", secret))

	var hookCalls atomic.Int32
	v.OnUnlock(func() {
		hookCalls.Add(1)
		if v.Locked() {
			t.Error("cofre ainda bloqueado dentro do gancho OnUnlock")
		}
	})

	v.Lock()
	if !v.Locked() {
		t.Fatal("cofre deveria estar bloqueado após Lock")
	}

	testkit.Must(t, v.Unlock(pass))
	if v.Locked() {
		t.Fatal("cofre deveria estar desbloqueado após Unlock")
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("gancho OnUnlock chamado %d vezes, esperado 1", hookCalls.Load())
	}

	got, err := v.GetSecret(ctx, "account:1:password")
	testkit.Must(t, err)
	if !bytes.Equal(got, secret) {
		t.Fatalf("GetSecret = %q, esperado %q", got, secret)
	}

	// Sobrescrita e remoção.
	updated := []byte("FAKE-SECRET-UPDATED")
	testkit.Must(t, v.PutSecret(ctx, "account:1:password", updated))
	got, err = v.GetSecret(ctx, "account:1:password")
	testkit.Must(t, err)
	if !bytes.Equal(got, updated) {
		t.Fatalf("GetSecret após atualização = %q, esperado %q", got, updated)
	}
	testkit.Must(t, v.DeleteSecret(ctx, "account:1:password"))
	if _, err := v.GetSecret(ctx, "account:1:password"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("GetSecret após Delete: %v, esperado ErrNotFound", err)
	}
	// Delete de referência inexistente é idempotente.
	testkit.Must(t, v.DeleteSecret(ctx, "account:999:password"))
}

func TestVaultWrongPassphraseAndCheck(t *testing.T) {
	v, _ := openTestVault(t)
	pass := []byte("FAKE-GOOD-PASS")
	wrong := []byte("FAKE-WRONG-PASS")

	_, err := v.Init(pass)
	testkit.Must(t, err)
	v.Lock()

	if err := v.Unlock(wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("Unlock com senha errada: %v", err)
	}
	if !v.Locked() {
		t.Fatal("cofre não deveria destravar com senha errada")
	}

	// CheckPassphrase não altera o estado bloqueado.
	var hookRan atomic.Bool
	v.OnUnlock(func() { hookRan.Store(true) })

	testkit.Must(t, v.CheckPassphrase(pass))
	if !v.Locked() {
		t.Fatal("CheckPassphrase destravou o cofre")
	}
	if hookRan.Load() {
		t.Fatal("CheckPassphrase disparou OnUnlock")
	}
	if err := v.CheckPassphrase(wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("CheckPassphrase com senha errada: %v", err)
	}

	// CheckPassphrase também mantém o estado quando já está desbloqueado.
	testkit.Must(t, v.Unlock(pass))
	testkit.Must(t, v.CheckPassphrase(pass))
	if v.Locked() {
		t.Fatal("CheckPassphrase travou o cofre")
	}
	if err := v.CheckPassphrase(wrong); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("CheckPassphrase (desbloqueado) com senha errada: %v", err)
	}
	if v.Locked() {
		t.Fatal("CheckPassphrase errado travou o cofre")
	}
}

func TestVaultRecovery(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)

	pass := []byte("FAKE-PASS-REC")
	rec, err := v.Init(pass)
	testkit.Must(t, err)

	// 32 bytes em base32 sem padding = 52 caracteres = 13 grupos de 4 separados por '-'.
	groups := strings.Split(rec, "-")
	if len(groups) != 13 {
		t.Fatalf("código de recuperação tem %d grupos, esperado 13: %q", len(groups), rec)
	}
	for i, g := range groups {
		if len(g) != 4 {
			t.Fatalf("grupo %d tem tamanho %d (%q)", i, len(g), g)
		}
	}

	testkit.Must(t, v.PutSecret(ctx, "test:rec", []byte("FAKE-REC-DATA")))
	v.Lock()

	if err := v.UnlockRecovery("AAAA-BBBB-CCCC"); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("código curto: %v", err)
	}
	// Altera o último caractere do código para testar código bem-formado mas errado.
	badRec := rec[:len(rec)-1] + "A"
	if badRec == rec {
		badRec = rec[:len(rec)-1] + "B"
	}
	if err := v.UnlockRecovery(badRec); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("código errado: %v", err)
	}
	// Rejeita bits de preenchimento não nulos (base32 não canônico) independentemente do último caractere (A->B ou Q->R).
	nonCanonLast := "B"
	if rec[len(rec)-1] == 'Q' {
		nonCanonLast = "R"
	}
	if err := v.UnlockRecovery(rec[:len(rec)-1] + nonCanonLast); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("código não canônico aceito: %v", err)
	}
	// Rejeita alteração no primeiro caractere (sempre exercita a falha de autenticação XChaCha20-Poly1305).
	badFirst := "A" + rec[1:]
	if badFirst == rec {
		badFirst = "B" + rec[1:]
	}
	if err := v.UnlockRecovery(badFirst); !errors.Is(err, ErrInvalidRecoveryCode) {
		t.Fatalf("código com primeiro caractere alterado aceito: %v", err)
	}
	if !v.Locked() {
		t.Fatal("cofre destravou com código errado")
	}

	// Aceita espaços e minúsculas.
	messy := "  " + strings.ToLower(strings.ReplaceAll(rec, "-", " ")) + " \n"
	testkit.Must(t, v.UnlockRecovery(messy))
	if v.Locked() {
		t.Fatal("cofre continuou bloqueado após UnlockRecovery")
	}
	got, err := v.GetSecret(ctx, "test:rec")
	testkit.Must(t, err)
	if string(got) != "FAKE-REC-DATA" {
		t.Fatalf("segredo após recuperação = %q", got)
	}
}

func TestVaultChangePassphrase(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)

	oldPass := []byte("FAKE-OLD-PASS")
	newPass := []byte("FAKE-NEW-PASS")
	rec, err := v.Init(oldPass)
	testkit.Must(t, err)

	testkit.Must(t, v.PutSecret(ctx, "account:1:password", []byte("FAKE-IMMUTABLE-SECRET")))

	// Verifica que ciphertext no banco não muda após ChangePassphrase (não recifra nada).
	var ctBefore []byte
	testkit.Must(t, v.db.Read.QueryRowContext(ctx,
		`SELECT ciphertext FROM secrets WHERE ref = 'account:1:password'`,
	).Scan(&ctBefore))

	if err := v.ChangePassphrase([]byte("FAKE-WRONG"), newPass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("ChangePassphrase com senha antiga errada: %v", err)
	}
	if err := v.ChangePassphrase(oldPass, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("ChangePassphrase com senha nova vazia: %v", err)
	}

	testkit.Must(t, v.ChangePassphrase(oldPass, newPass))

	var ctAfter []byte
	testkit.Must(t, v.db.Read.QueryRowContext(ctx,
		`SELECT ciphertext FROM secrets WHERE ref = 'account:1:password'`,
	).Scan(&ctAfter))
	if !bytes.Equal(ctBefore, ctAfter) {
		t.Fatal("ChangePassphrase recifrou segredos sem necessidade")
	}

	v.Lock()
	if err := v.Unlock(oldPass); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("senha antiga ainda funcionou: %v", err)
	}
	testkit.Must(t, v.Unlock(newPass))
	got, err := v.GetSecret(ctx, "account:1:password")
	testkit.Must(t, err)
	if string(got) != "FAKE-IMMUTABLE-SECRET" {
		t.Fatalf("segredo após troca de senha = %q", got)
	}

	// Código de recuperação continua válido.
	v.Lock()
	testkit.Must(t, v.UnlockRecovery(rec))
}

func TestVaultFileTampering(t *testing.T) {
	v, dir := openTestVault(t)
	pass := []byte("FAKE-TAMPER-PASS")
	rec, err := v.Init(pass)
	testkit.Must(t, err)
	v.Lock()

	vaultPath := filepath.Join(dir, VaultFileName)
	origBytes, err := os.ReadFile(vaultPath)
	testkit.Must(t, err)

	var orig vaultFile
	testkit.Must(t, json.Unmarshal(origBytes, &orig))

	// Confere parâmetros KDF gravados em vault.json.
	if orig.Version != 1 || orig.KDF.Alg != "argon2id" || orig.KDF.MemoryKiB != 65536 || orig.KDF.Time != 2 || orig.KDF.Threads != 1 {
		t.Fatalf("parâmetros inesperados em vault.json: %+v", orig)
	}

	flipB64 := func(s string) string {
		t.Helper()
		b, err := base64.StdEncoding.DecodeString(s)
		testkit.Must(t, err)
		b[len(b)-1] ^= 0x01
		return base64.StdEncoding.EncodeToString(b)
	}

	flipStrBit := func(s string) string {
		b := []byte(s)
		b[len(b)-1] ^= 0x01
		return string(b)
	}

	cases := []struct {
		name      string
		mutate    func(f *vaultFile)
		checkPass bool
		checkRec  bool
	}{
		{
			name:      "version",
			mutate:    func(f *vaultFile) { f.Version ^= 1 },
			checkPass: true,
			checkRec:  true,
		},
		{
			name:      "kdf.alg",
			mutate:    func(f *vaultFile) { f.KDF.Alg = flipStrBit(f.KDF.Alg) },
			checkPass: true,
			checkRec:  true,
		},
		{
			name:      "kdf.m_kib",
			mutate:    func(f *vaultFile) { f.KDF.MemoryKiB ^= 1 },
			checkPass: true,
		},
		{
			name:      "kdf.t",
			mutate:    func(f *vaultFile) { f.KDF.Time ^= 1 },
			checkPass: true,
		},
		{
			name:      "kdf.p",
			mutate:    func(f *vaultFile) { f.KDF.Threads ^= 2 },
			checkPass: true,
		},
		{
			name:      "kdf.salt",
			mutate:    func(f *vaultFile) { f.KDF.Salt = flipB64(f.KDF.Salt) },
			checkPass: true,
		},
		{
			name:      "created_at",
			mutate:    func(f *vaultFile) { f.CreatedAt = flipStrBit(f.CreatedAt) },
			checkPass: true,
			checkRec:  true,
		},
		{
			name:      "wrapped_mk_pass.nonce",
			mutate:    func(f *vaultFile) { f.WrappedMKPass.Nonce = flipB64(f.WrappedMKPass.Nonce) },
			checkPass: true,
		},
		{
			name:      "wrapped_mk_pass.ciphertext",
			mutate:    func(f *vaultFile) { f.WrappedMKPass.Ciphertext = flipB64(f.WrappedMKPass.Ciphertext) },
			checkPass: true,
		},
		{
			name:     "wrapped_mk_recovery.nonce",
			mutate:   func(f *vaultFile) { f.WrappedMKRecovery.Nonce = flipB64(f.WrappedMKRecovery.Nonce) },
			checkRec: true,
		},
		{
			name:     "wrapped_mk_recovery.ciphertext",
			mutate:   func(f *vaultFile) { f.WrappedMKRecovery.Ciphertext = flipB64(f.WrappedMKRecovery.Ciphertext) },
			checkRec: true,
		},
		{
			name: "envelopes_trocados",
			mutate: func(f *vaultFile) {
				f.WrappedMKPass, f.WrappedMKRecovery = f.WrappedMKRecovery, f.WrappedMKPass
			},
			checkPass: true,
			checkRec:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := orig
			tc.mutate(&f)
			raw, err := json.Marshal(f)
			testkit.Must(t, err)
			testkit.Must(t, os.WriteFile(vaultPath, raw, 0o600))
			t.Cleanup(func() {
				_ = os.WriteFile(vaultPath, origBytes, 0o600)
			})

			if tc.checkPass {
				if err := v.Unlock(pass); err == nil {
					t.Errorf("Unlock aceitou vault.json adulterado em %s", tc.name)
				}
			}
			if tc.checkRec {
				if err := v.UnlockRecovery(rec); err == nil {
					t.Errorf("UnlockRecovery aceitou vault.json adulterado em %s", tc.name)
				}
			}
		})
	}
}

func TestSecretsAADSwapAndBitFlip(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)
	_, err := v.Init([]byte("FAKE-AAD-PASS"))
	testkit.Must(t, err)

	testkit.Must(t, v.PutSecret(ctx, "account:1:password", []byte("FAKE-PASS-ONE")))
	testkit.Must(t, v.PutSecret(ctx, "account:2:password", []byte("FAKE-PASS-TWO")))

	var n1, ct1 []byte
	testkit.Must(t, v.db.Read.QueryRowContext(ctx,
		`SELECT nonce, ciphertext FROM secrets WHERE ref = 'account:1:password'`,
	).Scan(&n1, &ct1))

	// Copia o ciphertext e nonce da ref 1 para a ref 2: AAD diferente deve rejeitar.
	_, err = v.db.ExecContext(ctx,
		`UPDATE secrets SET nonce = ?, ciphertext = ? WHERE ref = 'account:2:password'`, n1, ct1,
	)
	testkit.Must(t, err)

	if _, err := v.GetSecret(ctx, "account:2:password"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("troca de ciphertext entre refs aceita: %v", err)
	}

	// Adulterar 1 bit do ciphertext na ref 1 também deve ser rejeitado.
	ct1[0] ^= 0x01
	_, err = v.db.ExecContext(ctx,
		`UPDATE secrets SET ciphertext = ? WHERE ref = 'account:1:password'`, ct1,
	)
	testkit.Must(t, err)

	if _, err := v.GetSecret(ctx, "account:1:password"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("ciphertext com 1 bit adulterado aceito: %v", err)
	}
}

func TestVaultErrLocked(t *testing.T) {
	ctx := testkit.Context(t)
	v, _ := openTestVault(t)
	_, err := v.Init([]byte("FAKE-LOCKED-PASS"))
	testkit.Must(t, err)
	v.Lock()

	if err := v.PutSecret(ctx, "k", []byte("v")); !errors.Is(err, core.ErrLocked) {
		t.Errorf("PutSecret trancado = %v, esperado ErrLocked", err)
	}
	if _, err := v.GetSecret(ctx, "k"); !errors.Is(err, core.ErrLocked) {
		t.Errorf("GetSecret trancado = %v, esperado ErrLocked", err)
	}
	if err := v.DeleteSecret(ctx, "k"); !errors.Is(err, core.ErrLocked) {
		t.Errorf("DeleteSecret trancado = %v, esperado ErrLocked", err)
	}
	if _, err := v.LocalIdentity(); !errors.Is(err, core.ErrLocked) {
		t.Errorf("LocalIdentity trancado = %v, esperado ErrLocked", err)
	}
	if _, err := v.SigningKey(); !errors.Is(err, core.ErrLocked) {
		t.Errorf("SigningKey trancado = %v, esperado ErrLocked", err)
	}
	if _, err := v.SigningPublicKey(); !errors.Is(err, core.ErrLocked) {
		t.Errorf("SigningPublicKey trancado = %v, esperado ErrLocked", err)
	}
	if _, err := v.DeriveKey("backup-dedup", 1); !errors.Is(err, core.ErrLocked) {
		t.Errorf("DeriveKey trancado = %v, esperado ErrLocked", err)
	}
}

func TestVaultSystemKeysAndBackupKey(t *testing.T) {
	v, _ := openTestVault(t)
	pass := []byte("FAKE-KEYS-PASS")
	_, err := v.Init(pass)
	testkit.Must(t, err)

	id1, err := v.LocalIdentity()
	testkit.Must(t, err)
	priv1, err := v.SigningKey()
	testkit.Must(t, err)
	pub1, err := v.SigningPublicKey()
	testkit.Must(t, err)

	// Cifra e decifra com a identidade age local.
	var buf bytes.Buffer
	aw, err := age.Encrypt(&buf, id1.Recipient())
	testkit.Must(t, err)
	_, err = aw.Write([]byte("mensagem teste"))
	testkit.Must(t, err)
	testkit.Must(t, aw.Close())

	// Assina e verifica com Ed25519.
	msg := []byte("manifesto-seq-1")
	sig := ed25519.Sign(priv1, msg)
	if !ed25519.Verify(pub1, msg, sig) {
		t.Fatal("assinatura Ed25519 não verificou")
	}

	// Trava, destrava e confirma que as mesmas chaves vêm do banco.
	v.Lock()
	testkit.Must(t, v.Unlock(pass))

	id2, err := v.LocalIdentity()
	testkit.Must(t, err)
	if id2.String() != id1.String() {
		t.Fatal("identidade age mudou após Lock/Unlock")
	}
	ar, err := age.Decrypt(&buf, id2)
	testkit.Must(t, err)
	plain, err := io.ReadAll(ar)
	testkit.Must(t, err)
	if string(plain) != "mensagem teste" {
		t.Fatalf("decifra age = %q", plain)
	}

	pub2, err := v.SigningPublicKey()
	testkit.Must(t, err)
	if !bytes.Equal(pub1, pub2) {
		t.Fatal("chave pública Ed25519 mudou após Lock/Unlock")
	}
	if !ed25519.Verify(pub2, msg, sig) {
		t.Fatal("assinatura Ed25519 não verificou após Lock/Unlock")
	}

	// GenerateBackupKey gera um par válido e não o persiste no cofre.
	recipient, identity, err := GenerateBackupKey()
	testkit.Must(t, err)
	recObj, err := age.ParseX25519Recipient(recipient)
	testkit.Must(t, err)
	idObj, err := age.ParseX25519Identity(identity)
	testkit.Must(t, err)
	if idObj.Recipient().String() != recObj.String() {
		t.Fatal("recipient e identity de backup não correspondem")
	}
	if idObj.String() == id1.String() {
		t.Fatal("chave de backup deveria ser independente da identidade local")
	}
}

func TestDeriveKey(t *testing.T) {
	v, _ := openTestVault(t)
	_, err := v.Init([]byte("FAKE-DERIVE-PASS"))
	testkit.Must(t, err)

	k1a, err := v.DeriveKey("backup-dedup", 1)
	testkit.Must(t, err)
	k1b, err := v.DeriveKey("backup-dedup", 1)
	testkit.Must(t, err)
	k2, err := v.DeriveKey("backup-dedup", 2)
	testkit.Must(t, err)
	kOtherPurpose, err := v.DeriveKey("other-purpose", 1)
	testkit.Must(t, err)

	if len(k1a) != 32 {
		t.Fatalf("tamanho da chave derivada = %d, esperado 32", len(k1a))
	}
	if !bytes.Equal(k1a, k1b) {
		t.Fatal("DeriveKey não foi determinística")
	}
	if bytes.Equal(k1a, k2) {
		t.Fatal("DeriveKey produziu a mesma chave para contas diferentes")
	}
	if bytes.Equal(k1a, kOtherPurpose) {
		t.Fatal("DeriveKey produziu a mesma chave para propósitos diferentes")
	}
	if _, err := v.DeriveKey("", 1); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("DeriveKey com propósito vazio: %v", err)
	}
}

func TestVaultFilePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("permissões POSIX não se aplicam no Windows")
	}
	v, dir := openTestVault(t)
	_, err := v.Init([]byte("FAKE-PERMS-PASS"))
	testkit.Must(t, err)

	di, err := os.Stat(dir)
	testkit.Must(t, err)
	if di.Mode().Perm() != 0o700 {
		t.Errorf("permissão do diretório = %04o, esperado 0700", di.Mode().Perm())
	}

	fi, err := os.Stat(filepath.Join(dir, VaultFileName))
	testkit.Must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("permissão de vault.json = %04o, esperado 0600", fi.Mode().Perm())
	}
}

func TestUnlockSocketRoundTripAndRateLimit(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("socket com SO_PEERCRED testado em Linux/Android")
	}

	v, _ := openTestVault(t)
	pass := []byte("FAKE-SOCK-PASS")
	_, err := v.Init(pass)
	testkit.Must(t, err)
	v.Lock()

	sockDir := filepath.Join(t.TempDir(), "run")
	sockPath := filepath.Join(sockDir, "unlock.sock")

	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(testkit.Context(t))
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- serveUnlockSocket(ctx, sockPath, v, clk.Now)
	}()

	// Espera o socket estar pronto e com modo 0600.
	testkit.Eventually(t, 5*time.Second, func() bool {
		fi, err := os.Stat(sockPath)
		return err == nil && fi.Mode().Perm() == 0o600
	}, "socket de desbloqueio não ficou pronto com modo 0600")

	fi, err := os.Stat(sockPath)
	testkit.Must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("permissão do socket = %04o, esperado 0600", fi.Mode().Perm())
	}

	// 3 tentativas erradas dentro de 1 minuto consomem o limite.
	for i := 0; i < 3; i++ {
		if err := UnlockViaSocket(sockPath, []byte("FAKE-WRONG")); !errors.Is(err, ErrWrongPassphrase) {
			t.Fatalf("tentativa %d: %v, esperado ErrWrongPassphrase", i+1, err)
		}
	}

	// A 4ª tentativa no mesmo minuto (mesmo com a senha correta) é bloqueada pelo limite.
	if err := UnlockViaSocket(sockPath, pass); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("4ª tentativa: %v, esperado ErrRateLimited", err)
	}
	if !v.Locked() {
		t.Fatal("cofre não deveria destravar sob rate limit")
	}

	// Avança o relógio além de 1 minuto e desbloqueia com sucesso.
	clk.Advance(61 * time.Second)
	testkit.Must(t, UnlockViaSocket(sockPath, pass))
	if v.Locked() {
		t.Fatal("cofre deveria estar desbloqueado após UnlockViaSocket")
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("ServeUnlockSocket retornou erro no cancelamento: %v", err)
	}
}

func TestVaultInitConcurrent(t *testing.T) {
	v, _ := openTestVault(t)

	const workers = 8
	type initResult struct {
		pass []byte
		rec  string
		err  error
	}
	results := make([]initResult, workers)
	start := make(chan struct{})

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pass := []byte(fmt.Sprintf("FAKE-CONCURRENT-PASS-%d", idx))
			<-start
			rec, err := v.Init(pass)
			results[idx] = initResult{pass: pass, rec: rec, err: err}
		}(i)
	}
	close(start)
	wg.Wait()

	var (
		successes int
		conflicts int
		winPass   []byte
		winRec    string
	)
	for i, r := range results {
		switch {
		case r.err == nil:
			successes++
			winPass = r.pass
			winRec = r.rec
		case errors.Is(r.err, ErrAlreadyInitialized):
			conflicts++
		default:
			t.Errorf("worker %d retornou erro inesperado: %v", i, r.err)
		}
	}
	if successes != 1 || conflicts != workers-1 {
		t.Fatalf("Init concorrente: sucessos=%d, ErrAlreadyInitialized=%d (esperado 1 e %d)",
			successes, conflicts, workers-1)
	}
	if winRec == "" {
		t.Fatal("código de recuperação vencedor vazio")
	}

	idAfterInit, err := v.LocalIdentity()
	testkit.Must(t, err)

	// Bloqueia e confirma que o cofre desbloqueia com a senha vencedora e
	// preserva uma LocalIdentity válida e consistente no banco.
	v.Lock()
	testkit.Must(t, v.Unlock(winPass))

	idAfterUnlock, err := v.LocalIdentity()
	testkit.Must(t, err)
	if idAfterUnlock.String() != idAfterInit.String() {
		t.Fatal("LocalIdentity divergiu após Lock/Unlock")
	}
	if _, err := v.SigningPublicKey(); err != nil {
		t.Fatalf("SigningPublicKey após Lock/Unlock: %v", err)
	}

	v.Lock()
	testkit.Must(t, v.UnlockRecovery(winRec))
}

func TestVaultInitConcurrentSeparateHandles(t *testing.T) {
	db := testkit.TempDB(t, Migrations())
	dir := filepath.Join(t.TempDir(), "vault")

	v1, err := Open(dir, db)
	testkit.Must(t, err)
	v2, err := Open(dir, db)
	testkit.Must(t, err)

	vaults := []*Vault{v1, v2}
	type initResult struct {
		pass []byte
		err  error
	}
	results := make([]initResult, len(vaults))
	start := make(chan struct{})

	var wg sync.WaitGroup
	for i, v := range vaults {
		wg.Add(1)
		go func(idx int, v *Vault) {
			defer wg.Done()
			pass := []byte(fmt.Sprintf("FAKE-HANDLE-PASS-%d", idx))
			<-start
			_, err := v.Init(pass)
			results[idx] = initResult{pass: pass, err: err}
		}(i, v)
	}
	close(start)
	wg.Wait()

	var (
		successes int
		conflicts int
		winPass   []byte
	)
	for i, r := range results {
		switch {
		case r.err == nil:
			successes++
			winPass = r.pass
		case errors.Is(r.err, ErrAlreadyInitialized):
			conflicts++
		default:
			t.Errorf("handle %d retornou erro inesperado: %v", i, r.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("Init em handles distintos: sucessos=%d, ErrAlreadyInitialized=%d (esperado 1 e 1)",
			successes, conflicts)
	}

	v3, err := Open(dir, db)
	testkit.Must(t, err)
	testkit.Must(t, v3.Unlock(winPass))
	if _, err := v3.LocalIdentity(); err != nil {
		t.Fatalf("LocalIdentity em handle novo: %v", err)
	}
	if _, err := v3.SigningPublicKey(); err != nil {
		t.Fatalf("SigningPublicKey em handle novo: %v", err)
	}
}

func TestVaultInitRollbackPreservesExistingSecrets(t *testing.T) {
	ctx := testkit.Context(t)
	v, dir := openTestVault(t)

	var hookCalls atomic.Int32
	v.OnUnlock(func() {
		hookCalls.Add(1)
	})

	// Pré-popula system:signing-key para forçar falha de INSERT sem ON CONFLICT.
	sentinelNonce := bytes.Repeat([]byte{0x42}, 24)
	sentinelCT := []byte("FAKE-PREEXISTING-ROW")
	_, err := v.db.ExecContext(ctx,
		`INSERT INTO secrets (ref, nonce, ciphertext, updated_at) VALUES (?, ?, ?, ?)`,
		RefSigningKey, sentinelNonce, sentinelCT, time.Now().UnixMilli(),
	)
	testkit.Must(t, err)

	if _, err := v.Init([]byte("FAKE-ROLLBACK-PASS")); err == nil {
		t.Fatal("Init deveria falhar quando system:signing-key já existe")
	}

	// O vault.json criado por esta chamada deve ter sido removido.
	if v.Initialized() {
		t.Fatal("vault.json permaneceu no disco após erro no Init")
	}
	if _, err := os.Stat(filepath.Join(dir, VaultFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Stat(vault.json) = %v, esperado os.ErrNotExist", err)
	}
	if !v.Locked() {
		t.Fatal("cofre deveria continuar bloqueado após erro no Init")
	}
	if hookCalls.Load() != 0 {
		t.Fatalf("OnUnlock chamado %d vezes após Init com erro, esperado 0", hookCalls.Load())
	}

	// A ref inserida por esta chamada (RefAgeIdentity) foi desfeita na transação,
	// enquanto a linha pré-existente (RefSigningKey) permaneceu intacta.
	var ageCount int
	testkit.Must(t, v.db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM secrets WHERE ref = ?`, RefAgeIdentity,
	).Scan(&ageCount))
	if ageCount != 0 {
		t.Fatalf("RefAgeIdentity não foi desfeita: count=%d", ageCount)
	}

	var gotNonce, gotCT []byte
	testkit.Must(t, v.db.Read.QueryRowContext(ctx,
		`SELECT nonce, ciphertext FROM secrets WHERE ref = ?`, RefSigningKey,
	).Scan(&gotNonce, &gotCT))
	if !bytes.Equal(gotNonce, sentinelNonce) || !bytes.Equal(gotCT, sentinelCT) {
		t.Fatal("linha pré-existente de RefSigningKey foi alterada ou apagada pelo rollback do Init")
	}
}

func TestVaultInitRunsOnUnlockHooks(t *testing.T) {
	v, _ := openTestVault(t)

	var hookCalls atomic.Int32
	var lockedDuringHook atomic.Bool
	v.OnUnlock(func() {
		hookCalls.Add(1)
		if v.Locked() {
			lockedDuringHook.Store(true)
		}
	})

	pass := []byte("FAKE-INIT-HOOK-PASS")
	_, err := v.Init(pass)
	testkit.Must(t, err)

	if hookCalls.Load() != 1 {
		t.Fatalf("OnUnlock após Init = %d, esperado 1", hookCalls.Load())
	}
	if lockedDuringHook.Load() {
		t.Fatal("cofre ainda bloqueado dentro do gancho OnUnlock disparado pelo Init")
	}

	// Segundo Init falha e não deve disparar OnUnlock.
	if _, err := v.Init(pass); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("segundo Init: %v, esperado ErrAlreadyInitialized", err)
	}
	if hookCalls.Load() != 1 {
		t.Fatalf("OnUnlock após Init falho = %d, esperado 1", hookCalls.Load())
	}

	v.Lock()
	testkit.Must(t, v.Unlock(pass))
	if hookCalls.Load() != 2 {
		t.Fatalf("OnUnlock após Lock+Unlock = %d, esperado 2", hookCalls.Load())
	}
	if lockedDuringHook.Load() {
		t.Fatal("cofre ainda bloqueado dentro do gancho OnUnlock disparado pelo Unlock")
	}
}

func BenchmarkArgon2id(b *testing.B) {
	pass := []byte("FAKE-BENCH-PASSPHRASE")
	salt := []byte("0123456789abcdef")
	kdf := DefaultKDFParams()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		key := argon2.IDKey(pass, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, masterKeySize)
		if len(key) != masterKeySize {
			b.Fatal("tamanho inesperado")
		}
	}
}
