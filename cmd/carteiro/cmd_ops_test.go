package main

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/app"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// answers devolve as respostas em ordem; pedir mais do que o previsto falha.
func answers(t *testing.T, vals ...string) *env {
	t.Helper()
	return &env{readSecret: func(prompt string) ([]byte, error) {
		if len(vals) == 0 {
			t.Errorf("segredo pedido sem necessidade: %q", prompt)
			return nil, context.Canceled
		}
		v := vals[0]
		vals = vals[1:]
		return []byte(v), nil
	}}
}

const opsPass = "senha-mestra-ops-2026"

func initOps(t *testing.T, extra string) (cfgPath, dataDir, initOut string) {
	t.Helper()
	cfgPath, dataDir = writeTestConfigFile(t, extra)
	code, out, errs := runCmdWithEnv(t, context.Background(), answers(t, opsPass, opsPass), "-config", cfgPath, "init")
	if code != 0 {
		t.Fatalf("init falhou (%d): %s", code, errs)
	}
	return cfgPath, dataDir, out
}

func openOpsDB(t *testing.T, dataDir string) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(dataDir, "carteiro.db"), app.AllMigrations()...)
	testkit.Must(t, err)
	return db
}

func TestVaultPasswdAndRecover(t *testing.T) {
	ctx := context.Background()
	cfgPath, _, out := initOps(t, "")
	rec := regexp.MustCompile(`[A-Z2-7]{4}(-[A-Z2-7]{4}){12}`).FindString(out)
	if rec == "" {
		t.Fatal("código de recuperação não encontrado na saída do init")
	}
	const second, third = "segunda-senha-2026", "terceira-senha-2026"

	if code, _, _ := runCmdWithEnv(t, ctx, answers(t, "errada", second, second), "-config", cfgPath, "vault", "passwd"); code == 0 {
		t.Fatal("vault passwd aceitou a senha atual errada")
	}
	if code, _, errs := runCmdWithEnv(t, ctx, answers(t, opsPass, second, second), "-config", cfgPath, "vault", "passwd"); code != 0 {
		t.Fatalf("vault passwd: %s", errs)
	}
	if code, _, _ := runCmdWithEnv(t, ctx, answers(t, "AAAA-BBBB", third, third), "-config", cfgPath, "vault", "recover"); code == 0 {
		t.Fatal("vault recover aceitou código errado")
	}
	// -config também antes do subcomando de segundo nível.
	code, out, errs := runCmdWithEnv(t, ctx, answers(t, strings.ToLower(rec), third, third), "vault", "-config", cfgPath, "recover")
	if code != 0 {
		t.Fatalf("vault recover: %s", errs)
	}
	for _, s := range []string{rec, second, third} {
		if strings.Contains(out+errs, s) {
			t.Fatal("segredo apareceu na saída")
		}
	}
	// A senha anterior não vale mais; a nova vale.
	if code, _, _ := runCmdWithEnv(t, ctx, answers(t, second, opsPass, opsPass), "-config", cfgPath, "vault", "passwd"); code == 0 {
		t.Fatal("senha antiga ainda vale")
	}
	if code, _, errs := runCmdWithEnv(t, ctx, answers(t, third, opsPass, opsPass), "-config", cfgPath, "vault", "passwd"); code != 0 {
		t.Fatalf("senha nova recusada: %s", errs)
	}
}

func TestAccountEnableDisableCloudStatusAndRetry(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir, _ := initOps(t, "")
	db := openOpsDB(t, dataDir)
	id, err := db.Accounts().Create(ctx, core.Account{Address: "dono@example.com", Username: "dono_example.com",
		Provider: core.ProviderIMAP, AuthKind: core.AuthAppPassword, SecretRef: "account:1:password", Status: accounts.StatusOK, Enabled: true})
	testkit.Must(t, err)
	fid, err := db.Folders().Upsert(ctx, core.Folder{AccountID: id, Name: "INBOX"})
	testkit.Must(t, err)
	for i, st := range []string{core.AIFailed, core.AIPending, core.AIDone} {
		_, _, err = db.Messages().Upsert(ctx, &core.Message{AccountID: id, FolderID: fid, UID: uint32(i + 1), Subject: "m", Date: time.Now(), AIStatus: st})
		testkit.Must(t, err)
	}
	testkit.Must(t, db.Close())

	for _, step := range []struct {
		args []string
		want string
	}{
		{[]string{"account", "disable", "1"}, "desativada"},
		{[]string{"account", "cloud-ai", "1", "on"}, "IA em nuvem ativada"},
		{[]string{"status"}, "dono@example.com"},
		{[]string{"ai", "retry"}, "Reenfileirada(s) 2"},
		{[]string{"account", "enable", "1"}, "ativada"},
	} {
		code, out, errs := runCmdWithEnv(t, ctx, answers(t), append([]string{"-config", cfgPath}, step.args...)...)
		if code != 0 || !strings.Contains(out, step.want) {
			t.Fatalf("%v: code=%d out=%q err=%q", step.args, code, out, errs)
		}
	}
	db = openOpsDB(t, dataDir)
	defer func() { _ = db.Close() }()
	acct, err := db.Accounts().Get(ctx, id)
	testkit.Must(t, err)
	if !acct.Enabled || !acct.AllowCloudAI {
		t.Fatalf("opções não gravadas: %+v", acct)
	}
	var queued int
	testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE kind = 'ai.analyze' AND state = 'queued'`).Scan(&queued))
	if queued != 2 {
		t.Fatalf("jobs de IA na fila = %d", queued)
	}

	for _, bad := range [][]string{{"account", "enable", "x"}, {"account", "cloud-ai", "1", "talvez"}, {"account", "disable", "99"}, {"ai"}} {
		if code, _, _ := runCmdWithEnv(t, ctx, answers(t), append([]string{"-config", cfgPath}, bad...)...); code == 0 {
			t.Errorf("%v deveria falhar", bad)
		}
	}
}

// Um client_secret vindo de referência interna seria mandado ao Google.
func TestClientSecretRefOnlyOAuth(t *testing.T) {
	ctx := context.Background()
	cfgPath, _, _ := initOps(t, "")
	for _, ref := range []string{"system:age-identity", "system:signing-key", "account:1:password", "drive:google:token", "oauth:", "oauth:a b"} {
		for _, cmd := range [][]string{
			{"auth", "google", "--account", "1", "--client-id", "x"},
			{"drive", "connect", "--client-id", "x"},
		} {
			code, _, errs := runCmdWithEnv(t, ctx, answers(t), append(append([]string{"-config", cfgPath}, cmd...), "--client-secret-ref", ref)...)
			if code != 2 || !strings.Contains(errs, "oauth:") {
				t.Errorf("%v %q: code=%d err=%q", cmd, ref, code, errs)
			}
		}
	}
}

func TestUnlockWithoutDaemonDoesNotAskPassword(t *testing.T) {
	cfgPath, _, _ := initOps(t, "")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	code, _, errs := runCmdWithEnv(t, ctx, answers(t), "-config", cfgPath, "unlock")
	if code == 0 || !strings.Contains(errs, "daemon não está no ar") {
		t.Fatalf("unlock sem daemon: code=%d err=%q", code, errs)
	}
}

func TestInitKeepsConfiguredRecipient(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	// [backup] é a última tabela da config de teste.
	_, dataDir, out := initOps(t, "recipient = \""+id.Recipient().String()+"\"\n")
	if strings.Contains(out, "AGE-SECRET-KEY-") {
		t.Fatal("init gerou uma segunda chave de backup")
	}
	db := openOpsDB(t, dataDir)
	defer func() { _ = db.Close() }()
	var got string
	testkit.Must(t, db.Read.QueryRowContext(context.Background(), `SELECT value FROM settings WHERE key = 'backup.recipient'`).Scan(&got))
	if !strings.Contains(got, id.Recipient().String()) {
		t.Fatalf("destinatário gravado = %q", got)
	}
}

func TestRestoreDirFlag(t *testing.T) {
	ctx := context.Background()
	cfgPath, _, _ := initOps(t, "")
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	idFile := filepath.Join(t.TempDir(), "id.txt")
	testkit.Must(t, os.WriteFile(idFile, []byte(id.String()+"\n"), 0o600))
	pub := base64.StdEncoding.EncodeToString(make([]byte, 32))
	base := []string{"-config", cfgPath, "restore", "--account", "u", "--to", t.TempDir(), "--identity", idFile, "--signing-pubkey", pub}
	if code, _, errs := runCmdWithEnv(t, ctx, answers(t), append(base, "--from", "drive", "--dir", "/x")...); code != 2 || !strings.Contains(errs, "--from local") {
		t.Fatalf("--dir com drive: code=%d err=%q", code, errs)
	}
	if code, _, errs := runCmdWithEnv(t, ctx, answers(t), append(base, "--from", "local", "--dir", filepath.Join(t.TempDir(), "nada"))...); code != 1 || !strings.Contains(errs, "não é uma pasta") {
		t.Fatalf("--dir inexistente: code=%d err=%q", code, errs)
	}
}
