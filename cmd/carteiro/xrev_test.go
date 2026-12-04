package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// Quem troca a senha mestra por suspeita de vazamento não pode deixar um
// cookie roubado da interface web valendo.
func TestVaultPasswdEndsWebSessions(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir, _ := initOps(t, "")
	db := openOpsDB(t, dataDir)
	_, err := db.ExecContext(ctx, `INSERT INTO sessions (token_hash, csrf_token, created_at, last_seen_at, expires_at)
		VALUES ('FAKE-hash', 'FAKE-csrf', 1, 1, 9999999999999)`)
	testkit.Must(t, err)
	testkit.Must(t, db.Close())

	if code, _, errs := runCmdWithEnv(t, ctx, answers(t, opsPass, "outra-senha-2026", "outra-senha-2026"), "-config", cfgPath, "vault", "passwd"); code != 0 {
		t.Fatalf("vault passwd: %s", errs)
	}
	db = openOpsDB(t, dataDir)
	defer func() { _ = db.Close() }()
	var n int
	testkit.Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&n))
	if n != 0 {
		t.Fatalf("sessões abertas depois de trocar a senha: %d", n)
	}
}

// Binário novo com o daemon antigo no ar: a CLI não migra o banco embaixo dele.
func TestCLIDoesNotMigrateUnderRunningDaemon(t *testing.T) {
	ctx := context.Background()
	cfgPath, dataDir, _ := initOps(t, "")
	db := openOpsDB(t, dataDir)
	_, err := db.ExecContext(ctx, `DELETE FROM schema_migrations WHERE module = 'notify' AND version = 501`)
	testkit.Must(t, err)
	testkit.Must(t, db.Close())

	ln, err := net.Listen("unix", filepath.Join(dataDir, "unlock.sock"))
	testkit.Must(t, err)
	defer func() { _ = ln.Close() }()

	code, _, errs := runCmd(t, "-config", cfgPath, "status")
	if code == 0 || !strings.Contains(errs, "versão anterior") {
		t.Fatalf("status com daemon antigo: código %d, %q", code, errs)
	}
	raw, err := store.Open(ctx, filepath.Join(dataDir, "carteiro.db"))
	testkit.Must(t, err)
	defer func() { _ = raw.Close() }()
	var n int
	testkit.Must(t, raw.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE module = 'notify' AND version = 501`).Scan(&n))
	if n != 0 {
		t.Fatal("a CLI aplicou migração com o daemon no ar")
	}
}

// Uma linha errada fora de [data] não impede consultar nem recuperar o acesso;
// os comandos que mexem em dados continuam exigindo a config válida.
func TestRecoveryCommandsTolerateUnrelatedConfigErrors(t *testing.T) {
	ctx := context.Background()
	cfgPath, _, _ := initOps(t, "")
	f, err := os.OpenFile(cfgPath, os.O_APPEND|os.O_WRONLY, 0)
	testkit.Must(t, err)
	_, err = f.WriteString("\n[sync]\nmax_conns_per_account = 1\n")
	testkit.Must(t, err)
	testkit.Must(t, f.Close())

	code, out, errs := runCmd(t, "-config", cfgPath, "status")
	if code != 0 || !strings.Contains(errs, "aviso: a configuração tem problemas") || !strings.Contains(out, "Daemon:") {
		t.Fatalf("status deveria seguir com aviso: %d %q %q", code, out, errs)
	}
	if code, _, errs := runCmdWithEnv(t, ctx, answers(t, opsPass, "outra-senha-2026", "outra-senha-2026"), "-config", cfgPath, "vault", "passwd"); code != 0 {
		t.Fatalf("vault passwd recusado por erro fora de [data]: %s", errs)
	}
	if code, _, errs := runCmd(t, "-config", cfgPath, "backup", "run"); code == 0 || !strings.Contains(errs, "configuração inválida") {
		t.Fatalf("backup run deveria exigir a config válida: %d %q", code, errs)
	}
}
