package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/web"
)

// TestLogCanary garante que dados pessoais não chegam ao log.
func TestLogCanary(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, "debug")
	log.Info("mensagem recebida de fulano@exemplo.com",
		"account_id", 7,
		"subject", "CANARIO-ASSUNTO",
		"from", "canario@exemplo.com",
		"body", "CANARIO-CORPO",
		"token", "CANARIO-TOKEN",
		"err", errors.New("auth falhou para canario2@exemplo.com.br"),
		slog.Group("req", "prompt", "CANARIO-PROMPT", "status", "ok"),
	)
	log.With("password", "CANARIO-SENHA").WithGroup("g").Warn("x", "dur_ms", 12)
	out := buf.String()
	for _, leak := range []string{"CANARIO", "fulano@", "canario@", "canario2@"} {
		if strings.Contains(out, leak) {
			t.Fatalf("vazou %q no log:\n%s", leak, out)
		}
	}
	for _, want := range []string{"account_id=7", "[omitido]", "[e-mail]", "dur_ms=12", "status=ok"} {
		if !strings.Contains(out, want) {
			t.Fatalf("faltou %q no log:\n%s", want, out)
		}
	}
}

func TestLogLevel(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(&buf, "warn")
	log.Info("não aparece")
	log.Warn("aparece")
	if strings.Contains(buf.String(), "não aparece") || !strings.Contains(buf.String(), "aparece") {
		t.Fatalf("nível: %s", buf.String())
	}
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("o daemon recusa rodar como root")
	}
	c := config.Defaults()
	c.Data.Dir = filepath.Join(t.TempDir(), "dados")
	c.Backup.LocalDir = filepath.Join(c.Data.Dir, "backup")
	c.Server.Listen = []string{"127.0.0.1:0"}
	c.Log.Level = "error"
	return c
}

func TestStartServesHealthzAndShutsDown(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	addrs := a.Addrs()
	if len(addrs) != 1 || !strings.HasPrefix(addrs[0], "127.0.0.1:") {
		t.Fatalf("endereços: %v", addrs)
	}
	res, err := http.Get("http://" + addrs[0] + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(body) != `{"status":"ok"}` {
		t.Fatalf("healthz: %d %s", res.StatusCode, body)
	}
	// O diretório de dados nasce 0700 e o banco 0600.
	fi, err := os.Stat(cfg.Data.Dir)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("diretório de dados: %v %v", fi.Mode(), err)
	}
	fi, err = os.Stat(cfg.DBPath())
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("banco: %v %v", fi.Mode(), err)
	}
	applied, err := a.DB().Applied(ctx, "scheduler")
	if err != nil || len(applied) == 0 {
		t.Fatalf("migrações do scheduler: %v %v", applied, err)
	}

	cancel()
	done := make(chan error, 1)
	go func() { done <- a.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Wait = %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("desligamento não terminou")
	}
	if _, err := http.Get("http://" + addrs[0] + "/healthz"); err == nil {
		t.Fatal("servidor ainda responde depois do desligamento")
	}
}

func TestStartRefusesOpenDataDir(t *testing.T) {
	cfg := testConfig(t)
	if err := os.MkdirAll(cfg.Data.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg.Data.Dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "recusado") {
		t.Fatalf("Start com diretório 0755 = %v", err)
	}
}

func TestStartRefusesAnyBind(t *testing.T) {
	cfg := testConfig(t)
	cfg.Server.Listen = []string{"0.0.0.0:0"}
	if _, err := Start(context.Background(), cfg); err == nil {
		t.Fatal("Start aceitou 0.0.0.0 sem allow_any_bind")
	}
}

func TestLockedLifecycleAndSocketUnlock(t *testing.T) {
	cfg := testConfig(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	a, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = a.Wait()
	}()

	// Enquanto o cofre está trancado, nenhum worker ou serviço dependente sobe.
	if a.Unlocked() {
		t.Fatal("app não deveria iniciar desbloqueado")
	}
	if a.Blobs() != nil || a.Accounts() != nil || a.Syncer() != nil || a.Analyzer() != nil || a.Dispatcher() != nil || a.BackupRunner() != nil {
		t.Fatal("serviços internos não deveriam ser inicializados enquanto bloqueado")
	}

	// Inicializa o cofre, grava destinatário de backup, tranca e desbloqueia via socket.
	const pass = "senha-ciclo-vida-123456"
	if _, err := a.Vault().Init([]byte(pass)); err != nil {
		t.Fatal(err)
	}
	rec, _, err := secrets.GenerateBackupKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.DB().Settings().Set(ctx, web.SettingBackupRecipient, rec); err != nil {
		t.Fatal(err)
	}
	a.Vault().Lock()

	testkit.Eventually(t, 5*time.Second, func() bool {
		_, err := os.Stat(cfg.SocketPath())
		return err == nil
	}, "socket de desbloqueio não apareceu")

	if err := secrets.UnlockViaSocket(cfg.SocketPath(), []byte(pass)); err != nil {
		t.Fatalf("UnlockViaSocket: %v", err)
	}

	testkit.Eventually(t, 5*time.Second, func() bool {
		return a.Unlocked() && a.Blobs() != nil && a.Accounts() != nil && a.Syncer() != nil && a.BackupRunner() != nil
	}, "workers não iniciaram após desbloqueio pelo socket")

	// Desbloqueio repetido é idempotente e mantém as mesmas instâncias.
	blobsBefore := a.Blobs()
	if err := secrets.UnlockViaSocket(cfg.SocketPath(), []byte(pass)); err != nil {
		t.Fatalf("segundo UnlockViaSocket: %v", err)
	}
	if a.Blobs() != blobsBefore {
		t.Fatal("OnUnlock não foi idempotente")
	}
}
