package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/app"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func runCmd(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func runCmdWithEnv(t *testing.T, ctx context.Context, e *env, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	e.stdout = &out
	e.stderr = &errb
	code := runWithEnv(ctx, args, e)
	return code, out.String(), errb.String()
}

func writeTestConfigFile(t *testing.T, extra string) (cfgPath, dataDir string) {
	t.Helper()
	dir := t.TempDir()
	dataDir = filepath.Join(dir, "dados")
	backupDir := filepath.Join(dir, "backup")
	cfgPath = filepath.Join(dir, "config.toml")
	content := fmt.Sprintf("[server]\nlisten = [\"127.0.0.1:0\"]\n\n[data]\ndir = %q\n\n[backup]\nlocal_dir = %q\n\n%s\n",
		dataDir, backupDir, extra)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath, dataDir
}

func TestVersion(t *testing.T) {
	code, out, _ := runCmd(t, "version")
	if code != 0 || !strings.HasPrefix(out, "carteiro dev (") {
		t.Fatalf("version: %d %q", code, out)
	}
}

func TestHelpListsAllCommands(t *testing.T) {
	code, out, _ := runCmd(t, "help")
	if code != 0 {
		t.Fatalf("help: %d", code)
	}
	for _, c := range []string{"serve", "version", "config", "init", "unlock", "account", "auth", "drive",
		"sync", "backup", "restore", "watch", "secret", "eval"} {
		if !strings.Contains(out, "  "+c+" ") {
			t.Errorf("help sem %q:\n%s", c, out)
		}
	}
	if code, _, _ := runCmd(t); code != 2 {
		t.Errorf("sem comando: %d", code)
	}
	if code, _, errs := runCmd(t, "voar"); code != 2 || !strings.Contains(errs, "desconhecido") {
		t.Errorf("comando desconhecido: %d %q", code, errs)
	}
}

func TestConfigExampleAndCheck(t *testing.T) {
	code, out, _ := runCmd(t, "config", "example")
	if code != 0 || !strings.Contains(out, "[server]") || !strings.Contains(out, "_ref") {
		t.Fatalf("config example: %d", code)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	cfg := out + "\n"
	cfg = strings.Replace(cfg, `# dir = "~/.local/share/carteiro"`, `dir = "`+filepath.Join(dir, "dados")+`"`, 1)
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCmd(t, "-config", path, "config", "check")
	if code != 0 || !strings.Contains(out, "configuração válida: "+path) {
		t.Fatalf("config check: %d %q %q", code, out, errs)
	}
	// -config depois do subcomando também vale.
	if code, _, errs := runCmd(t, "config", "-config", path, "check"); code != 0 {
		t.Fatalf("config -config check: %d %q", code, errs)
	}

	bad := filepath.Join(dir, "ruim.toml")
	if err := os.WriteFile(bad, []byte("[server]\nlisten = [\"0.0.0.0:80\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCmd(t, "-config", bad, "config", "check"); code != 1 || !strings.Contains(errs, "allow_any_bind") {
		t.Fatalf("config inválida: %d %q", code, errs)
	}
	secret := filepath.Join(dir, "segredo.toml")
	if err := os.WriteFile(secret, []byte("[ai.openai]\napi_key = \"sk-x\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := runCmd(t, "-config", secret, "config", "check"); code != 1 || !strings.Contains(errs, "segredos") {
		t.Fatalf("segredo no arquivo: %d %q", code, errs)
	}
	if code, _, _ := runCmd(t, "-config", filepath.Join(dir, "nao-existe.toml"), "config", "check"); code != 1 {
		t.Fatal("-config inexistente deveria falhar")
	}
	if code, _, _ := runCmd(t, "config"); code != 2 {
		t.Fatal("config sem subcomando deveria falhar")
	}
}

func TestInitAndAccountLifecycle(t *testing.T) {
	cfgPath, dataDir := writeTestConfigFile(t, "")
	pass := "senha-mestra-cli-teste-2026"

	// Init lê senha duas vezes e gera código de recuperação, chave de backup e repo local.
	prompts := 0
	e := &env{
		readSecret: func(prompt string) ([]byte, error) {
			prompts++
			return []byte(pass), nil
		},
	}
	code, out, errs := runCmdWithEnv(t, context.Background(), e, "-config", cfgPath, "init")
	if code != 0 {
		t.Fatalf("init falhou (%d): %s", code, errs)
	}
	if prompts != 2 {
		t.Fatalf("init deveria pedir a senha 2 vezes, pediu %d", prompts)
	}
	for _, want := range []string{"AGE-SECRET-KEY-", "age1", "APENAS UMA VEZ", "Chave pública de assinatura", "ed25519:", "--signing-pubkey"} {
		if !strings.Contains(out, want) {
			t.Errorf("saída do init sem %q:\n%s", want, out)
		}
	}
	// Verifica que o repositório de backup local foi criado.
	repoFile := filepath.Join(filepath.Dir(dataDir), "backup", "Carteiro", "repo.json")
	if _, err := os.Stat(repoFile); err != nil {
		t.Fatalf("repo.json local não criado em %s: %v", repoFile, err)
	}

	// backup key desbloqueia o cofre e exibe a mesma chave pública e impressão digital.
	eKey := &env{
		readSecret: func(string) ([]byte, error) { return []byte(pass), nil },
	}
	code, keyOut, errs := runCmdWithEnv(t, context.Background(), eKey, "-config", cfgPath, "backup", "key")
	if code != 0 {
		t.Fatalf("backup key falhou (%d): %s", code, errs)
	}
	for _, want := range []string{"Chave pública de assinatura", "ed25519:", "--signing-pubkey"} {
		if !strings.Contains(keyOut, want) {
			t.Errorf("saída do backup key sem %q:\n%s", want, keyOut)
		}
	}

	// Adiciona conta com senha de app lida via TTY (injetado).
	secretsQueue := []string{pass, "senha-de-app-imap"}
	e2 := &env{
		readSecret: func(string) ([]byte, error) {
			v := secretsQueue[0]
			secretsQueue = secretsQueue[1:]
			return []byte(v), nil
		},
	}
	code, out, errs = runCmdWithEnv(t, context.Background(), e2,
		"-config", cfgPath, "account", "add",
		"--address", "teste@example.com",
		"--provider", "imap",
		"--host", "imap.example.com",
		"--port", "993",
		"--auth", "app_password",
	)
	if code != 0 || !strings.Contains(out, "teste@example.com") {
		t.Fatalf("account add: %d out=%q err=%q", code, out, errs)
	}

	// Lista contas sem precisar desbloquear o cofre.
	code, out, errs = runCmd(t, "-config", cfgPath, "account", "list")
	if code != 0 || !strings.Contains(out, "teste@example.com") {
		t.Fatalf("account list: %d out=%q err=%q", code, out, errs)
	}

	// Remove a conta 1.
	e3 := &env{
		readSecret: func(string) ([]byte, error) { return []byte(pass), nil },
	}
	code, out, errs = runCmdWithEnv(t, context.Background(), e3, "-config", cfgPath, "account", "remove", "1")
	if code != 0 || !strings.Contains(out, "removida") {
		t.Fatalf("account remove: %d out=%q err=%q", code, out, errs)
	}
}

func TestSecretFilesRequire0600(t *testing.T) {
	cfgPath, _ := writeTestConfigFile(t, "")
	dir := t.TempDir()

	badPass := filepath.Join(dir, "pass.txt")
	if err := os.WriteFile(badPass, []byte("segredo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badPass, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := runCmd(t, "-config", cfgPath, "init", "--passphrase-file", badPass)
	if code != 1 || !strings.Contains(errs, "permissões inseguras") {
		t.Fatalf("init deveria recusar --passphrase-file 0644: code=%d err=%q", code, errs)
	}

	badID := filepath.Join(dir, "id.txt")
	if err := os.WriteFile(badID, []byte("AGE-SECRET-KEY-1QQQQQQ\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(badID, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs = runCmd(t, "-config", cfgPath, "restore",
		"--from", "local", "--account", "dono", "--to", filepath.Join(dir, "out"), "--identity", badID)
	if code != 1 || !strings.Contains(errs, "permissões inseguras") {
		t.Fatalf("restore deveria recusar --identity 0644: code=%d err=%q", code, errs)
	}
}

func TestRestoreSigningKeyFlags(t *testing.T) {
	cfgPath, _ := writeTestConfigFile(t, "")
	dir := t.TempDir()
	base := []string{"-config", cfgPath, "restore",
		"--from", "local", "--account", "dono", "--to", filepath.Join(dir, "out"), "--identity", filepath.Join(dir, "id.txt")}

	code, _, errs := runCmd(t, append(append([]string{}, base...), "--signing-pubkey", "nao-e-uma-chave")...)
	if code != 2 || !strings.Contains(errs, "--signing-pubkey") {
		t.Fatalf("restore deveria recusar --signing-pubkey inválida: code=%d err=%q", code, errs)
	}

	validKey := strings.Repeat("ab", 32) // 32 bytes em hex
	code, _, errs = runCmd(t, append(append([]string{}, base...), "--signing-pubkey", validKey, "--trust-repo-key")...)
	if code != 2 || !strings.Contains(errs, "não os dois") {
		t.Fatalf("restore deveria recusar --signing-pubkey junto com --trust-repo-key: code=%d err=%q", code, errs)
	}
}

func TestSyncFailsWhenDaemonIsServing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("o daemon recusa rodar como root")
	}
	cfgPath, dataDir := writeTestConfigFile(t, "")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := app.Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = a.Wait()
	}()

	sock := filepath.Join(dataDir, "unlock.sock")
	testkit.Eventually(t, 5*time.Second, func() bool {
		_, err := os.Stat(sock)
		return err == nil
	}, "aguardando socket do daemon")

	code, _, errs := runCmd(t, "-config", cfgPath, "sync")
	if code != 1 || !strings.Contains(errs, "já está servindo") {
		t.Fatalf("sync com daemon ativo deveria falhar claramente: code=%d err=%q", code, errs)
	}

	code, _, errs = runCmd(t, "-config", cfgPath, "backup", "run")
	if code != 1 || !strings.Contains(errs, "já está servindo") {
		t.Fatalf("backup run com daemon ativo deveria falhar claramente: code=%d err=%q", code, errs)
	}
}

func TestWatchAlertsDownAndRecovery(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(false)

	healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if healthy.Load() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer healthSrv.Close()

	var (
		mu   sync.Mutex
		sent []string
	)
	ntfySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, r.Header.Get("Title")+" | "+string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer ntfySrv.Close()

	cfgPath, _ := writeTestConfigFile(t, fmt.Sprintf("[notify]\nntfy_url = %q\nntfy_topic = \"watch-test\"\n", ntfySrv.URL))

	clk := testkit.NewFakeClock(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan int, 1)
	var out, errb bytes.Buffer
	e := &env{
		stdout: &out,
		stderr: &errb,
		clock:  clk,
	}
	go func() {
		done <- runWithEnv(ctx, []string{"-config", cfgPath, "watch", "--url", healthSrv.URL, "--after", "30m", "--interval", "10m"}, e)
	}()

	// 1ª falha em t=0; avança 30 min -> dispara alerta de queda.
	clk.BlockUntilWaiters(t, 1)
	clk.Advance(30 * time.Minute)
	testkit.Eventually(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sent) >= 1
	}, "aguardando alerta de queda no ntfy")

	// Volta a responder 200; avança 10 min -> dispara alerta de recuperação.
	healthy.Store(true)
	clk.BlockUntilWaiters(t, 1)
	clk.Advance(10 * time.Minute)
	testkit.Eventually(t, 5*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(sent) >= 2
	}, "aguardando alerta de recuperação no ntfy")

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("watch encerrou com código %d: %s", code, errb.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watch não encerrou ao cancelar contexto")
	}

	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(sent[0], "fora do ar") {
		t.Errorf("primeiro alerta deveria ser de queda: %q", sent[0])
	}
	if !strings.Contains(sent[1], "voltou") {
		t.Errorf("segundo alerta deveria ser de recuperação: %q", sent[1])
	}
}

func TestEvalDeterministic(t *testing.T) {
	cfgPath, _ := writeTestConfigFile(t, "")
	dsPath := filepath.Join(t.TempDir(), "eval.jsonl")
	ds := `{"id":"e1","from":"fatura@nubank.com.br","subject":"Sua fatura vence amanhã","body":"Sua fatura de R$ 150,00 vence amanhã.","date":"2026-11-10T10:00:00-03:00","expected_folder":"financas","expected_priority":"urgente","expected_deadlines":[{"kind":"pagamento","due_at":"2026-11-11"}]}
{"id":"e2","from":"news@blog.example","subject":"Newsletter semanal","body":"Artigos novos.","date":"2026-11-10T10:00:00-03:00","is_bulk":true,"expected_folder":"newsletters","expected_priority":"baixa"}
`
	if err := os.WriteFile(dsPath, []byte(ds), 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errs := runCmd(t, "-config", cfgPath, "eval", "--provider", "none", "--dataset", dsPath)
	if code != 0 {
		t.Fatalf("eval falhou (%d): %s", code, errs)
	}
	for _, want := range []string{"Total de casos:", "Acurácia de pasta:", "Bypasses injeção:"} {
		if !strings.Contains(out, want) {
			t.Errorf("saída do eval sem %q:\n%s", want, out)
		}
	}
}
