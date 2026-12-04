//go:build browser

package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/testkit/fakeimap"
	"github.com/carteiro-app/carteiro/internal/web"
)

// TestBrowser sobe o daemon completo (IMAP e Ollama falsos) e roda o roteiro
// tools/navegador/roteiro.mjs num Chrome de verdade. Em 2026-11-30 nenhum
// formulário da interface funcionava no Chrome e todos os testes em Go passavam:
// só um navegador manda os cabeçalhos que um navegador manda.
//
//	go test -tags browser -run TestBrowser ./internal/app/
//
// Precisa de node (>= 22) e do Chrome/Chromium (variável CHROME para o caminho).
func TestBrowser(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node não encontrado")
	}
	chrome := findChrome()
	if chrome == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("Chrome não encontrado na CI")
		}
		t.Skip("Chrome não encontrado")
	}

	const passphrase = "senha-mestra-navegador-2026"
	const addr, imapPass = "dono@example.com", "FAKE-IMAP-NAVEGADOR"
	now := time.Now()
	imapSrv := fakeimap.Start(t)
	testkit.Must(t, imapSrv.AddUser(addr, imapPass))
	due := now.AddDate(0, 0, 9).Format("02/01/2006")
	quote := "Sua fatura de R$ 249,90 vence em " + due + "."
	hostil := `<h2>Destaques</h2><p>Texto HTML visivel.</p><script>alert(1)</script>` +
		`<img src="http://127.0.0.1:9/rastreador.png" onerror="alert(2)">` +
		`<form action="http://127.0.0.1:9/roubo"><input name="x"></form>` +
		`<a href="https://exemplo.invalid/pagina">abrir pagina</a>` +
		`<iframe src="http://127.0.0.1:9/"></iframe>` +
		`<style>@import url(http://127.0.0.1:9/a.css); p{background:url(http://127.0.0.1:9/b.png)}</style>`
	for i, m := range [][]byte{
		testkit.NewMail().From("Banco Exemplo", "fatura@banco.example").To("Dono", addr).Subject("Boleto mensal").
			Date(now.Add(-2*time.Hour)).MessageID("n1@banco.example").Text("Olá!\n"+quote+"\n").
			Attach("boleto.pdf", "application/pdf", []byte("%PDF-1.4\n%%EOF\n")).Bytes(),
		testkit.NewMail().From("Revista", "news@revista.example").To("Dono", addr).Subject("Resumo semanal").
			Date(now.Add(-time.Hour)).MessageID("n2@revista.example").ListUnsubscribe("<mailto:sair@revista.example>").
			Text("Destaques da semana.").HTML(hostil).Bytes(),
		testkit.NewMail().From("Coordenação", "gerente@empresa.example").To("Dono", addr).Subject("Revisao do relatorio").
			Date(now.Add(-30 * time.Minute)).MessageID("n3@empresa.example").Text("Quando puder, revise o relatório.").Bytes(),
	} {
		_, err := imapSrv.Inject(addr, "INBOX", m, now.Add(-time.Duration(3-i)*time.Hour))
		testkit.Must(t, err)
	}

	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/tags" {
			_, _ = w.Write([]byte(`{"models":[{"name":"fake-model"}]}`))
			return
		}
		out, _ := json.Marshal(map[string]any{"summary": "Resumo de teste.", "folder": "financas", "priority": "normal",
			"priority_reason": "teste", "needs_reply": false, "language": "pt-BR", "deadlines": []map[string]any{{
				"title": "Pagar a fatura", "kind": "pagamento", "due_at": now.AddDate(0, 0, 9).Format("2006-01-02") + "T09:00:00-03:00",
				"all_day": true, "source_quote": quote, "amount_brl": 249.90, "confidence": 0.9}}})
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "fake-model", "done_reason": "stop",
			"message": map[string]string{"role": "assistant", "content": string(out)}})
	}))
	defer ollama.Close()

	cfg := testConfig(t)
	cfg.AI.OllamaURL, cfg.AI.OllamaModel = ollama.URL, "fake-model"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var logs syncBuffer
	a, err := StartWithOptions(ctx, cfg, Options{LogWriter: &logs, IMAPTLSConfig: imapSrv.TLSConfig()})
	testkit.Must(t, err)
	defer func() { cancel(); _ = a.Wait() }()
	_, err = a.Vault().Init([]byte(passphrase))
	testkit.Must(t, err)
	rec, _, err := secrets.GenerateBackupKey()
	testkit.Must(t, err)
	testkit.Must(t, a.DB().Settings().Set(ctx, web.SettingBackupRecipient, rec))
	a.Vault().Lock()
	testkit.Eventually(t, 5*time.Second, func() bool { _, e := os.Stat(cfg.SocketPath()); return e == nil }, "socket")
	testkit.Must(t, secrets.UnlockViaSocket(cfg.SocketPath(), []byte(passphrase)))
	testkit.Eventually(t, 5*time.Second, func() bool { return a.Unlocked() && a.Accounts() != nil && a.Syncer() != nil }, "desbloqueio")
	acct, err := a.Accounts().Add(ctx, accounts.Spec{Address: addr, DisplayName: "Conta de teste", Provider: core.ProviderIMAP,
		IMAPHost: imapSrv.Host(), IMAPPort: imapSrv.Port(), AuthKind: core.AuthAppPassword, Password: []byte(imapPass)})
	testkit.Must(t, err)
	_, err = a.Syncer().SyncAccount(ctx, acct.ID)
	testkit.Must(t, err)
	testkit.Eventually(t, 15*time.Second, func() bool {
		page, e := a.DB().Messages().Inbox(ctx, store.InboxQuery{Limit: 10})
		if e != nil || len(page.Items) != 3 {
			return false
		}
		for _, it := range page.Items {
			if it.AIStatus == core.AIPending {
				return false
			}
		}
		return true
	}, "análise dos e-mails")

	roteiro, err := filepath.Abs(filepath.Join("..", "..", "tools", "navegador", "roteiro.mjs"))
	testkit.Must(t, err)
	// Não é t.TempDir: os processos filhos do Chrome ainda gravam no perfil por
	// um instante depois do fim, e a limpeza falharia o teste.
	perfil, err := os.MkdirTemp("", "carteiro-navegador-")
	testkit.Must(t, err)
	defer func() {
		for range 20 {
			if os.RemoveAll(perfil) == nil {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
	}()
	cctx, ccancel := context.WithTimeout(ctx, 3*time.Minute)
	defer ccancel()
	cmd := exec.CommandContext(cctx, node, roteiro, "http://"+a.Addrs()[0], chrome, perfil)
	// A senha vai por variável, fora da lista de processos.
	cmd.Env = append(os.Environ(), "CARTEIRO_SENHA="+passphrase)
	out, err := cmd.CombinedOutput()
	t.Logf("roteiro:\n%s", out)
	if err != nil {
		t.Fatalf("roteiro do navegador falhou: %v", err)
	}
}

func findChrome() string {
	if c := os.Getenv("CHROME"); c != "" {
		return c
	}
	for _, n := range []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}
