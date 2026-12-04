package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/web"
)

type stubBackupWithVerifications struct {
	runs          []core.BackupRun
	verifications []backup.VerificationResult
}

func (b *stubBackupWithVerifications) ListRuns(_ context.Context, limit int) ([]core.BackupRun, error) {
	if limit > 0 && len(b.runs) > limit {
		return append([]core.BackupRun(nil), b.runs[:limit]...), nil
	}
	return append([]core.BackupRun(nil), b.runs...), nil
}

func (b *stubBackupWithVerifications) Run(_ context.Context) ([]core.BackupRun, error) {
	return nil, nil
}

func (b *stubBackupWithVerifications) ListVerifications(_ context.Context, limit int) ([]backup.VerificationResult, error) {
	if limit > 0 && len(b.verifications) > limit {
		return append([]backup.VerificationResult(nil), b.verifications[:limit]...), nil
	}
	return append([]backup.VerificationResult(nil), b.verifications...), nil
}

type stubNotifierResults struct {
	results []web.ChannelResult
	err     error
}

func (n *stubNotifierResults) PeekAction(_ context.Context, _ string) (web.ActionInfo, error) {
	return web.ActionInfo{}, core.ErrNotFound
}

func (n *stubNotifierResults) ApplyAction(_ context.Context, _ string) error {
	return core.ErrNotFound
}

func (n *stubNotifierResults) SendTest(_ context.Context) ([]web.ChannelResult, error) {
	return append([]web.ChannelResult(nil), n.results...), n.err
}

// Item 1: múltiplos aparelhos, teto de 10 sessões e limpeza só das vencidas.
func TestMultiDeviceSessionsAndCap(t *testing.T) {
	e := newEnv(t, true, false)
	ctx := testkit.Context(t)

	sidA, _ := e.login()
	e.clock.Advance(time.Second)
	sidB, _ := e.login()

	// Entrar no aparelho B não pode derrubar o aparelho A.
	for name, sid := range map[string]*http.Cookie{"A": sidA, "B": sidB} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.AddCookie(sid)
		if rec := e.do(req); rec.Code != http.StatusOK {
			t.Fatalf("sessão %s derrubada após novo login: status=%d", name, rec.Code)
		}
	}

	// Cria mais 10 sessões (total 12): só as 10 mais novas podem permanecer.
	allCookies := []*http.Cookie{sidA, sidB}
	for i := 0; i < 10; i++ {
		e.clock.Advance(time.Second)
		sid, _ := e.login()
		allCookies = append(allCookies, sid)
	}

	var count int
	testkit.Must(t, e.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&count))
	if count != 10 {
		t.Fatalf("total de sessões no banco = %d, quer 10", count)
	}

	// As 2 mais antigas foram descartadas.
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.AddCookie(allCookies[i])
		if rec := e.do(req); rec.Code != http.StatusSeeOther {
			t.Errorf("sessão antiga %d deveria ter sido descartada, status=%d", i, rec.Code)
		}
	}
	// As 10 mais recentes seguem válidas.
	for i := 2; i < len(allCookies); i++ {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
		req.AddCookie(allCookies[i])
		if rec := e.do(req); rec.Code != http.StatusOK {
			t.Errorf("sessão recente %d deveria continuar válida, status=%d", i, rec.Code)
		}
	}

	// Após vencerem (>12h sem atividade), um novo login limpa todas as vencidas.
	e.clock.Advance(13 * time.Hour)
	_, _ = e.login()
	testkit.Must(t, e.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&count))
	if count != 1 {
		t.Fatalf("sessões após expiração + novo login = %d, quer 1", count)
	}
}

// Item 1: last_seen persistido com no máximo 1 gravação por minuto e sobrevive a reinício.
func TestSessionLastSeenPersistThrottledAndSurvivesRestart(t *testing.T) {
	e := newEnv(t, true, false)
	ctx := testkit.Context(t)
	sid, _ := e.login()

	readLastSeen := func() int64 {
		t.Helper()
		var ts int64
		testkit.Must(t, e.db.Read.QueryRowContext(ctx, `SELECT last_seen_at FROM sessions LIMIT 1`).Scan(&ts))
		return ts
	}

	initial := readLastSeen()

	// Menos de 1 minuto: não grava no banco.
	e.clock.Advance(30 * time.Second)
	req1 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req1.AddCookie(sid)
	if rec := e.do(req1); rec.Code != http.StatusOK {
		t.Fatalf("GET / aos 30s = %d", rec.Code)
	}
	if got := readLastSeen(); got != initial {
		t.Fatalf("last_seen_at gravado antes de 1 minuto: %d -> %d", initial, got)
	}

	// Passou 1 minuto desde a última gravação: persiste.
	e.clock.Advance(31 * time.Second)
	req2 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req2.AddCookie(sid)
	if rec := e.do(req2); rec.Code != http.StatusOK {
		t.Fatalf("GET / aos 61s = %d", rec.Code)
	}
	afterMin := readLastSeen()
	if afterMin <= initial {
		t.Fatalf("last_seen_at não persistido após 1 minuto: %d -> %d", initial, afterMin)
	}

	// Novo GET 15s depois: não grava novamente.
	e.clock.Advance(15 * time.Second)
	req3 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req3.AddCookie(sid)
	if rec := e.do(req3); rec.Code != http.StatusOK {
		t.Fatalf("GET / aos 76s = %d", rec.Code)
	}
	if got := readLastSeen(); got != afterMin {
		t.Fatalf("last_seen_at gravou mais de 1 vez no mesmo minuto: %d -> %d", afterMin, got)
	}

	// Renova após 10h (persiste nova janela) e simula reinício do servidor.
	e.clock.Advance(10 * time.Hour)
	req4 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req4.AddCookie(sid)
	if rec := e.do(req4); rec.Code != http.StatusOK {
		t.Fatalf("GET / após 10h = %d", rec.Code)
	}

	restarted := web.New(web.Deps{
		DB:     e.db,
		Vault:  e.vault,
		Config: e.cfg,
		Clock:  e.clock,
	})
	// Mais 3h (13h desde o login original, além da janela inicial de 12h).
	e.clock.Advance(3 * time.Hour)
	req5 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req5.AddCookie(sid)
	rec5 := httptest.NewRecorder()
	restarted.ServeHTTP(rec5, req5)
	if rec5.Code != http.StatusOK {
		t.Fatalf("sessão renovada deveria sobreviver ao reinício, status=%d", rec5.Code)
	}
}

// Item 1: ?next= em /entrar e /desbloquear (validado por safeNext) e erro claro em POST.
func TestAuthNextRedirectAndPostErrorPages(t *testing.T) {
	e := newEnv(t, true, false)

	// GET sem sessão redireciona para /entrar?next=...
	rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/prazos?tipo=pagamento", nil))
	wantLoc := "/entrar?next=%2Fprazos%3Ftipo%3Dpagamento"
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != wantLoc {
		t.Fatalf("GET /prazos?tipo=pagamento sem sessão: status=%d loc=%q, quer %q", rec.Code, rec.Header().Get("Location"), wantLoc)
	}

	// GET /entrar?next=... preserva campo oculto next.
	loginPage := e.do(httptest.NewRequest(http.MethodGet, "http://localhost"+wantLoc, nil))
	if loginPage.Code != http.StatusOK || !strings.Contains(loginPage.Body.String(), `name="next" value="/prazos?tipo=pagamento"`) {
		t.Fatalf("GET /entrar não preservou next oculto: status=%d body=%s", loginPage.Code, loginPage.Body.String())
	}

	// POST /entrar com next seguro redireciona para o destino.
	form := url.Values{"passphrase": {"senha-mestra-teste"}, "next": {"/prazos?tipo=pagamento"}}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	postRec := e.do(req)
	if postRec.Code != http.StatusSeeOther || postRec.Header().Get("Location") != "/prazos?tipo=pagamento" {
		t.Fatalf("POST /entrar com next: status=%d loc=%q", postRec.Code, postRec.Header().Get("Location"))
	}

	// Open redirect recusado por safeNext -> cai em "/".
	for _, badNext := range []string{"https://evil.example/roubo", "//evil.example/roubo", "/\\evil.example"} {
		badForm := url.Values{"passphrase": {"senha-mestra-teste"}, "next": {badNext}}
		badReq := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(badForm.Encode()))
		badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		badReq.Header.Set("Origin", "http://localhost")
		badRec := e.do(badReq)
		if badRec.Code != http.StatusSeeOther || badRec.Header().Get("Location") != "/" {
			t.Errorf("open redirect %q não bloqueado: status=%d loc=%q", badNext, badRec.Code, badRec.Header().Get("Location"))
		}
	}

	// POST sem sessão mostra página clara com link para entrar.
	noSessPost := httptest.NewRequest(http.MethodPost, "http://localhost/regras", strings.NewReader("value=x"))
	noSessPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	noSessPost.Header.Set("Origin", "http://localhost")
	noSessPost.Header.Set("Referer", "http://localhost/pastas")
	noSessRec := e.do(noSessPost)
	if noSessRec.Code != http.StatusUnauthorized || !strings.Contains(noSessRec.Body.String(), `href="/entrar?next=%2Fpastas"`) {
		t.Fatalf("POST sem sessão deveria mostrar link para /entrar: status=%d body=%s", noSessRec.Code, noSessRec.Body.String())
	}

	// POST com CSRF vencido/errado mostra página clara com link para entrar.
	sid, _ := e.login()
	badCSRF := httptest.NewRequest(http.MethodPost, "http://localhost/regras", strings.NewReader("csrf_token=velho&value=x"))
	badCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badCSRF.Header.Set("Origin", "http://localhost")
	badCSRF.AddCookie(sid)
	badCSRFRec := e.do(badCSRF)
	if badCSRFRec.Code != http.StatusForbidden || !strings.Contains(badCSRFRec.Body.String(), `href="/entrar"`) {
		t.Fatalf("POST com CSRF vencido deveria mostrar link para /entrar: status=%d body=%s", badCSRFRec.Code, badCSRFRec.Body.String())
	}

	// Cofre trancado: GET /contas -> /desbloquear?next=%2Fcontas; POST /desbloquear volta a /contas.
	eLocked := newEnv(t, true, true)
	lRec := eLocked.do(httptest.NewRequest(http.MethodGet, "http://localhost/contas", nil))
	if lRec.Code != http.StatusSeeOther || lRec.Header().Get("Location") != "/desbloquear?next=%2Fcontas" {
		t.Fatalf("cofre trancado GET /contas: status=%d loc=%q", lRec.Code, lRec.Header().Get("Location"))
	}
	uForm := url.Values{"passphrase": {"senha-mestra-teste"}, "next": {"/contas"}}
	uReq := httptest.NewRequest(http.MethodPost, "http://localhost/desbloquear", strings.NewReader(uForm.Encode()))
	uReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	uReq.Header.Set("Origin", "http://localhost")
	uRec := eLocked.do(uReq)
	if uRec.Code != http.StatusSeeOther || uRec.Header().Get("Location") != "/contas" {
		t.Fatalf("POST /desbloquear com next: status=%d loc=%q", uRec.Code, uRec.Header().Get("Location"))
	}
}

// Item 2: remoção exige confirmação sem JS (confirmar=1), troca de senha, opções e Outlook só na ajuda.
func TestAccountsConfirmationPasswordOptionsAndOutlookHelp(t *testing.T) {
	e := newEnv(t, true, false)
	sid, csrf := e.login()
	ctx := testkit.Context(t)

	// Cria conta app_password em auth_failed e conta OAuth Microsoft.
	appID, _ := e.seedAccount("pessoal@example.com")
	testkit.Must(t, e.db.Accounts().SetStatus(ctx, appID, accounts.StatusAuthFailed))

	oauthID, err := e.db.Accounts().Create(ctx, core.Account{
		Address:  "ms@example.com",
		Username: "ms_example.com",
		Provider: core.ProviderOutlook,
		IMAPHost: "outlook.office365.com",
		IMAPPort: 993,
		AuthKind: core.AuthOAuthMicrosoft,
		Status:   core.AccountActive,
		Enabled:  true,
	})
	testkit.Must(t, err)

	post := func(path string, vals url.Values, withSess, withCSRF bool) *httptest.ResponseRecorder {
		if withCSRF {
			vals.Set("csrf_token", csrf)
		}
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		if withSess {
			req.AddCookie(sid)
		}
		return e.do(req)
	}

	// GET /contas:
	// - mostra mensagem clara de auth_failed e traduções em pt-BR;
	// - <select id="account-provider"> não tem Outlook;
	// - Ajuda tem comandos de Outlook;
	// - confirmação de remoção usa <details> com confirmar=1 e o endereço da conta.
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost/contas", nil)
	getReq.AddCookie(sid)
	getRec := e.do(getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /contas = %d", getRec.Code)
	}
	html := getRec.Body.String()
	for _, want := range []string{
		"Falha de autenticação",
		"Senha de app",
		"OAuth Microsoft",
		`name="confirmar" value="1"`,
		"pessoal@example.com",
		"carteiro account add --provider outlook",
		"carteiro auth microsoft",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET /contas não contém %q", want)
		}
	}
	selectRe := regexp.MustCompile(`(?s)<select id="account-provider"[^>]*>.*?</select>`)
	selHTML := selectRe.FindString(html)
	if selHTML == "" || strings.Contains(selHTML, `value="outlook"`) {
		t.Errorf("select de provedores não deveria oferecer outlook: %s", selHTML)
	}
	// POST /contas com provider=outlook é recusado.
	if rec := post("/contas", url.Values{
		"provider": {"outlook"},
		"address":  {"novo@example.com"},
		"password": {"FAKE-SENHA"},
	}, true, true); rec.Code != http.StatusBadRequest {
		t.Errorf("POST /contas com outlook: status=%d, quer 400", rec.Code)
	}

	// Testar conta em auth_failed redireciona com erro claro (sem enfileirar sync).
	appIDStr := strconv.FormatInt(int64(appID), 10)
	oauthIDStr := strconv.FormatInt(int64(oauthID), 10)
	if rec := post("/contas/"+appIDStr+"/testar", url.Values{}, true, true); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/contas?erro=auth_failed" {
		t.Errorf("testar conta em auth_failed: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Novas rotas: sem sessão (401), sem CSRF (403) e cofre trancado (423).
	for _, route := range []string{"/contas/" + appIDStr + "/senha", "/contas/" + appIDStr + "/opcoes"} {
		if rec := post(route, url.Values{"password": {"FAKE-1"}}, false, false); rec.Code != http.StatusUnauthorized {
			t.Errorf("POST %s sem sessão = %d, quer 401", route, rec.Code)
		}
		if rec := post(route, url.Values{"password": {"FAKE-1"}}, true, false); rec.Code != http.StatusForbidden {
			t.Errorf("POST %s sem CSRF = %d, quer 403", route, rec.Code)
		}
		e.vault.mu.Lock()
		e.vault.locked = true
		e.vault.mu.Unlock()
		if rec := post(route, url.Values{"password": {"FAKE-1"}}, true, true); rec.Code != http.StatusLocked {
			t.Errorf("POST %s cofre trancado = %d, quer 423", route, rec.Code)
		}
		e.vault.mu.Lock()
		e.vault.locked = false
		e.vault.mu.Unlock()
	}

	// Troca de senha em conta OAuth é recusada (400).
	if rec := post("/contas/"+oauthIDStr+"/senha", url.Values{"password": {"FAKE-SENHA"}}, true, true); rec.Code != http.StatusBadRequest {
		t.Errorf("POST /senha em conta OAuth = %d, quer 400", rec.Code)
	}
	// Troca de senha vazia é recusada (400).
	if rec := post("/contas/"+appIDStr+"/senha", url.Values{"password": {""}}, true, true); rec.Code != http.StatusBadRequest {
		t.Errorf("POST /senha vazia = %d, quer 400", rec.Code)
	}
	// Troca de senha em conta app_password em auth_failed funciona e restaura estado para active.
	if rec := post("/contas/"+appIDStr+"/senha", url.Values{"password": {"FAKE-NOVA-SENHA"}}, true, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /senha válido = %d body=%s", rec.Code, rec.Body.String())
	}
	updated, err := e.db.Accounts().Get(ctx, appID)
	testkit.Must(t, err)
	if updated.Status != core.AccountActive {
		t.Errorf("status após troca de senha = %q, quer %q", updated.Status, core.AccountActive)
	}

	// Atualizar opções (nome de exibição, IA na nuvem, ativa/inativa).
	if rec := post("/contas/"+appIDStr+"/opcoes", url.Values{
		"display_name":   {"Conta Pessoal"},
		"allow_cloud_ai": {"1"},
		// enabled ausente -> desativada
	}, true, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("POST /opcoes = %d body=%s", rec.Code, rec.Body.String())
	}
	updated, err = e.db.Accounts().Get(ctx, appID)
	testkit.Must(t, err)
	if updated.DisplayName != "Conta Pessoal" || !updated.AllowCloudAI || updated.Enabled {
		t.Fatalf("opções não salvas corretamente: %+v", updated)
	}

	// Remover sem confirmar=1 é recusado e preserva a conta.
	for _, val := range []string{"", "0"} {
		vals := url.Values{}
		if val != "" {
			vals.Set("confirmar", val)
		}
		if rec := post("/contas/"+appIDStr+"/remover", vals, true, true); rec.Code != http.StatusBadRequest {
			t.Errorf("remover com confirmar=%q: status=%d, quer 400", val, rec.Code)
		}
		if _, err := e.db.Accounts().Get(ctx, appID); err != nil {
			t.Fatalf("conta foi removida sem confirmação: %v", err)
		}
	}
	// Remover com confirmar=1 funciona.
	if rec := post("/contas/"+appIDStr+"/remover", url.Values{"confirmar": {"1"}}, true, true); rec.Code != http.StatusSeeOther {
		t.Fatalf("remover com confirmar=1 = %d", rec.Code)
	}
	if _, err := e.db.Accounts().Get(ctx, appID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("conta deveria ter sido removida, err=%v", err)
	}
}

// Item 3: prazos — filtro antes do corte, concluídos por updated_at DESC,
// Reabrir em concluídos/descartados, seção Descartados recolhida (30), link .ics absoluto e aria-label.
func TestDeadlinesFilterOrderDismissedReopenAndICS(t *testing.T) {
	e := newEnv(t, true, false)
	sid, csrf := e.login()
	ctx := testkit.Context(t)
	now := e.clock.Now()

	// 102 concluídos do tipo "outro" mais recentes que 2 concluídos do tipo "pagamento".
	for i := 0; i < 102; i++ {
		id, err := e.db.Deadlines().Create(ctx, core.Deadline{
			Kind:   core.DeadlineOutro,
			Title:  fmt.Sprintf("Outro-%03d", i),
			DueAt:  now.Add(time.Duration(i+1) * time.Hour),
			Status: core.DeadlineDone,
			Source: core.SourceRule,
		})
		testkit.Must(t, err)
		_, err = e.db.ExecContext(ctx, `UPDATE deadlines SET updated_at = ? WHERE id = ?`,
			now.Add(time.Duration(1000+i)*time.Second).UnixMilli(), int64(id))
		testkit.Must(t, err)
	}

	payOld, err := e.db.Deadlines().Create(ctx, core.Deadline{
		Kind:   core.DeadlinePagamento,
		Title:  "Pagamento-Concluido-Antes",
		DueAt:  now.Add(48 * time.Hour), // due_at mais tarde
		Status: core.DeadlineDone,
		Source: core.SourceUser,
	})
	testkit.Must(t, err)
	_, err = e.db.ExecContext(ctx, `UPDATE deadlines SET updated_at = ? WHERE id = ?`,
		now.Add(10*time.Second).UnixMilli(), int64(payOld))
	testkit.Must(t, err)

	payRecent, err := e.db.Deadlines().Create(ctx, core.Deadline{
		Kind:   core.DeadlinePagamento,
		Title:  "Pagamento-Concluido-Agora",
		DueAt:  now.Add(2 * time.Hour), // due_at mais cedo, mas updated_at mais recente
		Status: core.DeadlineDone,
		Source: core.SourceUser,
	})
	testkit.Must(t, err)
	_, err = e.db.ExecContext(ctx, `UPDATE deadlines SET updated_at = ? WHERE id = ?`,
		now.Add(500*time.Second).UnixMilli(), int64(payRecent))
	testkit.Must(t, err)

	// Um prazo ativo para verificar aria-label de +3h e +1d.
	_, err = e.db.Deadlines().Create(ctx, core.Deadline{
		Kind:   core.DeadlinePagamento,
		Title:  "Boleto-Luz",
		DueAt:  now.Add(4 * time.Hour),
		Status: core.DeadlineOpen,
		Source: core.SourceUser,
	})
	testkit.Must(t, err)

	// 35 descartados: só os 30 mais recentes devem aparecer na seção recolhida.
	var newestDismissed core.DeadlineID
	for i := 1; i <= 35; i++ {
		id, err := e.db.Deadlines().Create(ctx, core.Deadline{
			Kind:   core.DeadlinePagamento,
			Title:  fmt.Sprintf("Descartado-%02d", i),
			DueAt:  now.Add(time.Duration(i) * time.Hour),
			Status: core.DeadlineDismissed,
			Source: core.SourceRule,
		})
		testkit.Must(t, err)
		_, err = e.db.ExecContext(ctx, `UPDATE deadlines SET updated_at = ? WHERE id = ?`,
			now.Add(time.Duration(i)*time.Minute).UnixMilli(), int64(id))
		testkit.Must(t, err)
		newestDismissed = id
	}

	// Token .ics com public_url vazio -> URL absoluta usando r.Host.
	testkit.Must(t, e.db.Settings().Set(ctx, web.SettingICSToken, "FAKE-ICS-TOKEN-12345678901234567890"))
	e.cfg.Server.PublicURL = ""

	req := httptest.NewRequest(http.MethodGet, "http://localhost:8765/prazos?tipo=pagamento", nil)
	req.Host = "localhost:8765"
	req.AddCookie(sid)
	rec := e.do(req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /prazos?tipo=pagamento = %d", rec.Code)
	}
	html := rec.Body.String()

	// Filtro por tipo antes do corte: ambos os pagamentos concluídos aparecem.
	idxRecent := strings.Index(html, "Pagamento-Concluido-Agora")
	idxOld := strings.Index(html, "Pagamento-Concluido-Antes")
	if idxRecent < 0 || idxOld < 0 {
		t.Fatalf("filtro por tipo cortou prazos concluídos de pagamento")
	}
	if idxRecent > idxOld {
		t.Errorf("concluídos devem vir por updated_at decrescente (recent=%d, old=%d)", idxRecent, idxOld)
	}

	// Botão Reabrir em concluídos e descartados + <details> Descartados (30).
	for _, want := range []string{
		"<details>",
		"Descartados (30)",
		"Descartado-35",
		"Descartado-06",
		`name="action" value="open"`,
		"Reabrir",
		`http://localhost:8765/calendario.ics?t=FAKE-ICS-TOKEN-12345678901234567890`,
		`aria-label="Adiar prazo Boleto-Luz em 3 horas"`,
		`aria-label="Adiar prazo Boleto-Luz em 1 dia"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET /prazos não contém %q", want)
		}
	}
	if strings.Contains(html, "Descartado-05") {
		t.Error("seção Descartados deveria limitar aos últimos 30 itens")
	}

	// Reabrir prazo descartado via POST action=open.
	reopenForm := url.Values{"csrf_token": {csrf}, "action": {"open"}}
	reopenReq := httptest.NewRequest(http.MethodPost,
		fmt.Sprintf("http://localhost/prazos/%d/estado", newestDismissed),
		strings.NewReader(reopenForm.Encode()))
	reopenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reopenReq.Header.Set("Origin", "http://localhost")
	reopenReq.AddCookie(sid)
	if r := e.do(reopenReq); r.Code != http.StatusSeeOther {
		t.Fatalf("reabrir descartado = %d", r.Code)
	}
	reopened, err := e.db.Deadlines().Get(ctx, newestDismissed)
	testkit.Must(t, err)
	if reopened.Status != core.DeadlineOpen {
		t.Fatalf("prazo reaberto ficou com status %q, quer open", reopened.Status)
	}
}

// Item 4: verificações de integridade em /backups e proteção contra duplo envio sem bloquear para sempre.
func TestBackupsVerificationsAndDoubleSubmitGuard(t *testing.T) {
	ctx := testkit.Context(t)
	db := testkit.TempDB(t, web.Migrations(), scheduler.Migrations())
	loc, err := time.LoadLocation("America/Sao_Paulo")
	testkit.Must(t, err)
	db.SetLocation(loc)
	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 10, 0, 0, 0, loc))

	sched := scheduler.New(db, clk)
	v := newFakeVault("senha-mestra-teste", true, false)
	ac := &fakeAccounts{db: db}
	bk := &stubBackupWithVerifications{
		runs: []core.BackupRun{
			{ID: 1, Target: "local", Account: "eu_example.com", Snapshot: "snap-1", StartedAt: clk.Now(), Status: core.BackupOK},
		},
		verifications: []backup.VerificationResult{
			{
				ID:         1,
				Target:     "drive",
				Account:    "eu_example.com",
				Snapshot:   "2026-11-24T03-00-00Z",
				Checked:    20,
				Status:     core.BackupOK,
				VerifiedAt: clk.Now().Add(-2 * time.Hour),
			},
			{
				ID:         2,
				Target:     "local",
				Account:    "eu_example.com",
				Snapshot:   "2026-11-23T03-00-00Z",
				Checked:    5,
				Status:     core.BackupFailed,
				Error:      "objeto ausente",
				VerifiedAt: clk.Now().Add(-24 * time.Hour),
			},
		},
	}

	h := web.New(web.Deps{
		DB:        db,
		Vault:     v,
		Accounts:  ac,
		Scheduler: sched,
		Backup:    bk,
		Config:    config.Default(),
		Clock:     clk,
	})
	do := func(req *http.Request) *httptest.ResponseRecorder {
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Login.
	lForm := url.Values{"passphrase": {"senha-mestra-teste"}}
	lReq := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(lForm.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lReq.Header.Set("Origin", "http://localhost")
	lRec := do(lReq)
	sid := lRec.Result().Cookies()[0]

	bReq := httptest.NewRequest(http.MethodGet, "http://localhost/backups", nil)
	bReq.AddCookie(sid)
	bRec := do(bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("GET /backups = %d", bRec.Code)
	}
	bHTML := bRec.Body.String()
	csrf := extractCSRF(t, bHTML)
	for _, want := range []string{
		"Verificações de integridade",
		"2026-11-24T03-00-00Z",
		"Concluído",
		"Falhou",
		"objeto ausente",
	} {
		if !strings.Contains(bHTML, want) {
			t.Errorf("GET /backups não contém %q", want)
		}
	}

	post := func(path string) *httptest.ResponseRecorder {
		f := url.Values{"csrf_token": {csrf}}
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(f.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		req.AddCookie(sid)
		return do(req)
	}
	countJobs := func(kind string) int {
		t.Helper()
		var n int
		testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs WHERE kind = ?`, kind).Scan(&n))
		return n
	}

	// Duplo envio de backup.run -> só 1 job na fila.
	post("/backups/executar")
	post("/backups/executar")
	if got := countJobs(backup.JobKind); got != 1 {
		t.Fatalf("duplo envio de backup.run criou %d jobs, quer 1", got)
	}
	// Quando o job termina, pode rodar novamente (não bloqueia para sempre).
	_, err = db.ExecContext(ctx, `UPDATE jobs SET state = 'done' WHERE kind = ?`, backup.JobKind)
	testkit.Must(t, err)
	post("/backups/executar")
	if got := countJobs(backup.JobKind); got != 2 {
		t.Fatalf("backup.run após conclusão deveria enfileirar de novo: total=%d, quer 2", got)
	}

	// Duplo envio de backup.verify -> só 1 job.
	post("/backups/verificar")
	post("/backups/verificar")
	if got := countJobs("backup.verify"); got != 1 {
		t.Fatalf("duplo envio de backup.verify criou %d jobs, quer 1", got)
	}

	// Duplo envio de mailsync.sync para a mesma conta -> só 1 job; depois de concluído permite outro.
	aid, err := db.Accounts().Create(ctx, core.Account{
		Address:  "sync@example.com",
		Username: "sync_example.com",
		Provider: core.ProviderGmail,
		IMAPHost: "imap.gmail.com",
		IMAPPort: 993,
		AuthKind: core.AuthAppPassword,
		Status:   core.AccountActive,
		Enabled:  true,
	})
	testkit.Must(t, err)
	syncPath := fmt.Sprintf("/contas/%d/testar", aid)
	post(syncPath)
	post(syncPath)
	if got := countJobs("mailsync.sync"); got != 1 {
		t.Fatalf("duplo envio de mailsync.sync criou %d jobs, quer 1", got)
	}
	_, err = db.ExecContext(ctx, `UPDATE jobs SET state = 'done' WHERE kind = 'mailsync.sync'`)
	testkit.Must(t, err)
	post(syncPath)
	if got := countJobs("mailsync.sync"); got != 2 {
		t.Fatalf("mailsync.sync após conclusão deveria enfileirar de novo: total=%d, quer 2", got)
	}
}

// Item 5: teste de notificação mostra resultado por canal traduzido e sem detalhes sensíveis.
func TestNotifyTestPerChannelResultAndCodes(t *testing.T) {
	db := testkit.TempDB(t, web.Migrations())
	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	v := newFakeVault("senha-mestra-teste", true, false)
	nt := &stubNotifierResults{
		results: []web.ChannelResult{
			{Channel: "ntfy", OK: true},
			{Channel: "telegram-404", OK: false, Detail: "http:404"},
			{Channel: "telegram-401", OK: false, Detail: "http:401"},
			{Channel: "telegram-400", OK: false, Detail: "http:400"},
			{Channel: "desktop", OK: false, Detail: "exec:not_found"},
			{Channel: "remoto", OK: false, Detail: "network:timeout"},
			{Channel: "vazamento", OK: false, Detail: "FAKE-BOT-TOKEN-SECRETO"},
		},
	}

	h := web.New(web.Deps{
		DB:     db,
		Vault:  v,
		Notify: nt,
		Config: config.Default(),
		Clock:  clk,
	})
	do := func(req *http.Request) *httptest.ResponseRecorder {
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	lReq := httptest.NewRequest(http.MethodPost, "http://localhost/entrar",
		strings.NewReader(url.Values{"passphrase": {"senha-mestra-teste"}}.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lReq.Header.Set("Origin", "http://localhost")
	sid := do(lReq).Result().Cookies()[0]

	gReq := httptest.NewRequest(http.MethodGet, "http://localhost/configuracoes", nil)
	gReq.AddCookie(sid)
	csrf := extractCSRF(t, do(gReq).Body.String())

	pReq := httptest.NewRequest(http.MethodPost, "http://localhost/configuracoes/notificacao-teste",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	pReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	pReq.Header.Set("Origin", "http://localhost")
	pReq.AddCookie(sid)
	pRec := do(pReq)
	if pRec.Code != http.StatusSeeOther || pRec.Header().Get("Location") != "/configuracoes" {
		t.Fatalf("POST /configuracoes/notificacao-teste: status=%d loc=%q", pRec.Code, pRec.Header().Get("Location"))
	}

	afterReq := httptest.NewRequest(http.MethodGet, "http://localhost/configuracoes", nil)
	afterReq.AddCookie(sid)
	afterRec := do(afterReq)
	if afterRec.Code != http.StatusOK {
		t.Fatalf("GET /configuracoes após teste = %d", afterRec.Code)
	}
	html := afterRec.Body.String()
	for _, want := range []string{
		"ntfy",
		"Enviada",
		"token inválido ou incompleto",
		"token revogado",
		"chat_id errado ou falta o /start",
		"programa de notificação não instalado",
		"sem resposta",
		"falha no envio",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET /configuracoes não contém %q", want)
		}
	}
	if strings.Contains(html, "FAKE-BOT-TOKEN-SECRETO") {
		t.Error("resultado do teste vazou detalhe bruto/sensível")
	}

	// Recarregar a página não repete o flash antigo.
	reloadReq := httptest.NewRequest(http.MethodGet, "http://localhost/configuracoes", nil)
	reloadReq.AddCookie(sid)
	if strings.Contains(do(reloadReq).Body.String(), "Resultado do teste por canal") {
		t.Error("flash de teste de notificação deveria ser consumido na primeira leitura")
	}
}

// Item 6: isTLS só considera public_url HTTPS no host de public_url; hostMiddleware aceita host de public_url sem allowed_hosts.
func TestPublicURLCookieTLSAndHostMiddleware(t *testing.T) {
	db := testkit.TempDB(t, web.Migrations())
	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	cfg := config.Default()
	cfg.Server.AllowedHosts = nil
	cfg.Server.PublicURL = "https://notebook.tail.example"
	cfg.Server.TLSCert = ""

	h := web.New(web.Deps{
		DB:     db,
		Vault:  newFakeVault("senha-mestra-teste", true, false),
		Config: cfg,
		Clock:  clk,
	})
	do := func(req *http.Request) *httptest.ResponseRecorder {
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Host de public_url é aceito mesmo sem allowed_hosts.
	pubHealth := httptest.NewRequest(http.MethodGet, "http://notebook.tail.example/healthz", nil)
	pubHealth.Host = "notebook.tail.example"
	if rec := do(pubHealth); rec.Code != http.StatusOK {
		t.Fatalf("host de public_url rejeitado sem allowed_hosts: status=%d", rec.Code)
	}
	// Host desconhecido continua bloqueado (421).
	evilHealth := httptest.NewRequest(http.MethodGet, "http://evil.example/healthz", nil)
	evilHealth.Host = "evil.example"
	if rec := do(evilHealth); rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("host invasor deveria dar 421, deu %d", rec.Code)
	}

	loginAt := func(host, origin string) *http.Cookie {
		t.Helper()
		f := url.Values{"passphrase": {"senha-mestra-teste"}}
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/entrar", strings.NewReader(f.Encode()))
		req.Host = host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		rec := do(req)
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("login em %s = %d body=%s", host, rec.Code, rec.Body.String())
		}
		cookies := rec.Result().Cookies()
		if len(cookies) == 0 {
			t.Fatalf("login em %s sem cookie", host)
		}
		return cookies[0]
	}

	// Acesso HTTP local com public_url HTTPS: NÃO pode mandar __Host- / Secure.
	localCookie := loginAt("127.0.0.1:8765", "http://127.0.0.1:8765")
	if localCookie.Name != "carteiro_sid" || localCookie.Secure {
		t.Errorf("HTTP local recebeu cookie TLS: %+v", localCookie)
	}

	// Acesso HTTP direto na porta 8765 do mesmo nome: NÃO pode mandar Secure.
	directHTTP := loginAt("notebook.tail.example:8765", "http://notebook.tail.example:8765")
	if directHTTP.Name != "carteiro_sid" || directHTTP.Secure {
		t.Errorf("HTTP direto na porta 8765 recebeu cookie TLS: %+v", directHTTP)
	}

	// Acesso pelo host de public_url (proxy HTTPS): DEVE mandar __Host-carteiro + Secure.
	pubCookie := loginAt("notebook.tail.example", "https://notebook.tail.example")
	if pubCookie.Name != "__Host-carteiro" || !pubCookie.Secure {
		t.Errorf("host de public_url HTTPS não recebeu cookie __Host- Secure: %+v", pubCookie)
	}
}

// Itens 7 e 8: contagem coerente de "outros", taxonomia de settings e textos traduzidos em /pastas.
func TestFoldersOutrosCoherenceCustomTaxonomyAndRuleLabels(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("eu@example.com")

	customTax := []core.Category{
		{Slug: "impostos", Name: "Impostos e IR"},
		{Slug: "outros", Name: "Outros"},
	}
	rawTax, err := json.Marshal(customTax)
	testkit.Must(t, err)
	testkit.Must(t, e.db.Settings().Set(ctx, web.SettingTaxonomy, string(rawTax)))

	// 1 classificada como outros, 1 como impostos, 2 sem classificação.
	seedMsg := func(uid uint32, subj, cat string) {
		t.Helper()
		mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
			AccountID: aid, FolderID: fid, UID: uid,
			From: core.Address{Email: "rem@example.com"}, Subject: subj, Date: e.clock.Now(),
		})
		testkit.Must(t, err)
		if cat != "" {
			_, err = e.db.Classifications().Put(ctx, core.Classification{
				MessageID: mid, Category: cat, Priority: core.PriorityNormal,
				Source: core.SourceRule, Confidence: 1, UpdatedAt: e.clock.Now(),
			})
			testkit.Must(t, err)
		}
	}
	seedMsg(1, "Msg-Outros", "outros")
	seedMsg(2, "Msg-Impostos", "impostos")
	seedMsg(3, "Msg-Sem-Class-1", "")
	seedMsg(4, "Msg-Sem-Class-2", "")

	_, err = e.db.Rules().Create(ctx, core.Rule{
		Name:      "Receita",
		Enabled:   true,
		Field:     core.RuleFromDomain,
		Op:        core.RuleEquals,
		Value:     "receita.example",
		Category:  "impostos",
		MarkBulk:  true,
		CreatedAt: e.clock.Now(),
	})
	testkit.Must(t, err)

	req := httptest.NewRequest(http.MethodGet, "http://localhost/pastas", nil)
	req.AddCookie(sid)
	rec := e.do(req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /pastas = %d", rec.Code)
	}
	html := rec.Body.String()

	for _, want := range []string{
		"Impostos e IR",
		"Domínio do remetente igual a",
		"Envio em massa",
		"2 mensagem(ns) ainda sem classificação",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("GET /pastas não contém %q", want)
		}
	}
	if strings.Contains(html, "<code>from_domain</code> equals") {
		t.Error("GET /pastas ainda mostra campo/operador de regra em inglês")
	}

	// Confere que a contagem de "outros" em /pastas coincide com /?pasta=outros (1 mensagem).
	outrosRowRe := regexp.MustCompile(`(?s)<tr>\s*<td><strong>Outros</strong></td>\s*<td class="muted">outros</td>\s*<td>.*?</td>\s*<td>(\d+)</td>`)
	m := outrosRowRe.FindStringSubmatch(html)
	if len(m) < 2 {
		t.Fatalf("linha da pasta Outros não encontrada em /pastas")
	}
	if m[1] != "1" {
		t.Errorf("contagem de Outros em /pastas = %s, quer 1 (coerente com /?pasta=outros)", m[1])
	}

	inboxOutros := httptest.NewRequest(http.MethodGet, "http://localhost/?pasta=outros", nil)
	inboxOutros.AddCookie(sid)
	inboxRec := e.do(inboxOutros)
	if inboxRec.Code != http.StatusOK {
		t.Fatalf("GET /?pasta=outros = %d", inboxRec.Code)
	}
	inboxHTML := inboxRec.Body.String()
	if !strings.Contains(inboxHTML, "Msg-Outros") || strings.Contains(inboxHTML, "Msg-Sem-Class-1") {
		t.Errorf("GET /?pasta=outros diverge da contagem de /pastas")
	}
}

// Item 9: ICSFeed devolvendo nil -> 503; navegação com aria-current="page".
func TestICSFeedNil503AndNavAriaCurrent(t *testing.T) {
	db := testkit.TempDB(t, web.Migrations())
	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	testkit.Must(t, db.Settings().Set(testkit.Context(t), web.SettingICSToken, "FAKE-TOKEN-NIL-ICS-1234567890"))

	h := web.New(web.Deps{
		DB:      db,
		Vault:   newFakeVault("senha-mestra-teste", true, false),
		ICSFeed: func(time.Time) []byte { return nil },
		Config:  config.Default(),
		Clock:   clk,
	})
	do := func(req *http.Request) *httptest.ResponseRecorder {
		req.RemoteAddr = "127.0.0.1:40000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	icsRec := do(httptest.NewRequest(http.MethodGet, "http://localhost/calendario.ics?t=FAKE-TOKEN-NIL-ICS-1234567890", nil))
	if icsRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("ICSFeed nil: status=%d, quer 503", icsRec.Code)
	}

	// Navegação marca a página ativa com aria-current="page".
	lReq := httptest.NewRequest(http.MethodPost, "http://localhost/entrar",
		strings.NewReader(url.Values{"passphrase": {"senha-mestra-teste"}}.Encode()))
	lReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lReq.Header.Set("Origin", "http://localhost")
	sid := do(lReq).Result().Cookies()[0]

	pReq := httptest.NewRequest(http.MethodGet, "http://localhost/prazos", nil)
	pReq.AddCookie(sid)
	pHTML := do(pReq).Body.String()
	if !strings.Contains(pHTML, `<a href="/prazos" class="active" aria-current="page">Prazos</a>`) {
		t.Errorf("link ativo /prazos sem aria-current=page")
	}
	if strings.Contains(pHTML, `<a href="/contas" class="active" aria-current="page">`) {
		t.Errorf("link inativo /contas não deveria ter aria-current=page")
	}
}
