package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/web"
)

// --- Falsos para isolar o pacote web ---

type fakeVault struct {
	mu           sync.Mutex
	initialized  bool
	locked       bool
	passphrase   string
	recoveryCode string
	signPub      ed25519.PublicKey

	// Instrumentação do "KDF" (Argon2id simulado) para testes de concorrência.
	kdfDelay    time.Duration
	kdfCalls    atomic.Int64
	kdfInFlight atomic.Int64
	kdfMaxPar   atomic.Int64
}

// kdf simula o custo do Argon2id e registra chamadas e paralelismo máximo.
func (v *fakeVault) kdf() {
	v.kdfCalls.Add(1)
	n := v.kdfInFlight.Add(1)
	for {
		m := v.kdfMaxPar.Load()
		if n <= m || v.kdfMaxPar.CompareAndSwap(m, n) {
			break
		}
	}
	if v.kdfDelay > 0 {
		time.Sleep(v.kdfDelay)
	}
	v.kdfInFlight.Add(-1)
}

func newFakeVault(pass string, init, locked bool) *fakeVault {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	return &fakeVault{
		initialized:  init,
		locked:       locked,
		passphrase:   pass,
		recoveryCode: "FAKE-RECO-VERY-CODE-1234",
		signPub:      pub,
	}
}

func (v *fakeVault) Initialized() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.initialized
}

func (v *fakeVault) Init(pass []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.initialized {
		return "", secrets.ErrAlreadyInitialized
	}
	if len(pass) == 0 {
		return "", core.ErrInvalid
	}
	v.passphrase = string(pass)
	v.initialized = true
	v.locked = false
	return v.recoveryCode, nil
}

func (v *fakeVault) Unlock(pass []byte) error {
	v.kdf()
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.initialized {
		return secrets.ErrNotInitialized
	}
	if string(pass) != v.passphrase {
		return secrets.ErrWrongPassphrase
	}
	v.locked = false
	return nil
}

func (v *fakeVault) CheckPassphrase(pass []byte) error {
	v.kdf()
	v.mu.Lock()
	defer v.mu.Unlock()
	if !v.initialized {
		return secrets.ErrNotInitialized
	}
	if string(pass) != v.passphrase {
		return secrets.ErrWrongPassphrase
	}
	return nil
}

func (v *fakeVault) Locked() bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.locked
}

func (v *fakeVault) SigningPublicKey() (ed25519.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.locked {
		return nil, core.ErrLocked
	}
	return append(ed25519.PublicKey(nil), v.signPub...), nil
}

type fakeAccounts struct {
	db *store.DB
}

func (a *fakeAccounts) Add(ctx context.Context, spec accounts.Spec) (core.Account, error) {
	if !strings.Contains(spec.Address, "@") || len(spec.Password) == 0 {
		return core.Account{}, core.ErrInvalid
	}
	user, err := core.UsernameFromAddress(spec.Address)
	if err != nil {
		return core.Account{}, err
	}
	host := spec.IMAPHost
	port := spec.IMAPPort
	if p, ok := accounts.Presets()[spec.Provider]; ok {
		if host == "" {
			host = p.IMAPHost
		}
		if port == 0 {
			port = p.IMAPPort
		}
	}
	if port == 0 {
		port = 993
	}
	acct := core.Account{
		Address:      spec.Address,
		Username:     user,
		DisplayName:  spec.DisplayName,
		Provider:     spec.Provider,
		IMAPHost:     host,
		IMAPPort:     port,
		AuthKind:     spec.AuthKind,
		SecretRef:    "fake:" + user,
		Status:       core.AccountActive,
		Enabled:      true,
		AllowCloudAI: spec.AllowCloudAI,
	}
	id, err := a.db.Accounts().Create(ctx, acct)
	if err != nil {
		return core.Account{}, err
	}
	return a.db.Accounts().Get(ctx, id)
}

func (a *fakeAccounts) List(ctx context.Context) ([]core.Account, error) {
	return a.db.Accounts().List(ctx)
}

func (a *fakeAccounts) Get(ctx context.Context, id core.AccountID) (core.Account, error) {
	return a.db.Accounts().Get(ctx, id)
}

func (a *fakeAccounts) Remove(ctx context.Context, id core.AccountID) error {
	return a.db.Accounts().Delete(ctx, id)
}

func (a *fakeAccounts) UpdatePassword(ctx context.Context, id core.AccountID, pass []byte) error {
	if len(pass) == 0 {
		return core.ErrInvalid
	}
	return a.db.Accounts().SetStatus(ctx, id, core.AccountActive)
}

func (a *fakeAccounts) UpdateOptions(ctx context.Context, id core.AccountID, displayName string, allowCloudAI, enabled bool) error {
	acct, err := a.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	acct.DisplayName, acct.AllowCloudAI, acct.Enabled = displayName, allowCloudAI, enabled
	return a.db.Accounts().Update(ctx, acct)
}

type enqueuedJob struct {
	Kind      string
	Payload   any
	RunAt     time.Time
	UniqueKey string
}

type fakeScheduler struct {
	mu   sync.Mutex
	jobs []enqueuedJob
}

func (s *fakeScheduler) Enqueue(_ context.Context, kind string, payload any, runAt time.Time, uniqueKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = append(s.jobs, enqueuedJob{Kind: kind, Payload: payload, RunAt: runAt, UniqueKey: uniqueKey})
	return nil
}

func (s *fakeScheduler) list() []enqueuedJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]enqueuedJob(nil), s.jobs...)
}

type fakeBackup struct {
	mu   sync.Mutex
	runs []core.BackupRun
}

func (b *fakeBackup) ListVerifications(context.Context, int) ([]backup.VerificationResult, error) {
	return nil, nil
}

func (b *fakeBackup) ListRuns(_ context.Context, limit int) ([]core.BackupRun, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]core.BackupRun(nil), b.runs...)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (b *fakeBackup) Run(_ context.Context) ([]core.BackupRun, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	run := core.BackupRun{
		ID:      int64(len(b.runs) + 1),
		Target:  "local",
		Account: "eu_example.com",
		Status:  core.BackupOK,
	}
	b.runs = append(b.runs, run)
	return []core.BackupRun{run}, nil
}

type fakeNotifier struct {
	mu       sync.Mutex
	actions  map[string]web.ActionInfo
	applied  []string
	verified []string
	tests    int
}

func newFakeNotifier() *fakeNotifier {
	return &fakeNotifier{
		actions: map[string]web.ActionInfo{
			"tok-valido-123": {
				DeadlineID: 7,
				Action:     "done",
				Label:      "Concluir prazo",
				Title:      "Pagar conta de luz",
			},
		},
	}
}

func (n *fakeNotifier) PeekAction(_ context.Context, token string) (web.ActionInfo, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.verified = append(n.verified, token)
	info, ok := n.actions[token]
	if !ok {
		return web.ActionInfo{}, core.ErrNotFound
	}
	return info, nil
}

func (n *fakeNotifier) ApplyAction(_ context.Context, token string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.actions[token]; !ok {
		return core.ErrNotFound
	}
	n.applied = append(n.applied, token)
	delete(n.actions, token)
	return nil
}

func (n *fakeNotifier) SendTest(_ context.Context) ([]web.ChannelResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.tests++
	return []web.ChannelResult{{Channel: "fake", OK: true}}, nil
}

type fakeBlobs struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newFakeBlobs() *fakeBlobs {
	return &fakeBlobs{data: make(map[string][]byte)}
}

func (b *fakeBlobs) put(acct core.AccountID, sha string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data[fmt.Sprintf("%d:%s", acct, sha)] = append([]byte(nil), raw...)
}

func (b *fakeBlobs) Open(_ context.Context, acct core.AccountID, sha string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, ok := b.data[fmt.Sprintf("%d:%s", acct, sha)]
	if !ok {
		return nil, core.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

// --- Ambiente de teste ---

type testEnv struct {
	t       *testing.T
	db      *store.DB
	vault   *fakeVault
	accts   *fakeAccounts
	sched   *fakeScheduler
	backup  *fakeBackup
	notify  *fakeNotifier
	blobs   *fakeBlobs
	clock   *testkit.FakeClock
	cfg     *config.Config
	handler http.Handler
}

// testSetupToken é o token de primeiro uso que o app mostraria no terminal.
const testSetupToken = "FAKE-SETUP-TOKEN-0123456789abcdef"

func newEnv(t *testing.T, initVault, locked bool) *testEnv {
	t.Helper()
	db := testkit.TempDB(t, web.Migrations())
	loc, err := time.LoadLocation("America/Sao_Paulo")
	testkit.Must(t, err)
	db.SetLocation(loc)

	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 10, 0, 0, 0, loc))
	cfg := config.Default()
	cfg.Server.AllowedHosts = []string{"celular.tail.example:8765", "carteiro.tail.ts.net"}
	cfg.Notify.NtfyTopic = "segredo-nao-mostrar"
	cfg.Notify.NtfyTokenRef = "notify:ntfy"
	cfg.Notify.TelegramTokenRef = "notify:telegram"
	cfg.Notify.TelegramChatID = "12345"

	v := newFakeVault("senha-mestra-teste", initVault, locked)
	ac := &fakeAccounts{db: db}
	sc := &fakeScheduler{}
	bk := &fakeBackup{
		runs: []core.BackupRun{
			{
				ID:        1,
				Target:    "local",
				Account:   "eu_example.com",
				Snapshot:  "2026-11-24T03-00-00Z",
				Seq:       1,
				StartedAt: clk.Now().Add(-24 * time.Hour),
				Objects:   12,
				Uploaded:  3,
				Bytes:     4096,
				Status:    core.BackupOK,
			},
		},
	}
	nt := newFakeNotifier()
	bl := newFakeBlobs()

	icsFeed := func(now time.Time) []byte {
		return []byte("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Carteiro//Test//PT\r\nEND:VCALENDAR\r\n")
	}

	h := web.New(web.Deps{
		DB:        db,
		Vault:     v,
		Accounts:  ac,
		Scheduler: sc,
		Backup:    bk,
		Notify:    nt,
		Blobs:     bl,
		ICSFeed:   icsFeed,
		Config:    cfg,
		Clock:     clk,
		Version:   "0.1.0-test",
		SetupToken: func() string {
			return testSetupToken
		},
	})

	return &testEnv{
		t:       t,
		db:      db,
		vault:   v,
		accts:   ac,
		sched:   sc,
		backup:  bk,
		notify:  nt,
		blobs:   bl,
		clock:   clk,
		cfg:     cfg,
		handler: h,
	}
}

func (e *testEnv) do(req *http.Request) *httptest.ResponseRecorder {
	e.t.Helper()
	if req.RemoteAddr == "" {
		req.RemoteAddr = "127.0.0.1:40000"
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) login() (*http.Cookie, string) {
	e.t.Helper()
	form := url.Values{"passphrase": {"senha-mestra-teste"}}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	rec := e.do(req)
	if rec.Code != http.StatusSeeOther {
		e.t.Fatalf("login falhou: status=%d body=%s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		e.t.Fatal("login não devolveu cookie de sessão")
	}
	sid := cookies[0]

	// Lê o token CSRF embutido na página inicial autenticada.
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	getReq.AddCookie(sid)
	getRec := e.do(getReq)
	if getRec.Code != http.StatusOK {
		e.t.Fatalf("GET / após login = %d", getRec.Code)
	}
	csrf := extractCSRF(e.t, getRec.Body.String())
	return sid, csrf
}

var csrfMetaRe = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)

func extractCSRF(t *testing.T, htmlBody string) string {
	t.Helper()
	m := csrfMetaRe.FindStringSubmatch(htmlBody)
	if len(m) < 2 || m[1] == "" {
		t.Fatalf("meta csrf-token não encontrado no HTML")
	}
	return m[1]
}

func (e *testEnv) seedAccount(addr string) (core.AccountID, int64) {
	e.t.Helper()
	ctx := testkit.Context(e.t)
	user, err := core.UsernameFromAddress(addr)
	testkit.Must(e.t, err)
	aid, err := e.db.Accounts().Create(ctx, core.Account{
		Address:  addr,
		Username: user,
		Provider: core.ProviderGmail,
		IMAPHost: "imap.gmail.com",
		IMAPPort: 993,
		AuthKind: core.AuthAppPassword,
		Enabled:  true,
	})
	testkit.Must(e.t, err)
	fid, err := e.db.Folders().Upsert(ctx, core.Folder{
		AccountID: aid,
		Name:      "INBOX",
		Delimiter: "/",
	})
	testkit.Must(e.t, err)
	return aid, fid
}

// --- Testes exigidos pela definição de pronto ---

func TestAllowedHost(t *testing.T) {
	e := newEnv(t, true, false)

	cases := []struct {
		host string
		want int
	}{
		{"evil.example", http.StatusMisdirectedRequest},
		{"evil.example:8765", http.StatusMisdirectedRequest},
		{"celular.tail.example:9999", http.StatusMisdirectedRequest},
		{"localhost", http.StatusOK},
		{"localhost:8765", http.StatusOK},
		{"127.0.0.1", http.StatusOK},
		{"127.0.0.1:43210", http.StatusOK},
		{"celular.tail.example:8765", http.StatusOK},
		{"carteiro.tail.ts.net", http.StatusOK},
		{"carteiro.tail.ts.net:8443", http.StatusOK},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/healthz", nil)
		req.Host = tc.host
		rec := e.do(req)
		if rec.Code != tc.want {
			t.Errorf("Host=%q: status=%d, quer %d", tc.host, rec.Code, tc.want)
		}
	}
}

func TestSecurityHeadersSnapshot(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()

	req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req.AddCookie(sid)
	rec := e.do(req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", rec.Code)
	}

	wantCSP := "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; " +
		"frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'"
	if got := rec.Header().Get("Content-Security-Policy"); got != wantCSP {
		t.Errorf("Content-Security-Policy = %q, quer %q", got, wantCSP)
	}

	wantHeaders := map[string]string{
		"X-Content-Type-Options": "nosniff",
		// no-referrer faria o navegador mandar "Origin: null" nos formulários e
		// o CSRF recusaria todos (visto num Chrome real em 2026-11-30).
		"Referrer-Policy":            "same-origin",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Cache-Control":              "no-store",
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("cabeçalho %s = %q, quer %q", k, got, want)
		}
	}
	if pp := rec.Header().Get("Permissions-Policy"); !strings.Contains(pp, "camera=()") || !strings.Contains(pp, "microphone=()") {
		t.Errorf("Permissions-Policy não restritiva: %q", pp)
	}

	// Verifica cookie sem TLS vs com TLS.
	if sid.Name != "carteiro_sid" || !sid.HttpOnly || sid.SameSite != http.SameSiteStrictMode || sid.Path != "/" || sid.Secure {
		t.Errorf("cookie HTTP inesperado: %+v", sid)
	}

	form := url.Values{"passphrase": {"senha-mestra-teste"}}
	tlsReq := httptest.NewRequest(http.MethodPost, "https://localhost/entrar", strings.NewReader(form.Encode()))
	tlsReq.TLS = &tls.ConnectionState{}
	tlsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tlsReq.Header.Set("Origin", "https://localhost")
	tlsRec := e.do(tlsReq)
	if tlsRec.Code != http.StatusSeeOther {
		t.Fatalf("login TLS = %d", tlsRec.Code)
	}
	tlsCookies := tlsRec.Result().Cookies()
	if len(tlsCookies) == 0 {
		t.Fatal("login TLS sem cookie")
	}
	tc := tlsCookies[0]
	if tc.Name != "__Host-carteiro" || !tc.Secure || !tc.HttpOnly || tc.SameSite != http.SameSiteStrictMode || tc.Path != "/" {
		t.Errorf("cookie TLS inesperado: %+v", tc)
	}
}

func TestCSRFProtection(t *testing.T) {
	e := newEnv(t, true, false)
	sid, csrf := e.login()

	makePost := func(form url.Values, origin, sfs, csrfHeader string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://localhost/regras", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(sid)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if sfs != "" {
			req.Header.Set("Sec-Fetch-Site", sfs)
		}
		if csrfHeader != "" {
			req.Header.Set("X-CSRF-Token", csrfHeader)
		}
		return e.do(req)
	}

	validFields := func(includeCSRF bool) url.Values {
		f := url.Values{
			"name":     {"Banco"},
			"field":    {"from_domain"},
			"op":       {"equals"},
			"value":    {"banco.example"},
			"category": {"financas"},
		}
		if includeCSRF {
			f.Set("csrf_token", csrf)
		}
		return f
	}

	// Sem token CSRF -> 403.
	if rec := makePost(validFields(false), "http://localhost", "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST sem CSRF: status=%d, quer 403", rec.Code)
	}
	// Token CSRF errado -> 403.
	wrongForm := validFields(false)
	wrongForm.Set("csrf_token", "token-errado")
	if rec := makePost(wrongForm, "http://localhost", "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST com CSRF errado: status=%d, quer 403", rec.Code)
	}
	// Origin estranho -> 403.
	if rec := makePost(validFields(true), "https://evil.example", "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST com Origin estranho: status=%d, quer 403", rec.Code)
	}
	// Origin opaco ("null") -> 403, mesmo com Sec-Fetch-Site same-origin.
	if rec := makePost(validFields(true), "null", "same-origin", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST com Origin null: status=%d, quer 403", rec.Code)
	}
	// Outra porta do mesmo host é same-site, não same-origin -> 403.
	if rec := makePost(validFields(true), "http://localhost:9999", "same-site", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST de outra porta: status=%d, quer 403", rec.Code)
	}
	// O que o Chrome manda de fato num formulário da própria página -> 303.
	if rec := makePost(validFields(true), "http://localhost", "same-origin", ""); rec.Code != http.StatusSeeOther {
		t.Errorf("POST de navegador (Origin + same-origin): status=%d, quer 303", rec.Code)
	}
	// Sec-Fetch-Site cross-site -> 403.
	if rec := makePost(validFields(true), "", "cross-site", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST com Sec-Fetch-Site cross-site: status=%d, quer 403", rec.Code)
	}
	// Sem Origin e sem Sec-Fetch-Site -> 403.
	if rec := makePost(validFields(true), "", "", ""); rec.Code != http.StatusForbidden {
		t.Errorf("POST sem Origin/Sec-Fetch-Site: status=%d, quer 403", rec.Code)
	}
	// Com CSRF no campo oculto + Origin válido -> 303.
	if rec := makePost(validFields(true), "http://localhost", "", ""); rec.Code != http.StatusSeeOther {
		t.Errorf("POST válido com campo oculto: status=%d, quer 303", rec.Code)
	}
	// Com X-CSRF-Token + Sec-Fetch-Site same-origin -> 303.
	if rec := makePost(validFields(false), "", "same-origin", csrf); rec.Code != http.StatusSeeOther {
		t.Errorf("POST válido com X-CSRF-Token: status=%d, quer 303", rec.Code)
	}

	// Corpo acima de 1 MiB -> 413.
	big := strings.Repeat("a", (1<<20)+1024)
	bigReq := httptest.NewRequest(http.MethodPost, "http://localhost/regras", strings.NewReader("value="+big))
	bigReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bigReq.Header.Set("Origin", "http://localhost")
	bigReq.AddCookie(sid)
	if rec := e.do(bigReq); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("corpo > 1 MiB: status=%d, quer 413", rec.Code)
	}
}

// TestLoginConcurrentRateLimitAndKDFSemaphore cobre o achado alto da revisão:
// 50 POSTs simultâneos do mesmo IP não podem furar o limite (5/min) nem rodar
// KDFs em paralelo (cada Argon2id usa 64 MiB; num celular de 32 bits, OOM).
func TestLoginConcurrentRateLimitAndKDFSemaphore(t *testing.T) {
	e := newEnv(t, true, false)
	e.vault.kdfDelay = 20 * time.Millisecond

	const n = 50
	codes := make(chan int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			form := url.Values{"passphrase": {"errada"}}
			req := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(form.Encode()))
			req.RemoteAddr = "100.64.0.20:12345"
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", "http://localhost")
			codes <- e.do(req).Code
		}()
	}
	close(start)
	wg.Wait()
	close(codes)

	var unauthorized, limited int
	for c := range codes {
		switch c {
		case http.StatusUnauthorized:
			unauthorized++
		case http.StatusTooManyRequests:
			limited++
		default:
			t.Errorf("status inesperado: %d", c)
		}
	}
	if calls := e.vault.kdfCalls.Load(); calls > 5 {
		t.Fatalf("KDF chamado %d vezes em 1 minuto, quer no máximo 5", calls)
	}
	if par := e.vault.kdfMaxPar.Load(); par > 1 {
		t.Fatalf("%d KDFs simultâneos, quer no máximo 1", par)
	}
	if unauthorized > 5 || limited < n-5 {
		t.Fatalf("401=%d 429=%d, quer no máximo 5 tentativas avaliadas", unauthorized, limited)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t, true, false)

	attempt := func(ip, pass string) *httptest.ResponseRecorder {
		form := url.Values{"passphrase": {pass}}
		req := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(form.Encode()))
		req.RemoteAddr = ip + ":12345"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		return e.do(req)
	}

	for i := 1; i <= 5; i++ {
		rec := attempt("100.64.0.10", "errada")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("tentativa %d: status=%d, quer 401", i, rec.Code)
		}
	}
	// 6ª tentativa no mesmo minuto -> 429.
	rec6 := attempt("100.64.0.10", "senha-mestra-teste")
	if rec6.Code != http.StatusTooManyRequests {
		t.Fatalf("6ª tentativa: status=%d, quer 429", rec6.Code)
	}
	// Outro IP não é bloqueado.
	if recOther := attempt("100.64.0.11", "errada"); recOther.Code != http.StatusUnauthorized {
		t.Fatalf("outro IP: status=%d, quer 401", recOther.Code)
	}
	// Após 1 minuto, volta a aceitar.
	e.clock.Advance(61 * time.Second)
	if recAfter := attempt("100.64.0.10", "senha-mestra-teste"); recAfter.Code != http.StatusSeeOther {
		t.Fatalf("após janela de 1 min: status=%d, quer 303", recAfter.Code)
	}
}

func TestSessionExpirationAndLogout(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()

	// Confere que o banco guarda apenas o hash sha256 e nunca o token bruto.
	var storedHash string
	testkit.Must(t, e.db.Read.QueryRowContext(testkit.Context(t), `SELECT token_hash FROM sessions LIMIT 1`).Scan(&storedHash))
	if storedHash == sid.Value || len(storedHash) != 64 {
		t.Fatalf("sessions deve guardar apenas sha256 hex, achou %q", storedHash)
	}

	// Após 10 h de inatividade, ainda válida (e renova a janela).
	e.clock.Advance(10 * time.Hour)
	req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req.AddCookie(sid)
	if rec := e.do(req); rec.Code != http.StatusOK {
		t.Fatalf("sessão após 10h: status=%d, quer 200", rec.Code)
	}

	// Mais 12 h + 1 min sem atividade -> expirada.
	e.clock.Advance(12*time.Hour + time.Minute)
	req2 := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	req2.AddCookie(sid)
	rec2 := e.do(req2)
	if rec2.Code != http.StatusSeeOther || rec2.Header().Get("Location") != "/entrar" {
		t.Fatalf("sessão expirada: status=%d location=%q", rec2.Code, rec2.Header().Get("Location"))
	}

	// Nova sessão e logout por POST (GET /sair não pode deslogar).
	sid2, csrf2 := e.login()
	getLogout := httptest.NewRequest(http.MethodGet, "http://localhost/sair", nil)
	getLogout.AddCookie(sid2)
	if rec := e.do(getLogout); rec.Code == http.StatusSeeOther {
		t.Fatalf("GET /sair não deve encerrar sessão (status=%d)", rec.Code)
	}

	postLogout := httptest.NewRequest(http.MethodPost, "http://localhost/sair", strings.NewReader(url.Values{"csrf_token": {csrf2}}.Encode()))
	postLogout.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postLogout.Header.Set("Origin", "http://localhost")
	postLogout.AddCookie(sid2)
	if rec := e.do(postLogout); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/entrar" {
		t.Fatalf("POST /sair: status=%d location=%q", rec.Code, rec.Header().Get("Location"))
	}

	afterLogout := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	afterLogout.AddCookie(sid2)
	if rec := e.do(afterLogout); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/entrar" {
		t.Fatalf("sessão ainda válida após logout: status=%d", rec.Code)
	}
}

func TestLockedRedirectsAndUnlocks(t *testing.T) {
	e := newEnv(t, true, true)

	cases := []struct {
		path string
		want string
	}{
		{"/", "/desbloquear"},
		{"/entrar", "/desbloquear"},
		{"/prazos", "/desbloquear?next=%2Fprazos"},
		{"/contas", "/desbloquear?next=%2Fcontas"},
		{"/mensagem/1", "/desbloquear?next=%2Fmensagem%2F1"},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "http://localhost"+tc.path, nil)
		rec := e.do(req)
		if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != tc.want {
			t.Errorf("trancado GET %s: status=%d loc=%q, quer 303 %q", tc.path, rec.Code, rec.Header().Get("Location"), tc.want)
		}
	}

	// /healthz continua 200 mesmo trancado.
	if rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/healthz", nil)); rec.Code != http.StatusOK {
		t.Fatalf("/healthz trancado = %d", rec.Code)
	}

	// Senha errada -> 401.
	bad := httptest.NewRequest(http.MethodPost, "http://localhost/desbloquear",
		strings.NewReader(url.Values{"passphrase": {"errada"}}.Encode()))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.Header.Set("Origin", "http://localhost")
	if rec := e.do(bad); rec.Code != http.StatusUnauthorized {
		t.Fatalf("desbloquear senha errada = %d", rec.Code)
	}

	// Senha certa destrava e já cria a sessão.
	ok := httptest.NewRequest(http.MethodPost, "http://localhost/desbloquear",
		strings.NewReader(url.Values{"passphrase": {"senha-mestra-teste"}}.Encode()))
	ok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ok.Header.Set("Origin", "http://localhost")
	rec := e.do(ok)
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("desbloquear: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	if e.vault.Locked() {
		t.Fatal("cofre continuou trancado")
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("desbloquear não criou cookie de sessão")
	}
	home := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	home.AddCookie(cookies[0])
	if hrec := e.do(home); hrec.Code != http.StatusOK {
		t.Fatalf("GET / após desbloqueio = %d", hrec.Code)
	}
}

func TestFirstUseSetupFlow(t *testing.T) {
	e := newEnv(t, false, true)

	// Não inicializado -> redireciona para /configurar.
	rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/configurar" {
		t.Fatalf("não inicializado GET /: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// GET /configurar mostra formulário.
	getSetup := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/configurar", nil))
	if getSetup.Code != http.StatusOK || !strings.Contains(getSetup.Body.String(), `action="/configurar"`) {
		t.Fatalf("GET /configurar = %d", getSetup.Code)
	}

	// POST /configurar inicializa o cofre, mostra código de recuperação + identidade de backup
	// uma única vez e grava o destinatário nas configurações.
	// Sem token de primeiro uso ou com token errado: 403 e o cofre continua vazio.
	for _, tok := range []string{"", "token-errado"} {
		bad := url.Values{
			"passphrase":  {"senha-do-invasor"},
			"confirm":     {"senha-do-invasor"},
			"setup_token": {tok},
		}
		req := httptest.NewRequest(http.MethodPost, "http://localhost/configurar", strings.NewReader(bad.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		if rec := e.do(req); rec.Code != http.StatusForbidden {
			t.Fatalf("POST /configurar com token %q = %d, quer 403", tok, rec.Code)
		}
	}

	form := url.Values{
		"passphrase":  {"minha-senha-nova"},
		"confirm":     {"minha-senha-nova"},
		"setup_token": {testSetupToken},
	}
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost/configurar", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "http://localhost")
	postRec := e.do(postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /configurar = %d body=%s", postRec.Code, postRec.Body.String())
	}
	body := postRec.Body.String()
	wantPub := backup.EncodeSigningPublicKey(e.vault.signPub)
	wantFP := backup.SigningKeyFingerprint(e.vault.signPub)
	for _, want := range []string{"FAKE-RECO-VERY-CODE-1234", "AGE-SECRET-KEY-1", "age1", "offline", wantPub, wantFP} {
		if !strings.Contains(body, want) {
			t.Errorf("tela pós-configuração sem %q", want)
		}
	}

	// Destinatário salvo em settings.
	recSaved, ok, err := e.db.Settings().Get(testkit.Context(t), web.SettingBackupRecipient)
	testkit.Must(t, err)
	if !ok || !strings.HasPrefix(recSaved, "age1") {
		t.Fatalf("backup.recipient não salvo corretamente: ok=%v val=%q", ok, recSaved)
	}

	// Sessão criada e /configurar não exibe mais as chaves.
	cookies := postRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("setup não criou sessão")
	}
	again := httptest.NewRequest(http.MethodGet, "http://localhost/configurar", nil)
	again.AddCookie(cookies[0])
	againRec := e.do(again)
	if againRec.Code != http.StatusSeeOther || againRec.Header().Get("Location") != "/" {
		t.Fatalf("revisitar /configurar: status=%d loc=%q", againRec.Code, againRec.Header().Get("Location"))
	}
}

func TestXSSPreventionAndIframeSandbox(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()
	ctx := testkit.Context(e.t)
	aid, fid := e.seedAccount("eu@example.com")

	hostileSubject := `<script>alert("subj")</script>"><img src=x onerror=alert(1)>`
	hostileFromName := `"><img onerror=alert(2)>`
	hostileSummary := `<script>alert("sum")</script> javascript:alert(3)`
	hostileAttName := `"><img onerror=alert(4)>.exe`

	m := &core.Message{
		AccountID:      aid,
		FolderID:       fid,
		UID:            1,
		From:           core.Address{Name: hostileFromName, Email: "atacante@evil.example"},
		Subject:        hostileSubject,
		Date:           e.clock.Now(),
		HasAttachments: true,
		BlobSHA256:     "a" + strings.Repeat("0", 63),
	}
	mid, _, err := e.db.Messages().Upsert(ctx, m)
	testkit.Must(t, err)
	_, err = e.db.Summaries().Put(ctx, core.Summary{MessageID: mid, Text: hostileSummary, Source: core.SourceLLM})
	testkit.Must(t, err)
	testkit.Must(t, e.db.Attachments().Replace(ctx, mid, []store.Attachment{
		{PartPath: "2", Filename: hostileAttName, MIME: "application/octet-stream", Size: 100},
	}))
	testkit.Must(t, e.db.Extracts().Put(ctx, core.Extract{
		MessageID: mid, Kind: core.ExtractPix, Value: `"><script>alert(5)</script>`,
	}))

	// Caixa unificada escapa tudo.
	inboxReq := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	inboxReq.AddCookie(sid)
	inboxRec := e.do(inboxReq)
	if inboxRec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", inboxRec.Code)
	}
	inboxHTML := inboxRec.Body.String()
	for _, raw := range []string{"<script>alert", "<img src=x", "<img onerror="} {
		if strings.Contains(inboxHTML, raw) {
			t.Errorf("XSS não escapado na caixa: achou %q", raw)
		}
	}

	// Detalhe da mensagem escapa tudo, avisa extensão perigosa e isola corpo no iframe sandbox.
	msgReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost/mensagem/%d", mid), nil)
	msgReq.AddCookie(sid)
	msgRec := e.do(msgReq)
	if msgRec.Code != http.StatusOK {
		t.Fatalf("GET /mensagem/%d = %d", mid, msgRec.Code)
	}
	msgHTML := msgRec.Body.String()
	for _, raw := range []string{"<script>alert", "<img src=x", "<img onerror="} {
		if strings.Contains(msgHTML, raw) {
			t.Errorf("XSS não escapado no detalhe: achou %q", raw)
		}
	}
	if !strings.Contains(msgHTML, "extensão potencialmente perigosa") {
		t.Error("faltou aviso de extensão perigosa para anexo .exe")
	}
	iframeRe := regexp.MustCompile(`<iframe[^>]+src="/mensagem/\d+/corpo"[^>]*>`)
	iframeTag := iframeRe.FindString(msgHTML)
	if iframeTag == "" {
		t.Fatal("iframe do corpo não encontrado")
	}
	if !strings.Contains(iframeTag, " sandbox") {
		t.Errorf("iframe sem atributo sandbox: %s", iframeTag)
	}
	if strings.Contains(iframeTag, "allow-scripts") || strings.Contains(iframeTag, "allow-same-origin") {
		t.Errorf("iframe com permissão proibida: %s", iframeTag)
	}
}

func TestMessageBodyAndAttachmentHeaders(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("eu@example.com")

	pdfPayload := []byte("%PDF-1.4\nconteudo-anexo-falso\n")
	rawEML := testkit.NewMail().
		From("Remetente", "rem@example.com").
		Subject("HTML com rastreador e script").
		HTML(`<p>Olá</p><script>alert(1)</script><img src="https://tracker.evil/pixel.gif"><a href="javascript:alert(2)">mau</a><a href="https://exemplo.com/doc">bom</a>`).
		Attach("relatório final.pdf", "application/pdf", pdfPayload).
		Bytes()

	sha := strings.Repeat("b", 64)
	e.blobs.put(aid, sha, rawEML)

	m := &core.Message{
		AccountID:      aid,
		FolderID:       fid,
		UID:            10,
		Subject:        "HTML",
		Date:           e.clock.Now(),
		HasAttachments: true,
		BlobSHA256:     sha,
	}
	mid, _, err := e.db.Messages().Upsert(ctx, m)
	testkit.Must(t, err)

	// 1. Corpo HTML sanitizado e cabeçalhos do iframe.
	bodyReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost/mensagem/%d/corpo", mid), nil)
	bodyReq.AddCookie(sid)
	bodyRec := e.do(bodyReq)
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("GET corpo = %d", bodyRec.Code)
	}
	wantBodyCSP := "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'"
	if got := bodyRec.Header().Get("Content-Security-Policy"); got != wantBodyCSP {
		t.Errorf("CSP do corpo = %q, quer %q", got, wantBodyCSP)
	}
	if got := bodyRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("nosniff ausente no corpo: %q", got)
	}
	bodyHTML := bodyRec.Body.String()
	if strings.Contains(bodyHTML, "<script") || strings.Contains(bodyHTML, "javascript:") {
		t.Errorf("HTML do corpo ainda contém script/javascript: %s", bodyHTML)
	}
	// " src=" com espaço: "data-remote-src=" (o bloqueio funcionando) não conta.
	if strings.Contains(bodyHTML, ` src="https://tracker.evil`) {
		t.Errorf("imagem remota não bloqueada: %s", bodyHTML)
	}
	if !strings.Contains(bodyHTML, `data-remote-src="https://tracker.evil/pixel.gif"`) {
		t.Errorf("imagem remota deveria virar data-remote-src: %s", bodyHTML)
	}
	if !strings.Contains(bodyHTML, `rel="noopener noreferrer"`) {
		t.Errorf("link sem rel=noopener noreferrer: %s", bodyHTML)
	}

	// 2. Mensagem somente texto sai escapada em <pre>.
	plainEML := testkit.NewMail().
		Subject("Texto puro").
		Text("Linha 1 <script>nao</script>").
		Bytes()
	sha2 := strings.Repeat("c", 64)
	e.blobs.put(aid, sha2, plainEML)
	m2 := &core.Message{AccountID: aid, FolderID: fid, UID: 11, Subject: "Texto", Date: e.clock.Now(), BlobSHA256: sha2}
	mid2, _, err := e.db.Messages().Upsert(ctx, m2)
	testkit.Must(t, err)
	plainReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost/mensagem/%d/corpo", mid2), nil)
	plainReq.AddCookie(sid)
	plainRec := e.do(plainReq)
	if plainRec.Code != http.StatusOK || !strings.Contains(plainRec.Body.String(), "<pre>") || strings.Contains(plainRec.Body.String(), "<script>") {
		t.Fatalf("corpo texto puro inesperado: %d %s", plainRec.Code, plainRec.Body.String())
	}

	// 3. Anexo extraído com cabeçalhos seguros.
	attReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://localhost/anexo/%d/2", mid), nil)
	attReq.AddCookie(sid)
	attRec := e.do(attReq)
	if attRec.Code != http.StatusOK {
		t.Fatalf("GET anexo = %d body=%s", attRec.Code, attRec.Body.String())
	}
	if got := attRec.Header().Get("Content-Type"); got != "application/octet-stream" {
		t.Errorf("Content-Type anexo = %q", got)
	}
	if got := attRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options anexo = %q", got)
	}
	if got := attRec.Header().Get("Content-Security-Policy"); got != "sandbox" {
		t.Errorf("CSP anexo = %q", got)
	}
	cd := attRec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, "attachment; filename*=UTF-8''") || !strings.Contains(cd, ".pdf") {
		t.Errorf("Content-Disposition anexo = %q", cd)
	}
	if !bytes.Equal(attRec.Body.Bytes(), pdfPayload) {
		t.Errorf("conteúdo do anexo não confere: %q", attRec.Body.String())
	}

	// 4. IDs e partes inválidos -> 400.
	for _, badPath := range []string{"/mensagem/abc", "/mensagem/0", "/mensagem/abc/corpo", "/anexo/abc/2"} {
		r := httptest.NewRequest(http.MethodGet, "http://localhost"+badPath, nil)
		r.AddCookie(sid)
		if rec := e.do(r); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s: status=%d, quer 400", badPath, rec.Code)
		}
	}
	// Caminho com ".." nem chega ao handler: o ServeMux limpa e redireciona.
	// O que importa é nunca servir conteúdo (nenhum 2xx).
	for _, badPath := range []string{"/anexo/1/..", "/anexo/1/../../etc/passwd"} {
		r := httptest.NewRequest(http.MethodGet, "http://localhost"+badPath, nil)
		r.AddCookie(sid)
		if rec := e.do(r); rec.Code < 300 {
			t.Errorf("GET %s: status=%d, não pode servir conteúdo", badPath, rec.Code)
		}
	}
}

func TestNotificationActionFlow(t *testing.T) {
	e := newEnv(t, true, false)

	// GET /a/{token} sem sessão mostra confirmação e NÃO executa ApplyAction.
	getReq := httptest.NewRequest(http.MethodGet, "http://localhost/a/tok-valido-123", nil)
	getRec := e.do(getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /a/{token} = %d", getRec.Code)
	}
	if !strings.Contains(getRec.Body.String(), `method="post"`) || !strings.Contains(getRec.Body.String(), `action="/a/tok-valido-123"`) {
		t.Fatalf("página de confirmação sem formulário POST: %s", getRec.Body.String())
	}
	if len(e.notify.applied) != 0 {
		t.Fatalf("GET /a/{token} mutou estado: applied=%v", e.notify.applied)
	}

	// POST /a/{token} sem sessão (com Origin same-origin) aplica a ação.
	postReq := httptest.NewRequest(http.MethodPost, "http://localhost/a/tok-valido-123", nil)
	postReq.Header.Set("Origin", "http://localhost")
	postRec := e.do(postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST /a/{token} = %d", postRec.Code)
	}
	if len(e.notify.applied) != 1 || e.notify.applied[0] != "tok-valido-123" {
		t.Fatalf("ApplyAction não chamado: %v", e.notify.applied)
	}

	// Reuso ou token desconhecido -> 404.
	again := httptest.NewRequest(http.MethodGet, "http://localhost/a/tok-valido-123", nil)
	if rec := e.do(again); rec.Code != http.StatusNotFound {
		t.Fatalf("token já usado: status=%d, quer 404", rec.Code)
	}
}

func TestICSFeedAndRotation(t *testing.T) {
	e := newEnv(t, true, false)
	sid, csrf := e.login()

	// Sem token ou token errado -> 404.
	if rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/calendario.ics", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf(".ics sem token: status=%d, quer 404", rec.Code)
	}
	if rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/calendario.ics?t=errado", nil)); rec.Code != http.StatusNotFound {
		t.Fatalf(".ics token errado: status=%d, quer 404", rec.Code)
	}

	// Gera token via POST /prazos/ics-rotacionar.
	rotReq := httptest.NewRequest(http.MethodPost, "http://localhost/prazos/ics-rotacionar",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	rotReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotReq.Header.Set("Origin", "http://localhost")
	rotReq.AddCookie(sid)
	if rec := e.do(rotReq); rec.Code != http.StatusSeeOther {
		t.Fatalf("rotacionar .ics = %d", rec.Code)
	}

	tok1, ok, err := e.db.Settings().Get(testkit.Context(t), web.SettingICSToken)
	testkit.Must(t, err)
	if !ok || len(tok1) < 32 {
		t.Fatalf("token .ics inválido: %q", tok1)
	}

	// Busca .ics sem cookie de sessão usando o token válido -> 200.
	icsRec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/calendario.ics?t="+tok1, nil))
	if icsRec.Code != http.StatusOK {
		t.Fatalf(".ics válido = %d", icsRec.Code)
	}
	if ct := icsRec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/calendar") {
		t.Errorf("Content-Type .ics = %q", ct)
	}
	if !strings.Contains(icsRec.Body.String(), "BEGIN:VCALENDAR") {
		t.Errorf("conteúdo .ics inesperado: %s", icsRec.Body.String())
	}

	// Rotacionar invalida o token anterior.
	rotReq2 := httptest.NewRequest(http.MethodPost, "http://localhost/prazos/ics-rotacionar",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	rotReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rotReq2.Header.Set("Origin", "http://localhost")
	rotReq2.AddCookie(sid)
	e.do(rotReq2)
	if rec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/calendario.ics?t="+tok1, nil)); rec.Code != http.StatusNotFound {
		t.Fatalf("token antigo ainda funcionou: %d", rec.Code)
	}
}

func TestNoGETMutatesDatabase(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("eu@example.com")

	rawEML := testkit.NewMail().
		Subject("Assunto teste").
		HTML("<p>Corpo</p>").
		Attach("doc.pdf", "application/pdf", []byte("pdf")).
		Bytes()
	sha := strings.Repeat("d", 64)
	e.blobs.put(aid, sha, rawEML)

	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID: aid, FolderID: fid, UID: 1, Subject: "Assunto teste",
		Date: e.clock.Now(), HasAttachments: true, BlobSHA256: sha,
	})
	testkit.Must(t, err)
	testkit.Must(t, e.db.Texts().Put(ctx, store.MessageText{MessageID: mid, Subject: "Assunto teste", Body: "fatura"}))
	testkit.Must(t, e.db.Settings().Set(ctx, web.SettingICSToken, "token-ics-fixo-12345678901234567890"))

	snapshotDB := func() string {
		tables := []string{
			"accounts", "folders", "messages", "message_text", "attachments",
			"classifications", "summaries", "deadlines", "extracts", "rules",
			"settings", "sessions", "login_attempts",
		}
		var b strings.Builder
		for _, tbl := range tables {
			rows, err := e.db.Read.QueryContext(ctx, "SELECT * FROM "+tbl)
			testkit.Must(t, err)
			cols, err := rows.Columns()
			testkit.Must(t, err)
			fmt.Fprintf(&b, "==%s==\n", tbl)
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			for rows.Next() {
				testkit.Must(t, rows.Scan(ptrs...))
				for i, v := range vals {
					fmt.Fprintf(&b, "%s=%v|", cols[i], v)
				}
				b.WriteByte('\n')
			}
			testkit.Must(t, rows.Err())
			rows.Close()
		}
		return b.String()
	}

	var beforeVersion int64
	testkit.Must(t, e.db.Read.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&beforeVersion))
	beforeSnap := snapshotDB()

	getRoutes := []string{
		"/healthz",
		"/static/app.css",
		"/static/app.js",
		"/manifest.webmanifest",
		"/sw.js",
		"/offline",
		"/entrar",
		"/desbloquear",
		"/configurar",
		"/",
		"/?q=fatura&nao_lidos=1&prioridade=normal",
		fmt.Sprintf("/mensagem/%d", mid),
		fmt.Sprintf("/mensagem/%d/corpo", mid),
		fmt.Sprintf("/anexo/%d/2", mid),
		"/prazos",
		"/prazos?tipo=pagamento",
		"/pastas",
		"/regras",
		"/backups",
		"/contas",
		"/configuracoes",
		"/calendario.ics?t=token-ics-fixo-12345678901234567890",
		"/a/tok-valido-123",
	}

	for _, path := range getRoutes {
		req := httptest.NewRequest(http.MethodGet, "http://localhost"+path, nil)
		req.AddCookie(sid)
		rec := e.do(req)
		if rec.Code >= 500 {
			t.Errorf("GET %s retornou erro de servidor %d", path, rec.Code)
		}
	}

	var afterVersion int64
	testkit.Must(t, e.db.Read.QueryRowContext(ctx, `PRAGMA data_version`).Scan(&afterVersion))
	afterSnap := snapshotDB()

	if beforeVersion != afterVersion {
		t.Fatalf("PRAGMA data_version mudou após varredura de GETs: %d -> %d", beforeVersion, afterVersion)
	}
	if beforeSnap != afterSnap {
		t.Fatalf("conteúdo do banco mudou após varredura de GETs")
	}
	if len(e.notify.applied) != 0 {
		t.Fatalf("GET em /a/{token} disparou ApplyAction: %v", e.notify.applied)
	}

	// Confirma orçamento de ativos (JS < 15 KB, CSS < 20 KB).
	jsRec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/static/app.js", nil))
	if jsRec.Code != http.StatusOK || jsRec.Body.Len() >= 15*1024 {
		t.Errorf("app.js fora do orçamento: status=%d bytes=%d", jsRec.Code, jsRec.Body.Len())
	}
	cssRec := e.do(httptest.NewRequest(http.MethodGet, "http://localhost/static/app.css", nil))
	if cssRec.Code != http.StatusOK || cssRec.Body.Len() >= 20*1024 {
		t.Errorf("app.css fora do orçamento: status=%d bytes=%d", cssRec.Code, cssRec.Body.Len())
	}
}

func TestInboxCursorPaginationAndFilters(t *testing.T) {
	e := newEnv(t, true, false)
	sid, _ := e.login()
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("eu@example.com")

	base := e.clock.Now()
	for i := 1; i <= 30; i++ {
		subj := fmt.Sprintf("Mensagem-%02d", i)
		mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
			AccountID: aid,
			FolderID:  fid,
			UID:       uint32(i),
			Subject:   subj,
			From:      core.Address{Name: "Rem", Email: "rem@example.com"},
			Date:      base.Add(time.Duration(i) * time.Minute),
		})
		testkit.Must(t, err)
		body := "corpo generico"
		if i == 29 {
			body = "codigo especial alvorada"
		}
		testkit.Must(t, e.db.Texts().Put(ctx, store.MessageText{MessageID: mid, Subject: subj, Body: body}))
	}

	// Página 1: 25 itens (30..6) e link para próxima página com cursor.
	p1Req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	p1Req.AddCookie(sid)
	p1Rec := e.do(p1Req)
	if p1Rec.Code != http.StatusOK {
		t.Fatalf("página 1 = %d", p1Rec.Code)
	}
	p1HTML := p1Rec.Body.String()
	if !strings.Contains(p1HTML, "Mensagem-30") || !strings.Contains(p1HTML, "Mensagem-06") || strings.Contains(p1HTML, "Mensagem-05") {
		t.Fatal("página 1 não contém exatamente os 25 itens mais recentes")
	}

	cursorRe := regexp.MustCompile(`href="(/\?[^"]*cursor=[^"]+)"`)
	m := cursorRe.FindStringSubmatch(p1HTML)
	if len(m) < 2 {
		t.Fatal("link de próxima página com cursor não encontrado")
	}
	nextURL := strings.ReplaceAll(m[1], "&amp;", "&")

	// Página 2: 5 itens restantes (5..1), sem próxima página.
	p2Req := httptest.NewRequest(http.MethodGet, "http://localhost"+nextURL, nil)
	p2Req.AddCookie(sid)
	p2Rec := e.do(p2Req)
	if p2Rec.Code != http.StatusOK {
		t.Fatalf("página 2 = %d", p2Rec.Code)
	}
	p2HTML := p2Rec.Body.String()
	if !strings.Contains(p2HTML, "Mensagem-05") || !strings.Contains(p2HTML, "Mensagem-01") || strings.Contains(p2HTML, "Mensagem-06") {
		t.Fatal("página 2 com itens incorretos")
	}
	if strings.Contains(p2HTML, "Próxima página") {
		t.Fatal("página 2 não deveria ter próxima página")
	}

	// Busca FTS.
	ftsReq := httptest.NewRequest(http.MethodGet, "http://localhost/?q=alvorada", nil)
	ftsReq.AddCookie(sid)
	ftsRec := e.do(ftsReq)
	if ftsRec.Code != http.StatusOK || !strings.Contains(ftsRec.Body.String(), "Mensagem-29") || strings.Contains(ftsRec.Body.String(), "Mensagem-30") {
		t.Fatalf("busca FTS falhou: %d", ftsRec.Code)
	}
}

func TestScreensAndMutations(t *testing.T) {
	e := newEnv(t, true, false)
	sid, csrf := e.login()
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("eu@example.com")

	post := func(path string, vals url.Values) *httptest.ResponseRecorder {
		vals.Set("csrf_token", csrf)
		req := httptest.NewRequest(http.MethodPost, "http://localhost"+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost")
		req.AddCookie(sid)
		return e.do(req)
	}

	// 1. Classificar mensagem com "mover e criar regra".
	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID: aid, FolderID: fid, UID: 1,
		From: core.Address{Email: "fatura@banco.example"}, Subject: "Fatura", Date: e.clock.Now(),
	})
	testkit.Must(t, err)
	rec := post(fmt.Sprintf("/mensagem/%d/classificar", mid), url.Values{
		"category":    {"financas"},
		"priority":    {"urgente"},
		"create_rule": {"1"},
	})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("classificar = %d", rec.Code)
	}
	cls, err := e.db.Classifications().Get(ctx, mid)
	testkit.Must(t, err)
	if cls.Category != "financas" || cls.Priority != core.PriorityUrgente || cls.Source != core.SourceUser {
		t.Fatalf("classificação salva: %+v", cls)
	}
	rules, err := e.db.Rules().List(ctx, 0, false)
	testkit.Must(t, err)
	if len(rules) != 1 || rules[0].Value != "fatura@banco.example" {
		t.Fatalf("regra não criada: %+v", rules)
	}

	// Apagar regra.
	if r := post(fmt.Sprintf("/regras/%d/apagar", rules[0].ID), url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("apagar regra = %d", r.Code)
	}

	// 2. Criar prazo manual e mudar estado.
	if r := post("/prazos", url.Values{
		"title":  {"Pagar aluguel"},
		"kind":   {"pagamento"},
		"due_at": {"2026-11-26T09:00"},
		"amount": {"1500,50"},
	}); r.Code != http.StatusSeeOther {
		t.Fatalf("criar prazo = %d", r.Code)
	}
	dls, err := e.db.Deadlines().ListActive(ctx, 10)
	testkit.Must(t, err)
	if len(dls) != 1 || dls[0].Title != "Pagar aluguel" || dls[0].AmountCents == nil || *dls[0].AmountCents != 150050 {
		t.Fatalf("prazo criado: %+v", dls)
	}
	if r := post(fmt.Sprintf("/prazos/%d/estado", dls[0].ID), url.Values{"action": {"done"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("concluir prazo = %d", r.Code)
	}
	doneList, err := e.db.Deadlines().ListByStatus(ctx, core.DeadlineDone, 10)
	testkit.Must(t, err)
	if len(doneList) != 1 {
		t.Fatalf("prazo não marcado como concluído")
	}

	// 3. Backups: rodar agora e verificar enfileiram jobs.
	if r := post("/backups/executar", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("backup executar = %d", r.Code)
	}
	if r := post("/backups/verificar", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("backup verificar = %d", r.Code)
	}

	// 4. Contas: presets com rel="noopener noreferrer", adicionar, testar e remover.
	acctsGet := httptest.NewRequest(http.MethodGet, "http://localhost/contas", nil)
	acctsGet.AddCookie(sid)
	acctsRec := e.do(acctsGet)
	if acctsRec.Code != http.StatusOK || !strings.Contains(acctsRec.Body.String(), `rel="noopener noreferrer"`) || !strings.Contains(acctsRec.Body.String(), "Gmail") {
		t.Fatalf("GET /contas inesperado: %d", acctsRec.Code)
	}
	if r := post("/contas", url.Values{
		"provider":     {"gmail"},
		"address":      {"nova@gmail.example"},
		"display_name": {"Nova"},
		"password":     {"FAKE-APP-PASS"},
	}); r.Code != http.StatusSeeOther {
		t.Fatalf("adicionar conta = %d body=%s", r.Code, r.Body.String())
	}
	added, err := e.db.Accounts().GetByAddress(ctx, "nova@gmail.example")
	testkit.Must(t, err)
	if r := post("/contas/"+strconv.FormatInt(int64(added.ID), 10)+"/testar", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("testar conta = %d", r.Code)
	}
	if r := post("/contas/"+strconv.FormatInt(int64(added.ID), 10)+"/remover", url.Values{"confirmar": {"1"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("remover conta = %d", r.Code)
	}
	if _, err := e.db.Accounts().Get(ctx, added.ID); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("conta não removida: %v", err)
	}

	// Confirma jobs enfileirados (backup.run, backup.verify, mailsync.sync).
	jobs := e.sched.list()
	seenKinds := map[string]bool{}
	for _, j := range jobs {
		seenKinds[j.Kind] = true
	}
	for _, want := range []string{"backup.run", "backup.verify", "mailsync.sync"} {
		if !seenKinds[want] {
			t.Errorf("job %q não foi enfileirado: %+v", want, jobs)
		}
	}

	// 5. Configurações: sem segredos + notificação de teste.
	cfgReq := httptest.NewRequest(http.MethodGet, "http://localhost/configuracoes", nil)
	cfgReq.AddCookie(sid)
	cfgRec := e.do(cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /configuracoes = %d", cfgRec.Code)
	}
	if strings.Contains(cfgRec.Body.String(), "segredo-nao-mostrar") || strings.Contains(cfgRec.Body.String(), "notify:telegram") {
		t.Error("tela de configurações vazou tópico/referência sensível")
	}
	if r := post("/configuracoes/notificacao-teste", url.Values{}); r.Code != http.StatusSeeOther {
		t.Fatalf("notificação de teste = %d", r.Code)
	}
	if e.notify.tests != 1 {
		t.Fatalf("SendTest não chamado: %d", e.notify.tests)
	}
}
