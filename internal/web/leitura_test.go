package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/triage"
)

type leituraVault struct {
	pass string
	pub  ed25519.PublicKey
}

func newLeituraVault() *leituraVault {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	return &leituraVault{
		pass: "FAKE-SENHA-MESTRA-LEITURA",
		pub:  ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey),
	}
}

func (v *leituraVault) Initialized() bool { return true }
func (v *leituraVault) Locked() bool      { return false }
func (v *leituraVault) Init([]byte) (string, error) {
	return "", core.ErrConflict
}
func (v *leituraVault) Unlock(p []byte) error {
	return v.CheckPassphrase(p)
}
func (v *leituraVault) CheckPassphrase(p []byte) error {
	if string(p) != v.pass {
		return core.ErrInvalid
	}
	return nil
}
func (v *leituraVault) SigningPublicKey() (ed25519.PublicKey, error) {
	return append(ed25519.PublicKey(nil), v.pub...), nil
}

type leituraJob struct {
	Kind      string
	Payload   any
	RunAt     time.Time
	UniqueKey string
}

type leituraScheduler struct {
	mu   sync.Mutex
	jobs []leituraJob
}

func (s *leituraScheduler) Enqueue(_ context.Context, kind string, payload any, runAt time.Time, uniqueKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobs = append(s.jobs, leituraJob{
		Kind:      kind,
		Payload:   payload,
		RunAt:     runAt,
		UniqueKey: uniqueKey,
	})
	return nil
}

func (s *leituraScheduler) list() []leituraJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]leituraJob(nil), s.jobs...)
}

type leituraBlobs struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newLeituraBlobs() *leituraBlobs {
	return &leituraBlobs{data: make(map[string][]byte)}
}

func (b *leituraBlobs) put(acct core.AccountID, sha string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data[fmt.Sprintf("%d:%s", acct, sha)] = append([]byte(nil), raw...)
}

func (b *leituraBlobs) Open(_ context.Context, acct core.AccountID, sha string) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, ok := b.data[fmt.Sprintf("%d:%s", acct, sha)]
	if !ok {
		return nil, core.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(raw)), nil
}

type leituraEnv struct {
	t       *testing.T
	db      *store.DB
	sched   *leituraScheduler
	blobs   *leituraBlobs
	clock   *testkit.FakeClock
	loc     *time.Location
	handler http.Handler
	sid     *http.Cookie
	csrf    string
}

var leituraCSRFRe = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)

func newLeituraEnv(t *testing.T) *leituraEnv {
	t.Helper()
	db := testkit.TempDB(t, Migrations())
	loc, err := time.LoadLocation("America/Sao_Paulo")
	testkit.Must(t, err)
	db.SetLocation(loc)

	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, loc))
	cfg := config.Default()
	v := newLeituraVault()
	sc := &leituraScheduler{}
	bl := newLeituraBlobs()

	h := New(Deps{
		DB:        db,
		Vault:     v,
		Scheduler: sc,
		Blobs:     bl,
		Config:    cfg,
		Clock:     clk,
		Version:   "0.1.0-test",
	})

	env := &leituraEnv{
		t:       t,
		db:      db,
		sched:   sc,
		blobs:   bl,
		clock:   clk,
		loc:     loc,
		handler: h,
	}

	form := url.Values{"passphrase": {v.pass}}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/entrar", strings.NewReader(form.Encode()))
	req.RemoteAddr = "127.0.0.1:41000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login falhou: status=%d", rec.Code)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("login sem cookie")
	}
	env.sid = cookies[0]

	getRec := env.get("/")
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET / = %d", getRec.Code)
	}
	m := leituraCSRFRe.FindStringSubmatch(getRec.Body.String())
	if len(m) < 2 {
		t.Fatal("csrf-token ausente no HTML")
	}
	env.csrf = m[1]
	return env
}

func (e *leituraEnv) get(target string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "http://localhost"+target, nil)
	req.RemoteAddr = "127.0.0.1:41000"
	if e.sid != nil {
		req.AddCookie(e.sid)
	}
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *leituraEnv) post(target string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	vals := cloneValues(form)
	vals.Set("csrf_token", e.csrf)
	req := httptest.NewRequest(http.MethodPost, "http://localhost"+target, strings.NewReader(vals.Encode()))
	req.RemoteAddr = "127.0.0.1:41000"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://localhost")
	req.AddCookie(e.sid)
	rec := httptest.NewRecorder()
	e.handler.ServeHTTP(rec, req)
	return rec
}

func (e *leituraEnv) seedAccount(addr string) (core.AccountID, int64) {
	e.t.Helper()
	ctx := testkit.Context(e.t)
	user, err := core.UsernameFromAddress(addr)
	testkit.Must(e.t, err)
	aid, err := e.db.Accounts().Create(ctx, core.Account{
		Address:  addr,
		Username: user,
		Provider: core.ProviderGmail,
		IMAPHost: "imap.example.invalid",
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

func TestLeituraLinksSandboxEHTMLHostil(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	hostileHTML := `<p>Confira <a href="https://banco.example/boleto" target="_top" rel="opener" onclick="alert(1)">seu boleto</a> ` +
		`ou <a href="mailto:suporte@banco.example">escreva</a> ` +
		`<a href="javascript:alert(2)">malicioso</a></p>` +
		`<script>alert(3)</script>` +
		`<base href="https://evil.example/">` +
		`<form action="https://evil.example/steal"><input name="x"><button>ok</button></form>` +
		`<svg onload="alert(4)"><script>alert(5)</script></svg>`

	raw := testkit.NewMail().
		From("Banco", "cobranca@banco.example").
		Subject("Boleto").
		HTML(hostileHTML).
		Bytes()
	sha := strings.Repeat("1", 64)
	e.blobs.put(aid, sha, raw)

	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID:  aid,
		FolderID:   fid,
		UID:        1,
		Subject:    "Boleto",
		Date:       e.clock.Now(),
		BlobSHA256: sha,
	})
	testkit.Must(t, err)

	// 1. iframe em /mensagem/{id} permite abrir links em nova aba sem enfraquecer o isolamento.
	msgRec := e.get(fmt.Sprintf("/mensagem/%d", mid))
	if msgRec.Code != http.StatusOK {
		t.Fatalf("GET /mensagem/%d = %d", mid, msgRec.Code)
	}
	iframeRe := regexp.MustCompile(`<iframe[^>]+src="/mensagem/\d+/corpo"[^>]*>`)
	iframeTag := iframeRe.FindString(msgRec.Body.String())
	if !strings.Contains(iframeTag, `sandbox="allow-popups allow-popups-to-escape-sandbox"`) {
		t.Fatalf("iframe sem sandbox esperado: %s", iframeTag)
	}
	for _, forbidden := range []string{"allow-scripts", "allow-same-origin", "allow-forms", "allow-top-navigation"} {
		if strings.Contains(iframeTag, forbidden) {
			t.Errorf("iframe com permissão proibida %q: %s", forbidden, iframeTag)
		}
	}

	// 2. CSP e HTML sanitizado em /mensagem/{id}/corpo.
	bodyRec := e.get(fmt.Sprintf("/mensagem/%d/corpo", mid))
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("GET corpo = %d", bodyRec.Code)
	}
	csp := bodyRec.Header().Get("Content-Security-Policy")
	wantCSP := "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'"
	if csp != wantCSP {
		t.Fatalf("CSP do corpo = %q, quer %q", csp, wantCSP)
	}
	for _, forbidden := range []string{"allow-scripts", "allow-same-origin", "allow-forms", "allow-top-navigation"} {
		if strings.Contains(csp, forbidden) {
			t.Errorf("CSP com diretiva proibida %q: %s", forbidden, csp)
		}
	}

	bodyHTML := bodyRec.Body.String()
	if strings.Count(bodyHTML, `target="_blank"`) != 2 || strings.Count(bodyHTML, `rel="noopener noreferrer"`) != 2 {
		t.Errorf("links seguros deveriam ter target=_blank e rel=noopener noreferrer: %s", bodyHTML)
	}
	for _, bad := range []string{"<script", "javascript:", "onclick", "<form", "<input", "<svg", "<base", `target="_top"`} {
		if strings.Contains(strings.ToLower(bodyHTML), bad) {
			t.Errorf("HTML hostil vazou %q em %s", bad, bodyHTML)
		}
	}
}

func TestLeituraImagensCID(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	pngData := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 1, 2, 3}
	webpData := []byte("RIFF\x10\x00\x00\x00WEBPVP8 ")
	svgData := []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`)
	bigPNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte("Z"), mimex.MaxInlineImageBytes)...)
	pdfData := []byte("%PDF-1.4 fatura")

	raw := testkit.NewMail().
		From("Loja", "aviso@loja.example").
		Subject("PIX com QR").
		HTML(`<p>QR:</p><img src="cid:qr@loja.example" alt="qr">`+
			`<img src="cid:banner@loja.example" alt="banner">`+
			`<img src="cid:vec@loja.example" alt="svg">`+
			`<img src="cid:grande@loja.example" alt="grande">`).
		Inline("qr.png", "image/png", "qr@loja.example", pngData).
		Inline("banner.webp", "image/webp", "banner@loja.example", webpData).
		Inline("vec.svg", "image/svg+xml", "vec@loja.example", svgData).
		Inline("grande.png", "image/png", "grande@loja.example", bigPNG).
		Inline("sobra.png", "image/png", "sobra@loja.example", pngData).
		Attach("fatura.pdf", "application/pdf", pdfData).
		Bytes()

	parsed, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
	testkit.Must(t, err)

	sha := strings.Repeat("2", 64)
	e.blobs.put(aid, sha, raw)
	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID:      aid,
		FolderID:       fid,
		UID:            2,
		Subject:        "PIX com QR",
		Date:           e.clock.Now(),
		HasAttachments: true,
		BlobSHA256:     sha,
	})
	testkit.Must(t, err)

	dbAtts := make([]store.Attachment, len(parsed.Attachments))
	for i, a := range parsed.Attachments {
		dbAtts[i] = store.Attachment{
			PartPath:  a.PartPath,
			Filename:  a.Filename,
			MIME:      a.MIME,
			Size:      a.Size,
			SHA256:    a.SHA256,
			Inline:    a.Inline,
			ContentID: a.ContentID,
		}
	}
	testkit.Must(t, e.db.Attachments().Replace(ctx, mid, dbAtts))

	// Corpo converte apenas PNG e WebP dentro do limite; SVG e >2 MiB nunca viram data:.
	bodyRec := e.get(fmt.Sprintf("/mensagem/%d/corpo", mid))
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("GET corpo = %d", bodyRec.Code)
	}
	bodyHTML := bodyRec.Body.String()
	wantPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngData)
	wantWebP := "data:image/webp;base64," + base64.StdEncoding.EncodeToString(webpData)
	if !strings.Contains(bodyHTML, wantPNG) || !strings.Contains(bodyHTML, wantWebP) {
		t.Fatalf("imagens inline válidas não viraram data: URI: %s", bodyHTML)
	}
	if strings.Contains(strings.ToLower(bodyHTML), "svg+xml") || strings.Contains(strings.ToLower(bodyHTML), "cid:") {
		t.Fatalf("SVG ou cid: restante no corpo: %s", bodyHTML)
	}

	// Tela da mensagem oculta partes inline usadas no corpo (qr.png, banner.webp)
	// e mantém as demais (vec.svg, grande.png, sobra.png, fatura.pdf).
	msgRec := e.get(fmt.Sprintf("/mensagem/%d", mid))
	if msgRec.Code != http.StatusOK {
		t.Fatalf("GET mensagem = %d", msgRec.Code)
	}
	msgHTML := msgRec.Body.String()
	for _, hidden := range []string{"qr.png", "banner.webp"} {
		if strings.Contains(msgHTML, hidden) {
			t.Errorf("parte inline usada no corpo %q não deveria aparecer em Anexos", hidden)
		}
	}
	for _, kept := range []string{"vec.svg", "grande.png", "sobra.png", "fatura.pdf"} {
		if !strings.Contains(msgHTML, kept) {
			t.Errorf("anexo %q deveria permanecer na lista de anexos", kept)
		}
	}
}

func TestLeituraCorpoLegivelEModoEscuro(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	raw := testkit.NewMail().
		Subject("Tabela larga").
		HTML(`<table width="600"><tr><td width="600">Texto longo</td></tr></table>`).
		Bytes()
	sha := strings.Repeat("3", 64)
	e.blobs.put(aid, sha, raw)
	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID:  aid,
		FolderID:   fid,
		UID:        3,
		Subject:    "Tabela larga",
		Date:       e.clock.Now(),
		BlobSHA256: sha,
	})
	testkit.Must(t, err)

	bodyRec := e.get(fmt.Sprintf("/mensagem/%d/corpo", mid))
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("GET corpo = %d", bodyRec.Code)
	}
	body := bodyRec.Body.String()
	for _, want := range []string{
		`<meta name="viewport"`,
		`max-width:100%`,
		`table{max-width:100%`,
		`overflow-wrap:anywhere`,
		`@media (prefers-color-scheme:dark)`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("corpo HTML sem %q: %s", want, body)
		}
	}

	cssRec := e.get("/static/app.css")
	if cssRec.Code != http.StatusOK {
		t.Fatalf("GET app.css = %d", cssRec.Code)
	}
	css := cssRec.Body.String()
	for _, want := range []string{"min-height: 60vh", "resize: vertical"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css sem %q", want)
		}
	}
}

func TestLeituraMarcarLidaNaListaPaginacaoENavegacao(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	// 1. Mensagem vazia diferente sem filtro vs com filtro.
	emptyNoFilter := e.get("/").Body.String()
	emptyWithFilter := e.get("/?nao_lidos=1").Body.String()
	if !strings.Contains(emptyNoFilter, "Nenhuma mensagem sincronizada ainda.") {
		t.Errorf("mensagem vazia sem filtro inesperada: %s", emptyNoFilter)
	}
	if !strings.Contains(emptyWithFilter, "Nenhuma mensagem encontrada para os filtros selecionados.") {
		t.Errorf("mensagem vazia com filtro inesperada: %s", emptyWithFilter)
	}

	// 2. Popula 26 mensagens não lidas para testar página 2 e navegação Anterior/Próximo.
	base := e.clock.Now()
	ids := make([]core.MessageID, 26)
	for i := 0; i < 26; i++ {
		mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
			AccountID: aid,
			FolderID:  fid,
			UID:       uint32(i + 1),
			Subject:   fmt.Sprintf("Item-%02d", i+1),
			From:      core.Address{Email: "rem@example.com"},
			Date:      base.Add(time.Duration(i) * time.Minute),
		})
		testkit.Must(t, err)
		ids[i] = mid
	}

	// Página 1 filtrada por não lidos traz botão de marcar como lida com next=#m{id}.
	p1 := e.get("/?nao_lidos=1")
	if p1.Code != http.StatusOK {
		t.Fatalf("GET /?nao_lidos=1 = %d", p1.Code)
	}
	p1HTML := p1.Body.String()
	newestID := ids[25]
	wantAction := fmt.Sprintf(`action="/mensagem/%d/lido"`, newestID)
	wantNext := fmt.Sprintf(`name="next" value="/?nao_lidos=1#m%d"`, newestID)
	if !strings.Contains(p1HTML, wantAction) || !strings.Contains(p1HTML, wantNext) {
		t.Fatalf("botão marcar como lida na lista sem action/next esperados")
	}

	// Captura cursor da página 2 (onde só há ids[0]).
	cursorRe := regexp.MustCompile(`href="(/\?[^"]*cursor=[^"]+)"`)
	m := cursorRe.FindStringSubmatch(p1HTML)
	if len(m) < 2 {
		t.Fatal("cursor da página 2 não encontrado")
	}
	page2URL := strings.ReplaceAll(m[1], "&amp;", "&")

	// Marca o único item da página 2 como lido usando o botão da lista.
	toggleNext := fmt.Sprintf("%s#m%d", page2URL, ids[0])
	toggleRec := e.post(fmt.Sprintf("/mensagem/%d/lido", ids[0]), url.Values{
		"seen": {"1"},
		"next": {toggleNext},
	})
	if toggleRec.Code != http.StatusSeeOther || toggleRec.Header().Get("Location") != toggleNext {
		t.Fatalf("POST lido: status=%d loc=%q, quer %q", toggleRec.Code, toggleRec.Header().Get("Location"), toggleNext)
	}

	// Voltando para a página 2 agora vazia, "Primeira página" continua visível preservando o filtro.
	p2Empty := e.get(page2URL)
	if p2Empty.Code != http.StatusOK {
		t.Fatalf("GET página 2 vazia = %d", p2Empty.Code)
	}
	p2HTML := p2Empty.Body.String()
	if !strings.Contains(p2HTML, `href="/?nao_lidos=1">Primeira página</a>`) {
		t.Fatalf("página 2 vazia deveria mostrar link Primeira página com filtro: %s", p2HTML)
	}

	// 3. Navegação Anterior/Próximo em /mensagem/{id} respeita a ordem e preserva o filtro.
	midMiddle := ids[10]
	midNewer := ids[11]
	midOlder := ids[9]
	navRec := e.get(fmt.Sprintf("/mensagem/%d?de=%s", midMiddle, url.QueryEscape("/?nao_lidos=1")))
	if navRec.Code != http.StatusOK {
		t.Fatalf("GET mensagem do meio = %d", navRec.Code)
	}
	navHTML := navRec.Body.String()
	wantPrev := fmt.Sprintf(`/mensagem/%d?de=%s`, midNewer, url.QueryEscape("/?nao_lidos=1"))
	wantNextMsg := fmt.Sprintf(`/mensagem/%d?de=%s`, midOlder, url.QueryEscape("/?nao_lidos=1"))
	if !strings.Contains(navHTML, wantPrev) || !strings.Contains(navHTML, "← Anterior") {
		t.Errorf("faltou link Anterior para %s", wantPrev)
	}
	if !strings.Contains(navHTML, wantNextMsg) || !strings.Contains(navHTML, "Próximo →") {
		t.Errorf("faltou link Próximo para %s", wantNextMsg)
	}
}

func TestLeituraReanalisarIA(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID: aid,
		FolderID:  fid,
		UID:       1,
		Subject:   "Fatura",
		Date:      e.clock.Now(),
		AIStatus:  core.AIFailed,
	})
	testkit.Must(t, err)

	// Tela da mensagem exibe o formulário de reanálise preservando ?de=.
	msgRec := e.get(fmt.Sprintf("/mensagem/%d?de=%s", mid, url.QueryEscape("/?pasta=financas")))
	if msgRec.Code != http.StatusOK {
		t.Fatalf("GET mensagem = %d", msgRec.Code)
	}
	msgHTML := msgRec.Body.String()
	if !strings.Contains(msgHTML, fmt.Sprintf(`action="/mensagem/%d/reanalisar"`, mid)) ||
		!strings.Contains(msgHTML, "Refazer análise da IA") {
		t.Fatalf("botão Refazer análise da IA ausente em message.html")
	}

	// Exercita handleReanalyzePost via mux dedicado (o lead liga a rota em web.go).
	srv := &server{
		db:    e.db,
		sched: e.sched,
		clock: e.clock,
		log:   slog.Default(),
		loc:   e.loc,
		tmpls: mustLoadTemplates(e.loc),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mensagem/{id}/reanalisar", srv.handleReanalyzePost)

	callReanalyze := func(id core.MessageID, de string) *httptest.ResponseRecorder {
		form := url.Values{"de": {de}}
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("http://localhost/mensagem/%d/reanalisar", id), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}

	rec1 := callReanalyze(mid, "/?pasta=financas")
	wantLoc := messageURL(mid, "/?pasta=financas", "reanalisar")
	if rec1.Code != http.StatusSeeOther || rec1.Header().Get("Location") != wantLoc {
		t.Fatalf("POST reanalisar: status=%d loc=%q, quer 303 %q", rec1.Code, rec1.Header().Get("Location"), wantLoc)
	}

	updated, err := e.db.Messages().Get(ctx, mid)
	testkit.Must(t, err)
	if updated.AIStatus != core.AIPending {
		t.Fatalf("ai_status = %q, quer %q", updated.AIStatus, core.AIPending)
	}

	// Segunda chamada no mesmo minuto usa a mesma chave única; após 1 minuto, chave nova.
	_ = callReanalyze(mid, "/?pasta=financas")
	e.clock.Advance(time.Minute)
	_ = callReanalyze(mid, "/?pasta=financas")

	jobs := e.sched.list()
	if len(jobs) != 3 {
		t.Fatalf("esperava 3 chamadas a Enqueue, teve %d", len(jobs))
	}
	if jobs[0].Kind != ai.JobKind {
		t.Fatalf("job kind = %q, quer %q", jobs[0].Kind, ai.JobKind)
	}
	payload, ok := jobs[0].Payload.(ai.AnalyzePayload)
	if !ok || payload.MessageID != mid || !payload.Force {
		t.Fatalf("payload inesperado: %#v", jobs[0].Payload)
	}
	if jobs[0].UniqueKey == "" || jobs[0].UniqueKey != jobs[1].UniqueKey {
		t.Fatalf("mesma mensagem no mesmo minuto deve gerar mesma uniqueKey: %q vs %q", jobs[0].UniqueKey, jobs[1].UniqueKey)
	}
	if jobs[2].UniqueKey == jobs[0].UniqueKey {
		t.Fatalf("minuto seguinte deve gerar uniqueKey diferente: %q", jobs[2].UniqueKey)
	}

	// Aviso na volta aparece na tela.
	noticeRec := e.get(wantLoc)
	if noticeRec.Code != http.StatusOK || !strings.Contains(noticeRec.Body.String(), "Nova análise da IA enfileirada.") {
		t.Fatalf("aviso de reanálise ausente: status=%d", noticeRec.Code)
	}
}

func TestLeituraPrazosConcluidoEDescartado(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
		AccountID: aid,
		FolderID:  fid,
		UID:       1,
		Subject:   "Vários prazos",
		Date:      e.clock.Now(),
	})
	testkit.Must(t, err)

	openID, err := e.db.Deadlines().Create(ctx, core.Deadline{
		MessageID: mid, AccountID: aid, Kind: core.DeadlinePagamento,
		Title: "Prazo Aberto", DueAt: e.clock.Now().Add(24 * time.Hour),
		Status: core.DeadlineOpen, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)
	doneID, err := e.db.Deadlines().Create(ctx, core.Deadline{
		MessageID: mid, AccountID: aid, Kind: core.DeadlineEntrega,
		Title: "Prazo Concluido", DueAt: e.clock.Now().Add(48 * time.Hour),
		Status: core.DeadlineDone, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)
	dismissedID, err := e.db.Deadlines().Create(ctx, core.Deadline{
		MessageID: mid, AccountID: aid, Kind: core.DeadlineReuniao,
		Title: "Prazo Descartado", DueAt: e.clock.Now().Add(72 * time.Hour),
		Status: core.DeadlineDismissed, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)

	rec := e.get(fmt.Sprintf("/mensagem/%d", mid))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET mensagem = %d", rec.Code)
	}
	html := rec.Body.String()

	// Extrai cada <li class="dl-item">...</li> pelo título.
	itemBlock := func(title string) string {
		idx := strings.Index(html, title)
		if idx < 0 {
			t.Fatalf("prazo %q não encontrado no HTML", title)
		}
		end := strings.Index(html[idx:], "</li>")
		if end < 0 {
			t.Fatalf("fim do bloco de %q não encontrado", title)
		}
		return html[idx : idx+end]
	}

	openBlock := itemBlock("Prazo Aberto")
	if !strings.Contains(openBlock, fmt.Sprintf("/prazos/%d/estado", openID)) ||
		!strings.Contains(openBlock, "Concluir") ||
		strings.Contains(openBlock, "Reabrir") {
		t.Errorf("ações incorretas para prazo aberto: %s", openBlock)
	}

	for _, tc := range []struct {
		title string
		id    core.DeadlineID
	}{
		{"Prazo Concluido", doneID},
		{"Prazo Descartado", dismissedID},
	} {
		blk := itemBlock(tc.title)
		if !strings.Contains(blk, fmt.Sprintf(`action="/prazos/%d/estado"`, tc.id)) ||
			!strings.Contains(blk, `name="action" value="open"`) ||
			!strings.Contains(blk, "Reabrir") {
			t.Errorf("%s deveria mostrar Reabrir: %s", tc.title, blk)
		}
		for _, forbidden := range []string{"Concluir", "Adiar +3h", "Adiar +1d", "Não é prazo"} {
			if strings.Contains(blk, forbidden) {
				t.Errorf("%s não deveria mostrar %q: %s", tc.title, forbidden, blk)
			}
		}
	}
}

func TestLeituraRegraRemetenteAtualizaExistente(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	msg := core.Message{
		AccountID: aid,
		FolderID:  fid,
		UID:       1,
		From:      core.Address{Name: "Loja", Email: "Faturas@Loja.Example"},
		Subject:   "Nota fiscal",
		Date:      e.clock.Now(),
	}
	mid, _, err := e.db.Messages().Upsert(ctx, &msg)
	testkit.Must(t, err)

	// Primeira vez: cria regra para financas/alta.
	r1 := e.post(fmt.Sprintf("/mensagem/%d/classificar", mid), url.Values{
		"category":    {"financas"},
		"priority":    {"alta"},
		"create_rule": {"1"},
	})
	if r1.Code != http.StatusSeeOther {
		t.Fatalf("1ª classificação = %d", r1.Code)
	}
	rules1, err := e.db.Rules().List(ctx, 0, false)
	testkit.Must(t, err)
	if len(rules1) != 1 || rules1[0].Category != "financas" || rules1[0].Priority == nil || *rules1[0].Priority != core.PriorityAlta {
		t.Fatalf("regras após 1ª classificação: %+v", rules1)
	}
	firstID := rules1[0].ID

	// Segunda vez para o mesmo remetente: atualiza a regra existente em vez de duplicar.
	r2 := e.post(fmt.Sprintf("/mensagem/%d/classificar", mid), url.Values{
		"category":    {"trabalho"},
		"priority":    {"urgente"},
		"create_rule": {"1"},
	})
	if r2.Code != http.StatusSeeOther {
		t.Fatalf("2ª classificação = %d", r2.Code)
	}
	rules2, err := e.db.Rules().List(ctx, 0, false)
	testkit.Must(t, err)
	if len(rules2) != 1 {
		t.Fatalf("esperava 1 regra atualizada, achou %d: %+v", len(rules2), rules2)
	}
	if rules2[0].ID != firstID || rules2[0].Category != "trabalho" || rules2[0].Priority == nil || *rules2[0].Priority != core.PriorityUrgente {
		t.Fatalf("regra não foi atualizada corretamente: %+v", rules2[0])
	}

	// Confirma que na triagem a nova regra vence.
	res := triage.Analyze(triage.Input{
		Msg:   msg,
		Text:  "Segue nota fiscal.",
		Now:   e.clock.Now(),
		Loc:   e.loc,
		Rules: rules2,
	})
	if res.Category != "trabalho" || res.Priority != core.PriorityUrgente {
		t.Fatalf("triagem aplicou regra antiga: cat=%q prio=%v", res.Category, res.Priority)
	}
}

func TestLeituraServiceWorkerRedePrimeiroEHash(t *testing.T) {
	scriptBytes, err := serviceWorkerScript()
	testkit.Must(t, err)
	script := string(scriptBytes)

	ver := staticAssetsVersion()
	if len(ver) != 12 {
		t.Fatalf("versão de ativos inesperada: %q", ver)
	}
	wantCache := fmt.Sprintf(`const CACHE_NAME = "carteiro-shell-%s";`, ver)
	if !strings.Contains(script, wantCache) {
		t.Fatalf("CACHE_NAME sem hash derivado do conteúdo: %s", script)
	}
	if strings.Contains(script, "__ASSET_VERSION__") || strings.Contains(script, "carteiro-shell-v1") {
		t.Fatalf("placeholder ou versão fixa permaneceu no sw.js: %s", script)
	}

	// Estratégia network-first: dentro de SHELL_ASSETS, fetch(req) vem antes de caches.match(req).
	shellIdx := strings.Index(script, "SHELL_ASSETS.includes(url.pathname)")
	if shellIdx < 0 {
		t.Fatal("ramo SHELL_ASSETS ausente no sw.js")
	}
	shellBranch := script[shellIdx:]
	fetchIdx := strings.Index(shellBranch, "fetch(req)")
	matchIdx := strings.Index(shellBranch, "caches.match(req)")
	if fetchIdx < 0 || matchIdx < 0 || fetchIdx > matchIdx {
		t.Fatalf("estratégia para estáticos deve ser rede primeiro com cache de reserva: %s", shellBranch)
	}

	// Navegação de páginas com e-mail nunca chama cache.put.
	navIdx := strings.Index(script, `req.mode === "navigate"`)
	if navIdx < 0 {
		t.Fatal("ramo navigate ausente no sw.js")
	}
	if strings.Contains(script[navIdx:], "cache.put") {
		t.Fatalf("sw.js não pode guardar páginas de navegação em cache: %s", script[navIdx:])
	}
}

func TestLeituraVisualAlvosToqueEAppJS(t *testing.T) {
	e := newLeituraEnv(t)

	cssRec := e.get("/static/app.css")
	if cssRec.Code != http.StatusOK {
		t.Fatalf("GET app.css = %d", cssRec.Code)
	}
	css := cssRec.Body.String()
	for _, want := range []string{
		"@media (pointer: coarse)",
		"min-height: 40px",
		"scroll-margin-top:",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css sem %q", want)
		}
	}

	jsRec := e.get("/static/app.js")
	if jsRec.Code != http.StatusOK {
		t.Fatalf("GET app.js = %d", jsRec.Code)
	}
	js := jsRec.Body.String()
	for _, want := range []string{
		`addEventListener("submit"`,
		`addEventListener("pageshow"`,
		"replaceState",
		`"aviso"`,
		`"erro"`,
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js sem %q", want)
		}
	}
}

func TestLeituraEstadoIAEmPortugues(t *testing.T) {
	e := newLeituraEnv(t)
	ctx := testkit.Context(t)
	aid, fid := e.seedAccount("dono@example.com")

	cases := []struct {
		status string
		want   string
	}{
		{core.AIPending, "IA: na fila"},
		{core.AIDone, "IA: feita"},
		{core.AIFailed, "IA: falhou"},
		{core.AISkipped, "IA: não precisa"},
	}

	for i, tc := range cases {
		mid, _, err := e.db.Messages().Upsert(ctx, &core.Message{
			AccountID: aid,
			FolderID:  fid,
			UID:       uint32(100 + i),
			Subject:   "Estado " + tc.status,
			Date:      e.clock.Now(),
			AIStatus:  tc.status,
		})
		testkit.Must(t, err)

		rec := e.get(fmt.Sprintf("/mensagem/%d", mid))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET mensagem %s = %d", tc.status, rec.Code)
		}
		body := rec.Body.String()
		if !strings.Contains(body, tc.want) {
			t.Errorf("estado %q: esperava %q no HTML", tc.status, tc.want)
		}
		if strings.Contains(body, "IA: "+tc.status) {
			t.Errorf("estado %q vazou em inglês no HTML", tc.status)
		}
	}
}
