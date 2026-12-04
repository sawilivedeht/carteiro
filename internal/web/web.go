// Package web implementa a interface web HTTP/HTML do Carteiro.
//
// A interface usa apenas net/http, html/template e ativos estáticos próprios
// embutidos (sem frameworks ou CDNs). Todos os formulários funcionam sem JS.
// E-mails em HTML são sanitizados e isolados em <iframe sandbox> sem scripts e
// sem same-origin, com CSP própria e imagens remotas bloqueadas por padrão.
package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Chaves persistidas na tabela settings pelo módulo web.
const (
	SettingBackupRecipient = "backup.recipient"
	SettingICSToken        = "ics.token"
	SettingTaxonomy        = "triage.taxonomy"
)

// Vault é a interface mínima do cofre usada pela interface web.
type Vault interface {
	Initialized() bool
	Init(pass []byte) (recoveryCode string, err error)
	Unlock(pass []byte) error
	CheckPassphrase(pass []byte) error
	Locked() bool
	SigningPublicKey() (ed25519.PublicKey, error)
}

// AccountService é a interface mínima de gerenciamento de contas.
type AccountService interface {
	Add(ctx context.Context, spec accounts.Spec) (core.Account, error)
	List(ctx context.Context) ([]core.Account, error)
	Get(ctx context.Context, id core.AccountID) (core.Account, error)
	Remove(ctx context.Context, id core.AccountID) error
	// UpdatePassword troca a senha de app e libera a conta parada em auth_failed.
	UpdatePassword(ctx context.Context, id core.AccountID, pass []byte) error
	UpdateOptions(ctx context.Context, id core.AccountID, displayName string, allowCloudAI, enabled bool) error
}

// Enqueuer é a interface mínima do scheduler usada pela interface web.
type Enqueuer interface {
	Enqueue(ctx context.Context, kind string, payload any, runAt time.Time, uniqueKey string) error
}

// BackupService é a interface mínima do módulo de backup.
type BackupService interface {
	ListRuns(ctx context.Context, limit int) ([]core.BackupRun, error)
	Run(ctx context.Context) ([]core.BackupRun, error)
	ListVerifications(ctx context.Context, limit int) ([]backup.VerificationResult, error)
}

// ActionInfo descreve uma ação assinada de notificação exibida na confirmação
// de GET /a/{token} antes da execução via POST.
type ActionInfo struct {
	DeadlineID core.DeadlineID
	Action     string
	Label      string
	Title      string
}

// Notifier é a interface mínima do módulo de notificações.
// PeekAction valida assinatura, expiração e uso prévio em modo somente leitura
// (sem consumir o token), usado em GET /a/{token}.
// ApplyAction consome o token e aplica a ação na mesma transação, usado em
// POST /a/{token}.
type Notifier interface {
	PeekAction(ctx context.Context, token string) (ActionInfo, error)
	ApplyAction(ctx context.Context, token string) error
	// SendTest tenta todos os canais e devolve o resultado de cada um. O erro
	// só é diferente de nil quando não há canal nenhum.
	SendTest(ctx context.Context) ([]ChannelResult, error)
}

// ChannelResult é o resultado do teste de um canal. Detail é seguro para a tela
// (nunca traz token, URL ou tópico).
type ChannelResult struct {
	Channel string
	OK      bool
	Detail  string
}

// BlobReader é a interface mínima para decifrar blobs de e-mail.
type BlobReader interface {
	Open(ctx context.Context, acct core.AccountID, sha string) (io.ReadCloser, error)
}

var (
	_ Vault          = (*secrets.Vault)(nil)
	_ AccountService = (*accounts.Service)(nil)
	_ Enqueuer       = (*scheduler.Scheduler)(nil)
	_ BackupService  = (*backup.Runner)(nil)
	_ BlobReader     = (*blob.Store)(nil)
)

// Deps são as dependências da interface. Campos nil significam módulo ainda
// indisponível (a tela correspondente responde 503).
type Deps struct {
	DB        *store.DB
	Vault     Vault
	Accounts  AccountService
	Scheduler Enqueuer
	Backup    BackupService
	Notify    Notifier
	Blobs     BlobReader
	// ICSFeed monta o .ics; nil significa erro (a rota responde 503 para o
	// cliente de agenda não apagar os eventos).
	ICSFeed func(now time.Time) []byte
	// SetupToken devolve o token aleatório gerado na partida quando o cofre
	// não está inicializado (mostrado no terminal e em arquivo 0600). Se nil
	// ou se devolver vazio, o primeiro uso pela web fica desabilitado.
	SetupToken func() string
	Config     *config.Config
	Clock      scheduler.Clock
	Logger     *slog.Logger
	Version    string
}

type server struct {
	db         *store.DB
	vault      Vault
	accounts   AccountService
	sched      Enqueuer
	backup     BackupService
	notify     Notifier
	blobs      BlobReader
	icsFeed    func(now time.Time) []byte
	setupToken func() string
	cfg        *config.Config
	clock      scheduler.Clock
	log        *slog.Logger
	version    string
	loc        *time.Location
	tmpls      *templateSet

	setupMu sync.Mutex
	kdfSem  chan struct{}

	sessMu       sync.Mutex
	sessionTouch map[string]sessionMem

	flashMu     sync.Mutex
	notifyFlash map[string]notifyTestFlash

	enqueueMu      sync.Mutex
	recentEnqueues map[string]time.Time

	rateMu      sync.Mutex
	memAttempts map[string][]int64
}

// New devolve o handler HTTP da interface com todos os middlewares na ordem:
// Host permitido -> cabeçalhos de segurança -> limite de corpo (1 MiB) ->
// ciclo de vida e sessão -> CSRF -> rotas (com limite de login no POST).
func New(d Deps) http.Handler {
	cfg := d.Config
	if cfg == nil {
		cfg = config.Default()
	}
	clk := d.Clock
	if isNilValue(clk) {
		clk = scheduler.RealClock{}
	}
	logger := d.Logger
	if logger == nil {
		logger = slog.Default()
	}
	loc, err := cfg.Location()
	if err != nil || loc == nil {
		loc, err = time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			loc = time.UTC
		}
	}

	s := &server{
		db:             d.DB,
		vault:          nilIfTypedNil(d.Vault),
		accounts:       nilIfTypedNil(d.Accounts),
		sched:          nilIfTypedNil(d.Scheduler),
		backup:         nilIfTypedNil(d.Backup),
		notify:         nilIfTypedNil(d.Notify),
		blobs:          nilIfTypedNil(d.Blobs),
		icsFeed:        d.ICSFeed,
		setupToken:     d.SetupToken,
		cfg:            cfg,
		clock:          clk,
		log:            logger,
		version:        d.Version,
		loc:            loc,
		tmpls:          mustLoadTemplates(loc),
		kdfSem:         make(chan struct{}, 1),
		sessionTouch:   make(map[string]sessionMem),
		notifyFlash:    make(map[string]notifyTestFlash),
		recentEnqueues: make(map[string]time.Time),
		memAttempts:    make(map[string][]int64),
	}

	mux := http.NewServeMux()

	// Rotas públicas e ativos do PWA.
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /static/app.css", s.handleStaticCSS)
	mux.HandleFunc("GET /static/app.js", s.handleStaticJS)
	mux.HandleFunc("GET /manifest.webmanifest", s.handleManifest)
	mux.HandleFunc("GET /sw.js", s.handleServiceWorker)
	mux.HandleFunc("GET /offline", s.handleOffline)

	// Ciclo de vida e autenticação.
	mux.HandleFunc("GET /configurar", s.handleSetupGet)
	mux.HandleFunc("POST /configurar", s.handleSetupPost)
	mux.HandleFunc("GET /desbloquear", s.handleUnlockGet)
	mux.HandleFunc("POST /desbloquear", s.withLoginRateLimit(s.handleUnlockPost))
	mux.HandleFunc("GET /entrar", s.handleLoginGet)
	mux.HandleFunc("POST /entrar", s.withLoginRateLimit(s.handleLoginPost))
	mux.HandleFunc("POST /sair", s.handleLogoutPost)

	// Endpoints autorizados por token (sem cookie de sessão).
	mux.HandleFunc("GET /calendario.ics", s.handleICS)
	mux.HandleFunc("GET /a/{token}", s.handleActionGet)
	mux.HandleFunc("POST /a/{token}", s.handleActionPost)

	// Telas autenticadas.
	mux.HandleFunc("GET /", s.handleInbox)
	mux.HandleFunc("GET /mensagem/{id}", s.handleMessage)
	mux.HandleFunc("GET /mensagem/{id}/corpo", s.handleMessageBody)
	mux.HandleFunc("POST /mensagem/{id}/classificar", s.handleClassifyPost)
	mux.HandleFunc("POST /mensagem/{id}/reanalisar", s.handleReanalyzePost)
	mux.HandleFunc("POST /mensagem/{id}/lido", s.handleReadTogglePost)
	mux.HandleFunc("GET /anexo/{id}/{part}", s.handleAttachment)

	mux.HandleFunc("GET /prazos", s.handleDeadlinesGet)
	mux.HandleFunc("POST /prazos", s.handleDeadlinesPost)
	mux.HandleFunc("POST /prazos/{id}/estado", s.handleDeadlineStatusPost)
	mux.HandleFunc("POST /prazos/ics-rotacionar", s.handleICSRotatePost)

	mux.HandleFunc("GET /pastas", s.handleFoldersGet)
	mux.HandleFunc("GET /regras", s.handleRulesRedirect)
	mux.HandleFunc("POST /regras", s.handleRulesPost)
	mux.HandleFunc("POST /regras/{id}/apagar", s.handleRuleDeletePost)

	mux.HandleFunc("GET /backups", s.handleBackupsGet)
	mux.HandleFunc("POST /backups/executar", s.handleBackupRunPost)
	mux.HandleFunc("POST /backups/verificar", s.handleBackupVerifyPost)

	mux.HandleFunc("GET /contas", s.handleAccountsGet)
	mux.HandleFunc("POST /contas", s.handleAccountsPost)
	mux.HandleFunc("POST /contas/{id}/senha", s.handleAccountPasswordPost)
	mux.HandleFunc("POST /contas/{id}/opcoes", s.handleAccountOptionsPost)
	mux.HandleFunc("POST /contas/{id}/remover", s.handleAccountRemovePost)
	mux.HandleFunc("POST /contas/{id}/testar", s.handleAccountTestPost)

	mux.HandleFunc("GET /configuracoes", s.handleSettingsGet)
	mux.HandleFunc("POST /configuracoes/notificacao-teste", s.handleNotifyTestPost)

	// Encadeamento dos middlewares na ordem especificada.
	var h http.Handler = mux
	h = s.csrfMiddleware(h)
	h = s.sessionMiddleware(h)
	h = s.bodyLimitMiddleware(h)
	h = s.securityHeadersMiddleware(h)
	h = s.hostMiddleware(h)
	return h
}

// Migrations devolve as migrações do módulo web (faixa 700–799).
func Migrations() []store.Migration {
	return []store.Migration{
		{
			Module:  "web",
			Version: 700,
			SQL: `CREATE TABLE sessions (
				token_hash   TEXT    PRIMARY KEY,
				csrf_token   TEXT    NOT NULL,
				created_at   INTEGER NOT NULL,
				last_seen_at INTEGER NOT NULL,
				expires_at   INTEGER NOT NULL
			);
			CREATE INDEX sessions_expires_at ON sessions (expires_at);

			CREATE TABLE login_attempts (
				id           INTEGER PRIMARY KEY,
				ip           TEXT    NOT NULL,
				attempted_at INTEGER NOT NULL
			);
			CREATE INDEX login_attempts_ip_at ON login_attempts (ip, attempted_at);`,
		},
	}
}

func (s *server) now() time.Time {
	return s.clock.Now()
}

func (s *server) isTLS(r *http.Request) bool {
	if r != nil && r.TLS != nil {
		return true
	}
	if s.cfg != nil {
		if s.cfg.Server.TLSCert != "" {
			return true
		}
		if r != nil && isPublicHTTPSRequest(s.cfg.Server.PublicURL, r.Host) {
			return true
		}
	}
	return false
}

func isPublicHTTPSRequest(publicURL, reqHost string) bool {
	raw := strings.TrimSpace(publicURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return false
	}
	return sameHost("https", u.Host, reqHost)
}

func (s *server) cookieName(r *http.Request) string {
	if s.isTLS(r) {
		return "__Host-carteiro"
	}
	return "carteiro_sid"
}

type pageBase struct {
	Title         string
	ActiveNav     string
	Authenticated bool
	CSRFToken     string
	Notice        string
	Error         string
	NavInboxURL   string // "Caixa" no menu volta à lista filtrada ("" = sem filtro)
}

func (s *server) baseData(r *http.Request, title, nav string) pageBase {
	b := pageBase{
		Title:     title,
		ActiveNav: nav,
	}
	if sess := sessionFromContext(r.Context()); sess != nil {
		b.Authenticated = true
		b.CSRFToken = sess.CSRFToken
	}
	return b
}

func (s *server) render(w http.ResponseWriter, r *http.Request, status int, page string, data any) {
	var buf bytes.Buffer
	if err := s.tmpls.render(&buf, page, data); err != nil {
		s.log.Error("falha ao renderizar template", "err", err)
		http.Error(w, "Erro interno.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *server) renderError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.renderErrorWithAction(w, r, status, msg, "", "")
}

func (s *server) renderErrorWithAction(w http.ResponseWriter, r *http.Request, status int, msg, primaryURL, primaryLabel string) {
	title := http.StatusText(status)
	switch status {
	case http.StatusBadRequest:
		title = "Requisição inválida"
	case http.StatusUnauthorized:
		title = "Não autenticado"
	case http.StatusForbidden:
		title = "Acesso negado"
	case http.StatusNotFound:
		title = "Não encontrado"
	case http.StatusRequestEntityTooLarge:
		title = "Conteúdo muito grande"
	case http.StatusLocked:
		title = "Cofre bloqueado"
	case http.StatusTooManyRequests:
		title = "Muitas tentativas"
	case http.StatusServiceUnavailable:
		title = "Serviço indisponível"
	case http.StatusInternalServerError:
		title = "Erro interno"
	}
	data := authPageData{
		pageBase:     s.baseData(r, title, ""),
		Mode:         "error",
		Message:      msg,
		PrimaryURL:   primaryURL,
		PrimaryLabel: primaryLabel,
	}
	s.render(w, r, status, "auth.html", data)
}

func isNilValue(v any) bool {
	if v == nil {
		return true
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func:
		return rv.IsNil()
	}
	return false
}

func nilIfTypedNil[T any](v T) T {
	if isNilValue(v) {
		var zero T
		return zero
	}
	return v
}
