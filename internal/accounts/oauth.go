package accounts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

const (
	loopbackTimeout  = 5 * time.Minute
	oauthHTTPTimeout = 30 * time.Second
	oauthStateBytes  = 32
)

// TokenSource devolve um oauth2.TokenSource que renova o token guardado em ref
// e persiste cada token renovado de volta no cofre. Funciona tanto para contas
// IMAP ("account:<id>:token") quanto para o Google Drive ("drive:google:token").
//
// Em caso de erro invalid_grant, marca a conta associada como reauth_required
// e devolve core.ErrReauthRequired sem repetir tentativas em loop.
func (s *Service) TokenSource(ctx context.Context, ref string, cfg OAuthConfig) (oauth2.TokenSource, error) {
	if s == nil || s.vault == nil {
		return nil, core.ErrLocked
	}
	if ref == "" {
		return nil, fmt.Errorf("%w: referência de token vazia", core.ErrInvalid)
	}
	if s.vault.Locked() {
		return nil, core.ErrLocked
	}

	// Erro ao ler o estado da conta falha fechado: sem saber se ela está
	// bloqueada, nenhuma credencial é entregue.
	accountID, acctStatus, err := s.lookupAccountByRef(ctx, ref)
	if err != nil {
		return nil, err
	}
	if AuthBlocked(acctStatus) {
		return nil, core.ErrReauthRequired
	}

	tok, err := s.loadToken(ctx, ref)
	if err != nil {
		return nil, err
	}
	// Refs sem conta associada (ex.: drive:google:token) guardam o bloqueio de
	// reautorização em settings, amarrado ao token revogado: sobrevive a
	// reinícios e se desfaz sozinho quando o dono grava um token novo.
	if accountID == 0 {
		flagged, err := s.reauthFlagged(ctx, ref, tok)
		if err != nil {
			return nil, err
		}
		if flagged {
			return nil, core.ErrReauthRequired
		}
	}

	resolved := cfg
	if resolved.ClientSecret == "" && resolved.ClientSecretRef != "" {
		sec, err := s.vault.GetSecret(ctx, resolved.ClientSecretRef)
		if err != nil {
			return nil, fmt.Errorf("accounts: ler client_secret do cofre: %w", err)
		}
		resolved.ClientSecret = string(sec)
		clear(sec)
	}

	o2cfg := resolved.OAuth2()
	httpc := s.httpClientFrom(ctx)

	return &vaultTokenSource{
		svc:       s,
		ref:       ref,
		accountID: accountID,
		o2cfg:     o2cfg,
		httpc:     httpc,
		current:   tok,
	}, nil
}

// loadToken lê e decodifica o token OAuth guardado em ref no cofre.
func (s *Service) loadToken(ctx context.Context, ref string) (*oauth2.Token, error) {
	raw, err := s.vault.GetSecret(ctx, ref)
	if err != nil {
		return nil, err
	}
	var tok oauth2.Token
	unmarshalErr := json.Unmarshal(raw, &tok)
	clear(raw)
	if unmarshalErr != nil {
		return nil, fmt.Errorf("accounts: decodificar token em %s: %w", ref, unmarshalErr)
	}
	return cloneToken(&tok), nil
}

// reauthSettingPrefix prefixa a chave em settings que marca um ref sem conta
// associada (ex.: drive:google:token) como dependente de reautorização.
const reauthSettingPrefix = "accounts.reauth_required:"

func reauthSettingKey(ref string) string { return reauthSettingPrefix + ref }

// tokenFingerprint identifica a concessão OAuth (refresh token) sem guardar o
// segredo: SHA-256 truncado com separação de domínio.
func tokenFingerprint(t *oauth2.Token) string {
	if t == nil {
		return ""
	}
	basis := t.RefreshToken
	if basis == "" {
		basis = t.AccessToken
	}
	h := sha256.New()
	_, _ = h.Write([]byte("carteiro/accounts/reauth/v1\x00"))
	_, _ = h.Write([]byte(basis))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// reauthFlagged informa se ref está marcado como reauth_required para o token
// atual. Se o token no cofre mudou (o dono reconectou), limpa o flag antigo.
// Erro de leitura é devolvido: o chamador falha fechado (trata como
// bloqueado), em vez de reenviar uma credencial possivelmente revogada.
func (s *Service) reauthFlagged(ctx context.Context, ref string, tok *oauth2.Token) (bool, error) {
	if s == nil || s.db == nil {
		return false, nil
	}
	v, ok, err := s.db.Settings().Get(ctx, reauthSettingKey(ref))
	if err != nil {
		return false, fmt.Errorf("accounts: ler estado de reautorização de %s: %w", ref, err)
	}
	if !ok {
		return false, nil
	}
	if v != "" && v == tokenFingerprint(tok) {
		return true, nil
	}
	if err := s.db.Settings().Delete(ctx, reauthSettingKey(ref)); err != nil {
		// O token mudou: o flag antigo não vale mais, mesmo sem conseguir apagá-lo.
		slog.Warn("falha ao limpar flag antigo de reautorização",
			"component", "accounts", "err", err)
	}
	return false, nil
}

// markReauth persiste o bloqueio de reautorização: status da conta quando ref
// pertence a uma conta, ou flag em settings (ex.: Google Drive). Devolve o
// erro de gravação: sem o bloqueio persistido, um reinício voltaria a tentar
// a credencial revogada.
func (s *Service) markReauth(ctx context.Context, accountID core.AccountID, ref string, tok *oauth2.Token) error {
	if s == nil || s.db == nil {
		return nil
	}
	if accountID > 0 {
		if err := s.db.Accounts().SetStatus(ctx, accountID, core.AccountReauth); err != nil {
			return fmt.Errorf("accounts: gravar status reauth_required da conta %d: %w", accountID, err)
		}
		return nil
	}
	if err := s.db.Settings().Set(ctx, reauthSettingKey(ref), tokenFingerprint(tok)); err != nil {
		return fmt.Errorf("accounts: gravar flag de reautorização de %s: %w", ref, err)
	}
	return nil
}

// ClearReauth remove o flag persistido de reautorização de um ref sem conta
// associada (ex.: após "carteiro drive connect"). Gravar um token novo no
// cofre já desfaz o flag automaticamente; isto é só uma limpeza explícita.
func (s *Service) ClearReauth(ctx context.Context, ref string) error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Settings().Delete(ctx, reauthSettingKey(ref))
}

type vaultTokenSource struct {
	svc       *Service
	ref       string
	accountID core.AccountID
	o2cfg     *oauth2.Config
	httpc     *http.Client

	mu             sync.Mutex
	current        *oauth2.Token
	reauthRequired bool
}

func (ts *vaultTokenSource) Token() (*oauth2.Token, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if ts.reauthRequired {
		return nil, core.ErrReauthRequired
	}
	if ts.current != nil && ts.current.Valid() {
		return cloneToken(ts.current), nil
	}
	if ts.svc.vault == nil || ts.svc.vault.Locked() {
		return nil, core.ErrLocked
	}

	// Serializa a renovação entre todas as instâncias que compartilham ref.
	refMu := ts.svc.refLock(ts.ref)
	refMu.Lock()
	defer refMu.Unlock()

	// O cofre pode ter sido trancado enquanto esperávamos o lock: sem ele, o
	// token renovado não teria onde ser gravado (e um refresh token rotativo
	// se perderia).
	if ts.svc.vault == nil || ts.svc.vault.Locked() {
		return nil, core.ErrLocked
	}

	bg := context.Background()

	// Outra instância pode ter renovado (ou o dono reautorizado) enquanto
	// esperávamos: adota o token mais recente do cofre antes de decidir.
	// Qualquer erro de leitura aborta: seguir com ts.current, possivelmente
	// já trocado por outra instância, reutilizaria um refresh token rotativo
	// (a Microsoft revoga a família inteira).
	stored, err := ts.svc.loadToken(bg, ts.ref)
	if err != nil {
		return nil, err
	}
	if stored != nil {
		if tokenChanged(ts.current, stored) {
			ts.current = stored
		}
		if ts.current.Valid() {
			return cloneToken(ts.current), nil
		}
	}

	// Rechecagem sob o lock: um refresh concorrente pode ter recebido
	// invalid_grant e marcado o bloqueio enquanto esperávamos. Erro de
	// leitura falha fechado (tratado como bloqueado, sem ir ao endpoint).
	if ts.accountID > 0 && ts.svc.db != nil {
		acct, err := ts.svc.Get(bg, ts.accountID)
		if err != nil {
			return nil, fmt.Errorf("accounts: conferir estado da conta %d antes de renovar: %w", ts.accountID, err)
		}
		if AuthBlocked(acct.Status) {
			ts.reauthRequired = true
			return nil, core.ErrReauthRequired
		}
	} else if ts.accountID == 0 {
		flagged, err := ts.svc.reauthFlagged(bg, ts.ref, ts.current)
		if err != nil {
			return nil, err
		}
		if flagged {
			ts.reauthRequired = true
			return nil, core.ErrReauthRequired
		}
	}

	refreshCtx, cancel := context.WithTimeout(
		context.WithValue(context.Background(), oauth2.HTTPClient, ts.httpc),
		oauthHTTPTimeout,
	)
	defer cancel()

	newTok, err := ts.o2cfg.TokenSource(refreshCtx, cloneToken(ts.current)).Token()
	if err != nil {
		if isInvalidGrant(err) {
			// Bloqueia em memória de qualquer forma; a falha ao persistir é
			// registrada e devolvida junto (errors.Is vale para as duas).
			ts.reauthRequired = true
			if merr := ts.svc.markReauth(bg, ts.accountID, ts.ref, ts.current); merr != nil {
				slog.Warn("falha ao persistir bloqueio de reautorização",
					"component", "accounts", "account_id", ts.accountID, "err", merr)
				return nil, fmt.Errorf("%w: %v (falha ao persistir bloqueio: %w)", core.ErrReauthRequired, err, merr)
			}
			return nil, fmt.Errorf("%w: %v", core.ErrReauthRequired, err)
		}
		return nil, err
	}

	if newTok.RefreshToken == "" && ts.current != nil {
		newTok.RefreshToken = ts.current.RefreshToken
	}

	if tokenChanged(ts.current, newTok) {
		// #nosec G117 -- token serializado só para ser cifrado no cofre
		raw, err := json.Marshal(newTok)
		if err != nil {
			return nil, fmt.Errorf("accounts: codificar token renovado: %w", err)
		}
		putErr := ts.svc.vault.PutSecret(bg, ts.ref, raw)
		clear(raw)
		if putErr != nil {
			return nil, fmt.Errorf("accounts: persistir token renovado: %w", putErr)
		}
		ts.current = cloneToken(newTok)
	}
	return cloneToken(ts.current), nil
}

// GoogleLoopbackFlow executa o fluxo OAuth2 do Google com PKCE S256, state
// aleatório de 32 bytes comparado em tempo constante, access_type=offline e
// prompt=consent. Escuta somente em 127.0.0.1, aceita uma única callback
// válida e impõe timeout máximo de 5 minutos.
func GoogleLoopbackFlow(ctx context.Context, cfg OAuthConfig, listenAddr string, open func(url string)) (*oauth2.Token, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("%w: client_id OAuth obrigatório", core.ErrInvalid)
	}
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || host != "127.0.0.1" {
		return nil, fmt.Errorf("%w: listenAddr deve escutar apenas em 127.0.0.1", core.ErrInvalid)
	}

	o2cfg := cfg.OAuth2()
	if o2cfg.Endpoint.AuthURL == "" {
		o2cfg.Endpoint.AuthURL = "https://accounts.google.com/o/oauth2/v2/auth"
	}
	if o2cfg.Endpoint.TokenURL == "" {
		o2cfg.Endpoint.TokenURL = "https://oauth2.googleapis.com/token"
	}
	if len(o2cfg.Scopes) == 0 {
		o2cfg.Scopes = []string{ScopeGmailIMAP}
	}

	ln, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return nil, fmt.Errorf("accounts: escutar loopback OAuth: %w", err)
	}
	o2cfg.RedirectURL = "http://" + ln.Addr().String() + "/callback"

	state, err := randomState(oauthStateBytes)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("accounts: gerar state OAuth: %w", err)
	}
	verifier := oauth2.GenerateVerifier()

	authURL := o2cfg.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.AccessTypeOffline,
		oauth2.SetAuthURLParam("prompt", "consent"),
	)

	type callbackResult struct {
		code string
		err  error
	}

	var mu sync.Mutex
	var done bool
	resultCh := make(chan callbackResult, 1)

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")

		if r.Method != http.MethodGet {
			http.Error(w, "método não permitido", http.StatusMethodNotAllowed)
			return
		}

		mu.Lock()
		if done {
			mu.Unlock()
			http.Error(w, "autorização já concluída; chamada ignorada", http.StatusConflict)
			return
		}

		q := r.URL.Query()
		gotState := q.Get("state")
		if subtle.ConstantTimeCompare([]byte(gotState), []byte(state)) != 1 {
			mu.Unlock()
			http.Error(w, "parâmetro state inválido", http.StatusBadRequest)
			return
		}

		if errCode := q.Get("error"); errCode != "" {
			done = true
			mu.Unlock()
			resultCh <- callbackResult{err: fmt.Errorf("accounts: autorização recusada (%s)", errCode)}
			http.Error(w, "autorização recusada pelo provedor", http.StatusBadRequest)
			return
		}

		code := q.Get("code")
		if code == "" {
			mu.Unlock()
			http.Error(w, "código de autorização ausente", http.StatusBadRequest)
			return
		}

		done = true
		mu.Unlock()

		resultCh <- callbackResult{code: code}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("Autorização concluída. Você pode fechar esta aba.\n"))
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(ln)
	}()
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		<-serveDone
	}()

	flowCtx, cancel := context.WithTimeout(ctx, loopbackTimeout)
	defer cancel()

	if open != nil {
		open(authURL)
	}

	var res callbackResult
	select {
	case <-flowCtx.Done():
		return nil, flowCtx.Err()
	case res = <-resultCh:
	}
	if res.err != nil {
		return nil, res.err
	}

	httpCtx := ensureOAuthHTTPClient(flowCtx)
	tok, err := o2cfg.Exchange(httpCtx, res.code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, fmt.Errorf("accounts: trocar código OAuth: %w", err)
	}
	return tok, nil
}

// MicrosoftDeviceFlow executa o fluxo device authorization da Microsoft como
// cliente público (sem client secret). show recebe o código do usuário e a URL
// de verificação.
func MicrosoftDeviceFlow(ctx context.Context, cfg OAuthConfig, show func(userCode, verifyURL string)) (*oauth2.Token, error) {
	if strings.TrimSpace(cfg.ClientID) == "" {
		return nil, fmt.Errorf("%w: client_id OAuth obrigatório", core.ErrInvalid)
	}

	base := *Presets()[core.ProviderOutlook].OAuth
	merged := mergeOAuthConfig(base, cfg)
	o2cfg := merged.OAuth2()
	o2cfg.ClientSecret = ""

	httpCtx := ensureOAuthHTTPClient(ctx)

	da, err := o2cfg.DeviceAuth(httpCtx)
	if err != nil {
		return nil, fmt.Errorf("accounts: iniciar device flow: %w", err)
	}
	if show != nil {
		show(da.UserCode, da.VerificationURI)
	}

	tok, err := o2cfg.DeviceAccessToken(httpCtx, da)
	if err != nil {
		if isInvalidGrant(err) {
			return nil, fmt.Errorf("%w: %v", core.ErrReauthRequired, err)
		}
		return nil, fmt.Errorf("accounts: obter token do device flow: %w", err)
	}
	return tok, nil
}

func ensureOAuthHTTPClient(ctx context.Context) context.Context {
	if ctx.Value(oauth2.HTTPClient) != nil {
		return ctx
	}
	return context.WithValue(ctx, oauth2.HTTPClient, platform.HTTPClient(oauthHTTPTimeout))
}

func (s *Service) httpClientFrom(ctx context.Context) *http.Client {
	if s != nil && s.httpc != nil {
		return s.httpc
	}
	if c, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && c != nil {
		return c
	}
	return platform.HTTPClient(oauthHTTPTimeout)
}

// lookupAccountByRef devolve a conta (e o status) dona de ref. Conta
// inexistente não é erro; erro de leitura é devolvido para o chamador falhar
// fechado.
func (s *Service) lookupAccountByRef(ctx context.Context, ref string) (core.AccountID, string, error) {
	if s == nil || s.db == nil {
		return 0, "", nil
	}
	if id, ok := parseAccountRefID(ref); ok {
		acct, err := s.db.Accounts().Get(ctx, id)
		switch {
		case err == nil:
			return acct.ID, acct.Status, nil
		case errors.Is(err, core.ErrNotFound):
			return id, "", nil
		default:
			return 0, "", fmt.Errorf("accounts: ler conta %d: %w", id, err)
		}
	}
	var id core.AccountID
	var status string
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT id, status FROM accounts WHERE secret_ref = ?`, ref,
	).Scan(&id, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("accounts: ler conta de %s: %w", ref, err)
	}
	return id, status, nil
}

func parseAccountRefID(ref string) (core.AccountID, bool) {
	if !strings.HasPrefix(ref, "account:") {
		return 0, false
	}
	rest := strings.TrimPrefix(ref, "account:")
	i := strings.IndexByte(rest, ':')
	if i <= 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(rest[:i], 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return core.AccountID(n), true
}

func isInvalidGrant(err error) bool {
	if err == nil {
		return false
	}
	var re *oauth2.RetrieveError
	if errors.As(err, &re) {
		if strings.EqualFold(re.ErrorCode, "invalid_grant") {
			return true
		}
		var body struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(re.Body, &body) == nil && strings.EqualFold(body.Error, "invalid_grant") {
			return true
		}
	}
	return strings.Contains(strings.ToLower(err.Error()), "invalid_grant")
}

func randomState(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func cloneToken(t *oauth2.Token) *oauth2.Token {
	if t == nil {
		return nil
	}
	return &oauth2.Token{
		AccessToken:  t.AccessToken,
		TokenType:    t.TokenType,
		RefreshToken: t.RefreshToken,
		Expiry:       t.Expiry,
		ExpiresIn:    t.ExpiresIn,
	}
}

func tokenChanged(oldTok, newTok *oauth2.Token) bool {
	if oldTok == nil || newTok == nil {
		return oldTok != newTok
	}
	return oldTok.AccessToken != newTok.AccessToken ||
		oldTok.RefreshToken != newTok.RefreshToken ||
		oldTok.TokenType != newTok.TokenType ||
		!oldTok.Expiry.Equal(newTok.Expiry)
}
