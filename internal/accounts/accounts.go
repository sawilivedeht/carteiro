// Package accounts gerencia as contas de e-mail do Carteiro, presets de
// provedores, autenticação IMAP (PLAIN e XOAUTH2) e fluxos OAuth2.
//
// Senhas de app e tokens OAuth ficam exclusivamente no cofre (internal/secrets)
// e nunca são gravados em claro nas tabelas do banco ou em logs.
package accounts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"sync"

	"github.com/emersion/go-sasl"
	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Escopos OAuth2 e referências padrão.
const (
	ScopeGmailIMAP     = "https://mail.google.com/"
	ScopeDriveFile     = "https://www.googleapis.com/auth/drive.file"
	ScopeOutlookIMAP   = "https://outlook.office.com/IMAP.AccessAsUser.All"
	ScopeOfflineAccess = "offline_access"

	DriveGoogleTokenRef = "drive:google:token"

	DefaultMicrosoftTenant = "consumers"

	// Estados aceitos em SetStatus, além dos definidos em internal/core.
	StatusOK             = "ok"
	StatusAuthFailed     = "auth_failed"
	StatusReauthRequired = core.AccountReauth
	StatusDisabled       = core.AccountDisabled
)

// Spec descreve uma conta a cadastrar. Password e Token são segredos: vão
// para o cofre e nunca para o banco ou para logs.
type Spec struct {
	Address      string
	DisplayName  string
	Username     string
	Provider     core.Provider
	IMAPHost     string
	IMAPPort     int
	AuthKind     core.AuthKind
	Password     []byte
	Token        *oauth2.Token
	OAuth        *OAuthConfig
	AllowCloudAI bool
}

// Preset são os dados conhecidos de um provedor de e-mail.
type Preset struct {
	Provider       core.Provider
	Name           string
	IMAPHost       string
	IMAPPort       int
	AuthKinds      []core.AuthKind
	AllMailFolder  string
	AppPasswordURL string
	Help           string
	OAuth          *OAuthConfig
}

// OAuthConfig configura um cliente OAuth do próprio dono. ClientID e segredos
// nunca vêm do repositório; o segredo do cliente (quando houver) fica no cofre
// em ClientSecretRef ou é passado em memória via ClientSecret.
type OAuthConfig struct {
	ClientID        string
	ClientSecret    string `json:"-"`
	ClientSecretRef string
	TenantID        string
	AuthURL         string
	TokenURL        string
	DeviceAuthURL   string
	Scopes          []string
}

// OAuth2 converte em *oauth2.Config, resolvendo o marcador {tenant} (padrão
// "consumers") nos endpoints da Microsoft.
func (c OAuthConfig) OAuth2() *oauth2.Config {
	tenant := c.TenantID
	if tenant == "" {
		tenant = DefaultMicrosoftTenant
	}
	resolve := func(u string) string {
		return strings.ReplaceAll(u, "{tenant}", tenant)
	}
	// AuthStyleInParams evita a sondagem dupla de AuthStyleAutoDetect (que
	// tenta HTTP Basic primeiro e refaz a requisição em caso de erro, incluindo
	// invalid_grant) e é exigido por clientes públicos Microsoft/Google.
	return &oauth2.Config{
		ClientID:     c.ClientID,
		ClientSecret: c.ClientSecret,
		Scopes:       append([]string(nil), c.Scopes...),
		Endpoint: oauth2.Endpoint{
			AuthURL:       resolve(c.AuthURL),
			TokenURL:      resolve(c.TokenURL),
			DeviceAuthURL: resolve(c.DeviceAuthURL),
			AuthStyle:     oauth2.AuthStyleInParams,
		},
	}
}

// GoogleDriveOAuthConfig devolve a configuração OAuth do Google Drive com o
// escopo mínimo drive.file. ClientID e ClientSecretRef vêm do dono.
func GoogleDriveOAuthConfig(clientID, clientSecretRef string) OAuthConfig {
	// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
	return OAuthConfig{
		ClientID:        clientID,
		ClientSecretRef: clientSecretRef,
		AuthURL:         "https://accounts.google.com/o/oauth2/v2/auth",
		TokenURL:        "https://oauth2.googleapis.com/token",
		Scopes:          []string{ScopeDriveFile},
	}
}

// Presets devolve os presets por provedor (cópia nova a cada chamada).
func Presets() map[core.Provider]Preset {
	return map[core.Provider]Preset{
		// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
		core.ProviderGmail: {
			Provider:       core.ProviderGmail,
			Name:           "Gmail",
			IMAPHost:       "imap.gmail.com",
			IMAPPort:       993,
			AuthKinds:      []core.AuthKind{core.AuthAppPassword, core.AuthOAuthGoogle},
			AllMailFolder:  "[Gmail]/All Mail",
			AppPasswordURL: "https://myaccount.google.com/apppasswords",
			Help: "Para contas pessoais do Gmail, o caminho mais simples é ativar a verificação em duas etapas " +
				"e criar uma senha de app em https://myaccount.google.com/apppasswords. " +
				"Para OAuth2 (escopo https://mail.google.com/), crie um cliente OAuth no seu próprio projeto " +
				"no Google Cloud Console, publique como 'In production' para evitar expiração em 7 dias " +
				"e informe o Client ID (e o segredo no cofre) ao autorizar via túnel SSH (ssh -L).",
			// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
			OAuth: &OAuthConfig{
				AuthURL:  "https://accounts.google.com/o/oauth2/v2/auth",
				TokenURL: "https://oauth2.googleapis.com/token",
				Scopes:   []string{ScopeGmailIMAP},
			},
		},
		core.ProviderOutlook: {
			Provider:  core.ProviderOutlook,
			Name:      "Outlook / Hotmail",
			IMAPHost:  "outlook.office365.com",
			IMAPPort:  993,
			AuthKinds: []core.AuthKind{core.AuthOAuthMicrosoft},
			Help: "Contas pessoais Outlook.com/Hotmail não aceitam autenticação básica por senha no IMAP. " +
				"Registre um aplicativo no Microsoft Entra (Azure Portal -> Registros de aplicativo) como cliente " +
				"público (ative 'Permitir fluxos de cliente público'), escolha contas pessoais (tenant 'consumers', " +
				"configurável) e adicione a permissão IMAP.AccessAsUser.All. Depois autorize pelo fluxo device code " +
				"com o seu Client ID.",
			// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
			OAuth: &OAuthConfig{
				TenantID:      DefaultMicrosoftTenant,
				AuthURL:       "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
				TokenURL:      "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
				DeviceAuthURL: "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode",
				Scopes:        []string{ScopeOutlookIMAP, ScopeOfflineAccess},
			},
		},
		// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
		core.ProviderYahoo: {
			Provider:       core.ProviderYahoo,
			Name:           "Yahoo Mail",
			IMAPHost:       "imap.mail.yahoo.com",
			IMAPPort:       993,
			AuthKinds:      []core.AuthKind{core.AuthAppPassword},
			AppPasswordURL: "https://login.yahoo.com/account/security",
			Help: "Ative a verificação em duas etapas na sua conta Yahoo e gere uma senha de aplicativo " +
				"em https://login.yahoo.com/account/security ('Gerar senha de app'). Use essa senha no Carteiro.",
		},
		// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
		core.ProviderICloud: {
			Provider:       core.ProviderICloud,
			Name:           "iCloud Mail",
			IMAPHost:       "imap.mail.me.com",
			IMAPPort:       993,
			AuthKinds:      []core.AuthKind{core.AuthAppPassword},
			AppPasswordURL: "https://account.apple.com",
			Help: "Com a autenticação de dois fatores ativa, acesse https://account.apple.com, entre em " +
				"'Login e Segurança' -> 'Senhas específicas de apps' e gere uma senha exclusiva para o Carteiro.",
		},
		core.ProviderIMAP: {
			Provider:  core.ProviderIMAP,
			Name:      "IMAP genérico",
			IMAPHost:  "",
			IMAPPort:  0,
			AuthKinds: []core.AuthKind{core.AuthAppPassword},
			Help: "Informe o servidor IMAP (host) e a porta (normalmente 993 com TLS) fornecidos pelo seu " +
				"provedor de e-mail, junto com a senha ou senha de aplicativo da conta.",
		},
	}
}

// AuthBlocked informa se o estado da conta impede qualquer nova tentativa de
// autenticação (IMAP ou renovação OAuth) até uma ação explícita do dono: nova
// senha (UpdatePassword) ou nova autorização OAuth (UpdateToken, usado por
// "carteiro auth google|microsoft").
func AuthBlocked(status string) bool {
	return status == core.AccountReauth || status == StatusAuthFailed
}

// Service é o serviço de contas.
type Service struct {
	db    *store.DB
	vault *secrets.Vault
	httpc *http.Client

	mu       sync.RWMutex
	oauthCfg map[core.Provider]OAuthConfig

	// refreshLocks serializa a renovação OAuth por secretRef: duas conexões
	// IMAP simultâneas (MaxConns=2) nunca renovam o mesmo refresh token em
	// paralelo, o que invalidaria tokens rotativos (Microsoft).
	refreshMu    sync.Mutex
	refreshLocks map[string]*sync.Mutex
}

// NewService cria o serviço. httpc deve vir de platform.HTTPClient.
func NewService(db *store.DB, v *secrets.Vault, httpc *http.Client) *Service {
	return &Service{
		db:           db,
		vault:        v,
		httpc:        httpc,
		oauthCfg:     make(map[core.Provider]OAuthConfig),
		refreshLocks: make(map[string]*sync.Mutex),
	}
}

// refLock devolve o mutex de renovação associado a ref (criado sob demanda).
func (s *Service) refLock(ref string) *sync.Mutex {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	if s.refreshLocks == nil {
		s.refreshLocks = make(map[string]*sync.Mutex)
	}
	m, ok := s.refreshLocks[ref]
	if !ok {
		m = &sync.Mutex{}
		s.refreshLocks[ref] = m
	}
	return m
}

// SetOAuthConfig define a configuração OAuth padrão em memória para um provedor
// (ex.: carregada de flags ou do cofre no arranque do daemon).
func (s *Service) SetOAuthConfig(provider core.Provider, cfg OAuthConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.oauthCfg[provider] = cfg
	s.mu.Unlock()
}

// Add valida o endereço, deriva um Username único, guarda o segredo no cofre
// (nunca no banco) e devolve a conta criada.
func (s *Service) Add(ctx context.Context, spec Spec) (core.Account, error) {
	if s == nil || s.db == nil {
		return core.Account{}, fmt.Errorf("%w: serviço de contas não inicializado", core.ErrInvalid)
	}
	if s.vault == nil || s.vault.Locked() {
		return core.Account{}, core.ErrLocked
	}

	addr, parsedName, err := validateEmailAddress(spec.Address)
	if err != nil {
		return core.Account{}, err
	}
	displayName := strings.TrimSpace(spec.DisplayName)
	if displayName == "" {
		displayName = parsedName
	}

	if !spec.Provider.Valid() {
		return core.Account{}, fmt.Errorf("%w: provedor %q", core.ErrInvalid, spec.Provider)
	}
	presets := Presets()
	preset := presets[spec.Provider]

	host := strings.TrimSpace(spec.IMAPHost)
	port := spec.IMAPPort
	if spec.Provider == core.ProviderIMAP {
		if host == "" || port <= 0 || port > 65535 {
			return core.Account{}, fmt.Errorf("%w: host e porta IMAP são obrigatórios para provedor genérico", core.ErrInvalid)
		}
	} else {
		if host == "" {
			host = preset.IMAPHost
		}
		if port == 0 {
			port = preset.IMAPPort
		}
		if host == "" || port <= 0 || port > 65535 {
			return core.Account{}, fmt.Errorf("%w: host ou porta IMAP inválidos", core.ErrInvalid)
		}
	}

	authKind := spec.AuthKind
	if authKind == "" && len(preset.AuthKinds) > 0 {
		authKind = preset.AuthKinds[0]
	}
	if !authKind.Valid() {
		return core.Account{}, fmt.Errorf("%w: tipo de autenticação %q", core.ErrInvalid, authKind)
	}
	if spec.Provider != core.ProviderIMAP && !authAllowed(preset.AuthKinds, authKind) {
		return core.Account{}, fmt.Errorf("%w: autenticação %q não suportada por %s", core.ErrInvalid, authKind, spec.Provider)
	}

	var secretBytes []byte
	status := core.AccountActive
	switch authKind {
	case core.AuthAppPassword:
		if len(spec.Password) == 0 {
			return core.Account{}, fmt.Errorf("%w: senha de app obrigatória", core.ErrInvalid)
		}
		secretBytes = append([]byte(nil), spec.Password...)
		defer clear(secretBytes)
	case core.AuthOAuthGoogle, core.AuthOAuthMicrosoft:
		if spec.Token != nil {
			if spec.Token.AccessToken == "" && spec.Token.RefreshToken == "" {
				return core.Account{}, fmt.Errorf("%w: token OAuth vazio", core.ErrInvalid)
			}
			// #nosec G117 -- token serializado só para ser cifrado no cofre
			raw, err := json.Marshal(spec.Token)
			if err != nil {
				return core.Account{}, fmt.Errorf("accounts: codificar token: %w", err)
			}
			secretBytes = raw
			defer clear(secretBytes)
		} else {
			status = core.AccountReauth
		}
	}

	if _, err := s.db.Accounts().GetByAddress(ctx, addr); err == nil {
		return core.Account{}, fmt.Errorf("%w: conta já cadastrada", core.ErrConflict)
	} else if !errors.Is(err, core.ErrNotFound) {
		return core.Account{}, err
	}

	username, err := s.uniqueUsername(ctx, spec.Username, addr)
	if err != nil {
		return core.Account{}, err
	}

	acct := core.Account{
		Address:      addr,
		Username:     username,
		DisplayName:  displayName,
		Provider:     spec.Provider,
		IMAPHost:     host,
		IMAPPort:     port,
		AuthKind:     authKind,
		SecretRef:    "",
		Status:       status,
		Enabled:      true,
		AllowCloudAI: spec.AllowCloudAI,
	}

	id, err := s.db.Accounts().Create(ctx, acct)
	if err != nil {
		return core.Account{}, err
	}
	acct.ID = id

	secretRef := accountSecretRef(id, authKind)
	if len(secretBytes) > 0 {
		if err := s.vault.PutSecret(ctx, secretRef, secretBytes); err != nil {
			_ = s.db.Accounts().Delete(ctx, id)
			return core.Account{}, err
		}
	}

	acct.SecretRef = secretRef
	if err := s.db.Accounts().Update(ctx, acct); err != nil {
		if len(secretBytes) > 0 {
			_ = s.vault.DeleteSecret(ctx, secretRef)
		}
		_ = s.db.Accounts().Delete(ctx, id)
		return core.Account{}, err
	}

	if spec.OAuth != nil && (authKind == core.AuthOAuthGoogle || authKind == core.AuthOAuthMicrosoft) {
		if err := s.saveAccountOAuth(ctx, id, *spec.OAuth); err != nil {
			if len(secretBytes) > 0 {
				_ = s.vault.DeleteSecret(ctx, secretRef)
			}
			_ = s.db.Accounts().Delete(ctx, id)
			return core.Account{}, err
		}
	}

	return s.db.Accounts().Get(ctx, id)
}

// List devolve todas as contas cadastradas.
func (s *Service) List(ctx context.Context) ([]core.Account, error) {
	return s.db.Accounts().List(ctx)
}

// Get devolve uma conta pelo ID.
func (s *Service) Get(ctx context.Context, id core.AccountID) (core.Account, error) {
	return s.db.Accounts().Get(ctx, id)
}

// Remove apaga os segredos da conta no cofre e remove a conta do banco.
func (s *Service) Remove(ctx context.Context, id core.AccountID) error {
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	if s.vault == nil || s.vault.Locked() {
		return core.ErrLocked
	}
	refs := []string{
		acct.SecretRef,
		accountSecretRef(id, core.AuthAppPassword),
		accountSecretRef(id, core.AuthOAuthGoogle),
	}
	seen := make(map[string]bool, len(refs))
	for _, ref := range refs {
		if ref == "" || seen[ref] {
			continue
		}
		seen[ref] = true
		if err := s.vault.DeleteSecret(ctx, ref); err != nil {
			return err
		}
	}
	return s.db.Accounts().Delete(ctx, id)
}

// UpdateOptions muda o que o dono pode editar numa conta já criada.
func (s *Service) UpdateOptions(ctx context.Context, id core.AccountID, displayName string, allowCloudAI, enabled bool) error {
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	acct.DisplayName = strings.TrimSpace(displayName)
	acct.AllowCloudAI = allowCloudAI
	acct.Enabled = enabled
	return s.db.Accounts().Update(ctx, acct)
}

// SetStatus muda o estado da conta (ok, active, auth_failed, error,
// reauth_required, disabled).
func (s *Service) SetStatus(ctx context.Context, id core.AccountID, status string) error {
	if !validStatus(status) {
		return fmt.Errorf("%w: estado de conta %q", core.ErrInvalid, status)
	}
	return s.db.Accounts().SetStatus(ctx, id, status)
}

// UpdateToken grava um novo token OAuth no cofre para a conta e restaura o
// estado para ativo.
func (s *Service) UpdateToken(ctx context.Context, id core.AccountID, tok *oauth2.Token) error {
	if tok == nil || (tok.AccessToken == "" && tok.RefreshToken == "") {
		return fmt.Errorf("%w: token OAuth vazio", core.ErrInvalid)
	}
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	if acct.AuthKind != core.AuthOAuthGoogle && acct.AuthKind != core.AuthOAuthMicrosoft {
		return fmt.Errorf("%w: conta não usa OAuth", core.ErrInvalid)
	}
	if s.vault == nil || s.vault.Locked() {
		return core.ErrLocked
	}
	ref := acct.SecretRef
	if ref == "" {
		ref = accountSecretRef(id, acct.AuthKind)
	}
	// #nosec G117 -- token serializado só para ser cifrado no cofre
	raw, err := json.Marshal(tok)
	if err != nil {
		return fmt.Errorf("accounts: codificar token: %w", err)
	}
	defer clear(raw)
	// Não grava no meio de uma renovação em andamento do token antigo.
	mu := s.refLock(ref)
	mu.Lock()
	defer mu.Unlock()
	if err := s.vault.PutSecret(ctx, ref, raw); err != nil {
		return err
	}
	return s.db.Accounts().SetStatus(ctx, id, core.AccountActive)
}

// UpdatePassword grava uma nova senha de app no cofre e restaura o estado da
// conta para ativo. É a ação explícita do dono que libera uma conta em
// auth_failed/reauth_required com autenticação por senha.
func (s *Service) UpdatePassword(ctx context.Context, id core.AccountID, pass []byte) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("%w: serviço de contas não inicializado", core.ErrInvalid)
	}
	if len(pass) == 0 {
		return fmt.Errorf("%w: senha de app obrigatória", core.ErrInvalid)
	}
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	if acct.AuthKind != core.AuthAppPassword {
		return fmt.Errorf("%w: conta não usa senha de app", core.ErrInvalid)
	}
	if s.vault == nil || s.vault.Locked() {
		return core.ErrLocked
	}
	ref := acct.SecretRef
	if ref == "" {
		ref = accountSecretRef(id, core.AuthAppPassword)
	}
	if err := s.vault.PutSecret(ctx, ref, pass); err != nil {
		return err
	}
	if acct.SecretRef == "" {
		acct.SecretRef = ref
		acct.Status = core.AccountActive
		return s.db.Accounts().Update(ctx, acct)
	}
	return s.db.Accounts().SetStatus(ctx, id, core.AccountActive)
}

// SetAccountOAuth grava (via upsert) os metadados OAuth da conta na tabela
// account_oauth (client_id, client_secret_ref, tenant_id, endpoints e escopos),
// para contas autorizadas após o cadastro.
func (s *Service) SetAccountOAuth(ctx context.Context, id core.AccountID, cfg OAuthConfig) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("%w: serviço de contas não inicializado", core.ErrInvalid)
	}
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}
	if acct.AuthKind != core.AuthOAuthGoogle && acct.AuthKind != core.AuthOAuthMicrosoft {
		return fmt.Errorf("%w: conta não usa OAuth", core.ErrInvalid)
	}
	return s.saveAccountOAuth(ctx, id, cfg)
}

// IMAPAuth devolve o cliente SASL da conta: PLAIN para senha de app ou XOAUTH2
// para contas OAuth (renovando e persistindo o token quando necessário).
func (s *Service) IMAPAuth(ctx context.Context, id core.AccountID) (sasl.Client, error) {
	acct, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if AuthBlocked(acct.Status) {
		// reauth_required ou auth_failed: nenhuma tentativa até ação do dono.
		return nil, core.ErrReauthRequired
	}
	if s.vault == nil || s.vault.Locked() {
		return nil, core.ErrLocked
	}

	switch acct.AuthKind {
	case core.AuthAppPassword:
		pass, err := s.vault.GetSecret(ctx, acct.SecretRef)
		if err != nil {
			return nil, err
		}
		client := sasl.NewPlainClient("", acct.Address, string(pass))
		clear(pass)
		return client, nil

	case core.AuthOAuthGoogle, core.AuthOAuthMicrosoft:
		cfg := s.resolveOAuthConfig(ctx, acct)
		ts, err := s.TokenSource(ctx, acct.SecretRef, cfg)
		if err != nil {
			return nil, err
		}
		tok, err := ts.Token()
		if err != nil {
			return nil, err
		}
		return NewXOAuth2Client(acct.Address, tok.AccessToken), nil

	default:
		return nil, fmt.Errorf("%w: autenticação %q", core.ErrInvalid, acct.AuthKind)
	}
}

// Migrations devolve as migrações de accounts (faixa 200–299).
func Migrations() []store.Migration {
	return []store.Migration{
		{
			Module:  "accounts",
			Version: 200,
			SQL: `CREATE TABLE oauth_state (
				state      TEXT PRIMARY KEY,
				provider   TEXT NOT NULL,
				verifier   TEXT NOT NULL,
				created_at INTEGER NOT NULL,
				expires_at INTEGER NOT NULL
			);
			CREATE TABLE account_oauth (
				account_id        INTEGER PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
				client_id         TEXT NOT NULL DEFAULT '',
				client_secret_ref TEXT NOT NULL DEFAULT '',
				tenant_id         TEXT NOT NULL DEFAULT '',
				auth_url          TEXT NOT NULL DEFAULT '',
				token_url         TEXT NOT NULL DEFAULT '',
				device_auth_url   TEXT NOT NULL DEFAULT '',
				scopes_json       TEXT NOT NULL DEFAULT '[]'
			);`,
		},
	}
}

func accountSecretRef(id core.AccountID, kind core.AuthKind) string {
	switch kind {
	case core.AuthOAuthGoogle, core.AuthOAuthMicrosoft:
		return fmt.Sprintf("account:%d:token", id)
	default:
		return fmt.Sprintf("account:%d:password", id)
	}
}

func validStatus(status string) bool {
	switch status {
	case core.AccountActive, StatusOK, StatusAuthFailed, core.AccountError, core.AccountReauth, core.AccountDisabled:
		return true
	}
	return false
}

func authAllowed(allowed []core.AuthKind, kind core.AuthKind) bool {
	for _, k := range allowed {
		if k == kind {
			return true
		}
	}
	return false
}

func validateEmailAddress(raw string) (addr, name string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return "", "", fmt.Errorf("%w: endereço de e-mail inválido", core.ErrInvalid)
	}
	parsed, err := mail.ParseAddress(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("%w: endereço de e-mail inválido", core.ErrInvalid)
	}
	at := strings.LastIndexByte(parsed.Address, '@')
	if at <= 0 || at == len(parsed.Address)-1 {
		return "", "", fmt.Errorf("%w: endereço de e-mail inválido", core.ErrInvalid)
	}
	domain := parsed.Address[at+1:]
	if strings.ContainsAny(domain, " \t") {
		return "", "", fmt.Errorf("%w: domínio de e-mail inválido", core.ErrInvalid)
	}
	return parsed.Address, strings.TrimSpace(parsed.Name), nil
}

func (s *Service) uniqueUsername(ctx context.Context, requested, addr string) (string, error) {
	var base string
	if strings.TrimSpace(requested) != "" {
		base = strings.TrimSpace(requested)
		if !core.ValidUsername(base) {
			return "", fmt.Errorf("%w: nome de usuário %q inválido", core.ErrInvalid, base)
		}
	} else {
		var err error
		base, err = core.UsernameFromAddress(addr)
		if err != nil {
			return "", err
		}
	}

	candidate := base
	for n := 2; n <= 10000; n++ {
		_, err := s.db.Accounts().GetByUsername(ctx, candidate)
		if errors.Is(err, core.ErrNotFound) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
		candidate = usernameWithSuffix(base, n)
	}
	return "", fmt.Errorf("%w: não foi possível gerar username único", core.ErrConflict)
}

func usernameWithSuffix(base string, n int) string {
	suf := "-" + strconv.Itoa(n)
	maxBase := 64 - len(suf)
	if len(base) > maxBase {
		base = base[:maxBase]
	}
	return base + suf
}

func (s *Service) saveAccountOAuth(ctx context.Context, id core.AccountID, cfg OAuthConfig) error {
	scopes := cfg.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO account_oauth (account_id, client_id, client_secret_ref, tenant_id, auth_url, token_url, device_auth_url, scopes_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(account_id) DO UPDATE SET
			client_id = excluded.client_id,
			client_secret_ref = excluded.client_secret_ref,
			tenant_id = excluded.tenant_id,
			auth_url = excluded.auth_url,
			token_url = excluded.token_url,
			device_auth_url = excluded.device_auth_url,
			scopes_json = excluded.scopes_json`,
		id, cfg.ClientID, cfg.ClientSecretRef, cfg.TenantID, cfg.AuthURL, cfg.TokenURL, cfg.DeviceAuthURL, string(scopesJSON),
	)
	return err
}

func (s *Service) loadAccountOAuth(ctx context.Context, id core.AccountID) (OAuthConfig, bool) {
	var cfg OAuthConfig
	var scopesJSON string
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT client_id, client_secret_ref, tenant_id, auth_url, token_url, device_auth_url, scopes_json
		 FROM account_oauth WHERE account_id = ?`, id,
	).Scan(&cfg.ClientID, &cfg.ClientSecretRef, &cfg.TenantID, &cfg.AuthURL, &cfg.TokenURL, &cfg.DeviceAuthURL, &scopesJSON)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return OAuthConfig{}, false
		}
		return OAuthConfig{}, false
	}
	_ = json.Unmarshal([]byte(scopesJSON), &cfg.Scopes)
	return cfg, true
}

func (s *Service) resolveOAuthConfig(ctx context.Context, acct core.Account) OAuthConfig {
	var out OAuthConfig
	if p, ok := Presets()[acct.Provider]; ok && p.OAuth != nil {
		out = *p.OAuth
	}
	s.mu.RLock()
	if provCfg, ok := s.oauthCfg[acct.Provider]; ok {
		out = mergeOAuthConfig(out, provCfg)
	}
	s.mu.RUnlock()
	if acctCfg, ok := s.loadAccountOAuth(ctx, acct.ID); ok {
		out = mergeOAuthConfig(out, acctCfg)
	}
	return out
}

func mergeOAuthConfig(base, override OAuthConfig) OAuthConfig {
	if override.ClientID != "" {
		base.ClientID = override.ClientID
	}
	if override.ClientSecret != "" {
		base.ClientSecret = override.ClientSecret
	}
	if override.ClientSecretRef != "" {
		base.ClientSecretRef = override.ClientSecretRef
	}
	if override.TenantID != "" {
		base.TenantID = override.TenantID
	}
	if override.AuthURL != "" {
		base.AuthURL = override.AuthURL
	}
	if override.TokenURL != "" {
		base.TokenURL = override.TokenURL
	}
	if override.DeviceAuthURL != "" {
		base.DeviceAuthURL = override.DeviceAuthURL
	}
	if len(override.Scopes) > 0 {
		base.Scopes = append([]string(nil), override.Scopes...)
	}
	return base
}
