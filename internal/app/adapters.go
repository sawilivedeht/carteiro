package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/drive"
	"github.com/carteiro-app/carteiro/internal/ical"
	"github.com/carteiro-app/carteiro/internal/mailsync"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/triage"
	"github.com/carteiro-app/carteiro/internal/web"
)

// Chaves de configurações persistidas na tabela settings compartilhadas entre
// daemon e CLI.
const (
	SettingDriveOAuth = "drive.oauth"
	SettingTaxonomy   = "triage.taxonomy"
)

// DriveOAuthSetting guarda os metadados não-secretos do cliente OAuth do Drive.
// O segredo do cliente (se houver) fica no cofre e é referenciado por ClientSecretRef.
type DriveOAuthSetting struct {
	ClientID        string `json:"client_id"`
	ClientSecretRef string `json:"client_secret_ref,omitempty"`
}

// Verificações em tempo de compilação das interfaces de web.Deps e mailsync.Sink.
var (
	_ web.Vault          = (*webVaultAdapter)(nil)
	_ web.AccountService = (*webAccountsAdapter)(nil)
	_ web.Enqueuer       = (*scheduler.Scheduler)(nil)
	_ web.BackupService  = (*webBackupAdapter)(nil)
	_ web.Notifier       = (*webNotifyAdapter)(nil)
	_ web.BlobReader     = (*webBlobsAdapter)(nil)
	_ mailsync.Sink      = (*ingestSink)(nil)
)

// ResolveBackupRecipient devolve a chave pública age de backup (config tem
// precedência; caso contrário lê backup.recipient da tabela settings).
func ResolveBackupRecipient(ctx context.Context, cfg *config.Config, db *store.DB) (age.Recipient, string, error) {
	recStr := ""
	if cfg != nil {
		recStr = strings.TrimSpace(cfg.Backup.Recipient)
	}
	if recStr == "" && db != nil {
		if s, ok, err := db.Settings().Get(ctx, web.SettingBackupRecipient); err == nil && ok {
			recStr = strings.TrimSpace(s)
		}
	}
	if recStr == "" {
		return nil, "", nil
	}
	rec, err := age.ParseX25519Recipient(recStr)
	if err != nil {
		return nil, "", fmt.Errorf("app: destinatário de backup inválido: %w", err)
	}
	return rec, recStr, nil
}

// NewBlobStore monta o armazenamento de blobs cifrados com os destinatários
// [identidade local, destinatário de backup] (deduplicados) e a identidade local.
func NewBlobStore(ctx context.Context, cfg *config.Config, db *store.DB, vault *secrets.Vault) (*blob.Store, age.Recipient, error) {
	localID, err := vault.LocalIdentity()
	if err != nil {
		return nil, nil, err
	}
	localRec := localID.Recipient()
	recipients := []age.Recipient{localRec}

	backupRec, backupRecStr, err := ResolveBackupRecipient(ctx, cfg, db)
	if err != nil {
		return nil, nil, err
	}
	if backupRec != nil && backupRecStr != localRec.String() {
		recipients = append(recipients, backupRec)
	}
	return blob.New(cfg.BlobDir(), recipients, localID), backupRec, nil
}

// BackupExtractAttachments adapta mimex.ExtractAttachments para backup.Options.
func BackupExtractAttachments(eml io.Reader) ([]backup.ExtractedAttachment, error) {
	lim := mimex.DefaultLimits()
	var out []backup.ExtractedAttachment
	tooLarge := false
	err := mimex.ExtractAttachmentsContext(context.Background(), eml, lim, func(att mimex.Attachment, body io.Reader) error {
		data, err := io.ReadAll(io.LimitReader(body, lim.MaxPartBytes+1))
		if err != nil {
			return err
		}
		if int64(len(data)) > lim.MaxPartBytes {
			// Fica só dentro do .eml; os anexos seguintes ainda são extraídos.
			tooLarge = true
			return nil
		}
		name := att.Filename
		if name == "" {
			name = att.RawFilename
		}
		out = append(out, backup.ExtractedAttachment{
			Filename: name,
			MIME:     att.MIME,
			PartPath: att.PartPath,
			Data:     data,
		})
		return nil
	})
	if err == nil && tooLarge {
		err = mimex.ErrPartTooLarge
	}
	return out, err
}

// BuildNotifyChannels constrói os canais de notificação habilitados no config,
// resolvendo referências *_ref do cofre quando disponível e desbloqueado.
func BuildNotifyChannels(ctx context.Context, cfg *config.Config, vault *secrets.Vault, httpc *http.Client, log *slog.Logger) []notify.Channel {
	if cfg == nil {
		return nil
	}
	if log == nil {
		log = slog.Default()
	}
	if httpc == nil {
		httpc = platform.HTTPClient(15 * time.Second)
	}

	resolveRef := func(ref string) (string, bool) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return "", true
		}
		if vault == nil || vault.Locked() {
			log.Warn("cofre bloqueado ao resolver segredo de notificação", "component", "notify")
			return "", false
		}
		b, err := vault.GetSecret(ctx, ref)
		if err != nil {
			log.Warn("falha ao ler segredo de notificação no cofre", "component", "notify", "err", err)
			return "", false
		}
		val := strings.TrimSpace(string(b))
		clear(b)
		return val, val != ""
	}

	var chans []notify.Channel
	n := cfg.Notify

	if strings.TrimSpace(n.NtfyURL) != "" && strings.TrimSpace(n.NtfyTopic) != "" {
		token, ok := resolveRef(n.NtfyTokenRef)
		if ok || n.NtfyTokenRef == "" {
			chans = append(chans, notify.NewNtfy(notify.NtfyConfig{
				URL:    n.NtfyURL,
				Topic:  n.NtfyTopic,
				Token:  token,
				Client: httpc,
			}))
		}
	}

	if strings.TrimSpace(n.TelegramTokenRef) != "" && strings.TrimSpace(n.TelegramChatID) != "" {
		if token, ok := resolveRef(n.TelegramTokenRef); ok {
			chans = append(chans, notify.NewTelegram(notify.TelegramConfig{
				Token:  token,
				ChatID: n.TelegramChatID,
				Client: httpc,
			}))
		}
	}

	if n.Desktop {
		chans = append(chans, notify.NewDesktop(""))
	}
	if n.Termux {
		chans = append(chans, notify.NewTermux(""))
	}
	return chans
}

// BuildAIRouter cria o roteador de IA com Ollama (se configurado) e provedores
// em nuvem apenas quando [ai] cloud_enabled = true.
func BuildAIRouter(cfg *config.Config, vault *secrets.Vault, httpc *http.Client, clock scheduler.Clock) ai.Router {
	if httpc == nil {
		httpc = platform.HTTPClient(0)
	}
	if clock == nil {
		clock = scheduler.RealClock{}
	}

	var local []ai.Provider
	if strings.TrimSpace(cfg.AI.OllamaURL) != "" {
		local = append(local, ai.NewOllamaProvider(ai.OllamaConfig{
			BaseURL: cfg.AI.OllamaURL,
			Model:   cfg.AI.OllamaModel,
			Client:  httpc,
			Timeout: cfg.AI.Timeout.Duration,
			Think:   cfg.AI.OllamaThink,
		}))
	}

	var cloud []ai.Provider
	if cfg.AI.CloudEnabled {
		keyFunc := func(ref string) ai.KeyFunc {
			return func(ctx context.Context) (string, error) {
				if vault == nil || vault.Locked() {
					return "", core.ErrLocked
				}
				b, err := vault.GetSecret(ctx, ref)
				if err != nil {
					return "", err
				}
				key := strings.TrimSpace(string(b))
				clear(b)
				return key, nil
			}
		}
		if strings.TrimSpace(cfg.AI.OpenAI.APIKeyRef) != "" && strings.TrimSpace(cfg.AI.OpenAI.Model) != "" {
			cloud = append(cloud, ai.NewOpenAIProvider(ai.OpenAIConfig{
				BaseURL: cfg.AI.OpenAI.BaseURL,
				Model:   cfg.AI.OpenAI.Model,
				APIKey:  keyFunc(cfg.AI.OpenAI.APIKeyRef),
				Client:  httpc,
				Timeout: cfg.AI.Timeout.Duration,
			}))
		}
		if strings.TrimSpace(cfg.AI.Anthropic.APIKeyRef) != "" {
			cloud = append(cloud, ai.NewAnthropicProvider(ai.AnthropicConfig{
				BaseURL: cfg.AI.Anthropic.BaseURL,
				Model:   cfg.AI.Anthropic.Model,
				APIKey:  keyFunc(cfg.AI.Anthropic.APIKeyRef),
				Client:  httpc,
				Timeout: cfg.AI.Timeout.Duration,
			}))
		}
	}

	r := ai.NewRouter(local, cloud, cfg.AI.CloudEnabled)
	r.Clock = clock
	return r
}

// BuildDriveTarget cria o backup.Target do Google Drive se houver token salvo
// em drive:google:token no cofre. Devolve (nil, nil) se o token não existir.
func BuildDriveTarget(
	ctx context.Context,
	cfg *config.Config,
	db *store.DB,
	acctSvc *accounts.Service,
	httpc *http.Client,
	clock scheduler.Clock,
	baseURL, uploadURL string,
) (backup.Target, error) {
	oauthCfg := accounts.GoogleDriveOAuthConfig("", "")
	if db != nil {
		var saved DriveOAuthSetting
		if ok, err := db.Settings().GetJSON(ctx, SettingDriveOAuth, &saved); err == nil && ok {
			oauthCfg = accounts.GoogleDriveOAuthConfig(saved.ClientID, saved.ClientSecretRef)
		}
	}
	ts, err := acctSvc.TokenSource(ctx, accounts.DriveGoogleTokenRef, oauthCfg)
	if errors.Is(err, core.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if httpc == nil {
		httpc = platform.HTTPClient(0)
	}
	client := drive.NewClient(httpc, drive.Options{
		BaseURL:     baseURL,
		UploadURL:   uploadURL,
		TokenSource: ts,
		DB:          db,
		Parallel:    cfg.Backup.DriveParallel,
		Clock:       clock,
	})
	// Runner já prefixa todas as chaves com Options.Root (cfg.Backup.DriveRoot).
	return drive.NewTarget(client, ""), nil
}

// BuildBackupTargets monta a lista de destinos (local e, se habilitado com token,
// Google Drive).
func BuildBackupTargets(
	ctx context.Context,
	cfg *config.Config,
	db *store.DB,
	acctSvc *accounts.Service,
	httpc *http.Client,
	clock scheduler.Clock,
	driveBaseURL, driveUploadURL string,
	log *slog.Logger,
) []backup.Target {
	if log == nil {
		log = slog.Default()
	}
	var targets []backup.Target
	if strings.TrimSpace(cfg.Backup.LocalDir) != "" {
		targets = append(targets, backup.NewLocalTarget(cfg.Backup.LocalDir))
	}
	if cfg.Backup.DriveEnabled {
		dt, err := BuildDriveTarget(ctx, cfg, db, acctSvc, httpc, clock, driveBaseURL, driveUploadURL)
		if err != nil {
			log.Warn("falha ao inicializar destino Google Drive", "component", "backup", "target", "drive", "err", err)
		} else if dt != nil {
			targets = append(targets, dt)
		} else {
			log.Info("Google Drive habilitado, mas sem token salvo em drive:google:token", "component", "backup", "target", "drive")
		}
	}
	return targets
}

// LoadTaxonomy carrega a taxonomia personalizada de settings (se houver) ou
// devolve triage.DefaultTaxonomy().
func LoadTaxonomy(ctx context.Context, db *store.DB) []core.Category {
	if db != nil {
		var custom []core.Category
		if ok, err := db.Settings().GetJSON(ctx, SettingTaxonomy, &custom); err == nil && ok && len(custom) > 0 {
			return custom
		}
	}
	return triage.DefaultTaxonomy()
}

// NewIngestSink cria o Sink de ingestão que roda triage.Analyze, persiste
// classificação, resumo, prazos e extrações e enfileira ai.analyze (salvo SkipAI).
func NewIngestSink(
	db *store.DB,
	blobs *blob.Store,
	sched *scheduler.Scheduler,
	cfg *config.Config,
	loc *time.Location,
	clock scheduler.Clock,
	log *slog.Logger,
) mailsync.Sink {
	if clock == nil {
		clock = scheduler.RealClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &ingestSink{
		db:    db,
		blobs: blobs,
		sched: sched,
		cfg:   cfg,
		loc:   loc,
		clock: clock,
		log:   log.With("component", "triage"),
	}
}

type ingestSink struct {
	db    *store.DB
	blobs *blob.Store
	sched *scheduler.Scheduler
	cfg   *config.Config
	loc   *time.Location
	clock scheduler.Clock
	log   *slog.Logger
}

func (s *ingestSink) Ingested(ctx context.Context, msgID core.MessageID) error {
	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}

	bodyText := msg.Snippet
	if mt, err := s.db.Texts().Get(ctx, msgID); err == nil {
		bodyText = mt.Body
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}

	atts, err := s.db.Attachments().List(ctx, msgID)
	if err != nil {
		return err
	}
	attNames := make([]string, 0, len(atts))
	for _, att := range atts {
		if att.Filename != "" {
			attNames = append(attNames, att.Filename)
		}
	}

	rules, err := s.db.Rules().List(ctx, msg.AccountID, true)
	if err != nil {
		return err
	}

	var headers mail.Header
	if msg.IsBulk || needsHeaders(rules) {
		headers = s.loadMessageHeaders(ctx, msg)
	}

	// Rascunho (\Draft) ou e-mail enviado pelo próprio dono (Gmail traz Enviados
	// e Rascunhos na pasta "Todos os e-mails"): classificação normal, mas nenhum
	// prazo e nenhuma IA.
	acct, err := s.db.Accounts().Get(ctx, msg.AccountID)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	own := ai.IsOwnOrDraft(msg, acct.Address)

	now := s.clock.Now()
	res := triage.Analyze(triage.Input{
		Msg:             msg,
		Text:            bodyText,
		Headers:         headers,
		AttachmentNames: attNames,
		Now:             now,
		Loc:             s.loc,
		Taxonomy:        LoadTaxonomy(ctx, s.db),
		Rules:           rules,
		VIPs:            s.cfg.Triage.VIPs,
	})
	if own {
		res.Deadlines = nil
		res.SkipAI = true
	}

	enqueuedAI := false
	err = s.db.Tx(ctx, func(tx *store.Tx) error {
		if res.IsBulk != msg.IsBulk {
			if err := tx.Messages().SetBulk(ctx, msg.ID, res.IsBulk); err != nil {
				return err
			}
		}

		cat := res.Category
		if cat == "" {
			cat = "outros"
		}
		clsSrc := core.SourceHeuristic
		if res.CategorySource == core.SourceRule && res.PrioritySource == core.SourceRule {
			clsSrc = core.SourceRule
		} else if res.SkipAI && (res.CategorySource == core.SourceRule || res.PrioritySource == core.SourceRule) {
			clsSrc = core.SourceRule
		}
		if _, err := tx.Classifications().Put(ctx, core.Classification{
			MessageID:  msg.ID,
			Category:   cat,
			Priority:   res.Priority,
			Source:     clsSrc,
			Confidence: res.Confidence,
			Reason:     strings.Join(res.Reasons, "; "),
			UpdatedAt:  now,
		}); err != nil {
			return err
		}

		if sum := strings.TrimSpace(res.Summary); sum != "" {
			if _, err := tx.Summaries().Put(ctx, core.Summary{
				MessageID: msg.ID,
				Text:      sum,
				Source:    core.SourceHeuristic,
			}); err != nil {
				return err
			}
		}

		for _, dl := range res.Deadlines {
			dl.MessageID = msg.ID
			dl.AccountID = msg.AccountID
			if !dl.Source.Valid() {
				dl.Source = core.SourceHeuristic
			}
			if _, _, err := tx.Deadlines().Upsert(ctx, dl); err != nil {
				return err
			}
		}

		for _, ex := range res.Extracts {
			ex.MessageID = msg.ID
			if err := tx.Extracts().Put(ctx, ex); err != nil {
				return err
			}
		}

		if res.SkipAI || msg.AIStatus == core.AISkipped || s.cfg.AI.TooOld(msg.Date, now) {
			return tx.Messages().SetAIStatus(ctx, msg.ID, core.AISkipped)
		}

		if err := tx.Messages().SetAIStatus(ctx, msg.ID, core.AIPending); err != nil {
			return err
		}
		if s.sched != nil {
			uniqueKey := fmt.Sprintf("%s:%d:%s", ai.JobKind, msg.ID, ai.PromptVersion)
			if err := s.sched.EnqueueTx(ctx, tx, ai.JobKind, ai.AnalyzePayload{MessageID: msg.ID}, now, uniqueKey); err != nil {
				return err
			}
			enqueuedAI = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	if enqueuedAI && s.sched != nil {
		s.sched.Wake()
	}
	s.log.Debug("triagem concluída",
		"account_id", msg.AccountID,
		"message_id", msg.ID,
		"count", len(res.Deadlines),
	)
	return nil
}

const maxTriageHeaderBytes = 256 << 10

var triageHeaderKeys = []string{
	"List-Id",
	"List-Unsubscribe",
	"Precedence",
	"Auto-Submitted",
}

// loadMessageHeaders lê apenas o início do blob (até maxTriageHeaderBytes) para
// fornecer à triagem os cabeçalhos de bulk e List-Id sem ler o corpo.
func (s *ingestSink) loadMessageHeaders(ctx context.Context, msg core.Message) mail.Header {
	if s.blobs == nil || msg.BlobSHA256 == "" {
		return nil
	}
	rc, err := s.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256)
	if err != nil {
		return nil
	}
	defer rc.Close()

	parsedMsg, err := mail.ReadMessage(io.LimitReader(rc, maxTriageHeaderBytes))
	if err != nil || len(parsedMsg.Header) == 0 {
		return nil
	}
	out := make(mail.Header, len(triageHeaderKeys))
	for _, k := range triageHeaderKeys {
		if v := parsedMsg.Header.Get(k); v != "" {
			out[k] = []string{v}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func needsHeaders(rules []core.Rule) bool {
	for _, r := range rules {
		if r.Enabled && r.Field == core.RuleListID {
			return true
		}
	}
	return false
}

// --- Adaptadores dinâmicos para web.Deps ---

// webVaultAdapter envolve *secrets.Vault para disparar a inicialização dos
// workers quando o cofre é criado pela tela /configurar (já que Vault.Init
// desbloqueia o cofre em memória sem invocar OnUnlock).
type webVaultAdapter struct {
	a *App
}

func (w *webVaultAdapter) Initialized() bool { return w.a.vault.Initialized() }

func (w *webVaultAdapter) Init(pass []byte) (string, error) {
	return w.a.vault.Init(pass)
}

func (w *webVaultAdapter) Unlock(pass []byte) error {
	return w.a.vault.Unlock(pass)
}

func (w *webVaultAdapter) CheckPassphrase(pass []byte) error {
	return w.a.vault.CheckPassphrase(pass)
}

func (w *webVaultAdapter) Locked() bool {
	locked := w.a.vault.Locked()
	if !locked {
		w.a.ensureUnlockedStarted()
	}
	return locked
}

func (w *webVaultAdapter) SigningPublicKey() (ed25519.PublicKey, error) {
	return w.a.vault.SigningPublicKey()
}

// webAccountsAdapter delega para accounts.Service após o desbloqueio e
// reavalia os watchers IMAP quando contas são adicionadas ou removidas.
type webAccountsAdapter struct {
	a *App
}

func (w *webAccountsAdapter) Add(ctx context.Context, spec accounts.Spec) (core.Account, error) {
	svc := w.a.Accounts()
	if svc == nil {
		return core.Account{}, core.ErrLocked
	}
	acct, err := svc.Add(ctx, spec)
	if err == nil {
		w.a.SyncWatchers()
	}
	return acct, err
}

func (w *webAccountsAdapter) List(ctx context.Context) ([]core.Account, error) {
	svc := w.a.Accounts()
	if svc == nil {
		return w.a.db.Accounts().List(ctx)
	}
	return svc.List(ctx)
}

func (w *webAccountsAdapter) Get(ctx context.Context, id core.AccountID) (core.Account, error) {
	svc := w.a.Accounts()
	if svc == nil {
		return w.a.db.Accounts().Get(ctx, id)
	}
	return svc.Get(ctx, id)
}

func (w *webAccountsAdapter) UpdatePassword(ctx context.Context, id core.AccountID, pass []byte) error {
	svc := w.a.Accounts()
	if svc == nil {
		return core.ErrLocked
	}
	if err := svc.UpdatePassword(ctx, id, pass); err != nil {
		return err
	}
	w.a.SyncWatchers()
	return nil
}

func (w *webAccountsAdapter) UpdateOptions(ctx context.Context, id core.AccountID, displayName string, allowCloudAI, enabled bool) error {
	svc := w.a.Accounts()
	if svc == nil {
		return core.ErrLocked
	}
	if err := svc.UpdateOptions(ctx, id, displayName, allowCloudAI, enabled); err != nil {
		return err
	}
	w.a.SyncWatchers()
	return nil
}

func (w *webAccountsAdapter) Remove(ctx context.Context, id core.AccountID) error {
	svc := w.a.Accounts()
	if svc == nil {
		return core.ErrLocked
	}
	if err := svc.Remove(ctx, id); err != nil {
		return err
	}
	w.a.SyncWatchers()
	return nil
}

// webBackupAdapter delega para backup.Runner após o desbloqueio.
type webBackupAdapter struct {
	a *App
}

func (w *webBackupAdapter) ListRuns(ctx context.Context, limit int) ([]core.BackupRun, error) {
	r := w.a.BackupRunner()
	if r == nil {
		return nil, core.ErrLocked
	}
	return r.ListRuns(ctx, limit)
}

func (w *webBackupAdapter) ListVerifications(ctx context.Context, limit int) ([]backup.VerificationResult, error) {
	r := w.a.BackupRunner()
	if r == nil {
		return nil, core.ErrLocked
	}
	return r.ListVerifications(ctx, limit)
}

func (w *webBackupAdapter) Run(ctx context.Context) ([]core.BackupRun, error) {
	r := w.a.BackupRunner()
	if r == nil {
		return nil, core.ErrLocked
	}
	return r.Run(ctx)
}

// webBlobsAdapter delega para blob.Store após o desbloqueio.
type webBlobsAdapter struct {
	a *App
}

func (w *webBlobsAdapter) Open(ctx context.Context, acct core.AccountID, sha string) (io.ReadCloser, error) {
	bs := w.a.Blobs()
	if bs == nil {
		return nil, core.ErrLocked
	}
	return bs.Open(ctx, acct, sha)
}

// webNotifyAdapter adapta notify.Dispatcher + canais à interface web.Notifier.
// PeekAction (GET /a/{token}) só lê; ApplyAction (POST) consome o token e
// aplica a ação na mesma transação (notify.ExecuteActionToken).
type webNotifyAdapter struct {
	a *App
}

func (w *webNotifyAdapter) PeekAction(ctx context.Context, token string) (web.ActionInfo, error) {
	if w.a.vault == nil || w.a.vault.Locked() {
		return web.ActionInfo{}, core.ErrLocked
	}
	key, err := notify.DeriveActionKey(w.a.vault)
	if err != nil {
		return web.ActionInfo{}, err
	}
	dlID, act, err := notify.PeekAction(ctx, w.a.db, key, w.a.clock.Now(), token)
	if err != nil {
		if errors.Is(err, notify.ErrTokenUsed) || errors.Is(err, notify.ErrTokenExpired) {
			return web.ActionInfo{}, core.ErrNotFound
		}
		return web.ActionInfo{}, err
	}
	dl, err := w.a.db.Deadlines().Get(ctx, dlID)
	if err != nil {
		return web.ActionInfo{}, err
	}
	return web.ActionInfo{
		DeadlineID: dlID,
		Action:     string(act),
		Label:      actionKindLabel(act),
		Title:      dl.Title,
	}, nil
}

func (w *webNotifyAdapter) ApplyAction(ctx context.Context, token string) error {
	d := w.a.Dispatcher()
	if d == nil {
		return core.ErrLocked
	}
	_, _, err := d.ExecuteActionToken(ctx, token)
	if errors.Is(err, notify.ErrTokenUsed) || errors.Is(err, notify.ErrTokenExpired) {
		return core.ErrNotFound
	}
	return err
}

func (w *webNotifyAdapter) SendTest(ctx context.Context) ([]web.ChannelResult, error) {
	chans := w.a.notifyChannels()
	if len(chans) == 0 {
		return nil, errors.New("nenhum canal de notificação configurado")
	}
	notif := core.Notification{
		Key:      fmt.Sprintf("test:%d", w.a.clock.Now().UnixNano()),
		Title:    "Teste · Carteiro",
		Body:     "Notificação de teste enviada com sucesso.",
		Priority: core.PriorityNormal,
		Discreet: w.a.cfg.Notify.Discreet,
	}
	out := make([]web.ChannelResult, 0, len(chans))
	for _, ch := range chans {
		res := web.ChannelResult{Channel: ch.Name(), OK: true}
		if err := ch.Send(ctx, notif); err != nil {
			w.a.log.Warn("notificação de teste falhou", "component", "notify", "target", ch.Name(), "err", err)
			res.OK = false
			res.Detail = notify.ErrorCategory(err)
		}
		out = append(out, res)
	}
	return out, nil
}

func actionKindLabel(act notify.ActionKind) string {
	switch act {
	case notify.ActionDone:
		return "Concluir prazo"
	case notify.ActionSnooze3h:
		return "Adiar +3 horas"
	case notify.ActionSnooze1d:
		return "Adiar +1 dia"
	case notify.ActionNotDeadline:
		return "Marcar como não é prazo"
	default:
		return string(act)
	}
}

// icsFeedLimit é o máximo de prazos no feed .ics (o padrão de 1000 já escondeu
// prazos futuros atrás do histórico).
const icsFeedLimit = 5000

// buildICSFeed monta o feed .ics com os prazos ativos (abertos/adiados) do banco.
// Devolve nil em erro de banco.
func (a *App) buildICSFeed(now time.Time) []byte {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	deadlines, err := a.db.Deadlines().ListActiveSince(ctx, now.AddDate(0, 0, -30), icsFeedLimit)
	if err != nil {
		// nil (e não um calendário vazio): um .ics vazio faria o aplicativo de
		// agenda do dono apagar os eventos que já tem. A web responde 503.
		a.log.Warn("falha ao listar prazos para feed .ics", "component", "ical", "err", err)
		return nil
	}
	acctNames := make(map[core.AccountID]string)
	if accts, err := a.db.Accounts().List(ctx); err == nil {
		for _, ac := range accts {
			if name := strings.TrimSpace(ac.DisplayName); name != "" {
				acctNames[ac.ID] = name
			} else {
				acctNames[ac.ID] = ac.Username
			}
		}
	}
	return ical.FeedWithOptions(deadlines, now, ical.Options{
		Discreet:     a.cfg.Notify.Discreet,
		Location:     a.loc,
		AccountNames: acctNames,
	})
}
