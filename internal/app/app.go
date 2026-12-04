// Package app conecta os módulos e cuida do ciclo de vida do daemon (dono:
// lead).
//
// Ciclo de vida:
//  1. Start (bloqueado): umask 077, recusa root e diretório de dados aberto,
//     abre o SQLite com as migrações de todos os módulos, abre o cofre
//     (secrets.Open), sobe o servidor HTTP (web.New) e o socket Unix de
//     desbloqueio. Nenhum worker de sincronização, IA, notificação ou backup
//     roda enquanto o cofre estiver trancado.
//  2. Desbloqueio (OnUnlock, idempotente): monta blobs, contas, mailsync,
//     triagem (Sink), IA, notificações e backup; registra todos os jobs;
//     inicia scheduler.Run e um Watch por conta habilitada.
//  3. Desligamento gracioso (SIGINT/SIGTERM): encerra HTTP, cancela socket,
//     scheduler e watchers, espera encerrarem, tranca o cofre e fecha o banco.
package app

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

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

// Version é a versão do binário (definida por cmd/carteiro).
var Version = "dev"

// ShutdownTimeout é o tempo máximo do desligamento gracioso.
const ShutdownTimeout = 10 * time.Second

// Kinds e nomes de agendamentos registrados pelo daemon.
const (
	JobKindSync          = "mailsync.sync"
	JobKindBackupVerify  = "backup.verify"
	ScheduleNotifyTick   = "notify.tick"
	ScheduleBackupVerify = "backup.verify.monthly"
	backupVerifyInterval = 30 * 24 * time.Hour
	notifyTickInterval   = time.Minute
)

// AllMigrations reúne as migrações de todos os módulos, em ordem de faixa.
func AllMigrations() [][]store.Migration {
	return [][]store.Migration{
		store.Migrations(),
		secrets.Migrations(),
		accounts.Migrations(),
		mimex.Migrations(),
		mailsync.Migrations(),
		triage.Migrations(),
		ai.Migrations(),
		notify.Migrations(),
		ical.Migrations(),
		backup.Migrations(),
		drive.Migrations(),
		web.Migrations(),
		scheduler.Migrations(),
	}
}

// Options permite injetar dependências em testes (relógio falso, TLS de teste,
// endpoints falsos de Drive e captura de logs) sem alterar os padrões.
type Options struct {
	Clock          scheduler.Clock
	LogWriter      io.Writer
	HTTPClient     *http.Client
	IMAPTLSConfig  *tls.Config
	IMAPDialer     *net.Dialer
	DriveBaseURL   string
	DriveUploadURL string
}

type syncJobPayload struct {
	AccountID core.AccountID `json:"account_id"`
}

type watchEntry struct {
	cancel context.CancelFunc
}

// App é o daemon em execução.
type App struct {
	cfg     *config.Config
	opt     Options
	loc     *time.Location
	clock   scheduler.Clock
	log     *slog.Logger
	db      *store.DB
	vault   *secrets.Vault
	sched   *scheduler.Scheduler
	servers []*http.Server
	addrs   []string

	runCtx context.Context
	cancel context.CancelFunc
	errc   chan error
	wg     sync.WaitGroup
	once   sync.Once
	err    error

	mu            sync.RWMutex
	stopping      bool
	unlocked      bool
	blobs         *blob.Store
	accounts      *accounts.Service
	syncer        *mailsync.Syncer
	analyzer      *ai.Analyzer
	dispatcher    *notify.Dispatcher
	notifyChans   []notify.Channel
	backupRunner  *backup.Runner
	backupTargets []backup.Target

	watchMu  sync.Mutex
	watchers map[core.AccountID]watchEntry

	// ops guarda o estado do ciclo de manutenção e dos avisos operacionais
	// (ver maintenance.go).
	opsMu sync.Mutex
	ops   opsState
}

// Run sobe o daemon e espera SIGINT/SIGTERM ou o cancelamento de ctx.
func Run(ctx context.Context, cfg *config.Config) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	// Depois do primeiro Ctrl+C/SIGTERM devolve o tratamento padrão do sinal:
	// um segundo Ctrl+C encerra o processo na hora, mesmo que o desligamento
	// gracioso demore.
	go func() {
		<-ctx.Done()
		stop()
	}()
	a, err := Start(ctx, cfg)
	if err != nil {
		return err
	}
	return a.Wait()
}

// Start valida o ambiente, abre o banco e o cofre (bloqueado) e sobe HTTP e
// socket de desbloqueio. Workers só iniciam após o desbloqueio do cofre.
func Start(ctx context.Context, cfg *config.Config) (*App, error) {
	return StartWithOptions(ctx, cfg, Options{})
}

// StartWithOptions é como Start, mas aceita opções de injeção para testes.
func StartWithOptions(ctx context.Context, cfg *config.Config, opt Options) (*App, error) {
	platform.SetUmask077()
	logOut := opt.LogWriter
	if logOut == nil {
		logOut = os.Stderr
	}
	logger := NewLogger(logOut, cfg.Log.Level)
	if opt.LogWriter == nil {
		slog.SetDefault(logger)
	}

	if platform.IsRoot() {
		return nil, errors.New("o Carteiro não roda como root; use um usuário comum")
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuração inválida:\n%w", err)
	}
	for _, w := range cfg.Warnings() {
		logger.Warn(w)
	}
	if err := platform.EnsurePrivateDir(cfg.Data.Dir); err != nil {
		return nil, err
	}
	if err := platform.CheckPrivate(cfg.Data.Dir); err != nil {
		return nil, fmt.Errorf("diretório de dados recusado: %w", err)
	}
	platform.SetDNSFallback(cfg.Network.DNSFallback)

	db, err := store.Open(ctx, cfg.DBPath(), AllMigrations()...)
	if err != nil {
		return nil, err
	}
	loc, err := cfg.Location()
	if err != nil || loc == nil {
		loc, err = time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			loc = time.UTC
		}
	}
	db.SetLocation(loc)

	vault, err := secrets.Open(cfg.VaultDir(), db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	clk := opt.Clock
	if clk == nil {
		clk = scheduler.RealClock{}
	}

	runCtx, cancel := context.WithCancel(ctx)
	a := &App{
		cfg:      cfg,
		opt:      opt,
		loc:      loc,
		clock:    clk,
		log:      logger,
		db:       db,
		vault:    vault,
		runCtx:   runCtx,
		cancel:   cancel,
		errc:     make(chan error, len(cfg.Server.Listen)+4),
		watchers: make(map[core.AccountID]watchEntry),
	}
	a.sched = scheduler.New(db, clk)
	a.sched.SetLogger(logger.With("component", "scheduler"))

	// Registra o gancho de desbloqueio antes de expor HTTP ou socket.
	vault.OnUnlock(a.onUnlock)

	setupToken, err := prepareSetupToken(cfg.Data.Dir, vault.Initialized())
	if err != nil {
		cancel()
		return nil, err
	}
	handler := web.New(web.Deps{
		DB:        db,
		Vault:     &webVaultAdapter{a: a},
		Accounts:  &webAccountsAdapter{a: a},
		Scheduler: a.sched,
		Backup:    &webBackupAdapter{a: a},
		Notify:    &webNotifyAdapter{a: a},
		Blobs:     &webBlobsAdapter{a: a},
		ICSFeed:   a.buildICSFeed,
		Config:    cfg,
		Clock:     clk,
		Logger:    logger.With("component", "web"),
		Version:   Version,
		SetupToken: func() string {
			if vault.Initialized() {
				return "" // depois do primeiro uso, /configurar fica desligado
			}
			return setupToken
		},
	})
	if err := a.listen(handler); err != nil {
		cancel()
		a.closeServers()
		_ = db.Close()
		return nil, err
	}

	// Socket de desbloqueio Unix 0600 em <dataDir>/unlock.sock.
	sockPath := cfg.SocketPath()
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		if err := secrets.ServeUnlockSocket(runCtx, sockPath, vault); err != nil && runCtx.Err() == nil {
			a.errc <- fmt.Errorf("unlock socket: %w", err)
		}
	}()

	go a.supervise(runCtx)

	// Restos de verificações antigas (versões que restauravam os e-mails em
	// claro numa pasta temporária) não devem ficar no disco.
	cleanupVerifyLeftovers(logger)

	// Ciclo de manutenção: avisos operacionais, recarga de canais e destinos,
	// watchers que terminaram e nova tentativa do desbloqueio que falhou.
	a.wg.Add(1)
	go a.maintain(runCtx)

	logger.Info("carteiro iniciado (bloqueado)",
		"version", Version,
		"goos", runtime.GOOS,
		"goarch", runtime.GOARCH,
		"pid", os.Getpid(),
		"path", cfg.Data.Dir,
	)
	return a, nil
}

// errWaitingBackupRecipient indica cofre aberto sem destinatário de backup
// configurado ainda: os workers ficam parados até ele existir.
var errWaitingBackupRecipient = errors.New("app: aguardando destinatário de backup")

// onUnlock é chamado pelo cofre quando desbloqueado (via socket ou UI).
// Idempotente: inicia os workers uma única vez por ciclo de desbloqueio.
func (a *App) onUnlock() {
	a.ensureUnlockedStarted()
}

func (a *App) ensureUnlockedStarted() {
	started, err := a.startUnlocked()
	switch {
	case errors.Is(err, errWaitingBackupRecipient):
		a.log.Info("cofre aberto; aguardando o destinatário de backup para iniciar os workers", "component", "app")
	case err != nil:
		a.log.Error("falha ao iniciar módulos após desbloqueio", "component", "app", "err", err)
	case started:
		a.log.Info("cofre desbloqueado; workers iniciados", "component", "app")
	}
}

// startUnlocked inicia os workers uma única vez (idempotente). started é true
// só quando esta chamada os iniciou. Falha de verdade (diferente de "aguardando
// o destinatário de backup") fica registrada em ops.unlockFailSince, para o
// ciclo de manutenção tentar de novo e avisar o dono se persistir.
func (a *App) startUnlocked() (bool, error) {
	a.mu.Lock()
	if a.unlocked || a.stopping || a.runCtx.Err() != nil {
		a.mu.Unlock()
		return false, nil
	}
	// Marca em andamento sob mutex para garantir idempotência mesmo com chamadas concorrentes.
	a.unlocked = true
	a.mu.Unlock()

	if err := a.initUnlocked(); err != nil {
		a.mu.Lock()
		a.unlocked = false
		a.mu.Unlock()
		if errors.Is(err, errWaitingBackupRecipient) {
			a.noteUnlockOK()
		} else if !errors.Is(err, context.Canceled) {
			a.noteUnlockFailure()
		}
		return false, err
	}
	a.noteUnlockOK()
	return true, nil
}

func (a *App) initUnlocked() error {
	ctx := a.runCtx

	// Linha de base da recarga: lida ANTES de montar canais e destinos, para uma
	// mudança durante a montagem ser notada pelo próximo ciclo.
	a.captureReloadBaseline(ctx)

	blobs, backupRec, err := NewBlobStore(ctx, a.cfg, a.db, a.vault)
	if err != nil {
		return err
	}
	if backupRec == nil {
		// Sem o destinatário de backup, os blobs seriam cifrados só para a
		// identidade local e a deduplicação os manteria assim: o backup
		// offline nunca conseguiria abri-los. Não inicia nada até ele existir
		// (o primeiro uso grava logo após o Init; o próximo desbloqueio ou a
		// próxima checagem da web tenta de novo).
		return errWaitingBackupRecipient
	}

	acctSvc := accounts.NewService(a.db, a.vault, a.httpClient(30*time.Second))

	sink := NewIngestSink(a.db, blobs, a.sched, a.cfg, a.loc, a.clock, a.log)
	syncer := mailsync.New(a.db, blobs, acctSvc, sink, mailsync.Options{
		InitialDays:     a.cfg.Sync.InitialDays,
		MaxConns:        a.cfg.Sync.MaxConnsPerAccount,
		MaxMessageBytes: a.cfg.MaxMessageBytes(),
		Clock:           a.clock,
		Scheduler:       a.sched,
		Dialer:          a.opt.IMAPDialer,
		TLSConfig:       a.opt.IMAPTLSConfig,
		Logger:          a.log.With("component", "mailsync"),
	})

	router := BuildAIRouter(a.cfg, a.vault, a.httpClient(0), a.clock)
	analyzer := ai.NewAnalyzer(a.db, blobs, router, ai.Options{
		PromptVersion: ai.PromptVersion,
		Taxonomy:      LoadTaxonomy(ctx, a.db),
		Location:      a.loc,
		Timeout:       a.cfg.AI.Timeout.Duration,
		MaxAge:        a.cfg.AI.MaxAge(),
		VIPs:          a.cfg.Triage.VIPs,
		Clock:         a.clock,
		Logger:        a.log.With("component", "ai"),
	})

	chans := BuildNotifyChannels(ctx, a.cfg, a.vault, a.httpClient(15*time.Second), a.log)
	notifyOpt := notify.Options{
		QuietStart:        a.cfg.Notify.QuietStart,
		QuietEnd:          a.cfg.Notify.QuietEnd,
		DigestAt:          a.cfg.Notify.DigestAt,
		MaxPerHour:        a.cfg.Notify.MaxPerHour,
		ShowDetails:       !a.cfg.Notify.Discreet,
		Location:          a.loc,
		BaseURL:           a.cfg.Server.PublicURL,
		KeyDeriver:        a.vault,
		DisableQuietHours: a.cfg.Notify.QuietStart == a.cfg.Notify.QuietEnd,
		Logger:            a.log.With("component", "notify"),
	}
	dispatcher := notify.NewDispatcher(a.db, chans, a.clock, notifyOpt)

	targets := BuildBackupTargets(
		ctx, a.cfg, a.db, acctSvc,
		a.httpClient(0), a.clock,
		a.opt.DriveBaseURL, a.opt.DriveUploadURL,
		a.log,
	)
	backupRunner := backup.NewRunner(a.db, blobs, a.vault, targets, backup.Options{
		Root:               a.cfg.Backup.DriveRoot,
		SkipRecentWithin:   min(12*time.Hour, a.cfg.Backup.Every.Duration/2),
		Recipient:          backupRec,
		KeepWeekly:         a.cfg.Backup.KeepWeekly,
		KeepMonthly:        a.cfg.Backup.KeepMonthly,
		Clock:              a.clock,
		Logger:             a.log.With("component", "backup"),
		ExtractAttachments: BackupExtractAttachments,
		SanitizeFilename:   mimex.SanitizeFilename,
		OnResult:           a.onBackupResult,
	})

	// Registra todos os handlers antes de iniciar scheduler.Run.
	a.sched.Register(ai.JobKind, analyzer.Handle, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 5,
		Timeout:     a.cfg.AI.Timeout.Duration + 30*time.Second,
	})
	a.sched.Register(notify.JobTick, dispatcher.Tick, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 3,
		Timeout:     time.Minute,
	})
	a.sched.Register(notify.JobDigest, a.handleDigest(dispatcher), scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 5,
		Timeout:     2 * time.Minute,
	})
	a.sched.Register(backup.JobKind, backupRunner.Handle, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 3,
		Timeout:     12 * time.Hour, // o primeiro envio ao Drive leva horas
		Lease:       5 * time.Minute,
	})
	a.sched.Register(JobKindBackupVerify, a.handleBackupVerify, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 2,
		Timeout:     2 * time.Hour,
		Lease:       5 * time.Minute,
	})
	a.sched.Register(JobKindSync, func(ctx context.Context, job scheduler.Job) error {
		var p syncJobPayload
		if err := job.Decode(&p); err != nil {
			return scheduler.Permanent(err)
		}
		if p.AccountID <= 0 {
			return scheduler.Permanent(fmt.Errorf("%w: account_id inválido", core.ErrInvalid))
		}
		_, err := syncer.SyncAccount(ctx, p.AccountID)
		if errors.Is(err, mailsync.ErrAuthFailed) {
			return scheduler.Permanent(err)
		}
		return err
	}, scheduler.JobOpts{
		Concurrency: 2,
		MaxAttempts: 3,
		Timeout:     15 * time.Minute,
	})
	a.sched.Register(mailsync.JobKindBackfill, syncer.HandleBackfill, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 5,
		Timeout:     15 * time.Minute,
	})
	a.sched.Register(JobKindPrune, a.handlePrune, scheduler.JobOpts{
		Concurrency: 1,
		MaxAttempts: 2,
		Timeout:     30 * time.Minute,
	})

	// Periódicos: tick de notificação (1 min), backup semanal e verificação mensal.
	a.sched.Every(ScheduleNotifyTick, notifyTickInterval, notify.JobTick)
	backupEvery := a.cfg.Backup.Every.Duration
	if backupEvery <= 0 {
		backupEvery = 168 * time.Hour
	}
	a.sched.Every(backup.ScheduleName, backupEvery, backup.JobKind)
	a.sched.Every(ScheduleBackupVerify, backupVerifyInterval, JobKindBackupVerify)
	a.sched.Every(JobKindPrune, pruneInterval, JobKindPrune)

	// Agenda o próximo resumo diário alinhado a [notify] digest_at.
	a.scheduleNextDigest(ctx, a.clock.Now())

	a.mu.Lock()
	if a.stopping || a.runCtx.Err() != nil {
		a.mu.Unlock()
		return context.Canceled
	}
	a.blobs = blobs
	a.accounts = acctSvc
	a.syncer = syncer
	a.analyzer = analyzer
	a.dispatcher = dispatcher
	a.notifyChans = chans
	a.backupRunner = backupRunner
	a.backupTargets = targets
	a.wg.Add(1)
	a.mu.Unlock()

	go func() {
		defer a.wg.Done()
		if err := a.sched.Run(a.runCtx); err != nil && a.runCtx.Err() == nil {
			a.errc <- fmt.Errorf("scheduler: %w", err)
		}
	}()

	a.SyncWatchers()
	return nil
}

// handleDigest executa o resumo diário e agenda o do dia seguinte alinhado a digest_at.
func (a *App) handleDigest(d *notify.Dispatcher) scheduler.Handler {
	return func(ctx context.Context, job scheduler.Job) error {
		now := a.clock.Now()
		err := d.Digest(ctx, job)
		// Agenda sempre o próximo dia após a tentativa da janela atual.
		a.scheduleNextDigest(context.WithoutCancel(ctx), now.Add(time.Minute))
		return err
	}
}

func (a *App) scheduleNextDigest(ctx context.Context, after time.Time) {
	nextAt := nextDigestTime(after, a.cfg.Notify.DigestAt, a.loc)
	key := "notify.digest@" + nextAt.In(a.loc).Format("2006-01-02")
	if err := a.sched.Enqueue(ctx, notify.JobDigest, nil, nextAt, key); err != nil {
		a.log.Warn("falha ao agendar resumo diário", "component", "notify", "err", err)
	}
}

// nextDigestTime devolve a próxima ocorrência de digestAt em loc estritamente
// posterior a ref.
func nextDigestTime(ref time.Time, digestAt config.TimeOfDay, loc *time.Location) time.Time {
	cand := digestAt.On(ref, loc)
	if !cand.After(ref) {
		cand = digestAt.On(ref.In(loc).AddDate(0, 0, 1), loc)
	}
	return cand
}

func (a *App) onBackupResult(run core.BackupRun) {
	if run.Status != core.BackupFailed {
		return
	}
	a.sendAlert(context.Background(), core.Notification{
		Key:      fmt.Sprintf("backup-fail:%s:%s:%d", run.Target, run.Account, a.clock.Now().UnixMilli()),
		Title:    "Falha no backup · Carteiro",
		Body:     fmt.Sprintf("O backup no destino %s falhou. Ele tenta de novo sozinho; o motivo está na tela de Backups.", run.Target),
		Priority: core.PriorityAlta,
		Discreet: a.cfg.Notify.Discreet,
	})
}

// handleBackupVerify verifica a integridade de todos os destinos/contas
// (Runner.Verify baixa, decifra e confere uma amostra), avisando em caso de
// falha. Não restaura os e-mails: uma restauração completa deixaria todos eles
// em claro no diretório temporário.
func (a *App) handleBackupVerify(ctx context.Context, _ scheduler.Job) error {
	runner := a.BackupRunner()
	targets := a.BackupTargets()
	if runner == nil || len(targets) == 0 {
		return nil
	}
	accts, err := a.db.Accounts().List(ctx)
	if err != nil {
		return err
	}

	var errs []error
	for _, acct := range accts {
		if !acct.Enabled {
			continue
		}
		for _, tgt := range targets {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := runner.Verify(ctx, tgt, acct.Username); err != nil {
				if errors.Is(err, core.ErrNotFound) {
					continue // conta ainda sem snapshot neste destino
				}
				errs = append(errs, fmt.Errorf("verify %s: %w", tgt.Name(), err))
				a.sendAlert(ctx, core.Notification{
					Key:      fmt.Sprintf("backup-verify-fail:%s:%d", tgt.Name(), a.clock.Now().UnixMilli()),
					Title:    "Falha na verificação de backup · Carteiro",
					Body:     fmt.Sprintf("A verificação mensal no destino %s falhou.", tgt.Name()),
					Priority: core.PriorityAlta,
					Discreet: a.cfg.Notify.Discreet,
				})
				continue
			}
		}
	}
	return errors.Join(errs...)
}

// sendAlert envia um aviso operacional por todos os canais. Se os canais ainda
// não foram montados (o desbloqueio falhou) e o cofre está aberto, monta-os na
// hora: é justamente quando o dono mais precisa ser avisado.
func (a *App) sendAlert(ctx context.Context, n core.Notification) {
	chans := a.notifyChannels()
	if len(chans) == 0 && a.vault != nil && !a.vault.Locked() {
		chans = BuildNotifyChannels(ctx, a.cfg, a.vault, a.httpClient(15*time.Second), a.log)
	}
	if len(chans) == 0 {
		a.log.Warn("aviso operacional sem nenhum canal configurado", "component", "app", "title", n.Title)
		return
	}
	for _, ch := range chans {
		if err := ch.Send(ctx, n); err != nil {
			a.log.Warn("falha ao enviar alerta operacional", "target", ch.Name(), "err", err)
		}
	}
}

// SyncWatchers reconcilia os laços Watch IMAP com as contas habilitadas no
// banco: inicia watchers para contas novas e cancela os de contas removidas ou
// desabilitadas.
func (a *App) SyncWatchers() {
	a.mu.RLock()
	syncer := a.syncer
	stopping := a.stopping
	a.mu.RUnlock()
	if syncer == nil || stopping || a.runCtx.Err() != nil {
		return
	}

	accts, err := a.db.Accounts().List(a.runCtx)
	if err != nil {
		if a.runCtx.Err() == nil {
			a.log.Warn("falha ao listar contas para watchers", "component", "mailsync", "err", err)
		}
		return
	}

	want := make(map[core.AccountID]bool, len(accts))
	for _, ac := range accts {
		// reauth_required/auth_failed não reiniciam watcher (nem em restart)
		// até ação explícita do dono: evita reenviar credencial revogada.
		if ac.Enabled && ac.Status != core.AccountDisabled && !accounts.AuthBlocked(ac.Status) {
			want[ac.ID] = true
		}
	}

	a.watchMu.Lock()
	defer a.watchMu.Unlock()

	for id, ent := range a.watchers {
		if !want[id] {
			ent.cancel()
			delete(a.watchers, id)
		}
	}

	for id := range want {
		if _, running := a.watchers[id]; running {
			continue
		}
		a.mu.RLock()
		if a.stopping || a.runCtx.Err() != nil {
			a.mu.RUnlock()
			return
		}
		a.wg.Add(1)
		a.mu.RUnlock()

		wctx, wcancel := context.WithCancel(a.runCtx)
		a.watchers[id] = watchEntry{cancel: wcancel}
		go func(aid core.AccountID, ctx context.Context, cancel context.CancelFunc) {
			defer a.wg.Done()
			defer cancel()
			defer func() {
				a.watchMu.Lock()
				delete(a.watchers, aid)
				a.watchMu.Unlock()
			}()
			if err := syncer.Watch(ctx, aid); err != nil && ctx.Err() == nil {
				a.log.Warn("watch IMAP encerrado", "component", "mailsync", "account_id", aid, "err", err)
			}
		}(id, wctx, wcancel)
	}
}

func (a *App) httpClient(timeout time.Duration) *http.Client {
	if a.opt.HTTPClient != nil {
		if timeout == 0 {
			return a.opt.HTTPClient
		}
		cp := *a.opt.HTTPClient
		cp.Timeout = timeout
		return &cp
	}
	return platform.HTTPClient(timeout)
}

func (a *App) listen(h http.Handler) error {
	var tlsCfg *tls.Config
	if a.cfg.Server.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(a.cfg.Server.TLSCert, a.cfg.Server.TLSKey)
		if err != nil {
			return fmt.Errorf("certificado TLS: %w", err)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	for _, addr := range a.cfg.Server.Listen {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("escutar em %s: %w", addr, err)
		}
		if tlsCfg != nil {
			ln = tls.NewListener(ln, tlsCfg)
		}
		srv := &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      60 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
		}
		a.servers = append(a.servers, srv)
		a.addrs = append(a.addrs, ln.Addr().String())
		a.log.Info("interface web escutando", "addr", ln.Addr().String())
		a.wg.Add(1)
		go func(s *http.Server, l net.Listener) {
			defer a.wg.Done()
			if err := s.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
				a.errc <- fmt.Errorf("http %s: %w", l.Addr(), err)
			}
		}(srv, ln)
	}
	return nil
}

// supervise espera o fim do contexto ou um erro fatal e inicia o desligamento.
func (a *App) supervise(ctx context.Context) {
	var cause error
	select {
	case <-ctx.Done():
	case cause = <-a.errc:
		a.log.Error("falha fatal; desligando", "err", cause)
	}
	a.shutdown(cause)
}

func (a *App) shutdown(cause error) {
	a.once.Do(func() {
		a.log.Info("desligando")
		a.mu.Lock()
		a.stopping = true
		a.mu.Unlock()

		// 1. Para de aceitar novas requisições HTTP.
		a.closeServers()
		// 2. Cancela socket de desbloqueio, scheduler e watchers IMAP.
		a.cancel()
		a.watchMu.Lock()
		for id, ent := range a.watchers {
			ent.cancel()
			delete(a.watchers, id)
		}
		a.watchMu.Unlock()
		// 3. Aguarda todas as goroutines terminarem.
		a.wg.Wait()
		// 4. Tranca o cofre (zera chaves em memória) e fecha o banco.
		if a.vault != nil {
			a.vault.Lock()
		}
		if err := a.db.Close(); err != nil && cause == nil {
			cause = err
		}
		a.err = cause
		a.log.Info("carteiro parado")
	})
}

func (a *App) closeServers() {
	ctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	for _, srv := range a.servers {
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
}

// Addrs devolve os endereços efetivos de escuta (útil com porta 0).
func (a *App) Addrs() []string { return append([]string(nil), a.addrs...) }

// DB devolve o banco de dados.
func (a *App) DB() *store.DB { return a.db }

// Vault devolve o cofre de segredos.
func (a *App) Vault() *secrets.Vault { return a.vault }

// Scheduler devolve o agendador de jobs.
func (a *App) Scheduler() *scheduler.Scheduler { return a.sched }

// Blobs devolve o store de blobs (nil enquanto o cofre estiver trancado).
func (a *App) Blobs() *blob.Store {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.blobs
}

// Accounts devolve o serviço de contas (nil enquanto trancado).
func (a *App) Accounts() *accounts.Service {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.accounts
}

// Syncer devolve o sincronizador IMAP (nil enquanto trancado).
func (a *App) Syncer() *mailsync.Syncer {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.syncer
}

// Analyzer devolve o analisador de IA (nil enquanto trancado).
func (a *App) Analyzer() *ai.Analyzer {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.analyzer
}

// Dispatcher devolve o despachante de notificações (nil enquanto trancado).
func (a *App) Dispatcher() *notify.Dispatcher {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.dispatcher
}

// BackupRunner devolve o executor de backup (nil enquanto trancado).
func (a *App) BackupRunner() *backup.Runner {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.backupRunner
}

// BackupTargets devolve uma cópia dos destinos de backup ativos.
func (a *App) BackupTargets() []backup.Target {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]backup.Target(nil), a.backupTargets...)
}

func (a *App) notifyChannels() []notify.Channel {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return append([]notify.Channel(nil), a.notifyChans...)
}

// Unlocked informa se o daemon já concluiu o gancho de desbloqueio.
func (a *App) Unlocked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.unlocked
}

// Close encerra o daemon de forma graciosa.
func (a *App) Close() error {
	a.shutdown(nil)
	return a.err
}

// Wait espera o desligamento terminar e devolve a causa (nil se foi pedido).
func (a *App) Wait() error {
	a.wg.Wait()
	a.shutdown(nil)
	return a.err
}
