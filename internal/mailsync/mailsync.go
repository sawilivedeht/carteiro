// Package mailsync sincroniza contas IMAP usando github.com/emersion/go-imap/v2.
//
// Limitações conhecidas do go-imap/v2 v2.0.0-beta.9:
//   - A extensão proprietária do Gmail X-GM-EXT-1 (X-GM-LABELS, X-GM-MSGID,
//     X-GM-THRID) não tem suporte tipado nativo no go-imap v2; para contas
//     Gmail sincronizamos exclusivamente a pasta com atributo special-use \All
//     (independente do idioma) para evitar duplicação, deixando Labels vazio
//     até que a extensão seja suportada.
package mailsync

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Constantes operacionais de mailsync.
const (
	// AccountAuthFailed é o estado gravado na conta quando a autenticação IMAP falha.
	AccountAuthFailed = accounts.StatusAuthFailed

	// JobKindBackfill é o kind do job de baixa prioridade para histórico antigo.
	JobKindBackfill = "mailsync.backfill"

	defaultInitialDays          = 14
	defaultMaxConns             = 2
	defaultMaxMessageBytes      = 50 << 20
	defaultIdleRefresh          = 25 * time.Minute
	defaultResyncInterval       = 15 * time.Minute
	defaultDeletedCheckInterval = 15 * time.Minute
	defaultHistoryBatchSize     = 200
	defaultBackoffBase          = 5 * time.Second
	defaultBackoffMax           = 15 * time.Minute
	defaultOpTimeout            = 2 * time.Minute
	fetchChunkSize              = 50

	// Tetos contra servidor IMAP hostil (fronteira não confiável).
	maxListMailboxes   = 10_000    // pastas por LIST
	maxSearchUIDs      = 1_000_000 // UIDs por UID SEARCH
	maxUnexpectedFetch = 1_000     // respostas FETCH além das pedidas, por comando
	maxStrayResponses  = 64        // respostas FETCH unilaterais por comando no strayCatcher
	maxDiscardBytes    = 1 << 20   // literal acima de 1 MiB derruba a conexão em vez de drenar

	// Orçamento de bytes lidos da conexão. Os FETCH em lote têm orçamento
	// CUMULATIVO por comando, nunca renovado a cada resposta.
	// (cmdReadBudget, de LIST/SEARCH/SELECT, é variável: ver abaixo.)
	idleReadBudget = 16 << 20
	metaReadBudget = 8 << 20  // envelopes/flags de um lote; também o teto do que não é literal num lote de corpos
	bodyReadSlack  = 64 << 10 // enquadramento IMAP por mensagem, além de MaxMessageBytes

	// Teto de metadados retidos por mensagem; o excedente é descartado com log.
	maxFlagsBytesPerMsg    = 16 << 10
	maxEnvelopeBytesPerMsg = 48 << 10
	maxSubjectBytes        = 8 << 10
	maxMessageIDBytes      = 998
	addrOverheadBytes      = 16

	// Mensagens locais por UID FETCH CHANGEDSINCE (lote de flags).
	flagsWindowSize = 5_000

	// Prazo total de um comando em lote: OpTimeout + OpTimeout/120 por
	// mensagem (1 s no padrão) + OpTimeout a cada 16 MiB de corpo anunciado,
	// com teto de 7,5 × OpTimeout (15 min no padrão).
	bodyBytesPerOpTimeout = 16 << 20
	maxBatchTimeout       = 15 * time.Minute

	// Prazos curtos de encerramento.
	logoutGrace   = 2 * time.Second
	closeGrace    = 2 * time.Second
	shutdownGrace = 2 * time.Second

	// Reconexões por lote de ingestão: um literal que não dá para drenar
	// derruba a conexão, e o lote continua numa conexão nova.
	maxBodyReconnects = 16
)

// cmdReadBudget é o orçamento de bytes de comandos simples (LIST, SEARCH,
// SELECT...): 16 MiB cada. É variável só para os testes reduzirem o volume
// (enviar 16 MiB por TLS sob -race passa de qualquer prazo razoável).
var cmdReadBudget int64 = 16 << 20

// ErrAuthFailed indica falha definitiva de autenticação IMAP (não deve repetir em loop).
var ErrAuthFailed = fmt.Errorf("mailsync: autenticação IMAP falhou: %w", core.ErrReauthRequired)

// ErrProtocol agrupa respostas do servidor IMAP que violam o protocolo ou os
// tetos do Carteiro. A conexão é descartada quando ocorre.
var ErrProtocol = errors.New("mailsync: resposta IMAP inválida")

// Erros específicos (todos satisfazem errors.Is(err, ErrProtocol)).
var (
	// ErrInvalidUIDValidity: o servidor anunciou UIDVALIDITY 0 (proibido pela
	// RFC 9051). A pasta não é sincronizada e o valor salvo não é tocado.
	ErrInvalidUIDValidity = fmt.Errorf("%w: UIDVALIDITY 0", ErrProtocol)
	// ErrMessageTooLarge: o literal BODY[] excedeu MaxMessageBytes apesar do
	// RFC822.SIZE anunciado; a mensagem fica só com metadados (too_large).
	ErrMessageTooLarge = fmt.Errorf("%w: literal acima de MaxMessageBytes", ErrProtocol)
	// ErrTooManyResults: LIST/SEARCH/FETCH devolveu mais itens que o teto.
	ErrTooManyResults = fmt.Errorf("%w: resultados acima do teto", ErrProtocol)
	// ErrUIDValidityChanged: UIDVALIDITY mudou durante o backfill; a próxima
	// SyncAccount invalida a pasta e recomeça.
	ErrUIDValidityChanged = errors.New("mailsync: UIDVALIDITY mudou; aguardando ressincronização")
)

// errReadBudget é devolvido pela conexão quando a operação lê bytes demais.
var errReadBudget = fmt.Errorf("%w: orçamento de leitura da operação esgotado", ErrProtocol)

// errCmdDeadline indica que o prazo total do comando (ou do lote) acabou.
var errCmdDeadline = fmt.Errorf("mailsync: prazo total do comando IMAP esgotado: %w", os.ErrDeadlineExceeded)

// errConnAborted indica que a conexão foi derrubada no meio de um literal.
var errConnAborted = errors.New("mailsync: conexão IMAP derrubada no meio de um literal")

// errRetrySingleUID: um lote com mais de um UID recebeu BODY[] que não dá
// para atribuir a nenhum UID e a conexão caiu; o lote é refeito 1 UID por vez.
var errRetrySingleUID = errors.New("mailsync: BODY[] sem UID atribuível; refazendo o lote 1 UID por vez")

// errCloseStuck: o cliente go-imap não terminou de fechar dentro de closeGrace.
var errCloseStuck = errors.New("mailsync: fechamento da conexão IMAP não terminou a tempo")

// Authenticator fornece o cliente SASL para autenticar uma conta IMAP.
// *accounts.Service satisfaz esta interface.
type Authenticator interface {
	IMAPAuth(ctx context.Context, id core.AccountID) (sasl.Client, error)
}

var _ Authenticator = (*accounts.Service)(nil)

// Sink recebe cada mensagem nova já gravada (ex.: dispara a triagem).
type Sink interface {
	Ingested(ctx context.Context, id core.MessageID) error
}

// Options configura o Syncer.
type Options struct {
	InitialDays          int                  // janela da primeira sincronização (padrão 14)
	MaxConns             int                  // conexões IMAP por conta (padrão 2)
	MaxMessageBytes      int64                // mensagens maiores guardam só metadados com flag too_large
	Limits               mimex.Limits         // limites do parser MIME
	IdleRefresh          time.Duration        // renovação do IDLE (padrão 25 min)
	ResyncInterval       time.Duration        // ressincronização das demais pastas em Watch (padrão 15 min)
	DeletedCheckInterval time.Duration        // intervalo entre checagens UID SEARCH ALL (padrão 15 min)
	HistoryBatchSize     int                  // lote do histórico antigo (padrão 200)
	BackoffBase          time.Duration        // base do backoff de reconexão (padrão 5 s)
	BackoffMax           time.Duration        // teto do backoff de reconexão (padrão 15 min)
	OpTimeout            time.Duration        // deadline por comando IMAP fora do IDLE (padrão 2 min)
	ExcludeAttrs         []imap.MailboxAttr   // atributos special-use ignorados fora do Gmail
	Auth                 Authenticator        // substituição opcional de *accounts.Service
	Clock                scheduler.Clock      // fonte de tempo (padrão RealClock)
	Scheduler            *scheduler.Scheduler // opcional: enfileira backfill em segundo plano
	Dialer               *net.Dialer          // opcional: padrão platform.Dialer()
	TLSConfig            *tls.Config          // opcional: padrão platform.TLSConfig(host)
	Logger               *slog.Logger         // opcional: padrão slog.Default()
}

func (o Options) withDefaults() Options {
	if o.InitialDays <= 0 {
		o.InitialDays = defaultInitialDays
	}
	if o.MaxConns <= 0 {
		o.MaxConns = defaultMaxConns
	}
	if o.MaxMessageBytes <= 0 {
		o.MaxMessageBytes = defaultMaxMessageBytes
	}
	if o.Limits == (mimex.Limits{}) {
		o.Limits = mimex.DefaultLimits()
	}
	if o.IdleRefresh <= 0 {
		o.IdleRefresh = defaultIdleRefresh
	}
	if o.ResyncInterval <= 0 {
		o.ResyncInterval = defaultResyncInterval
	}
	if o.DeletedCheckInterval < 0 {
		o.DeletedCheckInterval = 0
	} else if o.DeletedCheckInterval == 0 {
		o.DeletedCheckInterval = defaultDeletedCheckInterval
	}
	if o.HistoryBatchSize <= 0 {
		o.HistoryBatchSize = defaultHistoryBatchSize
	}
	if o.BackoffBase <= 0 {
		o.BackoffBase = defaultBackoffBase
	}
	if o.BackoffMax <= 0 {
		o.BackoffMax = defaultBackoffMax
	}
	if o.OpTimeout <= 0 {
		o.OpTimeout = defaultOpTimeout
	}
	if o.ExcludeAttrs == nil {
		o.ExcludeAttrs = []imap.MailboxAttr{
			imap.MailboxAttrTrash,
			imap.MailboxAttrJunk,
			imap.MailboxAttrDrafts,
		}
	}
	if o.Clock == nil {
		o.Clock = scheduler.RealClock{}
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return o
}

// Result resume uma sincronização.
type Result struct {
	Folders  int
	New      int
	Updated  int
	Deleted  int
	Skipped  int
	Bytes    int64
	Duration time.Duration
}

func (r *Result) add(other Result) {
	r.Folders += other.Folders
	r.New += other.New
	r.Updated += other.Updated
	r.Deleted += other.Deleted
	r.Skipped += other.Skipped
	r.Bytes += other.Bytes
}

// Syncer sincroniza contas IMAP.
type Syncer struct {
	db    *store.DB
	blobs *blob.Store
	acc   *accounts.Service
	auth  Authenticator
	sink  Sink
	opt   Options
	log   *slog.Logger

	semMu sync.Mutex
	sems  map[core.AccountID]chan struct{}

	// blobMu protege blobPins e serializa dropOrphanBlob (nunca segurado em
	// I/O de rede). Cada blob gravado por blobs.Put recebe um pino em memória
	// por (conta, sha), solto só depois de persistir a linha em messages ou no
	// descarte; dropOrphanBlob só apaga com pino zero e COUNT(*) == 0.
	blobMu   sync.Mutex
	blobPins map[blobKey]int

	// noAuth conta os NO sem código seguidos no login, por conta (ver
	// noAuthStrike).
	noAuthMu sync.Mutex
	noAuth   map[core.AccountID]noAuthState
}

type blobKey struct {
	acct core.AccountID
	sha  string
}

// New cria o Syncer. Se opt.Auth não for definido, usa acc como Authenticator.
func New(db *store.DB, blobs *blob.Store, acc *accounts.Service, sink Sink, opt Options) *Syncer {
	opt = opt.withDefaults()
	auth := opt.Auth
	if auth == nil && acc != nil {
		auth = acc
	}
	return &Syncer{
		db:       db,
		blobs:    blobs,
		acc:      acc,
		auth:     auth,
		sink:     sink,
		opt:      opt,
		log:      opt.Logger.With("component", "mailsync"),
		sems:     make(map[core.AccountID]chan struct{}),
		blobPins: make(map[blobKey]int),
	}
}

// NewWithAuth cria o Syncer injetando uma implementação mínima de Authenticator.
func NewWithAuth(db *store.DB, blobs *blob.Store, auth Authenticator, sink Sink, opt Options) *Syncer {
	opt.Auth = auth
	return New(db, blobs, nil, sink, opt)
}

type backfillPayload struct {
	AccountID core.AccountID `json:"account_id"`
}

// SyncAccount faz uma sincronização incremental de todas as pastas selecionadas
// da conta (na primeira execução, baixa a janela de InitialDays do mais novo
// para o mais antigo e agenda/prepara o histórico em lotes de HistoryBatchSize).
func (s *Syncer) SyncAccount(ctx context.Context, id core.AccountID) (_ Result, retErr error) {
	start := s.opt.Clock.Now()
	acc, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return Result{}, err
	}

	// Mensagens gravadas e nunca triadas (queda no meio do lote) são triadas antes
	// de qualquer rede: não dependem do servidor estar de pé.
	if n, terr := s.triagePending(ctx, id); terr != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		s.log.Warn("triagem das mensagens pendentes falhou", "account_id", id, "err", terr)
	} else if n > 0 {
		s.log.Info("mensagens sem triagem recuperadas", "account_id", id, "count", n)
	}

	c, release, err := s.dialAndAuth(ctx, acc, nil)
	if err != nil {
		return Result{}, err
	}
	defer func() {
		c.logoutIfHealthy(ctx, retErr)
		_ = c.Close()
		release()
	}()

	caps := fetchCaps(c)
	folders, err := s.discoverFolders(ctx, c, caps, acc)
	if err != nil {
		return Result{}, err
	}

	var total Result
	needBackfill := false
	for _, f := range folders {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		fres, bfPending, err := s.syncFolder(ctx, c, caps, acc, f, true)
		if errors.Is(err, ErrInvalidUIDValidity) {
			// Não sincroniza a pasta e não toca no UIDVALIDITY salvo.
			s.log.Warn("servidor anunciou UIDVALIDITY 0; pasta ignorada",
				"account_id", id, "folder_id", f.ID)
			continue
		}
		if err != nil {
			return total, err
		}
		total.add(fres)
		total.Folders++
		if bfPending {
			needBackfill = true
		}
	}

	if needBackfill && s.opt.Scheduler != nil {
		_ = s.opt.Scheduler.Enqueue(ctx, JobKindBackfill, backfillPayload{AccountID: id}, s.opt.Clock.Now(), "")
	}

	total.Duration = s.opt.Clock.Now().Sub(start)
	s.log.Info("sincronização concluída",
		"account_id", id,
		"count", total.Folders,
		"new", total.New,
		"updated", total.Updated,
		"deleted", total.Deleted,
		"bytes", total.Bytes,
		"dur_ms", total.Duration.Milliseconds())
	return total, nil
}

// SyncBackfillBatch executa um lote retomável de até HistoryBatchSize (200)
// mensagens históricas pendentes da conta. Devolve done=true quando todo o
// histórico de todas as pastas já foi sincronizado.
func (s *Syncer) SyncBackfillBatch(ctx context.Context, id core.AccountID) (_ Result, _ bool, retErr error) {
	start := s.opt.Clock.Now()
	acc, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return Result{}, false, err
	}
	folders, err := s.db.Folders().List(ctx, id)
	if err != nil {
		return Result{}, false, err
	}

	var pending []core.Folder
	for _, f := range folders {
		st, err := loadFolderState(ctx, s.db.Read, f.ID)
		if err != nil {
			return Result{}, false, err
		}
		if st.InitialDone && !st.BackfillDone {
			pending = append(pending, f)
		}
	}
	if len(pending) == 0 {
		return Result{}, true, nil
	}

	c, release, err := s.dialAndAuth(ctx, acc, nil)
	if err != nil {
		return Result{}, false, err
	}
	defer func() {
		c.logoutIfHealthy(ctx, retErr)
		_ = c.Close()
		release()
	}()

	caps := fetchCaps(c)
	remaining := s.opt.HistoryBatchSize
	var total Result
	allDone := true

	for _, f := range pending {
		if remaining <= 0 {
			allDone = false
			break
		}
		if err := ctx.Err(); err != nil {
			return total, false, err
		}
		fres, fDone, processed, err := s.backfillFolderBatch(ctx, c, caps, acc, f, remaining)
		if err != nil {
			return total, false, err
		}
		total.add(fres)
		if processed > 0 {
			total.Folders++
		}
		remaining -= processed
		if !fDone {
			allDone = false
		}
	}

	total.Duration = s.opt.Clock.Now().Sub(start)
	return total, allDone, nil
}

// SyncBackfill sincroniza todos os lotes históricos restantes da conta até
// concluir ou ctx ser cancelado (cada lote de 200 persiste o cursor).
func (s *Syncer) SyncBackfill(ctx context.Context, id core.AccountID) (Result, error) {
	start := s.opt.Clock.Now()
	var total Result
	for {
		if err := ctx.Err(); err != nil {
			total.Duration = s.opt.Clock.Now().Sub(start)
			return total, err
		}
		batch, done, err := s.SyncBackfillBatch(ctx, id)
		total.add(batch)
		if err != nil {
			total.Duration = s.opt.Clock.Now().Sub(start)
			return total, err
		}
		if done {
			break
		}
	}
	total.Duration = s.opt.Clock.Now().Sub(start)
	return total, nil
}

// HandleBackfill é um scheduler.Handler para o job "mailsync.backfill".
// Executa um lote de baixa prioridade e re-enfileira o próximo se ainda houver histórico.
func (s *Syncer) HandleBackfill(ctx context.Context, job scheduler.Job) error {
	var p backfillPayload
	if err := job.Decode(&p); err != nil {
		return scheduler.Permanent(err)
	}
	_, done, err := s.SyncBackfillBatch(ctx, p.AccountID)
	if err != nil {
		if errors.Is(err, ErrAuthFailed) {
			return scheduler.Permanent(err)
		}
		return err
	}
	if !done && s.opt.Scheduler != nil {
		_ = s.opt.Scheduler.Enqueue(ctx, JobKindBackfill, p, s.opt.Clock.Now().Add(time.Second), "")
	}
	return nil
}

// Watch mantém a conta em IDLE (na INBOX ou na pasta \All do Gmail), renovado
// a cada IdleRefresh (25 min), ressincroniza as demais pastas a cada
// ResyncInterval (15 min) e reconecta com backoff exponencial e jitter.
// Em caso de falha de autenticação, grava status auth_failed e retorna sem loop.
func (s *Syncer) Watch(ctx context.Context, id core.AccountID) error {
	acc, err := s.db.Accounts().Get(ctx, id)
	if err != nil {
		return err
	}

	// Sincronização inicial antes de entrar no laço IDLE.
	if _, err := s.SyncAccount(ctx, id); err != nil {
		if errors.Is(err, ErrAuthFailed) {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
		s.log.Warn("sincronização inicial falhou; entrará em reconexão", "account_id", id, "err", err)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	var wg sync.WaitGroup
	// Ressincronização periódica das demais pastas quando há >= 2 conexões permitidas.
	if s.opt.MaxConns >= 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.periodicResyncLoop(watchCtx, id)
		}()
	}
	defer wg.Wait()

	attempt := 0
	for {
		if watchCtx.Err() != nil {
			return nil
		}

		// Recarrega conta a cada tentativa (host/status podem ter mudado).
		acc, err = s.db.Accounts().Get(watchCtx, id)
		if err != nil {
			if watchCtx.Err() != nil {
				return nil
			}
			return err
		}

		started := s.opt.Clock.Now()
		healthy, err := s.watchOnce(watchCtx, acc)
		if watchCtx.Err() != nil {
			return nil
		}
		if errors.Is(err, ErrAuthFailed) {
			return err
		}
		attempt = nextWatchAttempt(attempt, healthy, s.opt.Clock.Now().Sub(started))
		wait := s.reconnectBackoff(attempt)
		s.log.Warn("conexão IDLE encerrada; aguardando reconexão",
			"account_id", id, "attempt", attempt, "dur_ms", wait.Milliseconds(), "err", err)

		select {
		case <-watchCtx.Done():
			return nil
		case <-s.opt.Clock.After(wait):
		}
	}
}

// healthyConnMin é quanto uma conexão precisa durar para o backoff de
// reconexão voltar ao início. Um servidor que derruba o IDLE em segundos não
// pode zerar a espera a cada volta (logins em rajada levam a bloqueio).
const healthyConnMin = time.Minute

// nextWatchAttempt devolve o contador de tentativas para o próximo backoff:
// zera só se a conexão chegou a sincronizar (healthy) e durou mais de
// healthyConnMin; senão cresce.
func nextWatchAttempt(attempt int, healthy bool, lived time.Duration) int {
	if healthy && lived > healthyConnMin {
		return 0
	}
	return attempt + 1
}

func (s *Syncer) periodicResyncLoop(ctx context.Context, id core.AccountID) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.opt.Clock.After(s.opt.ResyncInterval):
			if _, err := s.SyncAccount(ctx, id); err != nil && ctx.Err() == nil {
				s.log.Warn("ressincronização periódica falhou", "account_id", id, "err", err)
			}
		}
	}
}

func (s *Syncer) watchOnce(ctx context.Context, acc core.Account) (healthy bool, err error) {
	existsCh := make(chan struct{}, 1)
	handler := &imapclient.UnilateralDataHandler{
		Mailbox: func(data *imapclient.UnilateralDataMailbox) {
			if data.NumMessages != nil {
				select {
				case existsCh <- struct{}{}:
				default:
				}
			}
		},
	}

	c, release, err := s.dialAndAuth(ctx, acc, handler)
	if err != nil {
		return false, err
	}
	defer func() {
		_ = c.Close()
		release()
	}()

	caps := fetchCaps(c)
	folders, err := s.discoverFolders(ctx, c, caps, acc)
	if err != nil {
		return false, err
	}
	if len(folders) == 0 {
		return false, errors.New("mailsync: nenhuma pasta disponível para IDLE")
	}

	idleFolder := pickIdleFolder(acc, folders)

	// Captura qualquer mensagem chegada durante o intervalo desconectado.
	if _, _, err := s.syncFolder(ctx, c, caps, acc, idleFolder, false); err != nil {
		return false, err
	}
	healthy = true

	if !caps.Has(imap.CapIdle) {
		pollEvery := s.opt.IdleRefresh
		if pollEvery > 2*time.Minute {
			pollEvery = 2 * time.Minute
		}
		for {
			// Sem comando pendente durante a espera: nenhuma deadline ativa.
			c.disarm(idleReadBudget)
			select {
			case <-ctx.Done():
				return true, nil
			case <-s.opt.Clock.After(pollEvery):
				if _, _, err := s.syncFolder(ctx, c, caps, acc, idleFolder, false); err != nil {
					return true, err
				}
			}
		}
	}

	for {
		if ctx.Err() != nil {
			return true, nil
		}

		// Garante que a pasta de IDLE está selecionada e sem mensagens pendentes.
		c.arm(cmdReadBudget)
		sel, err := c.Select(idleFolder.Name, nil).Wait()
		if err != nil {
			return true, c.cmdErr("select idle", err)
		}
		curFolder, err := s.db.Folders().Get(ctx, idleFolder.ID)
		if err != nil {
			return true, err
		}
		changed, verr := uidValidityChanged(curFolder.UIDValidity, sel.UIDValidity)
		if verr != nil {
			return true, fmt.Errorf("mailsync: pasta de IDLE: %w", verr)
		}
		if (sel.UIDNext > 0 && uint32(sel.UIDNext) > curFolder.UIDNext) || changed {
			if _, _, err := s.syncFolder(ctx, c, caps, acc, curFolder, false); err != nil {
				return true, err
			}
			continue
		}

		// NOOP antes do IDLE força o servidor a entregar EXISTS pendentes de
		// mensagens chegadas entre o SELECT e o IDLE; sem isso elas só seriam
		// vistas na próxima renovação do IDLE.
		c.arm(cmdReadBudget)
		if err := c.Noop().Wait(); err != nil {
			return true, c.cmdErr("noop", err)
		}

		c.arm(cmdReadBudget)
		idleCmd, err := c.Idle()
		if err != nil {
			return true, c.cmdErr("idle", err)
		}
		// Durante o IDLE não há deadline: a renovação a cada IdleRefresh
		// (DONE com deadline armada) detecta conexão morta.
		c.disarm(idleReadBudget)
		idleWaitCh := make(chan error, 1)
		go func() {
			idleWaitCh <- idleCmd.Wait()
		}()

		var needSync bool
		select {
		case <-ctx.Done():
			// Desligamento: derruba a conexão ANTES do DONE. Durante o IDLE não
			// há prazo, e escrever DONE e esperar a resposta numa conexão
			// morta seguraria o desligamento do daemon. A espera pelo
			// encerramento do IDLE também tem teto.
			_ = c.Close()
			waitBounded(shutdownGrace, func() {
				_ = idleCmd.Close()
				<-idleWaitCh
			})
			return true, nil

		case waitErr := <-idleWaitCh:
			if waitErr != nil {
				return true, waitErr
			}
			return true, io.EOF

		case <-existsCh:
			needSync = true
			c.arm(cmdReadBudget)
			if closeErr := idleCmd.Close(); closeErr != nil {
				_ = c.Close()
				<-idleWaitCh
				return true, closeErr
			}
			if waitErr := <-idleWaitCh; waitErr != nil {
				return true, waitErr
			}

		case <-s.opt.Clock.After(s.opt.IdleRefresh):
			needSync = true
			c.arm(cmdReadBudget)
			if closeErr := idleCmd.Close(); closeErr != nil {
				_ = c.Close()
				<-idleWaitCh
				return true, closeErr
			}
			if waitErr := <-idleWaitCh; waitErr != nil {
				return true, waitErr
			}
		}

		if needSync {
			// Drena sinais acumulados antes de sincronizar.
			select {
			case <-existsCh:
			default:
			}
			if _, _, err := s.syncFolder(ctx, c, caps, acc, idleFolder, false); err != nil {
				return true, err
			}
		}
	}
}

// guardedConn é a conexão (TLS) entregue ao cliente go-imap, com dois tetos
// impostos pelo Carteiro a cada comando:
//
//   - orçamento de bytes CUMULATIVO (remaining), e, nos lotes de corpos, um
//     teto separado para o que não é literal BODY[] (nonLit): o servidor não
//     confiável não faz o cliente acumular respostas sem fim em memória;
//   - prazo TOTAL (hard). O cliente go-imap renova sozinho o prazo de leitura
//     a cada resposta (SetReadDeadline); aqui qualquer prazo pedido por ele é
//     limitado ao prazo total do comando, então um servidor que goteja bytes
//     não prende o lote além dele.
type guardedConn struct {
	// Conn é o *tls.Conn; raw é o TCP por baixo dele (kill derruba a conexão
	// sem depender do cliente go-imap).
	net.Conn
	raw net.Conn

	remaining atomic.Int64 // bytes que o comando ainda pode ler
	read      atomic.Int64 // bytes lidos desde o último arm
	lit       atomic.Int64 // bytes de literais BODY[] já entregues ao consumidor
	nonLit    atomic.Int64 // teto de read-lit (0 = sem teto)
	hard      atomic.Int64 // prazo total do comando em UnixNano (0 = sem prazo)
	exhausted atomic.Bool  // o orçamento estourou neste comando
	killed    atomic.Bool  // kill() foi chamado: interrompe leituras na hora
}

func (g *guardedConn) Read(p []byte) (int, error) {
	if g.killed.Load() {
		return 0, net.ErrClosed
	}
	if g.expired() {
		return 0, os.ErrDeadlineExceeded
	}
	rem := g.remaining.Load()
	if rem <= 0 {
		g.exhausted.Store(true)
		return 0, errReadBudget
	}
	if lim := g.nonLit.Load(); lim > 0 && g.read.Load()-g.lit.Load() > lim {
		g.exhausted.Store(true)
		return 0, errReadBudget
	}
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := g.Conn.Read(p)
	g.remaining.Add(-int64(n))
	g.read.Add(int64(n))
	return n, err
}

// SetDeadline, SetReadDeadline e SetWriteDeadline nunca passam do prazo total
// do comando em curso: o cliente go-imap não consegue estendê-lo.
func (g *guardedConn) SetDeadline(t time.Time) error {
	return g.Conn.SetDeadline(g.clamp(t))
}

func (g *guardedConn) SetReadDeadline(t time.Time) error {
	return g.Conn.SetReadDeadline(g.clamp(t))
}

func (g *guardedConn) SetWriteDeadline(t time.Time) error {
	return g.Conn.SetWriteDeadline(g.clamp(t))
}

func (g *guardedConn) clamp(t time.Time) time.Time {
	h := g.hard.Load()
	if h == 0 {
		return t
	}
	hard := time.Unix(0, h)
	if t.IsZero() || t.After(hard) {
		return hard
	}
	return t
}

func (g *guardedConn) expired() bool {
	h := g.hard.Load()
	return h != 0 && time.Now().UnixNano() >= h
}

// kill derruba o TCP por baixo do TLS: leituras e escritas pendentes falham
// na hora, sem esperar o cliente go-imap.
func (g *guardedConn) kill() {
	if g == nil {
		return
	}
	g.killed.Store(true)
	if g.raw != nil {
		_ = g.raw.Close()
		return
	}
	_ = g.Conn.Close()
}

// imapConn é o cliente IMAP com prazo e orçamento de leitura por comando.
type imapConn struct {
	*imapclient.Client
	guard   *guardedConn
	timeout time.Duration
	strays  *strayCatcher
	closed  atomic.Bool

	// cur é a conexão vigente, lida pelo gancho de cancelamento do contexto
	// (killCurrent) em outra goroutine; guard só é mexido por quem segura o
	// *imapConn, e reconnect o troca. Sem este ponteiro atômico, o gancho
	// competiria com a troca.
	cur atomic.Pointer[guardedConn]

	// redial abre uma conexão nova e autenticada para a mesma conta, no mesmo
	// slot do semáforo de conexões (ver reconnect).
	redial func(ctx context.Context) (*imapclient.Client, *guardedConn, *strayCatcher, error)
}

// killCurrent derruba o TCP da conexão vigente (a de agora, não a de antes de
// uma reconexão). Seguro para chamar de qualquer goroutine, várias vezes.
func (c *imapConn) killCurrent() {
	if c == nil {
		return
	}
	if g := c.cur.Load(); g != nil {
		g.kill()
	}
}

// killOnCancel derruba a conexão vigente assim que ctx for cancelado, sem
// esperar o prazo do comando em curso (um FETCH pode levar minutos). Devolve a
// função que desarma o gancho.
func (c *imapConn) killOnCancel(ctx context.Context) (stop func() bool) {
	return context.AfterFunc(ctx, c.killCurrent)
}

// arm prepara um comando simples: prazo total OpTimeout e orçamento budget.
func (c *imapConn) arm(budget int64) {
	if c == nil {
		return
	}
	c.armFor(budget, 0, c.timeout)
}

// armFor prepara um comando com orçamento cumulativo budget, teto nonLit para
// o que não for literal BODY[] (0 = sem teto) e prazo total d. Nada disso é
// renovado durante o comando.
func (c *imapConn) armFor(budget, nonLit int64, d time.Duration) {
	if c == nil || c.guard == nil {
		return
	}
	g := c.guard
	g.remaining.Store(budget)
	g.read.Store(0)
	g.lit.Store(0)
	g.nonLit.Store(nonLit)
	g.exhausted.Store(false)
	if d > 0 {
		dl := time.Now().Add(d)
		g.hard.Store(dl.UnixNano())
		_ = g.Conn.SetDeadline(dl)
		return
	}
	g.hard.Store(0)
	_ = g.Conn.SetDeadline(time.Time{})
}

// disarm remove o prazo (IDLE e esperas sem comando pendente), mantendo um
// orçamento de leitura para dados não solicitados.
func (c *imapConn) disarm(budget int64) {
	if c == nil || c.guard == nil {
		return
	}
	g := c.guard
	g.hard.Store(0)
	g.nonLit.Store(0)
	g.read.Store(0)
	g.lit.Store(0)
	g.exhausted.Store(false)
	_ = g.Conn.SetDeadline(time.Time{})
	g.remaining.Store(budget)
}

// idle encerra o prazo de um comando em lote já concluído: o trabalho local
// que vem depois (gravar no banco, triagem) não derruba a conexão ociosa.
func (c *imapConn) idle() { c.disarm(idleReadBudget) }

// batchTimeout devolve o prazo total de um comando em lote (ver batchTimeout).
func (c *imapConn) batchTimeout(n int, declaredBytes int64) time.Duration {
	return batchTimeout(c.timeout, n, declaredBytes)
}

// cmdErr embrulha o erro de um comando indicando se a causa foi o orçamento
// de leitura (ErrProtocol) ou o prazo total (os.ErrDeadlineExceeded): o
// cliente go-imap nem sempre preserva a cadeia de erros da conexão.
func (c *imapConn) cmdErr(op string, err error) error {
	if err == nil {
		return nil
	}
	if c != nil && c.guard != nil {
		if c.guard.exhausted.Load() {
			return fmt.Errorf("mailsync: %s: %w (%v)", op, errReadBudget, err)
		}
		if c.guard.expired() {
			return fmt.Errorf("mailsync: %s: %w (%v)", op, errCmdDeadline, err)
		}
	}
	return fmt.Errorf("mailsync: %s: %w", op, err)
}

// Close derruba o TCP e fecha o cliente go-imap esperando no máximo
// closeGrace: um literal pendente ou um servidor travado não seguram o
// chamador. Chamadas repetidas são inócuas.
func (c *imapConn) Close() error {
	if c == nil || c.Client == nil {
		return nil
	}
	if c.closed.Swap(true) {
		return nil
	}
	c.guard.kill()
	cl := c.Client
	var err error
	if !waitBounded(closeGrace, func() { err = cl.Close() }) {
		return errCloseStuck
	}
	return err
}

// logoutIfHealthy envia LOGOUT só quando a operação terminou sem erro, com
// prazo curto: depois de um timeout ou de uma resposta inválida a conexão é
// simplesmente derrubada, sem dobrar a espera nem segurar o slot.
func (c *imapConn) logoutIfHealthy(ctx context.Context, opErr error) {
	if c == nil || opErr != nil || ctx.Err() != nil || c.closed.Load() {
		return
	}
	d := logoutGrace
	if c.timeout > 0 && c.timeout < d {
		d = c.timeout
	}
	c.armFor(cmdReadBudget, 0, d)
	_ = c.Logout().Wait()
}

// reconnect troca, no lugar, a conexão (já derrubada) por uma nova e
// autenticada, com um strayCatcher próprio. Quem segura o *imapConn continua
// usando o mesmo ponteiro.
func (c *imapConn) reconnect(ctx context.Context) error {
	if c.redial == nil {
		return errors.New("mailsync: reconexão indisponível")
	}
	_ = c.Close()
	if err := ctx.Err(); err != nil {
		return err
	}
	cl, g, strays, err := c.redial(ctx)
	if err != nil {
		return err
	}
	c.Client, c.guard, c.strays = cl, g, strays
	c.cur.Store(g)
	c.closed.Store(false)
	if ctx.Err() != nil {
		// Cancelado durante a reconexão: o gancho já disparou na conexão antiga.
		g.kill()
		return ctx.Err()
	}
	return nil
}

// waitBounded roda fn e espera no máximo d. Devolve false se fn não terminou
// (fn segue rodando sozinha).
func waitBounded(d time.Duration, fn func()) bool {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
		return true
	case <-t.C:
		return false
	}
}

// batchTimeout calcula o prazo total de um comando em lote de n mensagens:
// base + base/120 por mensagem (1 s com o padrão de 2 min) + base a cada
// 16 MiB de corpo anunciado, com teto de 7,5 × base (15 min no padrão) e
// nunca menos que base.
func batchTimeout(base time.Duration, n int, declaredBytes int64) time.Duration {
	if base <= 0 {
		base = defaultOpTimeout
	}
	limit := maxBatchTimeout
	if scaled := base / 2 * 15; scaled > 0 && scaled < limit {
		limit = scaled
	}
	if limit < base {
		limit = base
	}
	d := base
	if n > 0 {
		per := base / 120
		if int64(n) > int64(limit/max(per, 1)) {
			return limit
		}
		d += time.Duration(n) * per
	}
	if declaredBytes > 0 {
		chunks := declaredBytes / bodyBytesPerOpTimeout
		if chunks > int64(limit/base) {
			return limit
		}
		d += time.Duration(chunks) * base
	}
	if d > limit {
		d = limit
	}
	return d
}

// bodyBatchBudget devolve o orçamento cumulativo de um UID FETCH de corpos
// dimensionado pelo tamanho declarado de cada mensagem (cada um limitado a
// maxMsg, com pequena folga para normalização de fim de linha e enquadramento
// IMAP) + teto de descarte de um literal + teto de metadados (não-literal).
func bodyBatchBudget(maxMsg int64, declared []int64) int64 {
	if maxMsg <= 0 {
		maxMsg = defaultMaxMessageBytes
	}
	var b int64
	if len(declared) == 0 {
		b = bodyReadSlack
	} else {
		for _, sz := range declared {
			if sz < 0 {
				sz = 0
			}
			// Pequena folga (~6%) para diferenças entre RFC822.SIZE e BODY[]
			// (ex.: normalização CRLF), sempre limitada a maxMsg por mensagem.
			sz = addSat(sz, sz/16)
			if sz > maxMsg {
				sz = maxMsg
			}
			b = addSat(b, addSat(sz, bodyReadSlack))
		}
	}
	b = addSat(b, maxDiscardBytes)
	return addSat(b, metaReadBudget)
}

func addSat(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func (s *Syncer) dialAndAuth(ctx context.Context, acc core.Account, handler *imapclient.UnilateralDataHandler) (*imapConn, func(), error) {
	if s.auth == nil {
		return nil, nil, errors.New("mailsync: Authenticator não configurado")
	}
	// reauth_required/auth_failed: nenhuma conexão nem renovação OAuth até
	// ação explícita do dono (nova senha ou nova autorização).
	if accounts.AuthBlocked(acc.Status) {
		return nil, nil, fmt.Errorf("%w: conta em %s aguarda ação do dono", ErrAuthFailed, acc.Status)
	}
	release, err := s.acquireConn(ctx, acc.ID)
	if err != nil {
		return nil, nil, err
	}

	cl, guard, strays, err := s.openClient(ctx, acc, handler)
	if err != nil {
		release()
		return nil, nil, err
	}
	c := &imapConn{
		Client:  cl,
		guard:   guard,
		timeout: s.opt.OpTimeout,
		strays:  strays,
		redial: func(ctx context.Context) (*imapclient.Client, *guardedConn, *strayCatcher, error) {
			return s.openClient(ctx, acc, handler)
		},
	}
	c.cur.Store(guard)
	// Cancelar o contexto (Ctrl+C, fim do job) derruba a conexão em uso na hora,
	// em vez de esperar o prazo do comando. O gancho vale até o release.
	stop := c.killOnCancel(ctx)
	if ctx.Err() != nil {
		c.killCurrent()
	}
	var once sync.Once
	return c, func() {
		once.Do(func() {
			stop()
			release()
		})
	}, nil
}

// openClient obtém a credencial, abre TCP+TLS e autentica, criando um
// strayCatcher exclusivo para esta conexão. Toda resposta FETCH que o cliente
// go-imap não consegue associar a um comando vai para esse strayCatcher.
func (s *Syncer) openClient(ctx context.Context, acc core.Account, handler *imapclient.UnilateralDataHandler) (*imapclient.Client, *guardedConn, *strayCatcher, error) {
	// Obtém credenciais antes de abrir a conexão: uma conta que precisa de
	// reautorização não gera tráfego IMAP.
	saslClient, err := s.auth.IMAPAuth(ctx, acc.ID)
	if err != nil {
		if errors.Is(err, core.ErrReauthRequired) {
			s.markAuthFailed(ctx, acc.ID)
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
		}
		return nil, nil, nil, err
	}

	port := acc.IMAPPort
	if port <= 0 {
		port = 993
	}
	dialer := s.opt.Dialer
	if dialer == nil {
		dialer = platform.Dialer()
	}
	addr := net.JoinHostPort(acc.IMAPHost, strconv.Itoa(port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("mailsync: conectar: %w", err)
	}

	var tlsCfg *tls.Config
	if s.opt.TLSConfig != nil {
		tlsCfg = s.opt.TLSConfig.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = acc.IMAPHost
		}
	} else {
		tlsCfg = platform.TLSConfig(acc.IMAPHost)
	}
	// Deadline também no handshake e na saudação do servidor.
	_ = rawConn.SetDeadline(time.Now().Add(s.opt.OpTimeout))
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, nil, nil, fmt.Errorf("mailsync: tls: %w", err)
	}

	guard := &guardedConn{Conn: tlsConn, raw: rawConn}
	guard.remaining.Store(cmdReadBudget)
	strays := &strayCatcher{}

	var h imapclient.UnilateralDataHandler
	if handler != nil {
		h = *handler
	}
	// O handler devolve na hora, mas registra o WaitGroup antes do go
	// (ver strayCatcher.dispatch).
	h.Fetch = func(msg *imapclient.FetchMessageData) {
		strays.dispatch(msg, guard)
	}

	c := &imapConn{
		Client:  imapclient.New(guard, &imapclient.Options{UnilateralDataHandler: &h}),
		guard:   guard,
		timeout: s.opt.OpTimeout,
		strays:  strays,
	}
	c.arm(cmdReadBudget)
	if err := c.Authenticate(saslClient); err != nil {
		_ = c.Close()
		if isIMAPAuthError(err) {
			// Recusa explícita (AUTHENTICATIONFAILED etc.) bloqueia na hora. Um NO
			// sem código também pode ser instabilidade do servidor (limite de
			// conexões, manutenção): só bloqueia depois de 3 falhas espaçadas.
			if isIMAPAuthExplicit(err) || s.noAuthStrike(acc.ID) {
				s.markAuthFailed(ctx, acc.ID)
				return nil, nil, nil, fmt.Errorf("%w: %v", ErrAuthFailed, err)
			}
			s.log.Warn("servidor recusou o login com NO sem código; tentará de novo antes de bloquear a conta",
				"account_id", acc.ID, "err", err)
		}
		return nil, nil, nil, fmt.Errorf("mailsync: autenticar: %w", err)
	}
	s.noAuthReset(acc.ID)
	return c.Client, guard, strays, nil
}

const (
	// noAuthLimit é quantos NO sem código, espaçados, bloqueiam a conta.
	noAuthLimit = 3

	// noAuthSpacing é o intervalo mínimo entre duas falhas para contarem como
	// falhas distintas (reconexões em rajada não bloqueiam a conta).
	noAuthSpacing = time.Minute
)

// noAuthStrike registra um NO sem código no login e informa se já são
// noAuthLimit falhas seguidas, cada uma a mais de noAuthSpacing da anterior.
// Quando atinge o limite, zera a contagem (a conta vai para auth_failed).
func (s *Syncer) noAuthStrike(id core.AccountID) bool {
	now := s.opt.Clock.Now()
	s.noAuthMu.Lock()
	defer s.noAuthMu.Unlock()
	if s.noAuth == nil {
		s.noAuth = make(map[core.AccountID]noAuthState)
	}
	st := s.noAuth[id]
	if st.count == 0 || now.Sub(st.last) >= noAuthSpacing {
		st.count++
		st.last = now
	}
	if st.count >= noAuthLimit {
		delete(s.noAuth, id)
		return true
	}
	s.noAuth[id] = st
	return false
}

// noAuthReset zera a contagem de NO sem código (login bem-sucedido).
func (s *Syncer) noAuthReset(id core.AccountID) {
	s.noAuthMu.Lock()
	delete(s.noAuth, id)
	s.noAuthMu.Unlock()
}

type noAuthState struct {
	count int
	last  time.Time
}

// markAuthFailed grava auth_failed sem nunca sobrescrever reauth_required
// (gravado pela renovação OAuth em invalid_grant) nem disabled: a troca
// apagaria o bloqueio anti-loop de invalid_grant.
func (s *Syncer) markAuthFailed(ctx context.Context, id core.AccountID) {
	fctx := context.WithoutCancel(ctx)
	res, err := s.db.ExecContext(fctx,
		`UPDATE accounts SET status = ? WHERE id = ? AND status NOT IN (?, ?)`,
		AccountAuthFailed, id, core.AccountReauth, core.AccountDisabled)
	if err != nil {
		s.log.Warn("falha ao gravar status auth_failed", "account_id", id, "err", err)
		return
	}
	status := AccountAuthFailed
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		status = "preservado"
	}
	s.log.Warn("autenticação IMAP falhou", "account_id", id, "status", status)
}

// isIMAPAuthExplicit informa se o servidor recusou a credencial com um código
// inequívoco (e não só com um NO genérico, que pode ser instabilidade).
func isIMAPAuthExplicit(err error) bool {
	var imapErr *imap.Error
	if !errors.As(err, &imapErr) {
		return false
	}
	switch imapErr.Code {
	case imap.ResponseCodeAuthenticationFailed,
		imap.ResponseCodeAuthorizationFailed,
		imap.ResponseCodeExpired,
		"PRIVACYREQUIRED":
		return true
	}
	return false
}

// isIMAPAuthError distingue credencial recusada (bloqueia a conta até ação do
// dono) de recusa transitória do servidor (NO [UNAVAILABLE], [LIMIT] etc.).
func isIMAPAuthError(err error) bool {
	if err == nil {
		return false
	}
	var imapErr *imap.Error
	if !errors.As(err, &imapErr) {
		return false
	}
	switch imapErr.Code {
	case imap.ResponseCodeAuthenticationFailed,
		imap.ResponseCodeAuthorizationFailed,
		imap.ResponseCodeExpired:
		return true
	case "UNAVAILABLE", "SERVERBUG", "LIMIT", "INUSE":
		return false
	}
	// Vários servidores (ex.: Outlook) recusam credenciais com NO sem código.
	return imapErr.Type == imap.StatusResponseTypeNo
}

func (s *Syncer) acquireConn(ctx context.Context, id core.AccountID) (func(), error) {
	s.semMu.Lock()
	sem, ok := s.sems[id]
	if !ok {
		sem = make(chan struct{}, s.opt.MaxConns)
		s.sems[id] = sem
	}
	s.semMu.Unlock()

	select {
	case sem <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() { <-sem })
		}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Syncer) discoverFolders(ctx context.Context, c *imapConn, caps imap.CapSet, acc core.Account) ([]core.Folder, error) {
	var listOpts *imap.ListOptions
	if caps.Has(imap.CapSpecialUse) {
		listOpts = &imap.ListOptions{ReturnSpecialUse: true}
	}
	c.arm(cmdReadBudget)
	listCmd := c.List("", "*", listOpts)
	var mailboxes []*imap.ListData
	for {
		mb := listCmd.Next()
		if mb == nil {
			break
		}
		if len(mailboxes) >= maxListMailboxes {
			_ = c.Close()
			_ = listCmd.Close()
			return nil, fmt.Errorf("%w: LIST com mais de %d pastas", ErrTooManyResults, maxListMailboxes)
		}
		mailboxes = append(mailboxes, mb)
	}
	if err := listCmd.Close(); err != nil {
		return nil, c.cmdErr("listar pastas", err)
	}

	selected := filterMailboxes(acc.Provider, mailboxes, s.opt.ExcludeAttrs)
	// Ordena com INBOX primeiro e restante em ordem alfabética.
	sort.SliceStable(selected, func(i, j int) bool {
		ii := strings.EqualFold(selected[i].Mailbox, "INBOX")
		ij := strings.EqualFold(selected[j].Mailbox, "INBOX")
		if ii != ij {
			return ii
		}
		return selected[i].Mailbox < selected[j].Mailbox
	})

	out := make([]core.Folder, 0, len(selected))
	for _, mb := range selected {
		delim := ""
		if mb.Delim != 0 {
			delim = string(mb.Delim)
		}
		f := core.Folder{
			AccountID:  acc.ID,
			Name:       mb.Mailbox,
			Delimiter:  delim,
			SpecialUse: firstSpecialUse(mb.Attrs),
		}
		fid, err := s.db.Folders().Upsert(ctx, f)
		if err != nil {
			return nil, err
		}
		saved, err := s.db.Folders().Get(ctx, fid)
		if err != nil {
			return nil, err
		}
		out = append(out, saved)
	}
	return out, nil
}

func filterMailboxes(provider core.Provider, list []*imap.ListData, exclude []imap.MailboxAttr) []*imap.ListData {
	if provider == core.ProviderGmail {
		for _, m := range list {
			if isUnselectable(m.Attrs) {
				continue
			}
			if hasMailboxAttr(m.Attrs, imap.MailboxAttrAll) {
				return []*imap.ListData{m}
			}
		}
		// Fallback defensivo se o servidor não anunciar \All.
		for _, m := range list {
			if !isUnselectable(m.Attrs) && strings.EqualFold(m.Mailbox, "INBOX") {
				return []*imap.ListData{m}
			}
		}
		return nil
	}

	var out []*imap.ListData
	for _, m := range list {
		if isUnselectable(m.Attrs) {
			continue
		}
		excluded := false
		for _, ex := range exclude {
			if hasMailboxAttr(m.Attrs, ex) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		out = append(out, m)
	}
	return out
}

func isUnselectable(attrs []imap.MailboxAttr) bool {
	return hasMailboxAttr(attrs, imap.MailboxAttrNoSelect) ||
		hasMailboxAttr(attrs, imap.MailboxAttrNonExistent)
}

func pickIdleFolder(acc core.Account, folders []core.Folder) core.Folder {
	if acc.Provider == core.ProviderGmail {
		for _, f := range folders {
			if f.SpecialUse == string(imap.MailboxAttrAll) {
				return f
			}
		}
	}
	for _, f := range folders {
		if strings.EqualFold(f.Name, "INBOX") {
			return f
		}
	}
	return folders[0]
}

// uidValidityChanged decide o que fazer com a UIDVALIDITY anunciada no SELECT.
// got == 0 é inválido (RFC 9051) e devolve ErrInvalidUIDValidity: a pasta não
// é sincronizada e o valor salvo nunca é sobrescrito por 0. changed indica
// que havia um valor salvo diferente (a pasta precisa ser invalidada).
func uidValidityChanged(saved, got uint32) (changed bool, err error) {
	if got == 0 {
		return false, ErrInvalidUIDValidity
	}
	return saved != 0 && saved != got, nil
}

// nextUID devolve maxSeen+1 sem wrap-around em math.MaxUint32.
func nextUID(maxSeen uint32) uint32 {
	if maxSeen == math.MaxUint32 {
		return math.MaxUint32
	}
	return maxSeen + 1
}

// flagSyncMaxUID devolve o maior UID a conferir em syncChangedFlags a partir
// do UIDNEXT salvo. nextUID satura em math.MaxUint32, então UIDNEXT ==
// math.MaxUint32 pode significar que o próprio UID math.MaxUint32 já existe:
// ele continua dentro da faixa.
func flagSyncMaxUID(uidNext uint32) uint32 {
	switch {
	case uidNext == math.MaxUint32:
		return math.MaxUint32
	case uidNext <= 1:
		return 0
	default:
		return uidNext - 1
	}
}

// searchUIDs extrai os UIDs de uma resposta UID SEARCH não confiável.
// Devolve ErrProtocol se data.All não for imap.UIDSet ou se alguma faixa
// tiver início ou fim 0 ("*", "*:n" ou "n:*", inválidos numa resposta, pois
// o go-imap representa "*" como 0): nunca uma lista vazia ou parcial, que o
// chamador tomaria por "o servidor não tem nada" (reconcileRemovedOnServer
// marcaria tudo como removido). Recusa mais de maxSearchUIDs sem expandir as
// faixas e devolve a lista sem duplicatas em ordem decrescente.
func searchUIDs(data *imap.SearchData) ([]imap.UID, error) {
	if data == nil || data.All == nil {
		return nil, nil
	}
	set, ok := data.All.(imap.UIDSet)
	if !ok {
		return nil, fmt.Errorf("%w: UID SEARCH devolveu conjunto do tipo %T", ErrProtocol, data.All)
	}
	var total uint64
	for _, r := range set {
		if r.Start == 0 || r.Stop == 0 {
			return nil, fmt.Errorf("%w: UID SEARCH com faixa dinâmica ou UID 0", ErrProtocol)
		}
		lo, hi := searchRangeBounds(r)
		span := hi - lo + 1
		if span > maxSearchUIDs || total > maxSearchUIDs-span {
			return nil, fmt.Errorf("%w: UID SEARCH com mais de %d UIDs", ErrTooManyResults, maxSearchUIDs)
		}
		total += span
	}
	out := make([]imap.UID, 0, int(total))
	for _, r := range set {
		lo, hi := searchRangeBounds(r)
		for u := lo; u <= hi; u++ {
			// #nosec G115 -- UID IMAP tem 32 bits por definição (RFC 3501)
			out = append(out, imap.UID(u))
		}
	}
	sortUIDsDesc(out)
	return slices.Compact(out), nil
}

// searchRangeBounds ordena as pontas de uma faixa de UID SEARCH (Start != 0 e Stop != 0).
func searchRangeBounds(r imap.UIDRange) (lo, hi uint64) {
	lo, hi = uint64(r.Start), uint64(r.Stop)
	if lo > hi {
		lo, hi = hi, lo
	}
	return lo, hi
}

func (s *Syncer) syncFolder(ctx context.Context, c *imapConn, caps imap.CapSet, acc core.Account, folder core.Folder, checkRemoved bool) (Result, bool, error) {
	var res Result
	now := s.opt.Clock.Now()

	selOpts := &imap.SelectOptions{
		CondStore: caps.Has(imap.CapCondStore),
	}
	c.arm(cmdReadBudget)
	sel, err := c.Select(folder.Name, selOpts).Wait()
	if err != nil {
		return res, false, c.cmdErr("select", err)
	}

	// UIDVALIDITY 0 nunca é aceita nem gravada.
	changed, err := uidValidityChanged(folder.UIDValidity, sel.UIDValidity)
	if err != nil {
		return res, false, err
	}

	// Mudança de UIDVALIDITY: invalida mensagens antigas preservando backup e ressincroniza.
	if changed {
		inv, err := invalidateFolderMessages(ctx, s.db, folder.ID, sel.UIDValidity, now)
		if err != nil {
			return res, false, err
		}
		s.log.Info("UIDVALIDITY mudou; pasta invalidada para ressincronização",
			"account_id", acc.ID, "folder_id", folder.ID, "count", inv)
		folder, err = s.db.Folders().Get(ctx, folder.ID)
		if err != nil {
			return res, false, err
		}
	}

	st, err := loadFolderState(ctx, s.db.Read, folder.ID)
	if err != nil {
		return res, false, err
	}

	maxModSeq := max(folder.HighestModSeq, sel.HighestModSeq)

	if !st.InitialDone {
		// Janela inicial: últimos InitialDays, do mais novo para o mais antigo.
		cutoff := now.UTC().AddDate(0, 0, -s.opt.InitialDays)
		cutoffDay := time.Date(cutoff.Year(), cutoff.Month(), cutoff.Day(), 0, 0, 0, 0, time.UTC)

		c.arm(cmdReadBudget)
		sdata, err := c.UIDSearch(&imap.SearchCriteria{Since: cutoffDay}, nil).Wait()
		if err != nil {
			return res, false, c.cmdErr("uid search initial", err)
		}
		uids, err := searchUIDs(sdata)
		if err != nil {
			return res, false, err
		}

		fres, modseq, maxSeenUID, err := s.fetchAndIngestUIDs(ctx, c, caps, acc, folder, sel.UIDValidity, uids)
		res.add(fres)
		if err != nil {
			return res, false, err
		}
		if modseq > maxModSeq {
			maxModSeq = modseq
		}

		uidNext := uint32(sel.UIDNext)
		if uidNext == 0 || maxSeenUID >= uidNext {
			uidNext = nextUID(maxSeenUID)
		}
		if uidNext == 0 {
			uidNext = 1
		}

		// Define o cursor de backfill para UIDs mais antigos que a janela inicial.
		var cursor uint32
		if len(uids) > 0 {
			minInitial := uint32(uids[len(uids)-1])
			cursor = minInitial
		} else {
			cursor = uidNext
		}
		backfillDone := cursor <= 1

		if err := s.db.Folders().UpdateSyncState(ctx, folder.ID, sel.UIDValidity, uidNext, maxModSeq, now); err != nil {
			return res, false, err
		}
		st.InitialDone = true
		st.BackfillCursorUID = cursor
		st.BackfillDone = backfillDone
		if err := saveFolderState(ctx, s.db.DB, st); err != nil {
			return res, false, err
		}
		return res, !st.BackfillDone, nil
	}

	// Sincronização incremental: novas mensagens a partir de uidnext.
	uidNext := folder.UIDNext
	if uidNext == 0 {
		uidNext = 1
	}
	if sel.UIDNext == 0 || uint32(sel.UIDNext) > uidNext {
		var uidRange imap.UIDSet
		uidRange.AddRange(imap.UID(uidNext), 0)
		c.arm(cmdReadBudget)
		sdata, err := c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{uidRange}}, nil).Wait()
		if err != nil {
			return res, false, c.cmdErr("uid search incremental", err)
		}
		rawUIDs, err := searchUIDs(sdata)
		if err != nil {
			return res, false, err
		}
		newUIDs := make([]imap.UID, 0, len(rawUIDs))
		for _, u := range rawUIDs {
			if uint32(u) >= uidNext {
				newUIDs = append(newUIDs, u)
			}
		}

		if len(newUIDs) > 0 {
			fres, modseq, maxSeenUID, err := s.fetchAndIngestUIDs(ctx, c, caps, acc, folder, sel.UIDValidity, newUIDs)
			res.add(fres)
			if err != nil {
				return res, false, err
			}
			if modseq > maxModSeq {
				maxModSeq = modseq
			}
			if maxSeenUID >= uidNext {
				uidNext = nextUID(maxSeenUID)
			}
		}
	}
	if uint32(sel.UIDNext) > uidNext {
		uidNext = uint32(sel.UIDNext)
	}

	// Flags via CONDSTORE CHANGEDSINCE quando o servidor anunciar.
	if caps.Has(imap.CapCondStore) && folder.HighestModSeq > 0 && folder.UIDNext > 1 &&
		(sel.HighestModSeq == 0 || sel.HighestModSeq > folder.HighestModSeq) {
		upd, modseq, err := s.syncChangedFlags(ctx, c, folder.ID, flagSyncMaxUID(folder.UIDNext), folder.HighestModSeq)
		if err != nil {
			return res, false, err
		}
		res.Updated += upd
		if modseq > maxModSeq {
			maxModSeq = modseq
		}
	}

	// Mensagens removidas no servidor: comparação periódica com UID SEARCH ALL.
	// A cópia local fica preservada como backup, marcada como removed_on_server.
	if checkRemoved && (st.LastRemovedCheckAt.IsZero() || now.Sub(st.LastRemovedCheckAt) >= s.opt.DeletedCheckInterval) {
		del, err := s.reconcileRemovedOnServer(ctx, c, folder.ID, now)
		if err != nil {
			return res, false, err
		}
		res.Deleted += del
		st.LastRemovedCheckAt = now
		if err := saveFolderState(ctx, s.db.DB, st); err != nil {
			return res, false, err
		}
	}

	if err := s.db.Folders().UpdateSyncState(ctx, folder.ID, sel.UIDValidity, uidNext, maxModSeq, now); err != nil {
		return res, false, err
	}
	return res, !st.BackfillDone, nil
}

func (s *Syncer) backfillFolderBatch(ctx context.Context, c *imapConn, caps imap.CapSet, acc core.Account, folder core.Folder, limit int) (Result, bool, int, error) {
	var res Result
	st, err := loadFolderState(ctx, s.db.Read, folder.ID)
	if err != nil {
		return res, false, 0, err
	}
	if !st.InitialDone || st.BackfillDone || st.BackfillCursorUID <= 1 {
		st.BackfillDone = true
		_ = saveFolderState(ctx, s.db.DB, st)
		return res, true, 0, nil
	}

	c.arm(cmdReadBudget)
	sel, err := c.Select(folder.Name, &imap.SelectOptions{CondStore: caps.Has(imap.CapCondStore)}).Wait()
	if err != nil {
		return res, false, 0, c.cmdErr("select backfill", err)
	}
	changed, err := uidValidityChanged(folder.UIDValidity, sel.UIDValidity)
	if err != nil {
		return res, false, 0, err
	}
	if changed {
		// UIDVALIDITY mudou: a próxima SyncAccount recomeça a pasta. Devolve
		// erro (em vez de "não concluído") para SyncBackfill não girar em falso.
		return res, false, 0, ErrUIDValidityChanged
	}

	var uidRange imap.UIDSet
	uidRange.AddRange(1, imap.UID(st.BackfillCursorUID-1))
	c.arm(cmdReadBudget)
	sdata, err := c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{uidRange}}, nil).Wait()
	if err != nil {
		return res, false, 0, c.cmdErr("uid search backfill", err)
	}
	allOlder, err := searchUIDs(sdata)
	if err != nil {
		return res, false, 0, err
	}
	older := make([]imap.UID, 0, len(allOlder))
	for _, u := range allOlder {
		if uint32(u) < st.BackfillCursorUID {
			older = append(older, u)
		}
	}

	if len(older) == 0 {
		st.BackfillCursorUID = 1
		st.BackfillDone = true
		if err := saveFolderState(ctx, s.db.DB, st); err != nil {
			return res, false, 0, err
		}
		return res, true, 0, nil
	}

	batch := older
	done := true
	if len(batch) > limit {
		batch = batch[:limit]
		done = false
	}

	fres, _, _, err := s.fetchAndIngestUIDs(ctx, c, caps, acc, folder, sel.UIDValidity, batch)
	res.add(fres)
	if err != nil {
		return res, false, 0, err
	}

	minFetched := uint32(batch[len(batch)-1])
	if minFetched <= 1 || done {
		st.BackfillCursorUID = 1
		st.BackfillDone = true
	} else {
		st.BackfillCursorUID = minFetched
		st.BackfillDone = false
	}
	if err := saveFolderState(ctx, s.db.DB, st); err != nil {
		return res, false, len(batch), err
	}
	return res, st.BackfillDone, len(batch), nil
}

// syncChangedFlags sincroniza as flags alteradas desde sinceModSeq (CONDSTORE)
// das mensagens locais com UID até maxUID. As mensagens locais são divididas
// em janelas de flagsWindowSize; cada janela é um UID FETCH CHANGEDSINCE com
// orçamento cumulativo fixo (metaReadBudget) e prazo total próprio, e é
// gravada no banco antes da próxima: a memória não cresce com o tamanho da
// pasta nem com o que o servidor mandar.
func (s *Syncer) syncChangedFlags(ctx context.Context, c *imapConn, folderID int64, maxUID uint32, sinceModSeq uint64) (int, uint64, error) {
	localRows, err := loadActiveMessages(ctx, s.db, folderID) // ordenadas por UID
	if err != nil {
		return 0, sinceModSeq, err
	}
	maxModSeq := sinceModSeq
	updated := 0
	for start := 0; start < len(localRows); start += flagsWindowSize {
		if err := ctx.Err(); err != nil {
			return updated, sinceModSeq, err
		}
		end := min(start+flagsWindowSize, len(localRows))
		window := localRows[start:end]
		// Janelas contíguas: da primeira mensagem local da janela até a
		// véspera da próxima; a última vai até maxUID (inclusive
		// math.MaxUint32).
		lo := window[0].UID
		hi := maxUID
		if end < len(localRows) {
			hi = localRows[end].UID - 1
		}
		if hi < lo {
			hi = lo
		}
		n, modseq, err := s.syncFlagsWindow(ctx, c, folderID, window, lo, hi, sinceModSeq)
		updated += n
		if err != nil {
			return updated, sinceModSeq, err
		}
		if modseq > maxModSeq {
			maxModSeq = modseq
		}
	}
	return updated, maxModSeq, nil
}

// syncFlagsWindow executa um UID FETCH lo:hi (FLAGS MODSEQ) (CHANGEDSINCE) e
// grava as flags alteradas das mensagens de rows.
func (s *Syncer) syncFlagsWindow(ctx context.Context, c *imapConn, folderID int64, rows []localMsgRow, lo, hi uint32, sinceModSeq uint64) (int, uint64, error) {
	byUID := make(map[uint32]localMsgRow, len(rows))
	for _, r := range rows {
		byUID[r.UID] = r
	}

	var uidRange imap.UIDSet
	uidRange.AddRange(imap.UID(lo), imap.UID(hi))
	// Orçamento e prazo do lote inteiro: não são renovados a cada resposta.
	c.armFor(metaReadBudget, 0, c.batchTimeout(len(rows), 0))
	cmd := c.Fetch(uidRange, &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		ModSeq:       true,
		ChangedSince: sinceModSeq,
	})

	type flagUpdate struct {
		id    core.MessageID
		flags []string
	}
	var updates []flagUpdate
	updateIdx := make(map[core.MessageID]int)
	maxModSeq := sinceModSeq
	responses := 0
	responseLimit := 2*len(rows) + maxUnexpectedFetch
	dropped := 0

	for {
		msg := cmd.Next()
		if msg == nil {
			break
		}
		responses++
		if responses > responseLimit {
			// Sem cmd.Close(): com a conexão derrubada, drenar o comando
			// poderia esperar um literal que nunca termina.
			_ = c.Close()
			return 0, sinceModSeq, fmt.Errorf("%w: FETCH CHANGEDSINCE com respostas demais", ErrTooManyResults)
		}
		var uid imap.UID
		var flags []string
		for {
			item := msg.Next()
			if item == nil {
				break
			}
			switch d := item.(type) {
			case imapclient.FetchItemDataUID:
				uid = d.UID
			case imapclient.FetchItemDataFlags:
				var n int
				flags, n = capFlags(flagsToStrings(d.Flags), maxFlagsBytesPerMsg)
				dropped += n
			case imapclient.FetchItemDataModSeq:
				if d.ModSeq > maxModSeq {
					maxModSeq = d.ModSeq
				}
			case imapclient.FetchItemDataBodySection:
				if d.Literal != nil {
					c.guard.kill()
					_, _ = io.Copy(io.Discard, d.Literal)
					_ = c.Close()
					return 0, sinceModSeq, fmt.Errorf("%w: literal BODY inesperado em FETCH CHANGEDSINCE", ErrProtocol)
				}
			}
		}
		if uid == 0 {
			continue
		}
		row, ok := byUID[uint32(uid)]
		if !ok {
			continue
		}
		merged := mergeServerFlags(row.Flags, flags)
		if i, dup := updateIdx[row.ID]; dup {
			// Resposta repetida para o mesmo UID: vale a última.
			updates[i].flags = merged
			continue
		}
		if !slices.Equal(row.Flags, merged) {
			updateIdx[row.ID] = len(updates)
			updates = append(updates, flagUpdate{id: row.ID, flags: merged})
		}
	}
	if err := cmd.Close(); err != nil {
		return 0, sinceModSeq, c.cmdErr("fetch flags condstore", err)
	}
	c.idle()
	if dropped > 0 {
		s.log.Warn("flags acima do teto por mensagem descartadas",
			"folder_id", folderID, "count", dropped)
	}
	if len(updates) == 0 {
		return 0, maxModSeq, nil
	}
	err := s.db.Tx(ctx, func(tx *store.Tx) error {
		for _, u := range updates {
			if err := tx.Messages().SetFlags(ctx, u.id, u.flags); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, sinceModSeq, err
	}
	return len(updates), maxModSeq, nil
}

// missingOnServer devolve as linhas locais ausentes do resultado do SEARCH e
// ainda sem a marca de removida. Linhas criadas depois do início do SEARCH
// ficam de fora: outra conexão (o Watch) pode tê-las gravado depois de o
// servidor responder, e marcá-las como removidas seria permanente.
func missingOnServer(rows []localMsgRow, server map[uint32]struct{}, searchStart time.Time) []localMsgRow {
	var missing []localMsgRow
	for _, r := range rows {
		if _, ok := server[r.UID]; ok || hasFlag(r.Flags, FlagRemovedOnServer) {
			continue
		}
		if r.CreatedMS > searchStart.UnixMilli() {
			continue
		}
		missing = append(missing, r)
	}
	return missing
}

func (s *Syncer) reconcileRemovedOnServer(ctx context.Context, c *imapConn, folderID int64, now time.Time) (int, error) {
	// Relógio real: created_at das linhas vem do relógio do banco, não do
	// relógio injetado.
	searchStart := time.Now()
	c.arm(cmdReadBudget)
	sdata, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return 0, c.cmdErr("uid search all", err)
	}
	all, err := searchUIDs(sdata)
	if err != nil {
		return 0, err
	}
	serverUIDs := make(map[uint32]struct{}, len(all))
	for _, u := range all {
		serverUIDs[uint32(u)] = struct{}{}
	}

	localRows, err := loadActiveMessages(ctx, s.db, folderID)
	if err != nil {
		return 0, err
	}
	missing := missingOnServer(localRows, serverUIDs, searchStart)
	return markRemovedOnServer(ctx, s.db, missing, now)
}

type msgMeta struct {
	uid          imap.UID
	flags        []string
	size         int64
	internalDate time.Time
	env          *imap.Envelope
	modSeq       uint64
}

// fetchAndIngestUIDs baixa e grava as mensagens uids da pasta (já
// selecionada com UIDVALIDITY uidValidity), em lotes de fetchChunkSize.
func (s *Syncer) fetchAndIngestUIDs(ctx context.Context, c *imapConn, caps imap.CapSet, acc core.Account, folder core.Folder, uidValidity uint32, uids []imap.UID) (Result, uint64, uint32, error) {
	var res Result
	var maxModSeq uint64
	var maxUID uint32
	folderID := folder.ID

	if len(uids) == 0 {
		return res, 0, 0, nil
	}

	existingRows, err := loadActiveMessages(ctx, s.db, folderID)
	if err != nil {
		return res, 0, 0, err
	}
	existing := make(map[uint32]struct{}, len(existingRows))
	for _, r := range existingRows {
		existing[r.UID] = struct{}{}
	}

	pending := make([]imap.UID, 0, len(uids))
	for _, u := range uids {
		if u == 0 {
			continue // UID 0 nunca é válido
		}
		if uint32(u) > maxUID {
			maxUID = uint32(u)
		}
		if _, ok := existing[uint32(u)]; ok {
			continue
		}
		pending = append(pending, u)
	}
	if len(pending) == 0 {
		return res, 0, maxUID, nil
	}

	reconnects := 0
	for start := 0; start < len(pending); start += fetchChunkSize {
		if err := ctx.Err(); err != nil {
			return res, maxModSeq, maxUID, err
		}
		end := start + fetchChunkSize
		if end > len(pending) {
			end = len(pending)
		}
		chunk := pending[start:end]

		// Passo 1: busca metadados leves para aplicar MaxMessageBytes antes do download.
		metaByUID, err := fetchChunkMeta(c, caps, chunk, s.log)
		if err != nil {
			return res, maxModSeq, maxUID, err
		}

		var bodyUIDs []imap.UID
		for _, u := range chunk {
			meta, ok := metaByUID[u]
			if !ok {
				continue
			}
			if meta.modSeq > maxModSeq {
				maxModSeq = meta.modSeq
			}
			if meta.size > s.opt.MaxMessageBytes {
				if err := s.ingestTooLarge(ctx, acc.ID, folderID, meta); err != nil {
					return res, maxModSeq, maxUID, err
				}
				res.Skipped++
				continue
			}
			bodyUIDs = append(bodyUIDs, u)
		}

		if len(bodyUIDs) == 0 {
			continue
		}

		// Passo 2: busca BODY.PEEK[] (nunca marca \Seen), grava e persiste
		// cada mensagem assim que chega (sem acumular textos do lote em RAM).
		//
		// UIDs pedidos que não voltaram no lote (ex.: o servidor mandou o
		// BODY[] antes do UID, e o cliente go-imap, que roteia UID FETCH pela
		// UID, não associa a resposta ao comando) são refeitos 1 UID por vez:
		// aí a resposta sem UID é atribuída ao único UID pedido. Quando um
		// literal grande demais derruba a conexão, a mensagem já foi gravada
		// como too_large e o lote segue numa conexão nova (no máximo
		// maxBodyReconnects vezes): nunca há laço.
		queue := bodyUIDs
		single := false
		for len(queue) > 0 {
			if err := ctx.Err(); err != nil {
				return res, maxModSeq, maxUID, err
			}
			batch := queue
			if single {
				batch = queue[:1]
			}
			rest := queue[len(batch):]
			bres, modseq, left, berr := s.fetchBodies(ctx, c, caps, acc, folderID, batch, metaByUID)
			res.add(bres)
			if modseq > maxModSeq {
				maxModSeq = modseq
			}
			switch {
			case berr == nil:
				if !single && len(batch) > 1 && len(left) > 0 {
					s.log.Warn("UIDs pedidos não voltaram no lote; refazendo 1 UID por vez",
						"account_id", acc.ID, "folder_id", folderID, "count", len(left))
					single = true
					queue = left
				} else {
					// Lote de 1 UID que não voltou: mensagem sumiu do servidor.
					queue = rest
				}
				continue
			case errors.Is(berr, errRetrySingleUID) && !single:
				single = true
				queue = left
			case errors.Is(berr, ErrMessageTooLarge):
				next := make([]imap.UID, 0, len(left)+len(rest))
				next = append(next, left...)
				queue = append(next, rest...)
			default:
				return res, maxModSeq, maxUID, berr
			}
			// A conexão foi derrubada no meio de um literal: reconecta.
			if len(queue) == 0 {
				break
			}
			if reconnects >= maxBodyReconnects {
				return res, maxModSeq, maxUID, berr
			}
			reconnects++
			if err := s.reopenFolder(ctx, c, caps, folder, uidValidity); err != nil {
				return res, maxModSeq, maxUID, err
			}
		}
		if c.closed.Load() {
			// O último lote derrubou a conexão: os próximos passos precisam
			// de uma conexão viva.
			if reconnects >= maxBodyReconnects {
				return res, maxModSeq, maxUID, fmt.Errorf("%w: reconexões demais no lote", ErrMessageTooLarge)
			}
			reconnects++
			if err := s.reopenFolder(ctx, c, caps, folder, uidValidity); err != nil {
				return res, maxModSeq, maxUID, err
			}
		}
	}

	return res, maxModSeq, maxUID, nil
}

// reopenFolder troca a conexão derrubada por uma nova e volta a selecionar a
// pasta, conferindo que a UIDVALIDITY não mudou.
func (s *Syncer) reopenFolder(ctx context.Context, c *imapConn, caps imap.CapSet, folder core.Folder, uidValidity uint32) error {
	if err := c.reconnect(ctx); err != nil {
		return err
	}
	c.arm(cmdReadBudget)
	sel, err := c.Select(folder.Name, &imap.SelectOptions{CondStore: caps.Has(imap.CapCondStore)}).Wait()
	if err != nil {
		return c.cmdErr("select após reconexão", err)
	}
	changed, err := uidValidityChanged(uidValidity, sel.UIDValidity)
	if err != nil {
		return err
	}
	if changed {
		return ErrUIDValidityChanged
	}
	return nil
}

type ingestedRef struct {
	uid imap.UID
	id  core.MessageID
}

// bodyResp é uma resposta FETCH de um lote de corpos já lida: o literal
// BODY[], se houver, já foi gravado no blob (tr.sha) ou descartado.
type bodyResp struct {
	uid          imap.UID
	flags        []string
	droppedFlags int
	size         int64
	internalDate time.Time
	modSeq       uint64
	gotBody      bool
	tr           teeResult
}

// fetchBodies baixa os corpos de bodyUIDs num único UID FETCH e persiste cada
// mensagem assim que o literal termina: só um parsed.Text fica em memória por
// vez. O Sink é notificado ao fim do lote em ordem de UID decrescente (mais
// novo primeiro) — inclusive quando o lote aborta, para nenhuma mensagem já
// gravada ficar sem triagem.
//
// O comando inteiro tem orçamento cumulativo (bodyBatchBudget), teto para o
// que não é literal (metaReadBudget) e prazo total (batchTimeout): nada disso
// é renovado a cada resposta.
//
// BODY[] antes do UID: o cliente go-imap roteia UID FETCH pela UID e entrega
// essas respostas como dado unilateral (strayCatcher). Num lote de 1 UID elas
// são capturadas e atribuídas ao único UID pedido; num lote maior o corpo é
// descartado, e os UIDs que faltarem voltam em left para serem refeitos 1 a 1.
// Um blob gravado para uma resposta que não vira mensagem é apagado se nenhuma
// mensagem o referenciar.
//
// Literal acima de MaxMessageBytes: a mensagem vira too_large com os
// metadados. O literal é drenado sem gravar quando cabe no orçamento (a
// conexão segue); senão a conexão é derrubada e o erro é ErrMessageTooLarge.
// left devolve os UIDs do lote ainda não resolvidos.
func (s *Syncer) fetchBodies(ctx context.Context, c *imapConn, caps imap.CapSet, acc core.Account, folderID int64, bodyUIDs []imap.UID, metaByUID map[imap.UID]msgMeta) (res Result, maxModSeq uint64, left []imap.UID, err error) {
	want := make(map[imap.UID]struct{}, len(bodyUIDs))
	for _, u := range bodyUIDs {
		want[u] = struct{}{}
	}
	single := len(bodyUIDs) == 1
	pending := func() []imap.UID {
		out := make([]imap.UID, 0, len(want))
		for _, u := range bodyUIDs {
			if _, ok := want[u]; ok {
				out = append(out, u)
			}
		}
		return out
	}

	var created []ingestedRef
	defer func() {
		if s.sink == nil {
			return
		}
		sort.Slice(created, func(i, j int) bool { return created[i].uid > created[j].uid })
		for _, ref := range created {
			if serr := s.sink.Ingested(ctx, ref.id); serr != nil && err == nil {
				err = serr
			}
		}
	}()

	declaredSizes := make([]int64, len(bodyUIDs))
	var declared int64
	for i, u := range bodyUIDs {
		sz := metaByUID[u].size
		if sz < 0 {
			sz = 0
		}
		if sz > s.opt.MaxMessageBytes {
			sz = s.opt.MaxMessageBytes
		}
		declaredSizes[i] = sz
		declared = addSat(declared, sz)
	}
	// Orçamento, teto de não-literal e prazo do lote inteiro: não são
	// renovados a cada resposta.
	c.armFor(bodyBatchBudget(s.opt.MaxMessageBytes, declaredSizes), metaReadBudget, c.batchTimeout(len(bodyUIDs), declared))

	maxStrays := maxStrayResponses
	var captureWant map[imap.UID]struct{}
	if single {
		captureWant = map[imap.UID]struct{}{bodyUIDs[0]: {}}
	} else {
		maxStrays = len(bodyUIDs) + maxStrayResponses
	}
	capture := c.strays.activate(s, ctx, acc.ID, single, captureWant, maxStrays)

	// handle aplica uma resposta já lida (do comando ou capturada) e libera o
	// pino em memória do blob: se a linha em messages foi gravada, só remove o
	// pino; caso contrário, remove o pino e apaga o blob se ficar órfão.
	handle := func(r bodyResp) error {
		persisted := false
		defer func() {
			if r.tr.sha == "" {
				return
			}
			if persisted {
				s.unpinBlob(acc.ID, r.tr.sha)
			} else {
				s.unpinAndDropOrphanBlob(ctx, acc.ID, r.tr.sha)
			}
		}()
		if r.droppedFlags > 0 {
			s.log.Warn("flags acima do teto por mensagem descartadas",
				"account_id", acc.ID, "folder_id", folderID, "count", r.droppedFlags)
		}
		if r.gotBody && r.uid == 0 && single {
			// Lote de 1 UID: um BODY[] sem UID só pode ser do UID pedido.
			if _, ok := want[bodyUIDs[0]]; !ok {
				// O UID já foi resolvido: cópia repetida, descartada.
				if r.tr.aborted {
					return c.cmdErr("fetch body", errConnAborted)
				}
				return nil
			}
			r.uid = bodyUIDs[0]
		}
		if r.tr.putErr != nil || (r.tr.aborted && !r.tr.tooLarge) {
			cause := r.tr.putErr
			if cause == nil {
				cause = errConnAborted
			}
			return c.cmdErr("fetch body", cause)
		}
		_, wanted := want[r.uid]
		if r.uid == 0 || !wanted {
			if !r.gotBody {
				return nil // resposta inesperada sem corpo: ignorada
			}
			if r.uid != 0 {
				return fmt.Errorf("%w: literal em resposta FETCH não solicitada (uid %d)", ErrProtocol, r.uid)
			}
			// BODY[] sem UID num lote maior: não dá para atribuir. O corpo é
			// descartado e os UIDs que faltarem são refeitos 1 a 1.
			s.log.Warn("BODY[] sem UID num lote; refazendo 1 UID por vez",
				"account_id", acc.ID, "folder_id", folderID)
			if r.tr.aborted {
				return errRetrySingleUID
			}
			return nil
		}
		if r.modSeq > maxModSeq {
			maxModSeq = r.modSeq
		}
		if r.tr.tooLarge {
			delete(want, r.uid)
			meta := metaByUID[r.uid]
			meta.uid = r.uid
			if r.tr.declared > meta.size {
				meta.size = r.tr.declared
			}
			if meta.size <= s.opt.MaxMessageBytes {
				meta.size = s.opt.MaxMessageBytes + 1
			}
			if terr := s.ingestTooLarge(ctx, acc.ID, folderID, meta); terr != nil {
				return terr
			}
			res.Skipped++
			if r.tr.aborted {
				return fmt.Errorf("%w (uid %d)", ErrMessageTooLarge, r.uid)
			}
			return nil
		}
		if !r.gotBody {
			return nil
		}
		delete(want, r.uid)

		meta := metaByUID[r.uid]
		flags := r.flags
		if len(flags) == 0 {
			flags = meta.flags
		}
		size := r.size
		// Com o corpo baixado, vale sempre o tamanho real gravado no blob: o
		// RFC822.SIZE do servidor pode diferir do literal (normalização de
		// fim de linha, arredondamento), e o backup assina esse tamanho como
		// teto de descompressão na restauração.
		if r.tr.size > 0 {
			size = r.tr.size
		}
		internalDate := r.internalDate
		if internalDate.IsZero() {
			internalDate = meta.internalDate
		}
		msgID, isNew, perr := s.persistParsedMessage(ctx, acc.ID, folderID, r.uid, flags, size, internalDate, meta.env, r.tr.sha, r.tr.parsed, r.tr.parseErr)
		if perr != nil {
			return perr
		}
		persisted = true
		if isNew {
			res.New++
			res.Bytes += r.tr.size
			created = append(created, ingestedRef{uid: r.uid, id: msgID})
		}
		return nil
	}

	bodyCmd := c.Fetch(imap.UIDSetNum(bodyUIDs...), &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		RFC822Size:   true,
		InternalDate: true,
		ModSeq:       caps.Has(imap.CapCondStore),
		BodySection:  []*imap.FetchItemBodySection{{Peek: true}},
	})

	responseLimit := len(bodyUIDs) + maxUnexpectedFetch
	responses := 0
	var loopErr error
	for loopErr == nil {
		msgData := bodyCmd.Next()
		if msgData == nil {
			break
		}
		responses++
		if responses > responseLimit {
			loopErr = fmt.Errorf("%w: UID FETCH com respostas demais", ErrTooManyResults)
			break
		}
		r, rerr := s.readBodyResp(ctx, acc.ID, msgData, want, c.guard, nil)
		if rerr != nil {
			s.unpinAndDropOrphanBlob(ctx, acc.ID, r.tr.sha)
			loopErr = rerr
		} else {
			loopErr = handle(r)
		}
	}

	if loopErr != nil {
		// Literal pendente ou servidor fora do protocolo: derruba a conexão
		// (antes de esperar as capturas, que assim não ficam lendo). Sem
		// bodyCmd.Close(): drenar o comando poderia esperar um literal que
		// nunca termina.
		c.guard.kill()
		// Com a conexão derrubada o lote já falhou (loopErr); se a espera esgotar,
		// a captura atrasada apaga o próprio blob.
		got, _, _, _ := c.strays.deactivate(context.Background(), capture, closeGrace)
		if got != nil {
			s.unpinAndDropOrphanBlob(ctx, acc.ID, got.tr.sha)
		}
		_ = c.Close()
		return res, maxModSeq, pending(), loopErr
	}
	cerr := bodyCmd.Close()

	// Respostas com BODY[] antes do UID capturadas (ou drenos) durante o comando.
	// A captura pode ainda estar gravando o blob ou interpretando a mensagem:
	// espera com prazo compatível com o trabalho local e, se ele não terminar,
	// falha o lote SEM tratar o UID como ausente no servidor (o lote é repetido;
	// nunca se pula uma mensagem em silêncio nem se avança UIDNEXT/cursor).
	got, protoErr, aborted, pendErr := c.strays.deactivate(ctx, capture, max(c.timeout, closeGrace))
	if pendErr != nil {
		if got != nil {
			s.unpinAndDropOrphanBlob(ctx, acc.ID, got.tr.sha)
		}
		_ = c.Close()
		return res, maxModSeq, pending(), fmt.Errorf("mailsync: fetch body: %w", pendErr)
	}
	if protoErr != nil {
		loopErr = protoErr
		if got != nil {
			s.unpinAndDropOrphanBlob(ctx, acc.ID, got.tr.sha)
		}
	} else if got != nil {
		loopErr = handle(*got)
	}
	if loopErr == nil && cerr != nil && !single && aborted {
		// Um BODY[] sem UID grande demais para drenar derrubou a conexão.
		loopErr = errRetrySingleUID
	}
	if loopErr != nil {
		_ = c.Close()
		return res, maxModSeq, pending(), loopErr
	}
	if cerr != nil {
		return res, maxModSeq, pending(), c.cmdErr("fetch body", cerr)
	}
	c.idle()
	return res, maxModSeq, pending(), nil
}

// readBodyResp lê os itens de uma resposta FETCH de um lote de corpos. O
// BODY[] é gravado no blob (ou descartado, se passar de MaxMessageBytes) no
// meio da leitura, sem passar inteiro pela memória. onBody, quando definido,
// valida antes de ler o literal se mais um BODY[] é permitido neste comando.
func (s *Syncer) readBodyResp(ctx context.Context, acct core.AccountID, msg *imapclient.FetchMessageData, want map[imap.UID]struct{}, g *guardedConn, onBody func() error) (bodyResp, error) {
	var r bodyResp
	for {
		item := msg.Next()
		if item == nil {
			return r, nil
		}
		switch d := item.(type) {
		case imapclient.FetchItemDataUID:
			r.uid = d.UID
		case imapclient.FetchItemDataFlags:
			r.flags, r.droppedFlags = capFlags(flagsToStrings(d.Flags), maxFlagsBytesPerMsg)
		case imapclient.FetchItemDataRFC822Size:
			r.size = d.Size
		case imapclient.FetchItemDataInternalDate:
			r.internalDate = d.Time
		case imapclient.FetchItemDataModSeq:
			r.modSeq = d.ModSeq
		case imapclient.FetchItemDataBodySection:
			if d.Literal == nil {
				continue
			}
			if r.gotBody {
				// Segundo BODY[] na mesma resposta viola o protocolo: derruba
				// a conexão imediatamente sem drenar nem parsear.
				g.kill()
				_, _ = io.Copy(io.Discard, newLitCounter(d.Literal, g))
				return r, fmt.Errorf("%w: mais de um BODY[] na mesma resposta FETCH", ErrProtocol)
			}
			if r.uid != 0 && want != nil {
				if _, ok := want[r.uid]; !ok {
					// Resposta não solicitada: derruba a conexão na hora em vez
					// de drenar o literal pela rede.
					g.kill()
					_, _ = io.Copy(io.Discard, newLitCounter(d.Literal, g))
					return r, fmt.Errorf("%w: literal em resposta FETCH não solicitada (uid %d)", ErrProtocol, r.uid)
				}
			}
			if onBody != nil {
				if err := onBody(); err != nil {
					g.kill()
					_, _ = io.Copy(io.Discard, newLitCounter(d.Literal, g))
					return r, err
				}
			}
			r.gotBody = true
			r.tr = s.consumeBody(ctx, acct, d.Literal, g)
			if r.tr.parsed != nil {
				// HTML bruto já está cifrado no blob; libera memória imediatamente.
				r.tr.parsed.HTML = ""
			}
			if r.tr.aborted || r.tr.putErr != nil {
				// Literal não terminou: nada mais pode ser lido desta resposta.
				return r, nil
			}
		}
	}
}

// consumeBody grava o literal BODY[] no blob. Acima de MaxMessageBytes nada é
// gravado: o literal é drenado sem gravar quando cabe em maxDiscardBytes e no
// orçamento do comando, senão a conexão é derrubada (aborted).
func (s *Syncer) consumeBody(ctx context.Context, acct core.AccountID, lit imap.LiteralReader, g *guardedConn) teeResult {
	declared := lit.Size()
	if declared > s.opt.MaxMessageBytes {
		return teeResult{tooLarge: true, declared: declared, aborted: !discardLiteral(lit, g, nil)}
	}
	tr := s.teeBlobAndParse(ctx, acct, newLitCounter(lit, g))
	if tr.tooLarge {
		// O literal passou do tamanho que ele mesmo anunciou: não terminou.
		g.kill()
		tr.aborted = true
	}
	if tr.putErr != nil {
		// Falha no meio do literal (rede ou disco): a resposta não terminou.
		g.kill()
		tr.aborted = true
	}
	return tr
}

// discardLiteral lê e descarta um literal curto (até maxDiscardBytes e dentro
// do orçamento restante do comando). Acima disso, ou se a leitura falhar,
// executa beforeKill (se houver), derruba a conexão imediatamente e devolve
// false: um literal pela metade impede ler qualquer resposta seguinte.
func discardLiteral(lit imap.LiteralReader, g *guardedConn, beforeKill func()) bool {
	r := newLitCounter(lit, g)
	if lit.Size() > maxDiscardBytes || (g != nil && lit.Size() > g.remaining.Load()) {
		if beforeKill != nil {
			beforeKill()
		}
		g.kill()
		// Com a conexão derrubada a leitura falha na hora; isso só serve para
		// o cliente go-imap perceber o erro e encerrar a leitura dele.
		_, _ = io.Copy(io.Discard, r)
		return false
	}
	n, err := io.Copy(io.Discard, io.LimitReader(r, maxDiscardBytes+1))
	if err != nil || n > maxDiscardBytes {
		if beforeKill != nil {
			beforeKill()
		}
		g.kill()
		if err == nil {
			_, _ = io.Copy(io.Discard, r)
		}
		return false
	}
	return true
}

// litCounter conta os bytes de literal entregues ao consumidor, para o teto
// de não-literal do guardedConn.
type litCounter struct {
	r    io.Reader
	n    *atomic.Int64
	size int64
}

func newLitCounter(lit imap.LiteralReader, g *guardedConn) *litCounter {
	lc := &litCounter{r: lit, size: lit.Size()}
	if g != nil {
		lc.n = &g.lit
	}
	return lc
}

func (l *litCounter) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	if l.n != nil && n > 0 {
		l.n.Add(int64(n))
	}
	return n, err
}

// Size repassa o tamanho anunciado do literal (usado por teeBlobAndParse).
func (l *litCounter) Size() int64 { return l.size }

func (s *Syncer) pinBlob(acct core.AccountID, sha string) {
	if sha == "" {
		return
	}
	s.blobMu.Lock()
	if s.blobPins == nil {
		s.blobPins = make(map[blobKey]int)
	}
	s.blobPins[blobKey{acct: acct, sha: sha}]++
	s.blobMu.Unlock()
}

func (s *Syncer) unpinBlob(acct core.AccountID, sha string) {
	if sha == "" {
		return
	}
	s.blobMu.Lock()
	k := blobKey{acct: acct, sha: sha}
	if n := s.blobPins[k]; n <= 1 {
		delete(s.blobPins, k)
	} else {
		s.blobPins[k] = n - 1
	}
	s.blobMu.Unlock()
}

// unpinAndDropOrphanBlob decrementa o pino em memória de (acct, sha) e, se o
// contador zerar, apaga o blob caso nenhuma mensagem no banco o referencie.
func (s *Syncer) unpinAndDropOrphanBlob(ctx context.Context, acct core.AccountID, sha string) {
	if sha == "" {
		return
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	k := blobKey{acct: acct, sha: sha}
	if n := s.blobPins[k]; n <= 1 {
		delete(s.blobPins, k)
	} else {
		s.blobPins[k] = n - 1
		return
	}
	s.dropOrphanBlobLocked(ctx, acct, sha)
}

// dropOrphanBlob apaga o blob sha somente quando o contador de pinos em memória
// para (acct, sha) é zero E nenhuma mensagem da conta o referencia no banco.
func (s *Syncer) dropOrphanBlob(ctx context.Context, acct core.AccountID, sha string) {
	if sha == "" || s.blobs == nil {
		return
	}
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	if s.blobPins[blobKey{acct: acct, sha: sha}] > 0 {
		return
	}
	s.dropOrphanBlobLocked(ctx, acct, sha)
}

func (s *Syncer) dropOrphanBlobLocked(ctx context.Context, acct core.AccountID, sha string) {
	if sha == "" || s.blobs == nil {
		return
	}
	var refs int
	err := s.db.Read.QueryRowContext(context.WithoutCancel(ctx),
		`SELECT COUNT(*) FROM messages WHERE account_id = ? AND blob_sha256 = ?`, acct, sha,
	).Scan(&refs)
	if err != nil {
		s.log.Warn("falha ao conferir blob órfão; mantido", "account_id", acct, "err", err)
		return
	}
	if refs > 0 {
		return
	}
	if err := s.blobs.Remove(acct, sha); err != nil {
		s.log.Warn("falha ao remover blob órfão", "account_id", acct, "err", err)
		return
	}
	s.log.Warn("blob de resposta IMAP rejeitada removido", "account_id", acct)
}

// strayCatcher recebe as respostas FETCH que o cliente go-imap não associa a
// nenhum comando. Cada conexão tem o seu próprio strayCatcher. Em UID FETCH o
// go-imap roteia pela UID; se o BODY[] chega antes do UID, a resposta vira
// dado unilateral.
type strayCatcher struct {
	mu     sync.Mutex
	active *strayCapture
}

// strayCapture controla as respostas FETCH unilaterais durante um UID FETCH de
// corpos. Quando captureBody é true (lote de 1 UID), captura no máximo 1
// resposta com BODY[] e derruba a conexão com ErrProtocol na segunda ou acima
// de maxResponses respostas. Quando captureBody é false (lote multi-UID),
// drena até maxResponses respostas e sinaliza aborted antes de kill se algum
// literal grande demais derrubar a conexão.
type strayCapture struct {
	s            *Syncer
	ctx          context.Context
	acct         core.AccountID
	captureBody  bool
	want         map[imap.UID]struct{}
	maxResponses int32

	responses atomic.Int32
	bodies    atomic.Int32
	aborted   atomic.Bool

	wg       sync.WaitGroup
	mu       sync.Mutex
	got      *bodyResp
	protoErr error
	closed   bool
}

func (sc *strayCatcher) activate(s *Syncer, ctx context.Context, acct core.AccountID, captureBody bool, want map[imap.UID]struct{}, maxResponses int) *strayCapture {
	if sc == nil {
		return nil
	}
	cp := &strayCapture{
		s:           s,
		ctx:         ctx,
		acct:        acct,
		captureBody: captureBody,
		want:        want,
		// #nosec G115 -- limite interno pequeno, derivado do tamanho do lote
		maxResponses: int32(maxResponses),
	}
	sc.mu.Lock()
	sc.active = cp
	sc.mu.Unlock()
	return cp
}

func (cp *strayCapture) setProtoErr(err error) {
	cp.mu.Lock()
	if cp.protoErr == nil {
		cp.protoErr = err
	}
	cp.mu.Unlock()
}

// errStrayPending: uma captura de resposta FETCH não terminou dentro do prazo.
var errStrayPending = errors.New("mailsync: captura de resposta FETCH ainda em andamento")

// deactivate encerra o acompanhamento do comando, aguarda as goroutines
// despachadas (inclusive drenos) por até d e devolve a única resposta
// capturada (se houver), eventual erro de protocolo e se um dreno abortou.
//
// waitErr não é nil quando alguma goroutine não terminou dentro de d
// (errStrayPending) ou ctx foi cancelado: o chamador NÃO pode concluir que a
// resposta não veio (uma captura ainda pode estar gravando o corpo) e não pode
// seguir como se nada tivesse acontecido, senão o UID seria pulado em silêncio.
// A captura já está fechada, então a goroutine atrasada apaga o próprio blob ao
// terminar e nada é gravado em messages.
func (sc *strayCatcher) deactivate(ctx context.Context, cp *strayCapture, d time.Duration) (got *bodyResp, protoErr error, aborted bool, waitErr error) {
	if sc == nil || cp == nil {
		return nil, nil, false, nil
	}
	sc.mu.Lock()
	if sc.active == cp {
		sc.active = nil
	}
	sc.mu.Unlock()

	// Depois de active = nil (sob sc.mu) nenhum wg.Add novo acontece.
	done := make(chan struct{})
	go func() {
		cp.wg.Wait()
		close(done)
	}()
	var cancel <-chan struct{}
	if ctx != nil {
		cancel = ctx.Done()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		waitErr = errStrayPending
	case <-cancel:
		waitErr = ctx.Err()
	}
	if waitErr != nil {
		// Terminou junto com o prazo: vale o resultado.
		select {
		case <-done:
			waitErr = nil
		default:
		}
	}

	cp.mu.Lock()
	defer cp.mu.Unlock()
	cp.closed = true
	got = cp.got
	cp.got = nil
	return got, cp.protoErr, cp.aborted.Load(), waitErr
}

// dispatch é chamado de forma síncrona por UnilateralDataHandler.Fetch.
// Incrementa cp.wg antes do go para eliminar corridas com deactivate.
func (sc *strayCatcher) dispatch(msg *imapclient.FetchMessageData, g *guardedConn) {
	sc.mu.Lock()
	cp := sc.active
	if cp != nil {
		cp.wg.Add(1)
	}
	sc.mu.Unlock()
	if cp == nil {
		go drainFetchMessage(msg, g, nil)
		return
	}
	go sc.handleActive(cp, msg, g)
}

func (sc *strayCatcher) handleActive(cp *strayCapture, msg *imapclient.FetchMessageData, g *guardedConn) {
	defer cp.wg.Done()

	if cp.responses.Add(1) > cp.maxResponses {
		cp.setProtoErr(fmt.Errorf("%w: respostas FETCH unilaterais acima do teto (%d)", ErrTooManyResults, cp.maxResponses))
		g.kill()
		drainFetchMessage(msg, g, nil)
		return
	}

	if !cp.captureBody {
		onKill := func() { cp.aborted.Store(true) }
		if !drainFetchMessage(msg, g, onKill) {
			cp.aborted.Store(true)
		}
		return
	}

	// Lote de 1 UID: aceita no máximo 1 resposta com BODY[]. Na segunda,
	// falha imediatamente antes de ler ou parsear o literal.
	onBody := func() error {
		if cp.bodies.Add(1) > 1 {
			err := fmt.Errorf("%w: mais de uma resposta com BODY[] em FETCH de 1 UID", ErrProtocol)
			cp.setProtoErr(err)
			return err
		}
		return nil
	}
	r, rerr := cp.s.readBodyResp(cp.ctx, cp.acct, msg, cp.want, g, onBody)
	if rerr != nil {
		cp.setProtoErr(rerr)
		g.kill()
		cp.s.unpinAndDropOrphanBlob(cp.ctx, cp.acct, r.tr.sha)
		return
	}
	if !r.gotBody {
		return
	}

	cp.mu.Lock()
	if !cp.closed && cp.got == nil && cp.protoErr == nil {
		rCopy := r
		cp.got = &rCopy
		cp.mu.Unlock()
		return
	}
	cp.mu.Unlock()
	// Chegou depois do fim da captura ou após erro de protocolo: descarta.
	cp.s.unpinAndDropOrphanBlob(cp.ctx, cp.acct, r.tr.sha)
}

// drainFetchMessage lê e descarta todos os itens de uma resposta FETCH.
// Devolve false se um literal não pôde ser drenado (conexão derrubada).
func drainFetchMessage(msg *imapclient.FetchMessageData, g *guardedConn, beforeKill func()) bool {
	for {
		item := msg.Next()
		if item == nil {
			return true
		}
		if bs, ok := item.(imapclient.FetchItemDataBodySection); ok && bs.Literal != nil {
			if !discardLiteral(bs.Literal, g, beforeKill) {
				return false
			}
		}
	}
}

// fetchChunkMeta busca metadados leves de uids. O lote inteiro tem orçamento
// cumulativo fixo (metaReadBudget) e prazo total (batchTimeout), sem
// renovação a cada resposta. Flags e envelope de cada mensagem são limitados
// (maxFlagsBytesPerMsg + maxEnvelopeBytesPerMsg = 64 KiB); o excedente é
// descartado com log. Respostas não pedidas (UID 0, fora do lote ou
// repetidas) são ignoradas; acima do teto de respostas, a conexão é
// descartada.
func fetchChunkMeta(c *imapConn, caps imap.CapSet, uids []imap.UID, log *slog.Logger) (map[imap.UID]msgMeta, error) {
	want := make(map[imap.UID]struct{}, len(uids))
	for _, u := range uids {
		want[u] = struct{}{}
	}
	c.armFor(metaReadBudget, 0, c.batchTimeout(len(uids), 0))
	cmd := c.Fetch(imap.UIDSetNum(uids...), &imap.FetchOptions{
		UID:          true,
		Flags:        true,
		RFC822Size:   true,
		InternalDate: true,
		Envelope:     true,
		ModSeq:       caps.Has(imap.CapCondStore),
	})
	out := make(map[imap.UID]msgMeta, len(uids))
	responseLimit := len(uids) + maxUnexpectedFetch
	responses := 0
	for {
		msg := cmd.Next()
		if msg == nil {
			break
		}
		responses++
		if responses > responseLimit {
			// Sem cmd.Close(): com a conexão derrubada, drenar o comando
			// poderia esperar um literal que nunca termina.
			_ = c.Close()
			return nil, fmt.Errorf("%w: FETCH de metadados com respostas demais", ErrTooManyResults)
		}
		var m msgMeta
		droppedFlags, envCut := 0, false
		for {
			item := msg.Next()
			if item == nil {
				break
			}
			switch d := item.(type) {
			case imapclient.FetchItemDataUID:
				m.uid = d.UID
			case imapclient.FetchItemDataFlags:
				m.flags, droppedFlags = capFlags(flagsToStrings(d.Flags), maxFlagsBytesPerMsg)
			case imapclient.FetchItemDataRFC822Size:
				m.size = d.Size
			case imapclient.FetchItemDataInternalDate:
				m.internalDate = d.Time
			case imapclient.FetchItemDataEnvelope:
				m.env, envCut = capEnvelope(d.Envelope, maxEnvelopeBytesPerMsg)
			case imapclient.FetchItemDataModSeq:
				m.modSeq = d.ModSeq
			case imapclient.FetchItemDataBodySection:
				if d.Literal != nil {
					c.guard.kill()
					_, _ = io.Copy(io.Discard, d.Literal)
					_ = c.Close()
					return nil, fmt.Errorf("%w: literal BODY inesperado em FETCH de metadados", ErrProtocol)
				}
			}
		}
		if m.uid == 0 {
			continue
		}
		if _, ok := want[m.uid]; !ok {
			continue
		}
		if _, dup := out[m.uid]; dup {
			continue
		}
		if m.size < 0 {
			m.size = 0
		}
		if droppedFlags > 0 || envCut {
			log.Warn("metadados acima do teto por mensagem descartados",
				"uid", uint32(m.uid), "count", droppedFlags, "envelope_cortado", envCut)
		}
		out[m.uid] = m
	}
	if err := cmd.Close(); err != nil {
		return nil, c.cmdErr("fetch metadados", err)
	}
	c.idle()
	return out, nil
}

// capFlags limita as flags de uma mensagem a maxBytes (soma dos tamanhos).
// Abaixo do teto devolve a própria lista; acima, mantém primeiro as flags de
// sistema (\Seen, \Flagged...) e depois as palavras-chave que couberem.
// Devolve também quantas flags foram descartadas.
func capFlags(flags []string, maxBytes int) ([]string, int) {
	total := 0
	for _, f := range flags {
		total += len(f) + 1
	}
	if total <= maxBytes {
		return flags, 0
	}
	out := make([]string, 0, 16)
	used := 0
	take := func(system bool) {
		for _, f := range flags {
			if strings.HasPrefix(f, `\`) != system {
				continue
			}
			if cost := len(f) + 1; used+cost <= maxBytes {
				used += cost
				out = append(out, f)
			}
		}
	}
	take(true)
	take(false)
	return out, len(flags) - len(out)
}

// capEnvelope copia do envelope só os campos que o Carteiro usa (Date,
// MessageID, From[0], Subject, To e Cc), sem passar de maxBytes. Devolve
// também se algo foi cortado por causa do teto.
func capEnvelope(env *imap.Envelope, maxBytes int) (*imap.Envelope, bool) {
	if env == nil {
		return nil, false
	}
	out := &imap.Envelope{Date: env.Date}
	budget := maxBytes
	cut := false

	if n := len(env.MessageID); n > 0 {
		if n <= maxMessageIDBytes && n <= budget {
			out.MessageID = env.MessageID
			budget -= n
		} else {
			cut = true // um Message-ID cortado seria outro identificador
		}
	}
	if len(env.From) > 0 {
		// Só From[0] é usado (applyEnvelope).
		from, fromCut := takeAddrs(env.From[:1], &budget)
		out.From = from
		cut = cut || fromCut
	}
	subject := env.Subject
	if len(subject) > maxSubjectBytes {
		subject = truncateUTF8(subject, maxSubjectBytes)
		cut = true
	}
	if len(subject) > budget {
		subject = truncateUTF8(subject, budget)
		cut = true
	}
	out.Subject = subject
	budget -= len(subject)

	to, toCut := takeAddrs(env.To, &budget)
	out.To = to
	cc, ccCut := takeAddrs(env.Cc, &budget)
	out.Cc = cc
	return out, cut || toCut || ccCut
}

// takeAddrs copia endereços enquanto couberem em *budget bytes.
func takeAddrs(in []imap.Address, budget *int) ([]imap.Address, bool) {
	var out []imap.Address
	for i := range in {
		cost := len(in[i].Name) + len(in[i].Mailbox) + len(in[i].Host) + addrOverheadBytes
		if cost > *budget {
			return out, true
		}
		*budget -= cost
		out = append(out, in[i])
	}
	return out, false
}

// truncateUTF8 corta s em no máximo n bytes sem partir um caractere UTF-8.
func truncateUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// capReader devolve errLiteralOverflow assim que mais de max bytes forem lidos.
type capReader struct {
	r   io.Reader
	max int64
	n   int64
}

var errLiteralOverflow = errors.New("mailsync: literal excedeu MaxMessageBytes")

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		return n, errLiteralOverflow
	}
	return n, err
}

// teeResult é o resultado de teeBlobAndParse.
type teeResult struct {
	sha      string
	size     int64
	parsed   *mimex.Parsed
	putErr   error
	parseErr error
	tooLarge bool  // literal acima de MaxMessageBytes: nada foi persistido
	declared int64 // tamanho anunciado do literal (quando conhecido)
	aborted  bool  // o literal não foi lido até o fim: a conexão foi derrubada
}

// teeBlobAndParse faz uma única passada pelos bytes vindos do servidor: grava
// no blob (zstd + age + sha256) e interpreta com mimex.ParseContext em paralelo
// via io.Pipe, sem nunca decifrar o blob. O literal é limitado com
// io.LimitReader(r, MaxMessageBytes+1): se passar do limite, blob.Put falha
// (removendo o temporário) e o resultado sai com tooLarge=true.
func (s *Syncer) teeBlobAndParse(ctx context.Context, acct core.AccountID, r io.Reader) teeResult {
	maxBytes := s.opt.MaxMessageBytes
	var declared int64
	if lr, ok := r.(interface{ Size() int64 }); ok {
		declared = lr.Size()
		if declared > maxBytes {
			// Nem começa a ler: o chamador descarta a conexão.
			return teeResult{tooLarge: true, declared: declared}
		}
	}

	pr, pw := io.Pipe()
	type parseRes struct {
		p   *mimex.Parsed
		err error
	}
	done := make(chan parseRes, 1)
	go func() {
		p, err := mimex.ParseContext(ctx, pr, s.opt.Limits)
		// Drena a sobra (limitada a MaxMessageBytes+1) para que o TeeReader do
		// blob.Put nunca bloqueie.
		_, _ = io.Copy(io.Discard, pr)
		_ = pr.Close()
		done <- parseRes{p: p, err: err}
	}()

	limited := &capReader{r: io.LimitReader(r, maxBytes+1), max: maxBytes}
	tee := io.TeeReader(limited, pw)
	sha, size, putErr := s.blobs.Put(ctx, acct, tee)
	if putErr == nil && sha != "" {
		s.pinBlob(acct, sha)
		if !s.blobs.Has(acct, sha) {
			// Janela rara: outra goroutine apagou um blob deduplicado entre o
			// os.Stat em blobs.Put e pinBlob. Não persiste referência quebrada.
			s.unpinBlob(acct, sha)
			sha = ""
			putErr = errors.New("mailsync: blob deduplicado removido durante a gravação")
		}
	}
	_ = pw.CloseWithError(putErr)

	res := <-done
	if errors.Is(putErr, errLiteralOverflow) {
		if declared < limited.n {
			declared = limited.n
		}
		return teeResult{tooLarge: true, declared: declared}
	}
	return teeResult{
		sha:      sha,
		size:     size,
		parsed:   res.p,
		putErr:   putErr,
		parseErr: res.err,
		declared: declared,
	}
}

func (s *Syncer) ingestTooLarge(ctx context.Context, acct core.AccountID, folderID int64, meta msgMeta) error {
	msg := core.Message{
		AccountID: acct,
		FolderID:  folderID,
		UID:       uint32(meta.uid),
		Date:      meta.internalDate,
		Size:      meta.size,
		Flags:     appendUniqueFlag(meta.flags, FlagTooLarge),
		AIStatus:  core.AISkipped,
	}
	applyEnvelope(&msg, meta.env)
	if msg.Date.IsZero() {
		msg.Date = s.opt.Clock.Now()
	}
	msg.ThreadKey = deriveThreadKey(msg.MessageIDHeader, "", nil, msg.Subject)

	var msgID core.MessageID
	var created bool
	err := s.db.Tx(ctx, func(tx *store.Tx) error {
		var err error
		msgID, created, err = tx.Messages().Upsert(ctx, &msg)
		if err != nil {
			return err
		}
		if err := markTooLargeTx(ctx, tx, msgID); err != nil {
			return err
		}
		if created {
			if err := tx.Texts().Put(ctx, store.MessageText{
				MessageID: msgID,
				Subject:   msg.Subject,
				From:      msg.From.String(),
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if created && s.sink != nil {
		if err := s.sink.Ingested(ctx, msgID); err != nil {
			return err
		}
	}
	return nil
}

func (s *Syncer) persistParsedMessage(
	ctx context.Context,
	acct core.AccountID,
	folderID int64,
	uid imap.UID,
	flags []string,
	size int64,
	internalDate time.Time,
	env *imap.Envelope,
	sha string,
	parsed *mimex.Parsed,
	parseErr error,
) (core.MessageID, bool, error) {
	msg := core.Message{
		AccountID:  acct,
		FolderID:   folderID,
		UID:        uint32(uid),
		Date:       internalDate,
		Size:       size,
		Flags:      flags,
		BlobSHA256: sha,
		AIStatus:   core.AIPending,
	}

	var bodyText string
	var atts []store.Attachment

	if parsed != nil && parseErr == nil {
		msg.MessageIDHeader = parsed.MessageID
		msg.From = parsed.From
		msg.To = parsed.To
		msg.Cc = parsed.Cc
		msg.Subject = parsed.Subject
		if !parsed.Date.IsZero() {
			msg.Date = parsed.Date
		}
		msg.IsBulk = parsed.Bulk.IsBulk()
		msg.HasAttachments = len(parsed.Attachments) > 0
		bodyText = parsed.Text
		msg.Snippet = makeSnippet(bodyText, 200)
		msg.ThreadKey = deriveThreadKey(parsed.MessageID, parsed.InReplyTo, parsed.References, parsed.Subject)

		if len(parsed.Attachments) > 0 {
			atts = make([]store.Attachment, len(parsed.Attachments))
			for i, a := range parsed.Attachments {
				atts[i] = store.Attachment{
					PartPath:  a.PartPath,
					Filename:  a.Filename,
					MIME:      a.MIME,
					Size:      a.Size,
					SHA256:    a.SHA256,
					Inline:    a.Inline,
					ContentID: a.ContentID,
				}
			}
		}
	} else {
		// Se o MIME excedeu limites ou estava corrompido, guarda o blob e metadados do envelope.
		applyEnvelope(&msg, env)
		msg.ThreadKey = deriveThreadKey(msg.MessageIDHeader, "", nil, msg.Subject)
		if parseErr != nil {
			msg.AIStatus = core.AISkipped
			s.log.Warn("falha ao interpretar MIME; metadados preservados",
				"account_id", acct, "folder_id", folderID, "err", parseErr)
		}
	}
	if msg.Date.IsZero() {
		msg.Date = s.opt.Clock.Now()
	}

	var msgID core.MessageID
	var created bool
	err := s.db.Tx(ctx, func(tx *store.Tx) error {
		var err error
		msgID, created, err = tx.Messages().Upsert(ctx, &msg)
		if err != nil {
			return err
		}
		if !created {
			return nil
		}
		if err := tx.Texts().Put(ctx, store.MessageText{
			MessageID: msgID,
			Subject:   msg.Subject,
			From:      msg.From.String(),
			Body:      bodyText,
		}); err != nil {
			return err
		}
		if len(atts) > 0 {
			if err := tx.Attachments().Replace(ctx, msgID, atts); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, false, err
	}
	// O Sink é notificado por fetchBodies, em ordem de UID decrescente.
	return msgID, created, nil
}

func (s *Syncer) reconnectBackoff(attempt int) time.Duration {
	if attempt <= 0 {
		attempt = 1
	}
	d := s.opt.BackoffBase
	for i := 1; i < attempt && d < s.opt.BackoffMax; i++ {
		d *= 2
	}
	if d > s.opt.BackoffMax {
		d = s.opt.BackoffMax
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	// #nosec G404 -- jitter de nova tentativa, sem uso criptográfico
	return half + time.Duration(rand.Float64()*float64(d-half))
}

func applyEnvelope(msg *core.Message, env *imap.Envelope) {
	if env == nil {
		return
	}
	if env.Subject != "" {
		msg.Subject = env.Subject
	}
	if !env.Date.IsZero() {
		msg.Date = env.Date
	}
	if env.MessageID != "" {
		mid := env.MessageID
		if !strings.HasPrefix(mid, "<") {
			mid = "<" + mid + ">"
		}
		msg.MessageIDHeader = mid
	}
	if len(env.From) > 0 {
		msg.From = core.Address{Name: env.From[0].Name, Email: env.From[0].Addr()}
	}
	if len(env.To) > 0 {
		msg.To = convertIMAPAddrs(env.To)
	}
	if len(env.Cc) > 0 {
		msg.Cc = convertIMAPAddrs(env.Cc)
	}
}

func convertIMAPAddrs(in []imap.Address) []core.Address {
	out := make([]core.Address, 0, len(in))
	for i := range in {
		email := in[i].Addr()
		if email == "" {
			continue
		}
		out = append(out, core.Address{Name: in[i].Name, Email: email})
	}
	return out
}

func deriveThreadKey(msgID, inReplyTo string, refs []string, subject string) string {
	if len(refs) > 0 && refs[0] != "" {
		return refs[0]
	}
	if inReplyTo != "" {
		return inReplyTo
	}
	if msgID != "" {
		return msgID
	}
	normSubj := strings.ToLower(strings.TrimSpace(subject))
	for {
		trimmed := normSubj
		for _, pref := range []string{"re:", "fwd:", "fw:", "enc:", "res:"} {
			if strings.HasPrefix(trimmed, pref) {
				trimmed = strings.TrimSpace(trimmed[len(pref):])
			}
		}
		if trimmed == normSubj {
			break
		}
		normSubj = trimmed
	}
	return normSubj
}

func makeSnippet(text string, maxRunes int) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= maxRunes {
		return text
	}
	n := 0
	for i := range text {
		if n == maxRunes {
			return strings.TrimSpace(text[:i])
		}
		n++
	}
	return text
}

func flagsToStrings(flags []imap.Flag) []string {
	if len(flags) == 0 {
		return nil
	}
	out := make([]string, len(flags))
	for i, f := range flags {
		out[i] = string(f)
	}
	return out
}

func hasMailboxAttr(attrs []imap.MailboxAttr, want imap.MailboxAttr) bool {
	for _, a := range attrs {
		if strings.EqualFold(string(a), string(want)) {
			return true
		}
	}
	return false
}

func firstSpecialUse(attrs []imap.MailboxAttr) string {
	for _, a := range attrs {
		switch strings.ToLower(string(a)) {
		case "\\all":
			return string(imap.MailboxAttrAll)
		case "\\archive":
			return string(imap.MailboxAttrArchive)
		case "\\drafts":
			return string(imap.MailboxAttrDrafts)
		case "\\flagged":
			return string(imap.MailboxAttrFlagged)
		case "\\important":
			return string(imap.MailboxAttrImportant)
		case "\\junk":
			return string(imap.MailboxAttrJunk)
		case "\\sent":
			return string(imap.MailboxAttrSent)
		case "\\trash":
			return string(imap.MailboxAttrTrash)
		}
	}
	return ""
}

func fetchCaps(c *imapConn) imap.CapSet {
	c.arm(cmdReadBudget)
	if caps, err := c.Capability().Wait(); err == nil && len(caps) > 0 {
		return caps
	}
	return c.Caps()
}

func sortUIDsDesc(uids []imap.UID) {
	sort.Slice(uids, func(i, j int) bool { return uids[i] > uids[j] })
}
