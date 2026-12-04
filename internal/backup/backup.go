package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
)

// JobKind é o kind do job de backup; ScheduleName é o nome do periódico.
const (
	JobKind      = "backup.run"
	ScheduleName = "backup.weekly"
)

// Target é um destino de backup (local ou Google Drive). Chaves usam "/".
type Target interface {
	Name() string
	Has(ctx context.Context, key string) (bool, error)
	Put(ctx context.Context, key string, r io.Reader, size int64) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	List(ctx context.Context, prefix string) ([]string, error)
	Delete(ctx context.Context, key string) error
}

// Keys é a interface mínima do cofre (internal/secrets.Vault) usada pelo backup.
// Se a implementação também expuser SigningPublicKey() (ed25519.PublicKey, error),
// esse método é usado automaticamente.
type Keys interface {
	LocalIdentity() (*age.X25519Identity, error)
	SigningKey() (ed25519.PrivateKey, error)
	DeriveKey(purpose string, acct core.AccountID) ([]byte, error)
}

var _ Keys = (*secrets.Vault)(nil)

type signingPublicKeyer interface {
	SigningPublicKey() (ed25519.PublicKey, error)
}

// targetIdentifier é uma interface opcional implementada por destinos (local e
// Drive) para identificar o destino físico em backup_state e, no Drive, validar
// a pasta raiz uma vez por execução.
type targetIdentifier interface {
	TargetID(ctx context.Context, root string) (string, error)
}

// autoSkipWindow é a janela dentro da qual uma execução automática (não manual)
// pula um (destino, conta) cujo último backup ok terminou recentemente.
const autoSkipWindow = 12 * time.Hour

// exportedSettingKeys é a lista fixa (allowlist) de chaves não sensíveis da
// tabela settings exportadas no meta JSONL (nunca tokens, CSRF, ics ou chaves).
var exportedSettingKeys = []string{
	"triage.taxonomy",
}

// Options configura o Runner.
type Options struct {
	// Root é a pasta raiz no destino (padrão "Carteiro").
	Root string
	// SkipRecentWithin: a execução automática pula o par destino/conta com
	// backup ok há menos que isto (padrão 12 h). Com intervalos curtos, use
	// menos que o intervalo, senão uma execução sim, outra não é pulada.
	SkipRecentWithin time.Duration
	// Recipient é a chave pública age de backup (cifra manifestos e meta).
	Recipient age.Recipient
	// SigningPublicKey é a chave pública Ed25519 conhecida (guardada offline no
	// setup; ver ParseSigningPublicKey). Sem cofre, é obrigatória para Verify e
	// Restore (senão ErrSigningKeyRequired). Com cofre, precisa coincidir com a
	// chave do cofre. A chave declarada em repo.json nunca a substitui.
	SigningPublicKey ed25519.PublicKey
	// TrustRepoSigningKey aceita, sem cofre e sem SigningPublicKey, a chave
	// declarada no repo.json do destino (confiança no primeiro uso). Quem
	// controla o destino pode forjar backups nesse modo; registra aviso no log.
	TrustRepoSigningKey bool
	// KeepWeekly e KeepMonthly definem a retenção (padrão 4 semanais + 3 mensais).
	KeepWeekly  int
	KeepMonthly int
	// VerifySample é o número de objetos sorteados em Verify (padrão 20).
	VerifySample int
	// MaxMessageBytes é o teto de reserva em bytes para objetos cujo Size
	// assinado no manifesto seja <= 0 (vem de [sync] max_message_mb; padrão 50 MiB).
	MaxMessageBytes int64
	// Clock é a fonte de tempo (padrão scheduler.RealClock{}).
	Clock scheduler.Clock
	// Logger recebe logs estruturados apenas com campos permitidos.
	Logger *slog.Logger
	// OnResult é chamado ao fim de cada execução (destino, conta) para notificação.
	OnResult func(core.BackupRun)
	// OnSnapshotSelected é chamado em RestoreWithResult após verificar a
	// assinatura e o anti-rollback do snapshot escolhido e antes de gravar
	// qualquer arquivo em disco.
	OnSnapshotSelected func(seq int64, createdAt time.Time)
	// OnManifestRejected é chamado quando selectLatestManifest ignora um
	// manifesto inválido (assinatura, conta, versão ou nome divergente), antes
	// de gravar qualquer arquivo em disco.
	OnManifestRejected func(snapshotID string, err error)
	// ExtractAttachments extrai anexos do .eml na restauração legível (ligado ao mimex pelo lead).
	ExtractAttachments func(eml io.Reader) ([]ExtractedAttachment, error)
	// SanitizeFilename sanitiza nomes de anexos na restauração legível.
	SanitizeFilename func(name string) string
	// TempDir é o diretório para arquivos temporários cifrados (padrão os.TempDir()).
	TempDir string
}

// Runner executa backups, verificações e restaurações.
type Runner struct {
	db    *store.DB
	blobs *blob.Store
	keys  Keys
	opt   Options

	targetsMu sync.RWMutex
	targets   []Target

	// locks serializa, por (destino, conta), coleta de entradas, envio de
	// objetos, gravação do manifesto, retenção, coleta de órfãos, verificação
	// e restauração (canal de capacidade 1 = mutex que respeita o cancelamento
	// do contexto).
	locksMu sync.Mutex
	locks   map[targetAccountKey]chan struct{}
}

type targetAccountKey struct {
	target  string
	account string
}

// NewRunner cria o Runner. keys aceita *secrets.Vault ou qualquer implementação
// da interface Keys (útil em testes).
func NewRunner(db *store.DB, blobs *blob.Store, keys Keys, targets []Target, opt Options) *Runner {
	if opt.Root == "" {
		opt.Root = DefaultRoot
	}
	if opt.KeepWeekly <= 0 {
		opt.KeepWeekly = 4
	}
	if opt.KeepMonthly <= 0 {
		opt.KeepMonthly = 3
	}
	if opt.VerifySample <= 0 {
		opt.VerifySample = 20
	}
	if opt.SkipRecentWithin <= 0 {
		opt.SkipRecentWithin = autoSkipWindow
	}
	if opt.MaxMessageBytes <= 0 {
		opt.MaxMessageBytes = defaultMaxObjectPlainBytes
	}
	if opt.Clock == nil {
		opt.Clock = scheduler.RealClock{}
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	return &Runner{
		db:      db,
		blobs:   blobs,
		keys:    keys,
		targets: append([]Target(nil), targets...),
		opt:     opt,
		locks:   make(map[targetAccountKey]chan struct{}),
	}
}

func (r *Runner) objectPlainLimit(signedSize int64) int64 {
	if signedSize > 0 && signedSize < 1<<62 {
		return signedSize
	}
	if r.opt.MaxMessageBytes > 0 && r.opt.MaxMessageBytes < 1<<62 {
		return r.opt.MaxMessageBytes
	}
	return defaultMaxObjectPlainBytes
}

// lockTargetAccount adquire o lock exclusivo de (destino, conta) e devolve a
// função de liberação. Enquanto espera, respeita o cancelamento de ctx.
func (r *Runner) lockTargetAccount(ctx context.Context, target, account string) (func(), error) {
	k := targetAccountKey{target: target, account: account}
	r.locksMu.Lock()
	if r.locks == nil {
		r.locks = make(map[targetAccountKey]chan struct{})
	}
	ch, ok := r.locks[k]
	if !ok {
		ch = make(chan struct{}, 1)
		r.locks[k] = ch
	}
	r.locksMu.Unlock()

	select {
	case ch <- struct{}{}:
		return func() { <-ch }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SetTargets troca os destinos em uso (ex.: Drive reconectado com o daemon
// ligado). Vale a partir da próxima conta processada.
func (r *Runner) SetTargets(targets []Target) {
	r.targetsMu.Lock()
	defer r.targetsMu.Unlock()
	r.targets = append([]Target(nil), targets...)
}

func (r *Runner) currentTargets() []Target {
	r.targetsMu.RLock()
	defer r.targetsMu.RUnlock()
	return append([]Target(nil), r.targets...)
}

func (r *Runner) now() time.Time {
	return r.opt.Clock.Now().UTC()
}

func (r *Runner) root() string {
	if r.opt.Root == "." {
		return ""
	}
	return strings.Trim(r.opt.Root, "/")
}

func (r *Runner) accountPrefix(username string) string {
	return joinKey(r.root(), username)
}

func (r *Runner) objectKey(username, hmacHex string) string {
	return joinKey(r.accountPrefix(username), "objects", hmacHex[:2], hmacHex+blob.Ext)
}

// Handle é o job "backup.run". Execuções automáticas (sem {"manual": true} no
// payload) pulam destinos/contas cujo último backup ok terminou há menos de 12 h.
func (r *Runner) Handle(ctx context.Context, job scheduler.Job) error {
	var p struct {
		Manual bool `json:"manual"`
	}
	if len(job.Payload) > 0 {
		_ = json.Unmarshal(job.Payload, &p)
	}
	_, err := r.run(ctx, !p.Manual)
	return err
}

// HandleWeekly é o handler periódico ("backup.weekly", 168h) registrado pelo lead.
func (r *Runner) HandleWeekly(ctx context.Context, job scheduler.Job) error {
	return r.Handle(ctx, job)
}

// Run faz o backup incremental de todas as contas habilitadas em todos os destinos.
// Uma falha num destino não impede os demais; cada resultado é entregue a Options.OnResult.
func (r *Runner) Run(ctx context.Context) ([]core.BackupRun, error) {
	return r.run(ctx, false)
}

func (r *Runner) run(ctx context.Context, skipRecent bool) ([]core.BackupRun, error) {
	if r.db == nil || r.blobs == nil {
		return nil, fmt.Errorf("%w: store ou blobs ausentes", core.ErrInvalid)
	}
	if isNilKeys(r.keys) {
		return nil, core.ErrLocked
	}
	if r.opt.Recipient == nil {
		return nil, fmt.Errorf("%w: destinatário age de backup não configurado", core.ErrInvalid)
	}
	localID, err := r.keys.LocalIdentity()
	if err != nil {
		return nil, err
	}
	signingKey, err := r.keys.SigningKey()
	if err != nil {
		return nil, err
	}
	signingPub, err := getSigningPublicKey(r.keys)
	if err != nil {
		return nil, err
	}
	recipients := dedupRecipients(r.opt.Recipient, localID.Recipient())

	accts, err := r.db.Accounts().List(ctx)
	if err != nil {
		return nil, err
	}

	checkedTargets := make(map[any]string)
	resolveTargetID := func(ctx context.Context, t Target) (string, error) {
		ti, ok := t.(targetIdentifier)
		if !ok {
			return "", nil
		}
		comparable := reflect.TypeOf(t).Comparable()
		if comparable {
			if id, seen := checkedTargets[t]; seen {
				return id, nil
			}
		}
		id, err := ti.TargetID(ctx, r.root())
		if err != nil {
			return "", err
		}
		if comparable {
			checkedTargets[t] = id
		}
		return id, nil
	}

	var runs []core.BackupRun
	var allErrs []error
	var interruptedErr error
	firstEnabled := true

	for _, acct := range accts {
		if !acct.Enabled {
			continue
		}
		if err := ctx.Err(); err != nil {
			if interruptedErr == nil {
				interruptedErr = err
			}
			break
		}
		if !core.ValidUsername(acct.Username) {
			allErrs = append(allErrs, fmt.Errorf("%w: nome de usuário inválido para conta %d", core.ErrInvalid, acct.ID))
			continue
		}
		includeGlobal := firstEnabled
		firstEnabled = false

		dedupKey, err := r.keys.DeriveKey(dedupPurpose, acct.ID)
		if err != nil {
			allErrs = append(allErrs, err)
			continue
		}
		baseSeq, err := r.nextAccountSeq(ctx, acct.Username)
		if err != nil {
			clear(dedupKey)
			allErrs = append(allErrs, err)
			continue
		}

		for _, t := range r.currentTargets() {
			if t == nil {
				continue
			}
			if err := ctx.Err(); err != nil {
				if interruptedErr == nil {
					interruptedErr = err
				}
				break
			}
			if skipRecent {
				if recent, rerr := r.hasRecentOKRun(ctx, t.Name(), acct.Username, r.opt.SkipRecentWithin); rerr == nil && recent {
					r.opt.Logger.Info("backup automático pulado (concluído há pouco)",
						"within", r.opt.SkipRecentWithin,
						"target", t.Name(),
						"account_id", acct.ID,
					)
					continue
				}
			}
			run := r.runAccountTarget(ctx, t, acct, baseSeq, includeGlobal, dedupKey, localID, signingKey, signingPub, recipients, resolveTargetID)
			runs = append(runs, run)
			switch run.Status {
			case core.BackupFailed:
				allErrs = append(allErrs, fmt.Errorf("backup %s/%s: %s", run.Target, run.Account, run.Error))
			case core.BackupInterrupted:
				if interruptedErr == nil {
					if cerr := ctx.Err(); cerr != nil {
						interruptedErr = cerr
					} else {
						interruptedErr = context.Canceled
					}
				}
			}
			if r.opt.OnResult != nil {
				r.opt.OnResult(run)
			}
		}
		clear(dedupKey)
	}

	if interruptedErr != nil {
		allErrs = append(allErrs, interruptedErr)
	}
	return runs, errors.Join(allErrs...)
}

func (r *Runner) runAccountTarget(
	ctx context.Context,
	t Target,
	acct core.Account,
	baseSeq int64,
	includeGlobal bool,
	dedupKey []byte,
	localID *age.X25519Identity,
	signingKey ed25519.PrivateKey,
	signingPub ed25519.PublicKey,
	recipients []age.Recipient,
	resolveTargetID func(context.Context, Target) (string, error),
) core.BackupRun {
	start := r.now()

	failEarly := func(seq int64, err error) core.BackupRun {
		fin := r.now()
		if errors.Is(ctx.Err(), context.Canceled) {
			r.opt.Logger.Info("backup interrompido; continua de onde parou na próxima execução",
				"target", t.Name(),
				"account_id", acct.ID,
				"new", 0,
			)
			return core.BackupRun{
				Target:     t.Name(),
				Account:    acct.Username,
				Seq:        seq,
				StartedAt:  start,
				FinishedAt: fin,
				Status:     core.BackupInterrupted,
				Error:      interruptedText,
			}
		}
		r.opt.Logger.Warn("backup falhou",
			"target", t.Name(),
			"account_id", acct.ID,
			"dur_ms", fin.Sub(start).Milliseconds(),
			"err", err,
		)
		return core.BackupRun{
			Target:     t.Name(),
			Account:    acct.Username,
			Seq:        seq,
			StartedAt:  start,
			FinishedAt: fin,
			Status:     core.BackupFailed,
			Error:      err.Error(),
		}
	}

	// Lock exclusivo de (destino, conta) cobrindo coleta de entradas, cálculo
	// de seq, envio, manifesto, retenção e coleta de órfãos: garante que uma
	// execução atrasada nunca grave entradas obsoletas com Seq maior e que o GC
	// nunca rode enquanto outra execução envia ou lê objetos.
	unlock, lockErr := r.lockTargetAccount(ctx, t.Name(), acct.Username)
	if lockErr != nil {
		return failEarly(baseSeq, lockErr)
	}
	defer unlock()

	// Sob o lock, garante seq estritamente maior que o de qualquer execução
	// anterior neste destino (duas Run concorrentes calculam o mesmo baseSeq
	// antes de chegar aqui). Em erro do SQLite, falha fechado.
	seq, seqErr := r.serializedSeq(ctx, t.Name(), acct.Username, baseSeq)
	if seqErr != nil {
		return failEarly(baseSeq, seqErr)
	}

	entries, objMap, collectErr := r.collectAccountEntries(ctx, acct, dedupKey)
	if collectErr != nil {
		return failEarly(seq, collectErr)
	}

	run := core.BackupRun{
		Target:    t.Name(),
		Account:   acct.Username,
		Seq:       seq,
		StartedAt: start,
		Objects:   len(objMap),
		Status:    core.BackupRunning,
	}
	// Sob o lock, nenhuma outra execução deste destino/conta está viva: linhas
	// "running" são de um desligamento que não conseguiu gravar o fim.
	r.closeStaleRuns(ctx, t.Name(), acct.Username)
	runID, err := r.insertBackupRun(ctx, run)
	if err == nil {
		run.ID = runID
	}

	snapID, uploaded, totalBytes, runErr := r.executeTargetBackup(
		ctx, t, acct, seq, includeGlobal, entries, objMap, localID, signingKey, signingPub, recipients,
		resolveTargetID,
		func(n int, size int64) { r.updateRunProgress(ctx, run.ID, n, size) },
	)

	run.FinishedAt = r.now()
	run.Snapshot = snapID
	run.Uploaded = uploaded
	run.Bytes = totalBytes
	switch {
	case runErr != nil && errors.Is(ctx.Err(), context.Canceled):
		// Desligamento no meio do envio: o que já foi enviado está registrado.
		run.Status = core.BackupInterrupted
		run.Error = interruptedText
		r.opt.Logger.Info("backup interrompido; continua de onde parou na próxima execução",
			"target", t.Name(),
			"account_id", acct.ID,
			"new", run.Uploaded,
		)
	case runErr != nil:
		run.Status = core.BackupFailed
		run.Error = runErr.Error()
		r.opt.Logger.Warn("backup falhou",
			"target", t.Name(),
			"account_id", acct.ID,
			"dur_ms", run.FinishedAt.Sub(start).Milliseconds(),
			"err", runErr,
		)
	default:
		run.Status = core.BackupOK
		r.opt.Logger.Info("backup concluído",
			"target", t.Name(),
			"account_id", acct.ID,
			"count", run.Objects,
			"new", run.Uploaded,
			"bytes", run.Bytes,
			"dur_ms", run.FinishedAt.Sub(start).Milliseconds(),
		)
	}

	if run.ID != 0 {
		// Grava o fim mesmo com o ctx cancelado pelo desligamento.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalWriteTimeout)
		defer cancel()
		_ = r.finishBackupRun(fctx, run)
	}
	return run
}

const (
	interruptedText   = "interrompido pelo desligamento; continua de onde parou"
	finalWriteTimeout = 5 * time.Second
	// uploadBatch é de quantos em quantos objetos o progresso é gravado.
	uploadBatch = 50
)

// maxParallelUploads limita os envios simultâneos, qualquer que seja o destino.
const maxParallelUploads = 8

// targetParallelism devolve quantos envios simultâneos o destino aceita. Só
// destinos que declaram Parallelism() (o Drive, onde a espera é de rede) usam
// mais de um.
func targetParallelism(t Target) int {
	p, ok := t.(interface{ Parallelism() int })
	if !ok {
		return 1
	}
	return max(1, min(p.Parallelism(), maxParallelUploads))
}

type uploadItem struct{ key, path string }

type uploadResult struct {
	key  string
	size int64
	err  error
}

// uploadAll envia os itens com até n envios simultâneos. O canal fecha quando
// todos os envios terminaram; quem chama precisa lê-lo até o fim. stop impede
// novos envios e cancela os em andamento (pode ser chamado mais de uma vez).
func uploadAll(ctx context.Context, t Target, items []uploadItem, n int) (<-chan uploadResult, context.CancelFunc) {
	uctx, stop := context.WithCancel(ctx)
	jobs := make(chan uploadItem)
	results := make(chan uploadResult)
	go func() {
		defer close(jobs)
		for _, it := range items {
			select {
			case jobs <- it:
			case <-uctx.Done():
				return
			}
		}
	}()
	var wg sync.WaitGroup
	for range min(n, max(1, len(items))) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				if uctx.Err() != nil {
					return
				}
				size, err := putFile(uctx, t, it)
				results <- uploadResult{key: it.key, size: size, err: err}
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	return results, stop
}

func putFile(ctx context.Context, t Target, it uploadItem) (int64, error) {
	f, err := os.Open(it.path)
	if err != nil {
		return 0, fmt.Errorf("abrir blob local: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := t.Put(ctx, it.key, f, fi.Size()); err != nil {
		return 0, fmt.Errorf("enviar objeto: %w", err)
	}
	return fi.Size(), nil
}

// closeStaleRuns encerra execuções que ficaram "running" (desligamento abrupto).
func (r *Runner) closeStaleRuns(ctx context.Context, target, account string) {
	if _, err := r.db.ExecContext(ctx,
		`UPDATE backup_runs SET status = ?, error = ?, finished_at = ? WHERE target = ? AND account = ? AND status = ?`,
		core.BackupInterrupted, interruptedText, r.now().UTC().UnixMilli(), target, account, core.BackupRunning); err != nil {
		r.opt.Logger.Warn("backup: encerrar execuções antigas", "target", target, "err", err)
	}
}

// updateRunProgress mostra o andamento na tela de backups.
func (r *Runner) updateRunProgress(ctx context.Context, id int64, uploaded int, size int64) {
	if id == 0 {
		return
	}
	_, _ = r.db.ExecContext(ctx, `UPDATE backup_runs SET uploaded = ?, bytes = ? WHERE id = ?`, uploaded, size, id)
}

func (r *Runner) executeTargetBackup(
	ctx context.Context,
	t Target,
	acct core.Account,
	seq int64,
	includeGlobal bool,
	entries []ManifestEntry,
	objMap map[string]string,
	localID *age.X25519Identity,
	signingKey ed25519.PrivateKey,
	signingPub ed25519.PublicKey,
	recipients []age.Recipient,
	resolveTargetID func(context.Context, Target) (string, error),
	progress func(uploaded int, bytes int64),
) (snapID string, uploaded int, totalBytes int64, err error) {
	var targetID string
	if resolveTargetID != nil {
		targetID, err = resolveTargetID(ctx, t)
		if err != nil {
			return "", 0, 0, fmt.Errorf("identificar destino: %w", err)
		}
	}

	repo, repoCreated, err := ensureRepoAt(ctx, t, r.root(), r.opt.Recipient, signingPub, r.now())
	if err != nil {
		return "", 0, 0, fmt.Errorf("repo.json: %w", err)
	}
	if targetID != "" {
		// O caminho sozinho não basta: um disco externo desmontado deixa a pasta
		// vazia, o backup cria outro repo.json ali, e o disco remontado depois
		// tem outro conteúdo no mesmo caminho. A data do repo.json distingue.
		targetID += "|" + repo.CreatedAt.UTC().Format(time.RFC3339Nano)
	}

	prevTargetID, err := r.targetStateID(ctx, t.Name(), acct.Username)
	if err != nil {
		return "", 0, 0, err
	}
	targetChanged := targetID != "" && prevTargetID != "" && prevTargetID != targetID
	if repoCreated || targetChanged {
		if err := r.resetTargetState(ctx, t.Name(), targetID); err != nil {
			return "", 0, 0, err
		}
	} else if targetID != "" && prevTargetID == "" {
		if err := r.updateTargetID(ctx, t.Name(), acct.Username, targetID); err != nil {
			return "", 0, 0, err
		}
	}

	reconciled, err := r.isReconciled(ctx, t.Name(), acct.Username)
	if err != nil {
		return "", 0, 0, err
	}
	objPrefix := joinKey(r.accountPrefix(acct.Username), "objects") + "/"
	if !reconciled {
		if err := r.reconcileTargetObjects(ctx, t, acct.Username, objPrefix, targetID); err != nil {
			return "", 0, 0, err
		}
	}

	known, err := r.loadKnownObjects(ctx, t.Name(), objPrefix)
	if err != nil {
		return "", 0, 0, err
	}

	// Ordena HMACs para ordem determinística de envio.
	hmacs := make([]string, 0, len(objMap))
	for h := range objMap {
		hmacs = append(hmacs, h)
	}
	sort.Strings(hmacs)

	type uploadedObj struct {
		key  string
		size int64
	}
	var batch []uploadedObj
	flushBatch := func() error {
		if len(batch) == 0 {
			return nil
		}
		nowMS := r.now().UnixMilli()
		// O registro do que já está no destino não pode se perder quando o
		// daemon desliga: sem ele, esses objetos seriam enviados de novo.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finalWriteTimeout)
		defer cancel()
		err := r.db.Tx(fctx, func(tx *store.Tx) error {
			for _, u := range batch {
				if _, err := tx.ExecContext(fctx,
					`INSERT INTO backup_objects (target, key, size, uploaded_at) VALUES (?, ?, ?, ?)
					ON CONFLICT (target, key) DO UPDATE SET size = excluded.size, uploaded_at = excluded.uploaded_at`,
					t.Name(), u.key, u.size, nowMS); err != nil {
					return err
				}
			}
			return nil
		})
		if err == nil {
			batch = batch[:0]
			progress(uploaded, totalBytes)
		}
		return err
	}

	var pending []uploadItem
	for _, h := range hmacs {
		objKey := r.objectKey(acct.Username, h)
		if _, ok := known[objKey]; ok {
			continue
		}
		p := r.blobs.Path(acct.ID, objMap[h])
		if p == "" {
			return "", 0, 0, fmt.Errorf("%w: caminho de blob inválido", core.ErrInvalid)
		}
		pending = append(pending, uploadItem{key: objKey, path: p})
	}

	var firstErr error
	results, stop := uploadAll(ctx, t, pending, targetParallelism(t))
	for res := range results { // até todos os envios em andamento terminarem
		if res.err != nil {
			if firstErr == nil {
				firstErr = res.err
				stop()
			}
			continue
		}
		batch = append(batch, uploadedObj{key: res.key, size: res.size})
		uploaded++
		totalBytes += res.size
		if len(batch) >= uploadBatch {
			if err := flushBatch(); err != nil && firstErr == nil {
				firstErr = err
				stop()
			}
		}
	}
	stop()
	if err := flushBatch(); err != nil && firstErr == nil {
		firstErr = err
	}
	if firstErr != nil {
		return "", uploaded, totalBytes, firstErr
	}
	if err := ctx.Err(); err != nil {
		return "", uploaded, totalBytes, err
	}

	// Define o identificador UTC do snapshot (evita colisão no mesmo segundo).
	snapTime := r.now()
	snapID = snapTime.Format("2006-01-02T15-04-05Z")
	snapKey := joinKey(r.accountPrefix(acct.Username), "snapshots", snapID+".json.age")
	if exists, hasErr := t.Has(ctx, snapKey); hasErr == nil && exists {
		snapID = fmt.Sprintf("%s-%06d", snapID, seq)
		snapKey = joinKey(r.accountPrefix(acct.Username), "snapshots", snapID+".json.age")
	}

	// Exporta e envia meta/<UTC>.jsonl.zst.age (com metadados globais na primeira conta).
	metaRel := "meta/" + snapID + ".jsonl.zst.age"
	metaKey := joinKey(r.accountPrefix(acct.Username), metaRel)
	metaBytes, metaSHA, metaPlainSize, err := r.uploadAccountMeta(ctx, t, acct, includeGlobal, metaKey, recipients)
	if err != nil {
		return "", uploaded, totalBytes, fmt.Errorf("exportar meta: %w", err)
	}
	totalBytes += metaBytes

	// Monta, assina, cifra e envia o manifesto.
	manifest := Manifest{
		Version:    ManifestVersion,
		Account:    acct.Username,
		Seq:        seq,
		CreatedAt:  snapTime,
		MetaObject: metaRel,
		MetaSHA256: metaSHA,
		MetaSize:   metaPlainSize,
		Entries:    entries,
	}
	encManifest, err := sealManifest(manifest, signingKey, recipients)
	if err != nil {
		return "", uploaded, totalBytes, err
	}
	if err := t.Put(ctx, snapKey, bytes.NewReader(encManifest), int64(len(encManifest))); err != nil {
		return "", uploaded, totalBytes, fmt.Errorf("enviar manifesto: %w", err)
	}
	totalBytes += int64(len(encManifest))

	// Snapshot bem-sucedido: atualiza o último seq visto.
	if err := r.updateLastSeq(ctx, t.Name(), acct.Username, seq); err != nil {
		return snapID, uploaded, totalBytes, err
	}

	// Retenção e mark-and-sweep SOMENTE após o snapshot novo ter sido gravado.
	pruned, swept, gcErr := r.applyRetentionAndGC(ctx, t, acct.Username, localID, signingPub)
	if gcErr != nil {
		r.opt.Logger.Warn("retenção/coleta de órfãos falhou",
			"target", t.Name(),
			"account_id", acct.ID,
			"err", gcErr,
		)
	} else if pruned > 0 || swept > 0 {
		r.opt.Logger.Info("retenção aplicada",
			"target", t.Name(),
			"account_id", acct.ID,
			"deleted", pruned+swept,
		)
	}

	return snapID, uploaded, totalBytes, nil
}

// Verify confere todos os manifestos da conta no destino (assinatura com a
// chave do cofre, conta e nome × CreatedAt assinado), escolhe o de maior Seq,
// aplica o anti-rollback, sorteia até Options.VerifySample (padrão 20) objetos,
// baixa, decifra com a identidade local, confere tamanho assinado e SHA-256 e
// registra o resultado no banco. Qualquer manifesto rejeitado faz a verificação
// falhar (sinal de adulteração ou corrupção no destino).
func (r *Runner) Verify(ctx context.Context, t Target, acct string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t == nil {
		return fmt.Errorf("%w: destino ausente", core.ErrInvalid)
	}
	if !core.ValidUsername(acct) {
		return fmt.Errorf("%w: nome de usuário inválido", core.ErrInvalid)
	}
	if isNilKeys(r.keys) {
		return core.ErrLocked
	}
	localID, err := r.keys.LocalIdentity()
	if err != nil {
		return err
	}

	res := VerificationResult{
		Target:     t.Name(),
		Account:    acct,
		Status:     core.BackupFailed,
		VerifiedAt: r.now(),
	}
	record := func(verErr error) error {
		if verErr == nil {
			res.Status = core.BackupOK
			res.Error = ""
		} else {
			res.Status = core.BackupFailed
			res.Error = verErr.Error()
		}
		if r.db != nil {
			_ = r.insertVerification(ctx, res)
		}
		return verErr
	}

	// Serializa com backup e GC do mesmo (destino, conta).
	unlock, err := r.lockTargetAccount(ctx, t.Name(), acct)
	if err != nil {
		return record(err)
	}
	defer unlock()

	signingPub, err := r.resolveSigningPublicKey(ctx, t)
	if err != nil {
		return record(err)
	}

	sel, err := r.selectLatestManifest(ctx, t, acct, localID, signingPub)
	if err != nil {
		return record(err)
	}
	res.Snapshot = sel.id
	manifest := sel.manifest
	res.Seq = manifest.Seq
	if sel.rejectedErr != nil {
		return record(fmt.Errorf("backup: %d manifesto(s) rejeitado(s) no destino: %w", sel.rejected, sel.rejectedErr))
	}

	// Anti-rollback contra o último seq visto localmente.
	var lastSeq int64
	if r.db != nil {
		lastSeq, err = r.lastSeenSeq(ctx, t.Name(), acct)
		if err != nil {
			return record(err)
		}
		if manifest.Seq < lastSeq {
			return record(fmt.Errorf("%w: recebido %d < visto %d", ErrRollback, manifest.Seq, lastSeq))
		}
	}

	// Confere a existência, decifra, tamanho e SHA-256 do arquivo de meta.
	if manifest.MetaObject != "" {
		if err := ValidateKey(manifest.MetaObject); err != nil {
			return record(fmt.Errorf("%w: caminho de meta inválido no manifesto", ErrCorrupt))
		}
		metaKey := joinKey(r.accountPrefix(acct), manifest.MetaObject)
		if manifest.MetaSHA256 == "" {
			// Manifesto antigo, ou meta acima do teto: sem hash assinado, basta existir.
			ok, err := t.Has(ctx, metaKey)
			if err != nil {
				return record(fmt.Errorf("backup: conferir meta na verificação: %w", err))
			}
			if !ok {
				return record(fmt.Errorf("%w: meta ausente no destino", ErrCorrupt))
			}
		} else if err := r.verifyMeta(ctx, t, metaKey, localID, manifest); err != nil {
			return record(err)
		}
	}

	// Se a conta existir no banco local, também valida o HMAC de cada objeto sorteado.
	var dedupKey []byte
	if r.db != nil {
		if acctRow, err := r.db.Accounts().GetByUsername(ctx, acct); err == nil {
			dedupKey, _ = r.keys.DeriveKey(dedupPurpose, acctRow.ID)
		}
	}

	// Deduplica objetos do manifesto para sorteio.
	type objRef struct {
		hmac   string
		sha256 string
		size   int64
	}
	seen := make(map[string]bool, len(manifest.Entries))
	objs := make([]objRef, 0, len(manifest.Entries))
	for _, e := range manifest.Entries {
		if !blob.ValidSHA(e.HMAC) {
			return record(fmt.Errorf("%w: hmac inválido no manifesto", ErrCorrupt))
		}
		if seen[e.HMAC] {
			continue
		}
		seen[e.HMAC] = true
		objs = append(objs, objRef{hmac: e.HMAC, sha256: e.SHA256, size: e.Size})
	}

	sampleN := r.opt.VerifySample
	if sampleN <= 0 {
		sampleN = 20
	}
	if len(objs) > sampleN {
		rand.Shuffle(len(objs), func(i, j int) { objs[i], objs[j] = objs[j], objs[i] })
		objs = objs[:sampleN]
	}

	for _, o := range objs {
		if err := ctx.Err(); err != nil {
			return record(err)
		}
		objKey := r.objectKey(acct, o.hmac)
		orc, err := t.Get(ctx, objKey)
		if err != nil {
			return record(fmt.Errorf("backup: baixar objeto na verificação: %w", err))
		}
		gotSHA, _, decErr := decryptObjectStream(ctx, io.Discard, orc, localID, r.objectPlainLimit(o.size))
		_ = orc.Close()
		if decErr != nil {
			return record(decErr)
		}
		if o.sha256 != "" && gotSHA != o.sha256 {
			return record(fmt.Errorf("%w: sha256 não confere", ErrCorrupt))
		}
		if len(dedupKey) > 0 {
			wantHMAC, err := objectHMAC(dedupKey, gotSHA)
			if err != nil || !hmac.Equal([]byte(wantHMAC), []byte(o.hmac)) {
				return record(fmt.Errorf("%w: hmac do objeto não confere", ErrCorrupt))
			}
		}
		res.Checked++
	}

	if r.db != nil && manifest.Seq > lastSeq {
		_ = r.updateLastSeq(ctx, t.Name(), acct, manifest.Seq)
	}
	return record(nil)
}

// resolveSigningPublicKey devolve a chave pública Ed25519 confiável para
// conferir manifestos. O repo.json fica no destino (hostil no modelo de
// ameaças), então a chave dele nunca é a fonte da verdade:
//   - com cofre: sempre a chave do cofre (Options.SigningPublicKey, se
//     informada, precisa coincidir);
//   - sem cofre: Options.SigningPublicKey; sem ela, ErrSigningKeyRequired,
//     salvo Options.TrustRepoSigningKey (usa repo.json e registra aviso).
//
// Com chave conhecida, um repo.json que declare outra chave falha com
// ErrInvalidSignature (repo.json ausente é aceito).
func (r *Runner) resolveSigningPublicKey(ctx context.Context, t Target) (ed25519.PublicKey, error) {
	explicit := r.opt.SigningPublicKey
	if len(explicit) > 0 && len(explicit) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: chave pública de assinatura explícita inválida", core.ErrInvalid)
	}

	var known ed25519.PublicKey
	switch {
	case !isNilKeys(r.keys):
		pub, err := getSigningPublicKey(r.keys)
		if err != nil {
			return nil, err
		}
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: chave pública de assinatura do cofre inválida", core.ErrInvalid)
		}
		if len(explicit) > 0 && !pub.Equal(explicit) {
			return nil, fmt.Errorf("%w: chave pública informada (%s) difere da chave do cofre (%s)",
				ErrInvalidSignature, SigningKeyFingerprint(explicit), SigningKeyFingerprint(pub))
		}
		known = pub
	case len(explicit) > 0:
		known = explicit
	case r.opt.TrustRepoSigningKey:
		repo, err := ReadRepo(ctx, t, r.root())
		if err != nil {
			return nil, fmt.Errorf("backup: ler repo.json: %w", err)
		}
		pub, err := repo.PublicKey()
		if err != nil {
			return nil, err
		}
		r.opt.Logger.Warn("AVISO: chave de assinatura lida do repo.json do destino sem confirmação ("+
			SigningKeyFingerprint(pub)+"); quem controla o destino pode forjar este backup. "+
			"Confira a impressão digital com a guardada no setup.",
			"target", t.Name(),
		)
		return pub, nil
	default:
		return nil, ErrSigningKeyRequired
	}

	repo, err := ReadRepo(ctx, t, r.root())
	switch {
	case err == nil:
		pub, perr := repo.PublicKey()
		if perr != nil || !pub.Equal(known) {
			return nil, fmt.Errorf("%w: repo.json declara chave de assinatura %s, diferente da conhecida %s",
				ErrInvalidSignature, SigningKeyFingerprint(pub), SigningKeyFingerprint(known))
		}
	case errors.Is(err, core.ErrNotFound):
		// Sem repo.json: segue com a chave conhecida.
	default:
		return nil, fmt.Errorf("backup: ler repo.json: %w", err)
	}
	return known, nil
}

// selectedManifest é o manifesto escolhido por selectLatestManifest.
type selectedManifest struct {
	key      string
	id       string
	manifest Manifest
	// rejected conta os manifestos ignorados por assinatura, conta, versão ou
	// nome inválidos; rejectedErr é a primeira dessas rejeições (nil se nenhuma).
	rejected    int
	rejectedErr error
}

// selectLatestManifest abre todos os manifestos da conta no destino e devolve o
// válido com o maior Seq assinado (desempate por CreatedAt e nome). O nome do
// arquivo fica fora da assinatura: só serve para conferir o CreatedAt assinado
// (validateSnapshotID), nunca para ordenar. Manifestos inválidos são ignorados e
// contados; erros de rede/I/O e cancelamento interrompem a seleção. Sem nenhum
// snapshot, devolve core.ErrNotFound; sem nenhum válido, a primeira rejeição.
func (r *Runner) selectLatestManifest(ctx context.Context, t Target, acct string, id age.Identity, pub ed25519.PublicKey) (selectedManifest, error) {
	prefix := joinKey(r.accountPrefix(acct), "snapshots") + "/"
	keys, err := t.List(ctx, prefix)
	if err != nil {
		return selectedManifest{}, fmt.Errorf("backup: listar snapshots: %w", err)
	}
	type candidate struct {
		key string
		id  string
	}
	var cands []candidate
	for _, k := range keys {
		if sid, ok := snapshotIDFromKey(k); ok {
			cands = append(cands, candidate{key: k, id: sid})
		}
	}
	if len(cands) == 0 {
		return selectedManifest{}, fmt.Errorf("%w: nenhum snapshot encontrado", core.ErrNotFound)
	}
	// Ordem só para tornar determinística a rejeição relatada.
	sort.Slice(cands, func(i, j int) bool { return cands[i].id > cands[j].id })

	var (
		best          selectedManifest
		found         bool
		rejected      int
		firstRejected error
	)
	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return selectedManifest{}, err
		}
		rc, err := t.Get(ctx, c.key)
		if err != nil {
			return selectedManifest{}, fmt.Errorf("backup: baixar manifesto: %w", err)
		}
		m, err := openManifest(ctx, rc, id, pub, acct)
		_ = rc.Close()
		if err == nil {
			err = validateSnapshotID(c.id, m)
		}
		if err != nil {
			if !isManifestRejection(err) {
				return selectedManifest{}, err
			}
			rejected++
			if firstRejected == nil {
				firstRejected = fmt.Errorf("snapshot %s: %w", c.id, err)
			}
			if r.opt.OnManifestRejected != nil {
				r.opt.OnManifestRejected(c.id, err)
			}
			continue
		}
		if !found || newerManifest(m, c.id, best.manifest, best.id) {
			best = selectedManifest{key: c.key, id: c.id, manifest: m}
			found = true
		}
	}
	if !found {
		return selectedManifest{}, fmt.Errorf("backup: nenhum manifesto válido entre %d snapshot(s): %w", len(cands), firstRejected)
	}
	best.rejected = rejected
	best.rejectedErr = firstRejected
	return best, nil
}

// newerManifest informa se (a, aID) é mais recente que (b, bID): maior Seq
// assinado; empate por CreatedAt assinado e, por fim, pelo nome.
func newerManifest(a Manifest, aID string, b Manifest, bID string) bool {
	if a.Seq != b.Seq {
		return a.Seq > b.Seq
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.After(b.CreatedAt)
	}
	return aID > bID
}

// isManifestRejection distingue manifesto inválido (adulterado, de outra conta,
// versão ou nome divergente) de falha de rede/I/O ou cancelamento.
func isManifestRejection(err error) bool {
	return errors.Is(err, ErrInvalidSignature) ||
		errors.Is(err, ErrAccountMismatch) ||
		errors.Is(err, core.ErrInvalid)
}

// explicitSnapshotKey valida o identificador informado pelo usuário e devolve
// a chave do manifesto e o identificador sem extensão.
func (r *Runner) explicitSnapshotKey(acct, snapshot string) (key, id string, err error) {
	id = strings.TrimSuffix(snapshot, ".json.age")
	if id == "" || strings.ContainsAny(id, "/\\\x00") || id == "." || id == ".." {
		return "", "", fmt.Errorf("%w: identificador de snapshot inválido", core.ErrInvalid)
	}
	return joinKey(r.accountPrefix(acct), "snapshots", id+".json.age"), id, nil
}

// collectAccountEntries carrega somente as mensagens, classificações e anexos
// da conta informada e monta as entradas do manifesto.
func (r *Runner) collectAccountEntries(ctx context.Context, acct core.Account, dedupKey []byte) ([]ManifestEntry, map[string]string, error) {
	folders, err := r.db.Folders().List(ctx, acct.ID)
	if err != nil {
		return nil, nil, err
	}
	folderName := make(map[int64]string, len(folders))
	for _, f := range folders {
		folderName[f.ID] = f.Name
	}

	// Carrega anexos somente das mensagens desta conta.
	attByMsg := make(map[core.MessageID][]ManifestAttachment)
	attRows, err := r.db.Read.QueryContext(ctx, `
		SELECT a.message_id, a.filename, a.mime, a.size, a.part_path
		FROM attachments a
		JOIN messages m ON m.id = a.message_id
		WHERE m.account_id = ?
		ORDER BY a.message_id, a.part_path`, int64(acct.ID))
	if err != nil {
		return nil, nil, err
	}
	for attRows.Next() {
		var msgID core.MessageID
		var a ManifestAttachment
		if err := attRows.Scan(&msgID, &a.Filename, &a.MIME, &a.Size, &a.PartPath); err != nil {
			_ = attRows.Close()
			return nil, nil, err
		}
		attByMsg[msgID] = append(attByMsg[msgID], a)
	}
	if err := attRows.Close(); err != nil {
		return nil, nil, err
	}
	if err := attRows.Err(); err != nil {
		return nil, nil, err
	}

	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT m.id, m.folder_id, m.uid, m.message_id_header, m.subject, m.date, m.size,
			m.flags_json, m.labels_json, m.blob_sha256, COALESCE(c.category, '')
		FROM messages m
		LEFT JOIN classifications c ON c.message_id = m.id
		WHERE m.account_id = ?
		ORDER BY m.id`, int64(acct.ID))
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var entries []ManifestEntry
	objMap := make(map[string]string)

	for rows.Next() {
		var msgID core.MessageID
		var folderID, uid, dateMS, size int64
		var messageIDHeader, subject, flagsJSON, labelsJSON, blobSHA, category string
		if err := rows.Scan(&msgID, &folderID, &uid, &messageIDHeader, &subject, &dateMS, &size,
			&flagsJSON, &labelsJSON, &blobSHA, &category); err != nil {
			return nil, nil, err
		}
		if blobSHA == "" {
			continue
		}
		h, err := objectHMAC(dedupKey, blobSHA)
		if err != nil {
			return nil, nil, err
		}
		var flags, labels []string
		_ = json.Unmarshal([]byte(flagsJSON), &flags)
		_ = json.Unmarshal([]byte(labelsJSON), &labels)
		var msgDate time.Time
		if dateMS != 0 {
			msgDate = time.UnixMilli(dateMS).UTC()
		}
		entries = append(entries, ManifestEntry{
			HMAC:        h,
			SHA256:      blobSHA,
			Size:        size,
			Folder:      folderName[folderID],
			UID:         store.UIDFromDB(uid),
			MessageID:   messageIDHeader,
			Subject:     subject,
			Date:        msgDate,
			Flags:       flags,
			Labels:      labels,
			Category:    category,
			Attachments: attByMsg[msgID],
		})
		objMap[h] = blobSHA
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return entries, objMap, nil
}

// uploadAccountMeta exporta em JSONL comprimido (zstd) e cifrado (age) os
// metadados da conta acct (mensagens, classificações, resumos, prazos e
// extrações) e, quando includeGlobal for verdadeiro, os metadados globais
// (prazos manuais sem conta, regras, contas sem segredos e settings permitidos).
// Devolve os bytes cifrados enviados, o SHA-256 e o tamanho em bytes do JSONL
// em claro.
func (r *Runner) uploadAccountMeta(ctx context.Context, t Target, acct core.Account, includeGlobal bool, metaKey string, recipients []age.Recipient) (cipherSize int64, plainSHA string, plainSize int64, err error) {
	tmp, err := os.CreateTemp(r.opt.TempDir, ".carteiro-meta-*")
	if err != nil {
		return 0, "", 0, err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return 0, "", 0, err
	}

	aw, err := age.Encrypt(tmp, recipients...)
	if err != nil {
		return 0, "", 0, err
	}
	zw, err := zstd.NewWriter(aw,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(1<<20),
		zstd.WithLowerEncoderMem(true))
	if err != nil {
		return 0, "", 0, err
	}
	plainHash := sha256.New()
	counter := &countingWriter{w: io.MultiWriter(zw, plainHash)}
	enc := json.NewEncoder(counter)
	enc.SetEscapeHTML(false)

	if err := r.writeAccountMetaJSONL(ctx, acct, includeGlobal, enc); err != nil {
		_ = zw.Close()
		return 0, "", 0, err
	}
	if err := zw.Close(); err != nil {
		return 0, "", 0, err
	}
	if counter.n > maxMetaPlainBytes {
		// OpenMeta recusa meta acima do teto; os .eml continuam restauráveis
		// (o manifesto basta), mas os metadados desta conta não.
		r.opt.Logger.Warn("meta da conta excede o teto de leitura de 64 MiB e não será restaurável",
			"target", t.Name(),
			"account_id", acct.ID,
			"bytes", counter.n,
		)
	}
	plainSHA, plainSize = hex.EncodeToString(plainHash.Sum(nil)), counter.n
	if counter.n > maxMetaPlainBytes {
		// Sem hash nem tamanho assinados, a verificação aceita o meta grande.
		plainSHA, plainSize = "", 0
	}
	if err := aw.Close(); err != nil {
		return 0, "", 0, err
	}
	fi, err := tmp.Stat()
	if err != nil {
		return 0, "", 0, err
	}
	size := fi.Size()
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return 0, "", 0, err
	}
	if err := t.Put(ctx, metaKey, tmp, size); err != nil {
		return 0, "", 0, err
	}
	return size, plainSHA, plainSize, nil
}

// countingWriter conta os bytes escritos (texto claro da meta antes do zstd).
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func (r *Runner) writeAccountMetaJSONL(ctx context.Context, acct core.Account, includeGlobal bool, enc *json.Encoder) error {
	// Mensagens da conta.
	if err := r.exportMessagesMeta(ctx, acct.ID, enc); err != nil {
		return err
	}
	// Classificações da conta.
	if err := r.exportClassificationsMeta(ctx, acct.ID, enc); err != nil {
		return err
	}
	// Resumos da conta.
	if err := r.exportSummariesMeta(ctx, acct.ID, enc); err != nil {
		return err
	}
	// Prazos da conta (e prazos manuais sem conta na primeira conta habilitada).
	if err := r.exportDeadlinesMeta(ctx, acct.ID, includeGlobal, enc); err != nil {
		return err
	}
	// Extrações da conta.
	if err := r.exportExtractsMeta(ctx, acct.ID, enc); err != nil {
		return err
	}
	if includeGlobal {
		if err := r.exportRulesMeta(ctx, enc); err != nil {
			return err
		}
		if err := r.exportAccountsMeta(ctx, enc); err != nil {
			return err
		}
		if err := r.exportSettingsMeta(ctx, enc); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runner) exportMessagesMeta(ctx context.Context, acctID core.AccountID, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT m.id, f.name, m.uid, m.gmail_msgid, m.message_id_header, m.thread_key,
			m.from_name, m.from_email, m.to_json, m.cc_json, m.subject, m.date, m.size,
			m.flags_json, m.labels_json, m.has_attachments, m.blob_sha256, m.snippet,
			m.is_bulk, m.ai_status
		FROM messages m
		JOIN folders f ON f.id = m.folder_id
		WHERE m.account_id = ?
		ORDER BY m.id`, int64(acctID))
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type           string          `json:"type"`
		ID             core.MessageID  `json:"id"`
		Folder         string          `json:"folder"`
		UID            uint32          `json:"uid"`
		GmailMsgID     uint64          `json:"gmail_msgid,omitempty"`
		MessageID      string          `json:"message_id,omitempty"`
		ThreadKey      string          `json:"thread_key,omitempty"`
		FromName       string          `json:"from_name,omitempty"`
		FromEmail      string          `json:"from_email,omitempty"`
		To             json.RawMessage `json:"to,omitempty"`
		Cc             json.RawMessage `json:"cc,omitempty"`
		Subject        string          `json:"subject,omitempty"`
		DateMS         int64           `json:"date_ms"`
		Size           int64           `json:"size"`
		Flags          json.RawMessage `json:"flags,omitempty"`
		Labels         json.RawMessage `json:"labels,omitempty"`
		HasAttachments bool            `json:"has_attachments,omitempty"`
		BlobSHA256     string          `json:"blob_sha256,omitempty"`
		Snippet        string          `json:"snippet,omitempty"`
		IsBulk         bool            `json:"is_bulk,omitempty"`
		AIStatus       string          `json:"ai_status,omitempty"`
	}
	for rows.Next() {
		var rec record
		rec.Type = "message"
		var uid, gmail int64
		var toJSON, ccJSON, flagsJSON, labelsJSON string
		var hasAtt, bulk int
		if err := rows.Scan(&rec.ID, &rec.Folder, &uid, &gmail, &rec.MessageID, &rec.ThreadKey,
			&rec.FromName, &rec.FromEmail, &toJSON, &ccJSON, &rec.Subject, &rec.DateMS, &rec.Size,
			&flagsJSON, &labelsJSON, &hasAtt, &rec.BlobSHA256, &rec.Snippet, &bulk, &rec.AIStatus); err != nil {
			return err
		}
		// #nosec G115 -- uint64 ↔ int64 são inversas bit a bit: o SQLite guarda os 64 bits do X-GM-MSGID sem perda
		rec.UID, rec.GmailMsgID = store.UIDFromDB(uid), uint64(gmail)
		rec.To, rec.Cc = json.RawMessage(toJSON), json.RawMessage(ccJSON)
		rec.Flags, rec.Labels = json.RawMessage(flagsJSON), json.RawMessage(labelsJSON)
		rec.HasAttachments, rec.IsBulk = hasAtt != 0, bulk != 0
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportClassificationsMeta(ctx context.Context, acctID core.AccountID, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT c.message_id, c.category, c.priority, c.source, c.confidence, c.reason,
			c.model, c.prompt_version, c.updated_at
		FROM classifications c
		JOIN messages m ON m.id = c.message_id
		WHERE m.account_id = ?
		ORDER BY c.message_id`, int64(acctID))
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type          string         `json:"type"`
		MessageID     core.MessageID `json:"message_id"`
		Category      string         `json:"category"`
		Priority      int            `json:"priority"`
		Source        string         `json:"source"`
		Confidence    float64        `json:"confidence"`
		Reason        string         `json:"reason,omitempty"`
		Model         string         `json:"model,omitempty"`
		PromptVersion string         `json:"prompt_version,omitempty"`
		UpdatedAtMS   int64          `json:"updated_at_ms"`
	}
	for rows.Next() {
		rec := record{Type: "classification"}
		if err := rows.Scan(&rec.MessageID, &rec.Category, &rec.Priority, &rec.Source,
			&rec.Confidence, &rec.Reason, &rec.Model, &rec.PromptVersion, &rec.UpdatedAtMS); err != nil {
			return err
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportSummariesMeta(ctx context.Context, acctID core.AccountID, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT s.message_id, s.text, s.source, s.model, s.prompt_version, s.updated_at
		FROM summaries s
		JOIN messages m ON m.id = s.message_id
		WHERE m.account_id = ?
		ORDER BY s.message_id`, int64(acctID))
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type          string         `json:"type"`
		MessageID     core.MessageID `json:"message_id"`
		Text          string         `json:"text"`
		Source        string         `json:"source"`
		Model         string         `json:"model,omitempty"`
		PromptVersion string         `json:"prompt_version,omitempty"`
		UpdatedAtMS   int64          `json:"updated_at_ms"`
	}
	for rows.Next() {
		rec := record{Type: "summary"}
		if err := rows.Scan(&rec.MessageID, &rec.Text, &rec.Source,
			&rec.Model, &rec.PromptVersion, &rec.UpdatedAtMS); err != nil {
			return err
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportDeadlinesMeta(ctx context.Context, acctID core.AccountID, includeGlobal bool, enc *json.Encoder) error {
	where := `WHERE d.account_id = ? OR m.account_id = ?`
	if includeGlobal {
		where = `WHERE d.account_id = ? OR m.account_id = ? OR (d.account_id IS NULL AND d.message_id IS NULL)`
	}
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT d.id, d.message_id, d.kind, d.title, d.due_at, d.all_day, d.source_quote,
			d.amount_cents, d.status, d.snooze_until, d.source, d.confidence
		FROM deadlines d
		LEFT JOIN messages m ON m.id = d.message_id
		`+where+`
		ORDER BY d.id`, int64(acctID), int64(acctID))
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type        string          `json:"type"`
		ID          core.DeadlineID `json:"id"`
		MessageID   core.MessageID  `json:"message_id,omitempty"`
		Kind        string          `json:"kind"`
		Title       string          `json:"title"`
		DueAtMS     int64           `json:"due_at_ms"`
		AllDay      bool            `json:"all_day,omitempty"`
		SourceQuote string          `json:"source_quote,omitempty"`
		AmountCents *int64          `json:"amount_cents,omitempty"`
		Status      string          `json:"status"`
		SnoozeMS    *int64          `json:"snooze_until_ms,omitempty"`
		Source      string          `json:"source"`
		Confidence  float64         `json:"confidence"`
	}
	for rows.Next() {
		rec := record{Type: "deadline"}
		var msgID, amount, snooze sql.NullInt64
		var allDay int
		if err := rows.Scan(&rec.ID, &msgID, &rec.Kind, &rec.Title, &rec.DueAtMS, &allDay,
			&rec.SourceQuote, &amount, &rec.Status, &snooze, &rec.Source, &rec.Confidence); err != nil {
			return err
		}
		rec.MessageID = core.MessageID(msgID.Int64)
		rec.AllDay = allDay != 0
		if amount.Valid {
			v := amount.Int64
			rec.AmountCents = &v
		}
		if snooze.Valid {
			v := snooze.Int64
			rec.SnoozeMS = &v
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportExtractsMeta(ctx context.Context, acctID core.AccountID, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT e.message_id, e.kind, e.value
		FROM extracts e
		JOIN messages m ON m.id = e.message_id
		WHERE m.account_id = ?
		ORDER BY e.id`, int64(acctID))
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type      string         `json:"type"`
		MessageID core.MessageID `json:"message_id"`
		Kind      string         `json:"kind"`
		Value     string         `json:"value"`
	}
	for rows.Next() {
		rec := record{Type: "extract"}
		if err := rows.Scan(&rec.MessageID, &rec.Kind, &rec.Value); err != nil {
			return err
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportRulesMeta(ctx context.Context, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT id, account_id, name, enabled, position, field, op, value,
			category, priority, mark_bulk, skip_ai, created_at
		FROM rules
		ORDER BY position, id`)
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type        string          `json:"type"`
		ID          int64           `json:"id"`
		AccountID   *core.AccountID `json:"account_id,omitempty"`
		Name        string          `json:"name,omitempty"`
		Enabled     bool            `json:"enabled"`
		Position    int             `json:"position"`
		Field       string          `json:"field"`
		Op          string          `json:"op"`
		Value       string          `json:"value"`
		Category    string          `json:"category,omitempty"`
		Priority    *int            `json:"priority,omitempty"`
		MarkBulk    bool            `json:"mark_bulk,omitempty"`
		SkipAI      bool            `json:"skip_ai,omitempty"`
		CreatedAtMS int64           `json:"created_at_ms"`
	}
	for rows.Next() {
		rec := record{Type: "rule"}
		var acctID, prio sql.NullInt64
		var enabled, markBulk, skipAI int
		if err := rows.Scan(&rec.ID, &acctID, &rec.Name, &enabled, &rec.Position,
			&rec.Field, &rec.Op, &rec.Value, &rec.Category, &prio,
			&markBulk, &skipAI, &rec.CreatedAtMS); err != nil {
			return err
		}
		if acctID.Valid {
			a := core.AccountID(acctID.Int64)
			rec.AccountID = &a
		}
		if prio.Valid {
			p := int(prio.Int64)
			rec.Priority = &p
		}
		rec.Enabled = enabled != 0
		rec.MarkBulk = markBulk != 0
		rec.SkipAI = skipAI != 0
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportAccountsMeta(ctx context.Context, enc *json.Encoder) error {
	rows, err := r.db.Read.QueryContext(ctx, `
		SELECT id, address, username, display_name, provider, imap_host, imap_port,
			auth_kind, status, enabled, allow_cloud_ai, created_at
		FROM accounts
		ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()

	type record struct {
		Type         string         `json:"type"`
		ID           core.AccountID `json:"id"`
		Address      string         `json:"address"`
		Username     string         `json:"username"`
		DisplayName  string         `json:"display_name,omitempty"`
		Provider     string         `json:"provider"`
		IMAPHost     string         `json:"imap_host,omitempty"`
		IMAPPort     int            `json:"imap_port,omitempty"`
		AuthKind     string         `json:"auth_kind"`
		Status       string         `json:"status"`
		Enabled      bool           `json:"enabled"`
		AllowCloudAI bool           `json:"allow_cloud_ai,omitempty"`
		CreatedAtMS  int64          `json:"created_at_ms"`
	}
	for rows.Next() {
		rec := record{Type: "account"}
		var enabled, cloud int
		if err := rows.Scan(&rec.ID, &rec.Address, &rec.Username, &rec.DisplayName,
			&rec.Provider, &rec.IMAPHost, &rec.IMAPPort, &rec.AuthKind,
			&rec.Status, &enabled, &cloud, &rec.CreatedAtMS); err != nil {
			return err
		}
		rec.Enabled = enabled != 0
		rec.AllowCloudAI = cloud != 0
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (r *Runner) exportSettingsMeta(ctx context.Context, enc *json.Encoder) error {
	type record struct {
		Type  string `json:"type"`
		Key   string `json:"key"`
		Value string `json:"value"`
	}
	for _, key := range exportedSettingKeys {
		val, ok, err := r.db.Settings().Get(ctx, key)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := enc.Encode(record{Type: "setting", Key: key, Value: val}); err != nil {
			return err
		}
	}
	return nil
}

// --- Persistência SQLite (tabelas backup_runs, backup_objects, backup_state, backup_verifications) ---

func prefixUpperBound(prefix string) string {
	// prefix termina em '/' (0x2f); o caractere seguinte é '0' (0x30).
	return prefix[:len(prefix)-1] + "0"
}

func (r *Runner) hasRecentOKRun(ctx context.Context, target, acct string, window time.Duration) (bool, error) {
	var finishedMS int64
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT finished_at FROM backup_runs
		WHERE target = ? AND account = ? AND status = ? AND finished_at > 0
		ORDER BY finished_at DESC LIMIT 1`,
		target, acct, core.BackupOK).Scan(&finishedMS)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	elapsed := r.now().Sub(time.UnixMilli(finishedMS).UTC())
	return elapsed >= 0 && elapsed < window, nil
}

func (r *Runner) targetStateID(ctx context.Context, target, acct string) (string, error) {
	var tid string
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT target_id FROM backup_state WHERE target = ? AND account = ?`,
		target, acct).Scan(&tid)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	if tid != "" {
		return tid, nil
	}
	err = r.db.Read.QueryRowContext(ctx,
		`SELECT target_id FROM backup_state WHERE target = ? AND target_id <> '' LIMIT 1`,
		target).Scan(&tid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return tid, err
}

func (r *Runner) resetTargetState(ctx context.Context, target, targetID string) error {
	nowMS := r.now().UnixMilli()
	return r.db.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM backup_objects WHERE target = ?`, target); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE backup_state SET reconciled = 0, target_id = ?, updated_at = ? WHERE target = ?`,
			targetID, nowMS, target)
		return err
	})
}

func (r *Runner) updateTargetID(ctx context.Context, target, acct, targetID string) error {
	nowMS := r.now().UnixMilli()
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO backup_state (target, account, last_seq, reconciled, target_id, updated_at)
		VALUES (?, ?, 0, 0, ?, ?)
		ON CONFLICT (target, account) DO UPDATE SET
			target_id = excluded.target_id,
			updated_at = excluded.updated_at`,
		target, acct, targetID, nowMS)
	return err
}

func (r *Runner) lastGCAt(ctx context.Context, target, acct string) (time.Time, error) {
	var ts int64
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT last_gc_at FROM backup_state WHERE target = ? AND account = ?`,
		target, acct).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) || ts <= 0 {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.UnixMilli(ts).UTC(), nil
}

// setSweepState marca o início (done=false: registro não reconciliado e coleta
// pendente) ou o fim bem-sucedido (done=true: reconciliado, coleta em at) da
// coleta de órfãos do par destino/conta.
func (r *Runner) setSweepState(ctx context.Context, target, acct string, done bool, at time.Time) error {
	rec, gcMS := 0, int64(0)
	if done {
		rec, gcMS = 1, at.UTC().UnixMilli()
	}
	nowMS := r.now().UTC().UnixMilli()
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO backup_state (target, account, last_seq, reconciled, last_gc_at, updated_at)
		VALUES (?, ?, 0, ?, ?, ?)
		ON CONFLICT (target, account) DO UPDATE SET
			reconciled = excluded.reconciled,
			last_gc_at = excluded.last_gc_at,
			updated_at = excluded.updated_at`,
		target, acct, rec, gcMS, nowMS)
	return err
}

func (r *Runner) isReconciled(ctx context.Context, target, acct string) (bool, error) {
	var rec int
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT reconciled FROM backup_state WHERE target = ? AND account = ?`,
		target, acct).Scan(&rec)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return rec != 0, err
}

func (r *Runner) reconcileTargetObjects(ctx context.Context, t Target, acct, objPrefix, targetID string) error {
	listed, err := t.List(ctx, objPrefix)
	if err != nil {
		return fmt.Errorf("reconciliar objetos: %w", err)
	}
	nowMS := r.now().UnixMilli()
	hi := prefixUpperBound(objPrefix)
	return r.db.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM backup_objects WHERE target = ? AND key >= ? AND key < ?`,
			t.Name(), objPrefix, hi); err != nil {
			return err
		}
		for _, k := range listed {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO backup_objects (target, key, size, uploaded_at) VALUES (?, ?, 0, ?)
				ON CONFLICT (target, key) DO NOTHING`,
				t.Name(), k, nowMS); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO backup_state (target, account, last_seq, reconciled, target_id, updated_at)
			VALUES (?, ?, 0, 1, ?, ?)
			ON CONFLICT (target, account) DO UPDATE SET
				reconciled = 1,
				target_id = CASE WHEN excluded.target_id <> '' THEN excluded.target_id ELSE backup_state.target_id END,
				updated_at = excluded.updated_at`,
			t.Name(), acct, targetID, nowMS)
		return err
	})
}

func (r *Runner) loadKnownObjects(ctx context.Context, target, objPrefix string) (map[string]struct{}, error) {
	hi := prefixUpperBound(objPrefix)
	rows, err := r.db.Read.QueryContext(ctx,
		`SELECT key FROM backup_objects WHERE target = ? AND key >= ? AND key < ?`,
		target, objPrefix, hi)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	known := make(map[string]struct{})
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		known[k] = struct{}{}
	}
	return known, rows.Err()
}

func (r *Runner) deleteBackupObjects(ctx context.Context, target string, keys []string) error {
	return r.db.Tx(ctx, func(tx *store.Tx) error {
		for _, k := range keys {
			if _, err := tx.ExecContext(ctx, `DELETE FROM backup_objects WHERE target = ? AND key = ?`, target, k); err != nil {
				return err
			}
		}
		return nil
	})
}

func (r *Runner) nextAccountSeq(ctx context.Context, acct string) (int64, error) {
	var maxState, maxRun int64
	if err := r.db.Read.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(last_seq), 0) FROM backup_state WHERE account = ?`, acct).Scan(&maxState); err != nil {
		return 0, err
	}
	if err := r.db.Read.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq), 0) FROM backup_runs WHERE account = ?`, acct).Scan(&maxRun); err != nil {
		return 0, err
	}
	m := maxState
	if maxRun > m {
		m = maxRun
	}
	return m + 1, nil
}

// serializedSeq devolve max(seq, último seq visto + 1, maior seq de execução
// registrada + 1) para (target, acct). Deve ser chamada com o lock de
// (destino, conta) adquirido. Falha fechado em erro de leitura no SQLite.
func (r *Runner) serializedSeq(ctx context.Context, target, acct string, seq int64) (int64, error) {
	last, err := r.lastSeenSeq(ctx, target, acct)
	if err != nil {
		return 0, fmt.Errorf("backup: consultar last_seq: %w", err)
	}
	if last >= seq {
		seq = last + 1
	}
	var maxRun int64
	if err := r.db.Read.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(seq), 0) FROM backup_runs WHERE target = ? AND account = ?`,
		target, acct).Scan(&maxRun); err != nil {
		return 0, fmt.Errorf("backup: consultar histórico de seq: %w", err)
	}
	if maxRun >= seq {
		seq = maxRun + 1
	}
	if seq <= 0 {
		seq = 1
	}
	return seq, nil
}

func (r *Runner) lastSeenSeq(ctx context.Context, target, acct string) (int64, error) {
	var seq int64
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT last_seq FROM backup_state WHERE target = ? AND account = ?`,
		target, acct).Scan(&seq)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (r *Runner) updateLastSeq(ctx context.Context, target, acct string, seq int64) error {
	nowMS := r.now().UnixMilli()
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO backup_state (target, account, last_seq, reconciled, updated_at)
		VALUES (?, ?, ?, 0, ?)
		ON CONFLICT (target, account) DO UPDATE SET
			last_seq = MAX(backup_state.last_seq, excluded.last_seq),
			updated_at = excluded.updated_at`,
		target, acct, seq, nowMS)
	return err
}

func (r *Runner) insertBackupRun(ctx context.Context, run core.BackupRun) (int64, error) {
	var id int64
	err := r.db.QueryRowContext(ctx,
		`INSERT INTO backup_runs (target, account, snapshot, seq, started_at, finished_at, objects, uploaded, bytes, status, error)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		run.Target, run.Account, run.Snapshot, run.Seq, run.StartedAt.UTC().UnixMilli(),
		int64(0), run.Objects, run.Uploaded, run.Bytes, run.Status, run.Error).Scan(&id)
	return id, err
}

func (r *Runner) finishBackupRun(ctx context.Context, run core.BackupRun) error {
	_, err := r.db.ExecContext(ctx,
		`UPDATE backup_runs SET snapshot = ?, seq = ?, finished_at = ?, objects = ?, uploaded = ?, bytes = ?, status = ?, error = ?
		WHERE id = ?`,
		run.Snapshot, run.Seq, run.FinishedAt.UTC().UnixMilli(), run.Objects, run.Uploaded,
		run.Bytes, run.Status, run.Error, run.ID)
	return err
}

func (r *Runner) insertVerification(ctx context.Context, v VerificationResult) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO backup_verifications (target, account, snapshot, seq, checked, status, error, verified_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		v.Target, v.Account, v.Snapshot, v.Seq, v.Checked, v.Status, v.Error, v.VerifiedAt.UTC().UnixMilli())
	return err
}

// ListRuns devolve o histórico mais recente de execuções de backup.
func (r *Runner) ListRuns(ctx context.Context, limit int) ([]core.BackupRun, error) {
	if r.db == nil {
		return nil, fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	if limit <= 0 {
		limit = 50
	}
	rows, err := r.db.Read.QueryContext(ctx,
		`SELECT id, target, account, snapshot, seq, started_at, finished_at, objects, uploaded, bytes, status, error
		FROM backup_runs ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.BackupRun
	for rows.Next() {
		var run core.BackupRun
		var startedMS, finishedMS int64
		if err := rows.Scan(&run.ID, &run.Target, &run.Account, &run.Snapshot, &run.Seq,
			&startedMS, &finishedMS, &run.Objects, &run.Uploaded, &run.Bytes, &run.Status, &run.Error); err != nil {
			return nil, err
		}
		if startedMS != 0 {
			run.StartedAt = time.UnixMilli(startedMS).UTC()
		}
		if finishedMS != 0 {
			run.FinishedAt = time.UnixMilli(finishedMS).UTC()
		}
		out = append(out, run)
	}
	return out, rows.Err()
}

// ListVerifications devolve as últimas verificações, da mais nova para a mais velha.
func (r *Runner) ListVerifications(ctx context.Context, limit int) ([]VerificationResult, error) {
	if r.db == nil {
		return nil, fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	if limit <= 0 {
		limit = 20
	}
	rows, err := r.db.Read.QueryContext(ctx,
		`SELECT id, target, account, snapshot, seq, checked, status, error, verified_at
		FROM backup_verifications ORDER BY verified_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VerificationResult
	for rows.Next() {
		var v VerificationResult
		var ts int64
		if err := rows.Scan(&v.ID, &v.Target, &v.Account, &v.Snapshot, &v.Seq, &v.Checked, &v.Status, &v.Error, &ts); err != nil {
			return nil, err
		}
		if ts != 0 {
			v.VerifiedAt = time.UnixMilli(ts).UTC()
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// LastVerification devolve o resultado da última verificação registrada para (target, acct).
func (r *Runner) LastVerification(ctx context.Context, target, acct string) (VerificationResult, error) {
	if r.db == nil {
		return VerificationResult{}, fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	var v VerificationResult
	var ts int64
	err := r.db.Read.QueryRowContext(ctx,
		`SELECT id, target, account, snapshot, seq, checked, status, error, verified_at
		FROM backup_verifications WHERE target = ? AND account = ?
		ORDER BY verified_at DESC, id DESC LIMIT 1`, target, acct).
		Scan(&v.ID, &v.Target, &v.Account, &v.Snapshot, &v.Seq, &v.Checked, &v.Status, &v.Error, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return VerificationResult{}, core.ErrNotFound
	}
	if err != nil {
		return VerificationResult{}, err
	}
	if ts != 0 {
		v.VerifiedAt = time.UnixMilli(ts).UTC()
	}
	return v, nil
}

func getSigningPublicKey(k Keys) (ed25519.PublicKey, error) {
	if isNilKeys(k) {
		return nil, core.ErrLocked
	}
	if sp, ok := k.(signingPublicKeyer); ok {
		return sp.SigningPublicKey()
	}
	priv, err := k.SigningKey()
	if err != nil {
		return nil, err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: chave de assinatura inválida", core.ErrInvalid)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: chave pública de assinatura inválida", core.ErrInvalid)
	}
	return pub, nil
}

func isNilKeys(k Keys) bool {
	if k == nil {
		return true
	}
	v := reflect.ValueOf(k)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Slice, reflect.Map, reflect.Func:
		return v.IsNil()
	}
	return false
}

// verifyMeta baixa, decifra e confere o hash e o tamanho assinados do meta.
func (r *Runner) verifyMeta(ctx context.Context, t Target, metaKey string, localID *age.X25519Identity, manifest Manifest) error {
	mrc, err := t.Get(ctx, metaKey)
	if err != nil {
		return fmt.Errorf("backup: baixar meta na verificação: %w", err)
	}
	defer func() { _ = mrc.Close() }()
	_, _, err = decryptMetaStream(ctx, io.Discard, mrc, localID, manifest.MetaSHA256, manifest.MetaSize)
	return err
}
