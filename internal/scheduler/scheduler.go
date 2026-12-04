// Package scheduler é a fila persistente de jobs do Carteiro (tabela jobs no
// SQLite, migrações 800–899).
//
//   - Lease com expiração: um job "running" cujo lease venceu (o processo caiu)
//     volta a ser executado; o heartbeat renova o lease de jobs longos.
//   - unique_key opcional e idempotente: enfileirar de novo a mesma chave não
//     cria outro job.
//   - Retry com backoff exponencial e jitter, até MaxAttempts; Permanent(err)
//     falha na hora.
//   - Every persiste next_run_at: depois de uma parada longa o job periódico
//     roda uma vez, não uma vez por intervalo perdido.
//   - Concorrência por kind (JobOpts.Concurrency).
package scheduler

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sort"
	"sync"
	"time"

	"github.com/carteiro-app/carteiro/internal/store"
)

// Clock é a fonte de tempo (RealClock em produção, testkit.FakeClock em testes).
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// RealClock usa o relógio do sistema.
type RealClock struct{}

// Now devolve time.Now().
func (RealClock) Now() time.Time { return time.Now() }

// After devolve time.After(d).
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Job é um job entregue ao Handler.
type Job struct {
	ID          int64
	Kind        string
	Payload     json.RawMessage
	Attempt     int // 1 na primeira execução
	MaxAttempts int
	UniqueKey   string
	RunAt       time.Time
}

// Decode decodifica o payload JSON em v.
func (j Job) Decode(v any) error { return json.Unmarshal(j.Payload, v) }

// Handler executa um job. Erro comum = nova tentativa com backoff;
// Permanent(err) = falha definitiva.
type Handler func(ctx context.Context, job Job) error

// JobOpts configura um kind. Campos zero usam os padrões.
type JobOpts struct {
	Concurrency int           // padrão 1
	MaxAttempts int           // padrão 5
	Timeout     time.Duration // por execução; padrão 10 min
	Lease       time.Duration // padrão 2 min (renovado por heartbeat)
	BackoffBase time.Duration // padrão 30 s
	BackoffMax  time.Duration // padrão 6 h
}

func (o JobOpts) withDefaults() JobOpts {
	if o.Concurrency <= 0 {
		o.Concurrency = 1
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 5
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Minute
	}
	if o.Lease <= 0 {
		o.Lease = 2 * time.Minute
	}
	if o.BackoffBase <= 0 {
		o.BackoffBase = 30 * time.Second
	}
	if o.BackoffMax <= 0 {
		o.BackoffMax = 6 * time.Hour
	}
	return o
}

// Estados de um job.
const (
	StateQueued  = "queued"
	StateRunning = "running"
	StateDone    = "done"
	StateFailed  = "failed"
)

type deferredError struct {
	after time.Duration
	err   error
}

func (d deferredError) Error() string { return d.err.Error() }
func (d deferredError) Unwrap() error { return d.err }

// Defer devolve o job à fila para daqui a after **sem gastar tentativa**: para
// causas que não dependem do job (modelo local desligado, sem rede). Quem usa
// precisa ter outro limite (idade do item), senão o job fica na fila para sempre.
func Defer(after time.Duration, err error) error {
	if err == nil {
		return nil
	}
	return deferredError{after: max(after, time.Second), err: err}
}

// DeferredAfter informa se err pede adiamento (Defer) e de quanto.
func DeferredAfter(err error) (time.Duration, bool) {
	var d deferredError
	if errors.As(err, &d) {
		return d.after, true
	}
	return 0, false
}

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent marca um erro como definitivo (sem novas tentativas).
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err}
}

// IsPermanent informa se err foi marcado com Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

type kindState struct {
	h       Handler
	opt     JobOpts
	running int
}

type schedule struct {
	name  string
	every time.Duration
	kind  string
}

// Scheduler executa os jobs.
type Scheduler struct {
	db    *store.DB
	clock Clock
	log   *slog.Logger

	// PollMax é o intervalo máximo entre varreduras (jobs enfileirados por
	// outro processo, como a CLI, aparecem em até PollMax).
	PollMax time.Duration

	mu        sync.Mutex
	kinds     map[string]*kindState
	schedules []schedule
	synced    bool
	wake      chan struct{}
	wg        sync.WaitGroup
	lastPurge time.Time
	jitter    func() float64
}

// New cria o scheduler. clock nil = RealClock.
func New(db *store.DB, clock Clock) *Scheduler {
	if clock == nil {
		clock = RealClock{}
	}
	return &Scheduler{
		db:      db,
		clock:   clock,
		log:     slog.Default(),
		PollMax: 30 * time.Second,
		kinds:   map[string]*kindState{},
		wake:    make(chan struct{}, 1),
		jitter:  rand.Float64,
	}
}

// SetLogger define o logger (campos: kind, job_id, attempt, dur_ms, err).
func (s *Scheduler) SetLogger(l *slog.Logger) {
	if l != nil {
		s.log = l
	}
}

// Register associa um Handler a um kind. Chame antes de Run.
func (s *Scheduler) Register(kind string, h Handler, opt JobOpts) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.kinds[kind] = &kindState{h: h, opt: opt.withDefaults()}
}

// Every agenda kind a cada every, com o nome dado (chave do agendamento).
// O próximo instante fica no banco; se o processo ficar parado por vários
// intervalos, o job roda uma única vez ao voltar. Chame antes de Run.
func (s *Scheduler) Every(name string, every time.Duration, kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sc := range s.schedules {
		if sc.name == name {
			s.schedules[i] = schedule{name, every, kind}
			s.synced = false
			return
		}
	}
	s.schedules = append(s.schedules, schedule{name, every, kind})
	s.synced = false
}

// Enqueue enfileira um job. payload vira JSON (json.RawMessage passa direto).
// runAt zero = agora. Com uniqueKey não vazio, enfileirar de novo a mesma
// chave não faz nada (nem depois de o job terminar).
func (s *Scheduler) Enqueue(ctx context.Context, kind string, payload any, runAt time.Time, uniqueKey string) error {
	_, err := s.enqueue(ctx, s.db.DB, kind, payload, runAt, uniqueKey)
	if err == nil {
		s.Wake()
	}
	return err
}

// EnqueueTx enfileira dentro de uma transação do store (mesmas regras).
func (s *Scheduler) EnqueueTx(ctx context.Context, tx *store.Tx, kind string, payload any, runAt time.Time, uniqueKey string) error {
	_, err := s.enqueue(ctx, tx, kind, payload, runAt, uniqueKey)
	return err
}

func (s *Scheduler) enqueue(ctx context.Context, q store.Querier, kind string, payload any, runAt time.Time, uniqueKey string) (bool, error) {
	if kind == "" {
		return false, errors.New("scheduler: kind vazio")
	}
	var body []byte
	switch p := payload.(type) {
	case nil:
		body = []byte("{}")
	case json.RawMessage:
		body = p
	default:
		b, err := json.Marshal(p)
		if err != nil {
			return false, fmt.Errorf("scheduler: payload: %w", err)
		}
		body = b
	}
	now := s.clock.Now()
	if runAt.IsZero() {
		runAt = now
	}
	s.mu.Lock()
	maxAttempts := JobOpts{}.withDefaults().MaxAttempts
	if k, ok := s.kinds[kind]; ok {
		maxAttempts = k.opt.MaxAttempts
	}
	s.mu.Unlock()
	var key sql.NullString
	if uniqueKey != "" {
		key = sql.NullString{String: uniqueKey, Valid: true}
	}
	res, err := q.ExecContext(ctx, `INSERT INTO jobs (kind, payload, unique_key, run_at, max_attempts, state,
		created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'queued', ?, ?)
		ON CONFLICT (unique_key) DO NOTHING`,
		kind, string(body), key, runAt.UnixMilli(), maxAttempts, now.UnixMilli(), now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// Revive enfileira como Enqueue, mas, quando já existe um job com a mesma
// uniqueKey que terminou (failed ou done), o devolve à fila com as tentativas
// zeradas: o job antigo ocupa a chave e, sem isto, o Enqueue não faria nada.
// Um job ainda vivo (queued ou running) não é tocado. uniqueKey é obrigatória.
// Devolve true quando algo foi criado ou reativado.
func (s *Scheduler) Revive(ctx context.Context, kind string, payload any, runAt time.Time, uniqueKey string) (bool, error) {
	if uniqueKey == "" {
		return false, errors.New("scheduler: Revive exige uniqueKey")
	}
	now := s.clock.Now()
	if runAt.IsZero() {
		runAt = now
	}
	changed := false
	err := s.db.Tx(ctx, func(tx *store.Tx) error {
		created, err := s.enqueue(ctx, tx, kind, payload, runAt, uniqueKey)
		if err != nil {
			return err
		}
		if created {
			changed = true
			return nil
		}
		res, err := tx.ExecContext(ctx, `UPDATE jobs SET state = 'queued', attempts = 0, lease_until = 0,
			last_error = '', run_at = ?, updated_at = ?
			WHERE unique_key = ? AND state IN ('failed', 'done')`,
			runAt.UnixMilli(), now.UnixMilli(), uniqueKey)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		changed = n > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	if changed {
		s.Wake()
	}
	return changed, nil
}

// Wake acorda o laço de Run (usado depois de enfileirar).
func (s *Scheduler) Wake() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run executa até ctx ser cancelado. Os jobs em andamento recebem o
// cancelamento; os interrompidos voltam para a fila sem gastar tentativa.
func (s *Scheduler) Run(ctx context.Context) error {
	defer s.wg.Wait()
	for {
		if err := s.step(ctx); err != nil && ctx.Err() == nil {
			s.log.Warn("scheduler: varredura falhou", "err", err)
		}
		wait := s.nextWait(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-s.clock.After(wait):
		case <-s.wake:
		}
	}
}

// step sincroniza agendamentos, dispara periódicos vencidos e despacha jobs.
func (s *Scheduler) step(ctx context.Context) error {
	if err := s.syncSchedules(ctx); err != nil {
		return err
	}
	if err := s.fireSchedules(ctx); err != nil {
		return err
	}
	s.purge(ctx)
	return s.dispatch(ctx)
}

func (s *Scheduler) syncSchedules(ctx context.Context) error {
	s.mu.Lock()
	if s.synced {
		s.mu.Unlock()
		return nil
	}
	list := append([]schedule(nil), s.schedules...)
	s.mu.Unlock()
	now := s.clock.Now().UnixMilli()
	for _, sc := range list {
		if sc.every <= 0 {
			return fmt.Errorf("scheduler: intervalo inválido em %q", sc.name)
		}
		_, err := s.db.ExecContext(ctx, `INSERT INTO job_schedules (name, kind, every_ms, next_run_at)
			VALUES (?, ?, ?, ?)
			ON CONFLICT (name) DO UPDATE SET kind = excluded.kind, every_ms = excluded.every_ms,
				next_run_at = MIN(job_schedules.next_run_at, ? + excluded.every_ms)`,
			sc.name, sc.kind, sc.every.Milliseconds(), now, now)
		if err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.synced = true
	s.mu.Unlock()
	return nil
}

// fireSchedules enfileira os periódicos vencidos: um job por agendamento,
// com chave única pelo instante previsto, e avança next_run_at para depois
// de agora (recuperação do atraso sem rajada).
func (s *Scheduler) fireSchedules(ctx context.Context) error {
	s.mu.Lock()
	names := make([]string, len(s.schedules))
	for i, sc := range s.schedules {
		names[i] = sc.name
	}
	s.mu.Unlock()
	now := s.clock.Now()
	for _, name := range names {
		err := s.db.Tx(ctx, func(tx *store.Tx) error {
			var kind string
			var everyMS, next int64
			err := tx.QueryRowContext(ctx, `SELECT kind, every_ms, next_run_at FROM job_schedules WHERE name = ?`, name).
				Scan(&kind, &everyMS, &next)
			if err != nil {
				return err
			}
			if next > now.UnixMilli() {
				// Relógio que voltou (RTC errado antes do NTP): um próximo disparo
				// além de um intervalo inteiro no futuro é absurdo e congelaria o
				// agendamento até alcançar a data errada. Recalcula a partir de agora.
				if next > now.UnixMilli()+everyMS {
					_, err := tx.ExecContext(ctx, `UPDATE job_schedules SET next_run_at = ? WHERE name = ?`,
						now.UnixMilli()+everyMS, name)
					return err
				}
				return nil
			}
			payload, _ := json.Marshal(map[string]any{"schedule": name, "slot": next})
			if _, err := s.enqueue(ctx, tx, kind, json.RawMessage(payload), now, fmt.Sprintf("%s@%d", name, next)); err != nil {
				return err
			}
			newNext := next + everyMS
			if newNext <= now.UnixMilli() {
				newNext = now.UnixMilli() + everyMS
			}
			_, err = tx.ExecContext(ctx, `UPDATE job_schedules SET next_run_at = ?, last_run_at = ? WHERE name = ?`,
				newNext, now.UnixMilli(), name)
			return err
		})
		if err != nil {
			return fmt.Errorf("scheduler: agendamento %q: %w", name, err)
		}
	}
	return nil
}

// purge apaga jobs concluídos há mais de 7 dias (no máximo uma vez por hora).
func (s *Scheduler) purge(ctx context.Context) {
	now := s.clock.Now()
	if now.Sub(s.lastPurge) < time.Hour {
		return
	}
	s.lastPurge = now
	_, _ = s.db.ExecContext(ctx, `DELETE FROM jobs WHERE state = 'done' AND updated_at < ?`,
		now.Add(-7*24*time.Hour).UnixMilli())
}

func (s *Scheduler) dispatch(ctx context.Context) error {
	s.mu.Lock()
	kinds := make([]string, 0, len(s.kinds))
	for k := range s.kinds {
		kinds = append(kinds, k)
	}
	s.mu.Unlock()
	sort.Strings(kinds)
	for _, kind := range kinds {
		for {
			s.mu.Lock()
			k := s.kinds[kind]
			free := k.running < k.opt.Concurrency
			s.mu.Unlock()
			if !free || ctx.Err() != nil {
				break
			}
			job, ok, err := s.claim(ctx, kind, k.opt)
			if err != nil {
				return err
			}
			if !ok {
				break
			}
			s.mu.Lock()
			k.running++
			s.mu.Unlock()
			s.wg.Add(1)
			go s.execute(ctx, k, job)
		}
	}
	return nil
}

// claim pega o próximo job vencido do kind (ou um "running" com lease
// vencido) e o marca como running com novo lease.
func (s *Scheduler) claim(ctx context.Context, kind string, opt JobOpts) (Job, bool, error) {
	now := s.clock.Now().UnixMilli()
	// Órfãos que já gastaram todas as tentativas viram falha.
	if _, err := s.db.ExecContext(ctx, `UPDATE jobs SET state = 'failed', lease_until = 0,
		last_error = 'lease vencido sem tentativas restantes', updated_at = ?
		WHERE kind = ? AND state = 'running' AND lease_until <= ? AND attempts >= max_attempts`,
		now, kind, now); err != nil {
		return Job{}, false, err
	}
	var j Job
	var payload string
	var key sql.NullString
	var runAt int64
	err := s.db.QueryRowContext(ctx, `UPDATE jobs SET state = 'running', attempts = attempts + 1,
		lease_until = ?, updated_at = ?
		WHERE id = (SELECT id FROM jobs WHERE kind = ? AND (
			(state = 'queued' AND run_at <= ?) OR (state = 'running' AND lease_until <= ?))
			ORDER BY run_at, id LIMIT 1)
		RETURNING id, kind, payload, attempts, max_attempts, unique_key, run_at`,
		now+opt.Lease.Milliseconds(), now, kind, now, now).
		Scan(&j.ID, &j.Kind, &payload, &j.Attempt, &j.MaxAttempts, &key, &runAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, false, nil
	}
	if err != nil {
		return Job{}, false, err
	}
	j.Payload, j.UniqueKey, j.RunAt = json.RawMessage(payload), key.String, time.UnixMilli(runAt).UTC()
	return j, true, nil
}

func (s *Scheduler) execute(ctx context.Context, k *kindState, job Job) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		k.running--
		s.mu.Unlock()
		s.Wake()
	}()

	runCtx, cancel := context.WithTimeout(ctx, k.opt.Timeout)
	defer cancel()
	hbDone, hbExit := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(hbExit)
		s.heartbeat(runCtx, job.ID, k.opt.Lease, hbDone)
	}()

	start := s.clock.Now()
	err := safeCall(runCtx, k.h, job)
	close(hbDone)
	<-hbExit

	// Gravações finais mesmo com ctx cancelado (desligamento gracioso).
	fctx, fcancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer fcancel()
	now := s.clock.Now()
	log := s.log.With("kind", job.Kind, "job_id", job.ID, "attempt", job.Attempt)
	switch {
	case err == nil:
		_, err = s.db.ExecContext(fctx, `UPDATE jobs SET state = 'done', lease_until = 0, last_error = '',
			updated_at = ? WHERE id = ?`, now.UnixMilli(), job.ID)
		log.Debug("job concluído", "dur_ms", now.Sub(start).Milliseconds())
	case ctx.Err() != nil:
		// Interrompido pelo desligamento: devolve à fila sem gastar a tentativa.
		_, err = s.db.ExecContext(fctx, `UPDATE jobs SET state = 'queued', attempts = MAX(attempts - 1, 0),
			lease_until = 0, run_at = ?, updated_at = ? WHERE id = ?`, now.UnixMilli(), now.UnixMilli(), job.ID)
	case isDeferred(err):
		after, _ := DeferredAfter(err)
		_, err = s.db.ExecContext(fctx, `UPDATE jobs SET state = 'queued', attempts = MAX(attempts - 1, 0),
			lease_until = 0, last_error = ?, run_at = ?, updated_at = ? WHERE id = ?`,
			truncate(err.Error(), 500), now.Add(after).UnixMilli(), now.UnixMilli(), job.ID)
	case IsPermanent(err) || job.Attempt >= job.MaxAttempts:
		log.Warn("job falhou de vez", "err", err)
		_, err = s.db.ExecContext(fctx, `UPDATE jobs SET state = 'failed', lease_until = 0, last_error = ?,
			updated_at = ? WHERE id = ?`, truncate(err.Error(), 500), now.UnixMilli(), job.ID)
	default:
		next := now.Add(s.Backoff(k.opt, job.Attempt))
		log.Info("job falhou; nova tentativa agendada", "err", err)
		_, err = s.db.ExecContext(fctx, `UPDATE jobs SET state = 'queued', lease_until = 0, last_error = ?,
			run_at = ?, updated_at = ? WHERE id = ?`, truncate(err.Error(), 500), next.UnixMilli(), now.UnixMilli(), job.ID)
	}
	if err != nil {
		log.Error("scheduler: gravar resultado do job", "err", err)
	}
}

func isDeferred(err error) bool {
	_, ok := DeferredAfter(err)
	return ok
}

// Backoff devolve o atraso antes da tentativa attempt+1: base·2^(attempt-1),
// limitado a BackoffMax, com jitter "igual" (entre metade e o valor cheio).
func (s *Scheduler) Backoff(opt JobOpts, attempt int) time.Duration {
	opt = opt.withDefaults()
	d := opt.BackoffBase
	for i := 1; i < attempt && d < opt.BackoffMax; i++ {
		d *= 2
	}
	if d > opt.BackoffMax {
		d = opt.BackoffMax
	}
	half := d / 2
	return half + time.Duration(s.jitter()*float64(d-half))
}

func (s *Scheduler) heartbeat(ctx context.Context, id int64, lease time.Duration, done <-chan struct{}) {
	every := lease / 3
	if every <= 0 {
		return
	}
	for {
		select {
		case <-done:
			return
		case <-ctx.Done():
			return
		case <-s.clock.After(every):
			now := s.clock.Now()
			_, _ = s.db.ExecContext(ctx, `UPDATE jobs SET lease_until = ? WHERE id = ? AND state = 'running'`,
				now.Add(lease).UnixMilli(), id)
		}
	}
}

func safeCall(ctx context.Context, h Handler, job Job) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("scheduler: pânico no handler: %v", p)
		}
	}()
	return h(ctx, job)
}

// nextWait calcula quanto dormir até o próximo evento futuro (job agendado,
// lease vencendo ou periódico), no máximo PollMax. Jobs já vencidos que não
// puderam ser pegos (concorrência cheia ou kind sem handler) não contam: o fim
// de um worker chama Wake, e o resto espera PollMax, sem laço ocupado.
func (s *Scheduler) nextWait(ctx context.Context) time.Duration {
	wait := s.PollMax
	if wait <= 0 {
		wait = 30 * time.Second
	}
	now := s.clock.Now().UnixMilli()
	var next sql.NullInt64
	err := s.db.Read.QueryRowContext(ctx, `SELECT MIN(t) FROM (
		SELECT MIN(run_at) AS t FROM jobs WHERE state = 'queued' AND run_at > ?
		UNION ALL SELECT MIN(lease_until) FROM jobs WHERE state = 'running' AND lease_until > ?
		UNION ALL SELECT MIN(next_run_at) FROM job_schedules WHERE next_run_at > ?)`, now, now, now).Scan(&next)
	if err == nil && next.Valid {
		if d := time.Duration(next.Int64-now) * time.Millisecond; d < wait {
			wait = d
		}
	}
	if wait < 0 {
		wait = 0
	}
	return wait
}

// Stats conta os jobs por estado (para a UI e testes).
func (s *Scheduler) Stats(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.Read.QueryContext(ctx, `SELECT state, COUNT(*) FROM jobs GROUP BY state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
