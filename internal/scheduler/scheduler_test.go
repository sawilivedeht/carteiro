package scheduler

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

var ctx = context.Background()

func newTest(t *testing.T) (*Scheduler, *testkit.FakeClock, *store.DB) {
	t.Helper()
	db := testkit.TempDB(t, Migrations())
	clk := testkit.NewFakeClock(time.Time{})
	s := New(db, clk)
	s.jitter = func() float64 { return 1 } // backoff cheio, determinístico
	return s, clk, db
}

// runOnce faz uma varredura e espera os workers terminarem.
func runOnce(t *testing.T, s *Scheduler) {
	t.Helper()
	if err := s.step(ctx); err != nil {
		t.Fatalf("step: %v", err)
	}
	s.wg.Wait()
}

type jobRow struct {
	state    string
	attempts int
	runAt    int64
	lastErr  string
}

func getJob(t *testing.T, db *store.DB, kind string) jobRow {
	t.Helper()
	var r jobRow
	err := db.Read.QueryRowContext(ctx, `SELECT state, attempts, run_at, last_error FROM jobs WHERE kind = ?
		ORDER BY id DESC LIMIT 1`, kind).Scan(&r.state, &r.attempts, &r.runAt, &r.lastErr)
	testkit.Must(t, err)
	return r
}

func countJobs(t *testing.T, db *store.DB) int {
	t.Helper()
	var n int
	testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM jobs`).Scan(&n))
	return n
}

func TestRetryWithBackoff(t *testing.T) {
	s, clk, db := newTest(t)
	var calls atomic.Int32
	var payloads []int
	s.Register("x", func(ctx context.Context, j Job) error {
		var p struct{ N int }
		if err := j.Decode(&p); err != nil {
			return Permanent(err)
		}
		payloads = append(payloads, p.N)
		if calls.Add(1) < 3 {
			return errors.New("falha temporária")
		}
		return nil
	}, JobOpts{MaxAttempts: 5, BackoffBase: time.Minute})
	testkit.Must(t, s.Enqueue(ctx, "x", map[string]int{"N": 7}, time.Time{}, ""))

	runOnce(t, s)
	if calls.Load() != 1 {
		t.Fatalf("chamadas = %d", calls.Load())
	}
	j := getJob(t, db, "x")
	if j.state != StateQueued || j.attempts != 1 || j.runAt != clk.Now().Add(time.Minute).UnixMilli() || j.lastErr == "" {
		t.Fatalf("após 1ª falha: %+v", j)
	}
	runOnce(t, s) // backoff ainda não venceu
	if calls.Load() != 1 {
		t.Fatal("rodou antes do backoff")
	}
	clk.Advance(time.Minute)
	runOnce(t, s)
	j = getJob(t, db, "x")
	if calls.Load() != 2 || j.runAt != clk.Now().Add(2*time.Minute).UnixMilli() {
		t.Fatalf("2ª tentativa: chamadas %d, %+v", calls.Load(), j)
	}
	clk.Advance(2 * time.Minute)
	runOnce(t, s)
	j = getJob(t, db, "x")
	if calls.Load() != 3 || j.state != StateDone || j.attempts != 3 {
		t.Fatalf("conclusão: chamadas %d, %+v", calls.Load(), j)
	}
	if len(payloads) != 3 || payloads[0] != 7 {
		t.Fatalf("payloads: %v", payloads)
	}
}

func TestBackoffJitterBounds(t *testing.T) {
	s, _, _ := newTest(t)
	s.jitter = func() float64 { return 0 }
	opt := JobOpts{BackoffBase: 10 * time.Second, BackoffMax: time.Minute}
	if d := s.Backoff(opt, 1); d != 5*time.Second {
		t.Fatalf("jitter 0, tentativa 1: %v", d)
	}
	s.jitter = func() float64 { return 1 }
	want := []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second, time.Minute, time.Minute}
	for i, w := range want {
		if d := s.Backoff(opt, i+1); d != w {
			t.Fatalf("tentativa %d: %v, quer %v", i+1, d, w)
		}
	}
	s.jitter = func() float64 { return 0.5 }
	if d := s.Backoff(opt, 2); d < 10*time.Second || d > 20*time.Second {
		t.Fatalf("jitter fora da faixa: %v", d)
	}
}

func TestMaxAttemptsAndPermanent(t *testing.T) {
	s, clk, db := newTest(t)
	var calls atomic.Int32
	s.Register("sempre-falha", func(context.Context, Job) error {
		calls.Add(1)
		return errors.New("nunca")
	}, JobOpts{MaxAttempts: 3, BackoffBase: time.Second, BackoffMax: time.Second})
	s.Register("permanente", func(context.Context, Job) error {
		return Permanent(errors.New("dado inválido"))
	}, JobOpts{MaxAttempts: 5})
	s.Register("panico", func(context.Context, Job) error {
		panic("bug")
	}, JobOpts{MaxAttempts: 1})
	testkit.Must(t, s.Enqueue(ctx, "sempre-falha", nil, time.Time{}, ""))
	testkit.Must(t, s.Enqueue(ctx, "permanente", nil, time.Time{}, ""))
	testkit.Must(t, s.Enqueue(ctx, "panico", nil, time.Time{}, ""))
	for i := 0; i < 5; i++ {
		runOnce(t, s)
		clk.Advance(time.Second)
	}
	if calls.Load() != 3 {
		t.Fatalf("tentativas = %d, quer 3", calls.Load())
	}
	for _, kind := range []string{"sempre-falha", "permanente", "panico"} {
		if j := getJob(t, db, kind); j.state != StateFailed {
			t.Errorf("%s: %+v", kind, j)
		}
	}
	if j := getJob(t, db, "permanente"); j.attempts != 1 {
		t.Errorf("Permanent deveria parar na 1ª tentativa: %+v", j)
	}
	if !IsPermanent(Permanent(errors.New("x"))) || IsPermanent(errors.New("x")) || Permanent(nil) != nil {
		t.Error("Permanent/IsPermanent")
	}
	st, err := s.Stats(ctx)
	testkit.Must(t, err)
	if st[StateFailed] != 3 {
		t.Fatalf("Stats: %v", st)
	}
}

func TestExpiredLeaseRecovered(t *testing.T) {
	s, clk, db := newTest(t)
	var attempts []int
	opt := JobOpts{Lease: 2 * time.Minute}
	s.Register("x", func(_ context.Context, j Job) error {
		attempts = append(attempts, j.Attempt)
		return nil
	}, opt)
	testkit.Must(t, s.Enqueue(ctx, "x", nil, time.Time{}, ""))

	// Simula uma queda: o job foi pego (running, com lease) e o processo morreu.
	if _, ok, err := s.claim(ctx, "x", opt.withDefaults()); !ok || err != nil {
		t.Fatalf("claim: %v %v", ok, err)
	}
	runOnce(t, s)
	if len(attempts) != 0 {
		t.Fatal("job com lease válido rodou de novo")
	}
	clk.Advance(2*time.Minute + time.Millisecond)
	runOnce(t, s)
	if len(attempts) != 1 || attempts[0] != 2 {
		t.Fatalf("órfão não recuperado: %v", attempts)
	}
	if j := getJob(t, db, "x"); j.state != StateDone {
		t.Fatalf("estado: %+v", j)
	}

	// Órfão sem tentativas restantes vira falha, sem rodar.
	s.Register("y", func(context.Context, Job) error {
		t.Error("não deveria rodar")
		return nil
	}, JobOpts{MaxAttempts: 1, Lease: time.Minute})
	testkit.Must(t, s.Enqueue(ctx, "y", nil, time.Time{}, ""))
	if _, ok, _ := s.claim(ctx, "y", JobOpts{MaxAttempts: 1, Lease: time.Minute}.withDefaults()); !ok {
		t.Fatal("claim y")
	}
	clk.Advance(2 * time.Minute)
	runOnce(t, s)
	if j := getJob(t, db, "y"); j.state != StateFailed {
		t.Fatalf("órfão esgotado: %+v", j)
	}
}

func TestEveryCatchUpRunsOnce(t *testing.T) {
	s, clk, db := newTest(t)
	var calls atomic.Int32
	h := func(_ context.Context, j Job) error {
		var p struct {
			Schedule string `json:"schedule"`
		}
		if err := j.Decode(&p); err != nil || p.Schedule != "backup.weekly" {
			t.Errorf("payload: %s %v", j.Payload, err)
		}
		calls.Add(1)
		return nil
	}
	const week = 168 * time.Hour
	s.Register("backup.run", h, JobOpts{})
	s.Every("backup.weekly", week, "backup.run")

	next := func() int64 {
		var v int64
		testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT next_run_at FROM job_schedules WHERE name = ?`,
			"backup.weekly").Scan(&v))
		return v
	}

	runOnce(t, s) // agendamento novo roda logo
	if calls.Load() != 1 || next() != clk.Now().Add(week).UnixMilli() {
		t.Fatalf("primeira execução: %d chamadas, next %d", calls.Load(), next())
	}
	runOnce(t, s)
	if calls.Load() != 1 {
		t.Fatal("rodou antes do intervalo")
	}

	// Aparelho desligado por 10 semanas: roda uma vez só e reagenda a partir de agora.
	clk.Advance(10 * week)
	runOnce(t, s)
	runOnce(t, s)
	if calls.Load() != 2 {
		t.Fatalf("recuperação do atraso: %d chamadas, quer 2", calls.Load())
	}
	if next() != clk.Now().Add(week).UnixMilli() {
		t.Fatal("next_run_at não foi para agora + intervalo")
	}

	// Reinício do processo: o agendamento persistido é respeitado.
	s2 := New(db, clk)
	s2.Register("backup.run", h, JobOpts{})
	s2.Every("backup.weekly", week, "backup.run")
	runOnce(t, s2)
	if calls.Load() != 2 {
		t.Fatal("reinício disparou o periódico fora de hora")
	}
	clk.Advance(week)
	runOnce(t, s2)
	if calls.Load() != 3 || next() != clk.Now().Add(week).UnixMilli() {
		t.Fatalf("intervalo seguinte: %d chamadas", calls.Load())
	}
}

func TestUniqueKeyIdempotent(t *testing.T) {
	s, _, db := newTest(t)
	var calls atomic.Int32
	s.Register("ai.analyze", func(context.Context, Job) error {
		calls.Add(1)
		return nil
	}, JobOpts{})
	for i := 0; i < 3; i++ {
		testkit.Must(t, s.Enqueue(ctx, "ai.analyze", map[string]int{"message_id": 1}, time.Time{}, "msg:1:v1"))
	}
	testkit.Must(t, db.Tx(ctx, func(tx *store.Tx) error {
		return s.EnqueueTx(ctx, tx, "ai.analyze", nil, time.Time{}, "msg:1:v1")
	}))
	if n := countJobs(t, db); n != 1 {
		t.Fatalf("jobs com a mesma chave: %d", n)
	}
	runOnce(t, s)
	testkit.Must(t, s.Enqueue(ctx, "ai.analyze", nil, time.Time{}, "msg:1:v1"))
	runOnce(t, s)
	if calls.Load() != 1 {
		t.Fatalf("chamadas = %d", calls.Load())
	}
	// Sem chave, cada Enqueue cria um job.
	testkit.Must(t, s.Enqueue(ctx, "ai.analyze", nil, time.Time{}, ""))
	testkit.Must(t, s.Enqueue(ctx, "ai.analyze", nil, time.Time{}, ""))
	if n := countJobs(t, db); n != 3 {
		t.Fatalf("jobs sem chave: %d", n)
	}
}

func TestConcurrencyPerKind(t *testing.T) {
	s, _, _ := newTest(t)
	var cur, peak atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{}, 10)
	s.Register("ollama", func(context.Context, Job) error {
		n := cur.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		started <- struct{}{}
		<-release
		cur.Add(-1)
		return nil
	}, JobOpts{Concurrency: 2})
	for i := 0; i < 5; i++ {
		testkit.Must(t, s.Enqueue(ctx, "ollama", nil, time.Time{}, ""))
	}
	testkit.Must(t, s.step(ctx))
	<-started
	<-started
	select {
	case <-started:
		t.Fatal("terceiro job começou com concorrência 2")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	s.wg.Wait()
	for i := 0; i < 3; i++ {
		runOnce(t, s)
	}
	if peak.Load() != 2 {
		t.Fatalf("pico de concorrência = %d", peak.Load())
	}
}

func TestRunAndGracefulShutdown(t *testing.T) {
	s, _, db := newTest(t)
	done := make(chan struct{}, 1)
	started := make(chan struct{}, 1)
	s.Register("rapido", func(context.Context, Job) error {
		done <- struct{}{}
		return nil
	}, JobOpts{})
	s.Register("lento", func(ctx context.Context, j Job) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}, JobOpts{})

	rctx, cancel := context.WithCancel(ctx)
	errc := make(chan error, 1)
	go func() { errc <- s.Run(rctx) }()

	testkit.Must(t, s.Enqueue(ctx, "rapido", nil, time.Time{}, ""))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run não executou o job enfileirado")
	}
	testkit.Must(t, s.Enqueue(ctx, "lento", nil, time.Time{}, ""))
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("job lento não começou")
	}
	cancel()
	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run não terminou após o cancelamento")
	}
	// Interrompido pelo desligamento: volta à fila sem gastar tentativa.
	if j := getJob(t, db, "lento"); j.state != StateQueued || j.attempts != 0 {
		t.Fatalf("job interrompido: %+v", j)
	}
}
