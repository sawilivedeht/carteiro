package scheduler

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/testkit"
)

// O job failed antigo ocupa a unique_key: Enqueue não faz nada, Revive o
// devolve à fila (cura da IA que desistiu enquanto o Ollama estava desligado).
func TestReviveReativaJobQueFalhou(t *testing.T) {
	s, _, db := newTest(t)
	s.Register("rv", func(context.Context, Job) error {
		return Permanent(errors.New("falha definitiva"))
	}, JobOpts{MaxAttempts: 3})
	testkit.Must(t, s.Enqueue(ctx, "rv", nil, time.Time{}, "rv:1"))
	runOnce(t, s)
	if j := getJob(t, db, "rv"); j.state != StateFailed {
		t.Fatalf("premissa: job deveria ter falhado, veio %+v", j)
	}

	// Premissa do achado: o Enqueue comum não reativa a chave ocupada.
	testkit.Must(t, s.Enqueue(ctx, "rv", nil, time.Time{}, "rv:1"))
	if j := getJob(t, db, "rv"); j.state != StateFailed {
		t.Fatalf("Enqueue não deveria reativar: %+v", j)
	}

	ok, err := s.Revive(ctx, "rv", nil, time.Time{}, "rv:1")
	testkit.Must(t, err)
	if !ok {
		t.Fatal("Revive devia reativar o job failed")
	}
	j := getJob(t, db, "rv")
	if j.state != StateQueued || j.attempts != 0 || j.lastErr != "" {
		t.Fatalf("após Revive: %+v", j)
	}
	if n := countJobs(t, db); n != 1 {
		t.Fatalf("Revive criou job duplicado: %d jobs", n)
	}

	// Job vivo não é tocado.
	ok, err = s.Revive(ctx, "rv", nil, time.Time{}, "rv:1")
	testkit.Must(t, err)
	if ok {
		t.Fatal("Revive não devia mexer em job já na fila")
	}

	// Sem job nenhum, cria.
	ok, err = s.Revive(ctx, "rv", nil, time.Time{}, "rv:2")
	testkit.Must(t, err)
	if !ok || countJobs(t, db) != 2 {
		t.Fatalf("Revive devia criar o job novo (ok=%v, jobs=%d)", ok, countJobs(t, db))
	}

	if _, err := s.Revive(ctx, "rv", nil, time.Time{}, ""); err == nil {
		t.Fatal("Revive sem uniqueKey devia falhar")
	}
}

// Relógio que voltou: next_run_at muito além de um intervalo no futuro é
// recalculado a partir de agora, senão o agendamento congela.
func TestFireSchedulesRecalculaProximoAbsurdo(t *testing.T) {
	s, clk, db := newTest(t)
	s.Register("tick", func(context.Context, Job) error { return nil }, JobOpts{})
	s.Every("tick", time.Minute, "tick")
	runOnce(t, s) // sincroniza o agendamento e dispara a 1ª vez

	far := clk.Now().Add(48 * time.Hour).UnixMilli()
	if _, err := db.ExecContext(ctx, `UPDATE job_schedules SET next_run_at = ? WHERE name = 'tick'`, far); err != nil {
		t.Fatal(err)
	}
	runOnce(t, s)

	var next int64
	testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT next_run_at FROM job_schedules WHERE name = 'tick'`).Scan(&next))
	want := clk.Now().Add(time.Minute).UnixMilli()
	if next != want {
		t.Fatalf("next_run_at = %d, quer %d (agora + 1 intervalo)", next, want)
	}
}
