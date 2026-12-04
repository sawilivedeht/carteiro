package notify

import (
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// Prazo adiado de 10 para 20/12 depois do aviso "1d": o "1d" precisa voltar a
// valer para o dia 19, em vez de ficar calado pela chave do envio antigo.
func TestReplanMovedDateResendsStage(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedB2Account(t, db)
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, loc))
	spy := &spyChannel{name: "spy"}
	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	dlID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlinePagamento, Title: "Fatura",
		DueAt: time.Date(2026, 12, 10, 9, 0, 0, 0, loc), AllDay: true,
		Status: core.DeadlineOpen, Source: core.SourceLLM,
	})
	testkit.Must(t, err)
	tick := func(at time.Time) {
		t.Helper()
		clk.Set(at)
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	}
	stage1d := func() (int64, string) {
		t.Helper()
		var due int64
		var st string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT due_at, status FROM reminders WHERE deadline_id = ? AND stage = '1d'`, int64(dlID)).Scan(&due, &st))
		return due, st
	}

	tick(time.Date(2026, 12, 1, 10, 0, 0, 0, loc))
	tick(time.Date(2026, 12, 9, 9, 0, 30, 0, loc))
	if _, st := stage1d(); st != "sent" {
		t.Fatalf("1d do dia 10 deveria ter saído, status %q", st)
	}

	dl := testkit.Ok(db.Deadlines().Get(ctx, dlID))(t)
	dl.DueAt = time.Date(2026, 12, 20, 9, 0, 0, 0, loc)
	testkit.Must(t, db.Deadlines().Update(ctx, dl))
	tick(time.Date(2026, 12, 9, 10, 0, 0, 0, loc))
	due, st := stage1d()
	if want := time.Date(2026, 12, 19, 9, 0, 0, 0, loc).UnixMilli(); due != want || st != "pending" {
		t.Fatalf("1d depois de mudar a data: due=%v status=%q", time.UnixMilli(due).In(loc), st)
	}

	before := len(spy.Sent())
	tick(time.Date(2026, 12, 19, 9, 0, 30, 0, loc))
	if _, st := stage1d(); st != "sent" || len(spy.Sent()) == before {
		t.Fatalf("1d do dia 20 não saiu: status %q, envios %d → %d", st, before, len(spy.Sent()))
	}
}

// Mudança só de tipo, na mesma data, não repete o que já foi enviado.
func TestReplanKindOnlyKeepsSentStages(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedB2Account(t, db)
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, loc))
	spy := &spyChannel{name: "spy"}
	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	dlID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlinePagamento, Title: "Fatura",
		DueAt: time.Date(2026, 12, 10, 9, 0, 0, 0, loc), AllDay: true,
		Status: core.DeadlineOpen, Source: core.SourceLLM,
	})
	testkit.Must(t, err)
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	clk.Set(time.Date(2026, 12, 9, 9, 0, 30, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	sent := len(spy.Sent())

	dl := testkit.Ok(db.Deadlines().Get(ctx, dlID))(t)
	dl.Kind = core.DeadlineRenovacao
	testkit.Must(t, db.Deadlines().Update(ctx, dl))
	clk.Set(time.Date(2026, 12, 9, 10, 0, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != sent {
		t.Fatalf("mudar só o tipo reenviou avisos: %d → %d", sent, len(spy.Sent()))
	}
}

// Adiamento que venceu com o notebook desligado por mais de 7 dias ainda avisa.
func TestSnoozeReturnAfterLongOfflineStillNotifies(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(now)
	spy := &spyChannel{name: "spy"}
	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	until := now.Add(3 * time.Hour)
	dlID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlineReuniao, Title: "Reunião adiada",
		DueAt: time.Date(2026, 12, 20, 14, 0, 0, 0, loc), Status: core.DeadlineSnoozed,
		SnoozeUntil: &until, Source: core.SourceLLM,
	})
	testkit.Must(t, err)
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	clk.Set(now.Add(9 * 24 * time.Hour))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 1 {
		t.Fatalf("volta do adiamento depois de 9 dias desligado: %d avisos", len(spy.Sent()))
	}
	if dl := testkit.Ok(db.Deadlines().Get(ctx, dlID))(t); dl.Status != core.DeadlineOpen {
		t.Fatalf("status %q, esperava open", dl.Status)
	}
}
