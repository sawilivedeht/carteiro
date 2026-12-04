package notify

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// TestDispatcherHistoryDoesNotHideFutureDeadlines: com o histórico de e-mails
// baixado, milhares de prazos já vencidos ocupavam o limite da consulta (por
// due_at) e nenhum prazo futuro era lido (visto com uma conta real em
// 2026-11-30: 1.922 vencidos e 24 futuros).
func TestDispatcherHistoryDoesNotHideFutureDeadlines(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(now)
	spy := &spyChannel{name: "spy"}
	opt := DefaultOptions()
	opt.Location = loc
	opt.ShowDetails = true
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	for i := 0; i < 1500; i++ {
		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID, Kind: core.DeadlinePagamento, Title: fmt.Sprintf("Boleto antigo %d", i),
			DueAt:  now.AddDate(0, 0, -(10 + i)),
			Status: core.DeadlineOpen, Source: core.SourceHeuristic,
		})
		testkit.Must(t, err)
	}
	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlinePagamento, Title: "Fatura de amanha",
		DueAt: now.Add(26 * time.Hour), Status: core.DeadlineOpen, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	sent := spy.Sent()
	if len(sent) != 1 {
		t.Fatalf("esperado 1 aviso (só o prazo futuro), enviados %d", len(sent))
	}
	all := sent[0].Title + "\n" + sent[0].Body
	if !strings.Contains(all, "Fatura de amanha") || strings.Contains(all, "Boleto antigo") {
		t.Fatalf("aviso deveria ser só do prazo futuro: %q", all)
	}

	testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))
	sent = spy.Sent()
	last := sent[len(sent)-1]
	if strings.Contains(last.Body, "Boleto antigo") || !strings.Contains(last.Body, "Fatura de amanha") {
		t.Fatalf("resumo não deveria trazer vencidos antigos: %q", last.Body)
	}
}

// TestDispatcherRecentOverdueStillNotifies: um prazo vencido há poucos dias
// continua gerando aviso.
func TestDispatcherRecentOverdueStillNotifies(t *testing.T) {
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
	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlinePagamento, Title: "Fatura vencida",
		DueAt: now.AddDate(0, 0, -2), Status: core.DeadlineOpen, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) == 0 {
		t.Fatal("prazo vencido há 2 dias deveria gerar aviso")
	}
}

// TestDispatcherOldSnoozedDeadlineSurvivesQuietHours: o dono adiou um prazo
// antigo; o retorno cai no horário de silêncio e é adiado. O prazo já reaberto
// (open, vencido há muito) não pode ser esquecido pelo corte de vencidos.
func TestDispatcherOldSnoozedDeadlineSurvivesQuietHours(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")
	back := time.Date(2026, 12, 1, 23, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(back)
	spy := &spyChannel{name: "spy"}
	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)
	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID, Kind: core.DeadlineOutro, Title: "Prazo antigo adiado",
		DueAt: back.AddDate(0, 0, -60), Status: core.DeadlineSnoozed, SnoozeUntil: &back, Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	clk.Set(time.Date(2026, 12, 2, 9, 0, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 1 {
		t.Fatalf("o retorno do adiamento deveria avisar 1 vez depois do silêncio, avisou %d", len(spy.Sent()))
	}
}

func TestTruncateTelegram(t *testing.T) {
	short := "Resumo diário · Carteiro\nHoje: 1"
	if got := truncateTelegram(short); got != short {
		t.Fatalf("texto curto mudou: %q", got)
	}
	for _, long := range []string{strings.Repeat("a", 9000), strings.Repeat("😀", 5000), strings.Repeat("ção ", 4000)} {
		got := truncateTelegram(long)
		if n := len(utf16.Encode([]rune(got))); n > 4096 {
			t.Fatalf("texto cortado ainda tem %d unidades UTF-16", n)
		}
		if strings.ContainsRune(got, '�') || !strings.Contains(got, "continua") {
			t.Fatalf("corte inválido: %q", got[len(got)-40:])
		}
	}
}
