package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

type spyChannel struct {
	name string
	mu   sync.Mutex
	sent []core.Notification
	err  error
}

func (s *spyChannel) Name() string { return s.name }

func (s *spyChannel) Send(_ context.Context, n core.Notification) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.sent = append(s.sent, n)
	return nil
}

func (s *spyChannel) Sent() []core.Notification {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]core.Notification(nil), s.sent...)
}

func seedAccount(t *testing.T, db *store.DB, username, display string) core.AccountID {
	t.Helper()
	ctx := testkit.Context(t)
	id, err := db.Accounts().Create(ctx, core.Account{
		Address:     username + "@exemplo.com",
		Username:    username,
		DisplayName: display,
		Provider:    core.ProviderIMAP,
		AuthKind:    core.AuthAppPassword,
		Enabled:     true,
	})
	testkit.Must(t, err)
	return id
}

func TestDispatcherQuietHoursAndCriticalException(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	// 23:00 -03:00 (dentro do horário de silêncio 22:00–07:30).
	quietNow := time.Date(2026, 12, 1, 23, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(quietNow)
	spy := &spyChannel{name: "spy"}

	opt := DefaultOptions()
	opt.Location = loc
	opt.QuietStart = config.TimeOfDay{Hour: 22, Minute: 0}
	opt.QuietEnd = config.TimeOfDay{Hour: 7, Minute: 30}
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	// 1. Prazo comum (vence em 2 dias) -> deve ser adiado para 07:30.
	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlinePagamento,
		Title:     "Fatura normal",
		DueAt:     quietNow.Add(48 * time.Hour),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if got := spy.Sent(); len(got) != 0 {
		t.Fatalf("aviso não-crítico disparou no silêncio: %+v", got)
	}

	// 2. Prazo crítico (< 3h) -> fura o horário de silêncio imediatamente.
	_, err = db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineReuniao,
		Title:     "Plantão emergencial",
		DueAt:     quietNow.Add(10 * time.Minute),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if got := spy.Sent(); len(got) != 1 {
		t.Fatalf("esperava 1 aviso crítico no silêncio, obteve %d", len(got))
	}

	// 3. Ao chegar em 07:30, o aviso adiado do prazo normal finalmente sai.
	clk.Set(time.Date(2026, 12, 2, 7, 30, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if got := spy.Sent(); len(got) != 2 {
		t.Fatalf("esperava 2 avisos após fim do silêncio, obteve %d", len(got))
	}
}

func TestDispatcherSecurityUrgentBreaksQuietHours(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	folderID, err := db.Folders().Upsert(ctx, core.Folder{AccountID: acctID, Name: "INBOX"})
	testkit.Must(t, err)
	msg := &core.Message{
		AccountID: acctID,
		FolderID:  folderID,
		UID:       1,
		Subject:   "Alerta de segurança",
		Date:      time.Date(2026, 12, 1, 22, 50, 0, 0, loc),
	}
	msgID, _, err := db.Messages().Upsert(ctx, msg)
	testkit.Must(t, err)
	_, err = db.Classifications().Put(ctx, core.Classification{
		MessageID: msgID,
		Category:  "seguranca",
		Priority:  core.PriorityUrgente,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	quietNow := time.Date(2026, 12, 1, 23, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(quietNow)
	spy := &spyChannel{name: "spy"}

	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	_, err = db.Deadlines().Create(ctx, core.Deadline{
		MessageID: msgID,
		AccountID: acctID,
		Kind:      core.DeadlineResposta,
		Title:     "Confirmar bloqueio",
		DueAt:     quietNow.Add(12 * time.Hour),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if got := spy.Sent(); len(got) != 1 {
		t.Fatalf("urgente de segurança deveria furar silêncio, obteve %d", len(got))
	}
}

func TestDispatcherRateLimitGrouping(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(now)
	spy := &spyChannel{name: "spy"}

	opt := DefaultOptions()
	opt.Location = loc
	opt.MaxPerHour = 3
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	// Cria 5 prazos que disparam "detected" agora (mesmo tick).
	for i := 1; i <= 5; i++ {
		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlineOutro,
			Title:     fmt.Sprintf("Prazo %d", i),
			DueAt:     now.Add(time.Duration(6+i) * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    core.SourceLLM,
		})
		testkit.Must(t, err)
	}

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	// Com MaxPerHour=3 e 5 prazos: envia 2 individuais + 1 agrupado (3 no total).
	got := spy.Sent()
	if len(got) != 3 {
		t.Fatalf("esperava 3 notificações (2 individuais + 1 agrupada), obteve %d: %+v", len(got), got)
	}
	last := got[2]
	if !strings.Contains(last.Title, "3 prazos") {
		t.Errorf("notificação agrupada inesperada: title=%q body=%q", last.Title, last.Body)
	}

	// Rodar de novo no mesmo instante não deve reenviar nada (deduplicado).
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 3 {
		t.Fatalf("segundo tick reenviou avisos: total=%d", len(spy.Sent()))
	}
}

func TestDispatcherDeduplication(t *testing.T) {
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
		AccountID: acctID,
		Kind:      core.DeadlineOutro,
		Title:     "Prazo unico",
		DueAt:     now.Add(12 * time.Hour),
		Status:    core.DeadlineOpen,
		Source:    core.SourceLLM,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	if got := spy.Sent(); len(got) != 1 {
		t.Fatalf("deduplicação falhou: enviou %d avisos, esperava 1", len(got))
	}
}

func TestDispatcherCatchUpConsolidation(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	start := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(start)
	spy := &spyChannel{name: "spy"}

	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	// Prazo vence em 10 dias: planeja 7d, 3d, 1d, 3h.
	dlID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlinePagamento,
		Title:     "Fatura cartao",
		DueAt:     time.Date(2026, 12, 11, 18, 0, 0, 0, loc),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Primeiro tick apenas planeja os 4 estágios futuros.
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 0 {
		t.Fatalf("nenhum estágio deveria disparar em 10d antes, obteve %d", len(spy.Sent()))
	}

	// Simula servidor offline por 9 dias e 12h: 7d, 3d e 1d foram perdidos.
	clk.Set(time.Date(2026, 12, 11, 10, 0, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	got := spy.Sent()
	if len(got) != 1 {
		t.Fatalf("recuperação do atraso deveria enviar 1 aviso consolidado, enviou %d", len(got))
	}

	// Verifica que 7d e 3d foram marcados como skipped e 1d como sent no notifications_log.
	checkLogStatus := func(stage, want string) {
		t.Helper()
		var st string
		err := db.Read.QueryRowContext(ctx,
			`SELECT status FROM notifications_log WHERE dedupe_key = ?`, dedupeKey(dlID, stage),
		).Scan(&st)
		testkit.Must(t, err)
		if st != want {
			t.Errorf("estágio %s: status = %q, esperava %q", stage, st, want)
		}
	}
	checkLogStatus("7d", "skipped")
	checkLogStatus("3d", "skipped")
	checkLogStatus("1d", "sent")

	// Próximo tick não reenvia.
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 1 {
		t.Fatalf("tick seguinte não deveria reenviar, total=%d", len(spy.Sent()))
	}
}

func TestDispatcherFailingChannelDoesNotBlockOthers(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(now)

	failing := &spyChannel{name: "ntfy", err: errors.New("rede indisponível")}
	working := &spyChannel{name: "telegram"}

	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{failing, working}, clk, opt)

	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineOutro,
		Title:     "Aviso importante",
		DueAt:     now.Add(10 * time.Hour),
		Status:    core.DeadlineOpen,
		Source:    core.SourceLLM,
	})
	testkit.Must(t, err)

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	if got := working.Sent(); len(got) != 1 {
		t.Fatalf("canal saudável deveria receber 1 aviso mesmo com falha no outro, recebeu %d", len(got))
	}

	// Confere o registro por canal em notification_deliveries.
	rows, err := db.Read.QueryContext(ctx, `SELECT channel, status FROM notification_deliveries ORDER BY channel`)
	testkit.Must(t, err)
	defer rows.Close()
	statuses := map[string]string{}
	for rows.Next() {
		var ch, st string
		testkit.Must(t, rows.Scan(&ch, &st))
		statuses[ch] = st
	}
	testkit.Must(t, rows.Err())
	if statuses["ntfy"] != "failed" || statuses["telegram"] != "sent" {
		t.Fatalf("entregas por canal inesperadas: %+v", statuses)
	}
}

func TestDispatcherDiscreetVsFullFormatting(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	amt := int64(124050)

	run := func(discreet bool) core.Notification {
		db := testkit.TempDB(t, Migrations())
		acctID := seedAccount(t, db, "pessoal", "conta pessoal")
		now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(now)
		spy := &spyChannel{name: "spy"}

		opt := DefaultOptions()
		opt.Location = loc
		opt.ShowDetails = !discreet
		opt.BaseURL = "http://celular.example:8765"
		opt.ActionKey = []byte("chave-teste-32-bytes-0123456789a")
		disp := NewDispatcher(db, []Channel{spy}, clk, opt)

		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID:   acctID,
			Kind:        core.DeadlinePagamento,
			Title:       "Fatura Nubank Secreta",
			DueAt:       time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
			AllDay:      true,
			AmountCents: &amt,
			Status:      core.DeadlineOpen,
			Source:      core.SourceHeuristic,
		})
		testkit.Must(t, err)
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		got := spy.Sent()
		if len(got) != 1 {
			t.Fatalf("discreet=%v: esperava 1 aviso, obteve %d", discreet, len(got))
		}
		return got[0]
	}

	disc := run(true)
	if disc.Title != "Pagamento vence amanhã · conta pessoal" {
		t.Errorf("título discreto = %q, esperava %q", disc.Title, "Pagamento vence amanhã · conta pessoal")
	}
	if strings.Contains(disc.Title+disc.Body, "Nubank") || strings.Contains(disc.Title+disc.Body, "1.240,50") {
		t.Errorf("modo discreto vazou título ou valor: title=%q body=%q", disc.Title, disc.Body)
	}
	if len(disc.Actions) != 4 {
		t.Errorf("esperava 4 ações no aviso, obteve %d", len(disc.Actions))
	}

	full := run(false)
	if !strings.Contains(full.Title, "Fatura Nubank Secreta") || !strings.Contains(full.Title, "R$ 1.240,50") {
		t.Errorf("modo completo deveria incluir título e valor: title=%q body=%q", full.Title, full.Body)
	}
}

func TestDispatcherSnoozeReopensAndNotifies(t *testing.T) {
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

	snoozeUntil := now.Add(3 * time.Hour)
	dlID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID:   acctID,
		Kind:        core.DeadlinePagamento,
		Title:       "Fatura adiada",
		DueAt:       now.Add(48 * time.Hour),
		Status:      core.DeadlineSnoozed,
		SnoozeUntil: &snoozeUntil,
		Source:      core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Antes do fim do snooze: não dispara.
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 0 {
		t.Fatalf("prazo adiado não deveria disparar antes do fim do snooze")
	}

	// Após o fim do snooze: reabre e notifica.
	clk.Set(snoozeUntil)
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 1 {
		t.Fatalf("prazo com snooze vencido deveria enviar 1 aviso, enviou %d", len(spy.Sent()))
	}
	dl := testkit.Ok(db.Deadlines().Get(ctx, dlID))(t)
	if dl.Status != core.DeadlineOpen {
		t.Errorf("status após vencimento do snooze = %q, esperava open", dl.Status)
	}
}

func TestDispatcherDigest(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedAccount(t, db, "pessoal", "conta pessoal")

	now := time.Date(2026, 12, 10, 8, 30, 0, 0, loc)
	clk := testkit.NewFakeClock(now)
	spy := &spyChannel{name: "spy"}

	// Atrasado (ontem).
	_, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlinePagamento,
		Title:     "Conta atrasada",
		DueAt:     time.Date(2026, 12, 9, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Hoje.
	_, err = db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineReuniao,
		Title:     "Reuniao hoje",
		DueAt:     time.Date(2026, 12, 10, 15, 0, 0, 0, loc),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Próximos 3 dias (+2d).
	_, err = db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineEntrega,
		Title:     "Entrega em 2 dias",
		DueAt:     time.Date(2026, 12, 12, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Fora da janela (+10d): não entra.
	_, err = db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineOutro,
		Title:     "Muito distante",
		DueAt:     time.Date(2026, 12, 20, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Urgente não lido.
	folderID, err := db.Folders().Upsert(ctx, core.Folder{AccountID: acctID, Name: "INBOX"})
	testkit.Must(t, err)
	msg := &core.Message{
		AccountID: acctID,
		FolderID:  folderID,
		UID:       10,
		Subject:   "Urgente sem leitura",
		Date:      now.Add(-time.Hour),
	}
	msgID, _, err := db.Messages().Upsert(ctx, msg)
	testkit.Must(t, err)
	_, err = db.Classifications().Put(ctx, core.Classification{
		MessageID: msgID,
		Category:  "financas",
		Priority:  core.PriorityUrgente,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	opt := DefaultOptions()
	opt.Location = loc
	opt.ShowDetails = false
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))
	// Segundo Digest no mesmo dia é idempotente.
	testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))

	got := spy.Sent()
	if len(got) != 1 {
		t.Fatalf("esperava 1 resumo diário, obteve %d", len(got))
	}
	body := got[0].Body
	for _, want := range []string{"Atrasados: 1", "Hoje: 1", "Próximos 3 dias: 1", "Urgentes não lidos: 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("digest deveria conter %q; veio:\n%s", want, body)
		}
	}
	if strings.Contains(body, "Conta atrasada") || strings.Contains(body, "Urgente sem leitura") {
		t.Errorf("digest discreto vazou título/assunto:\n%s", body)
	}
}

func TestDispatcherZeroOptionsDefaultsToDiscreet(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	amt := int64(124050)
	now := time.Date(2026, 12, 9, 10, 0, 0, 0, loc)

	runCase := func(t *testing.T, opt Options) core.Notification {
		t.Helper()
		db := testkit.TempDB(t, Migrations())
		acctID := seedAccount(t, db, "pessoal", "conta pessoal")
		clk := testkit.NewFakeClock(now)
		spy := &spyChannel{name: "spy"}
		disp := NewDispatcher(db, []Channel{spy}, clk, opt)

		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID:   acctID,
			Kind:        core.DeadlinePagamento,
			Title:       "Fatura Secreta Banco X",
			DueAt:       time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
			AllDay:      true,
			AmountCents: &amt,
			Status:      core.DeadlineOpen,
			Source:      core.SourceHeuristic,
		})
		testkit.Must(t, err)
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		got := spy.Sent()
		if len(got) != 1 {
			t.Fatalf("esperava 1 aviso, obteve %d", len(got))
		}
		return got[0]
	}

	// Falha fechado: Options{} zerado e Options parciais sempre ficam em modo discreto.
	discreetCases := []struct {
		name string
		opt  Options
	}{
		{"Options zerado", Options{}},
		{"Options parcial com MaxPerHour", Options{MaxPerHour: 5}},
		{"Options parcial com DisableQuietHours e Location", Options{DisableQuietHours: true, Location: loc}},
		{"DefaultOptions sem alterar ShowDetails", DefaultOptions()},
	}
	for _, tc := range discreetCases {
		t.Run(tc.name, func(t *testing.T) {
			n := runCase(t, tc.opt)
			if !n.Discreet {
				t.Errorf("%s deveria ativar modo discreto (Discreet=true)", tc.name)
			}
			if strings.Contains(n.Title+n.Body, "Fatura Secreta") || strings.Contains(n.Title+n.Body, "1.240,50") {
				t.Errorf("%s vazou título ou valor: title=%q body=%q", tc.name, n.Title, n.Body)
			}
		})
	}

	// ShowDetails=true desativa o modo discreto tanto em Options parcial quanto sobre DefaultOptions().
	fullFromDefault := DefaultOptions()
	fullFromDefault.Location = loc
	fullFromDefault.ShowDetails = true

	fullCases := []struct {
		name string
		opt  Options
	}{
		{"Options com ShowDetails=true", Options{ShowDetails: true, Location: loc}},
		{"DefaultOptions com ShowDetails=true", fullFromDefault},
	}
	for _, tc := range fullCases {
		t.Run(tc.name, func(t *testing.T) {
			n := runCase(t, tc.opt)
			if n.Discreet {
				t.Errorf("%s deveria enviar com Discreet=false", tc.name)
			}
			if !strings.Contains(n.Title, "Fatura Secreta Banco X") || !strings.Contains(n.Title, "R$ 1.240,50") {
				t.Errorf("%s deveria incluir título e valor: title=%q body=%q", tc.name, n.Title, n.Body)
			}
		})
	}
}

func TestDispatcherDeliveryErrorOnlyStoresCategoryAndCode(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	const canary = "CANARY-ERRO-SENSIVEL-SEGREDO"

	cases := []struct {
		name string
		err  error
		want string
	}{
		{"timeout", fmt.Errorf("ntfy https://ntfy.sh/%s: %w", canary, context.DeadlineExceeded), "network:timeout"},
		{"canceled", fmt.Errorf("canal %s: %w", canary, context.Canceled), "context:canceled"},
		{"http status", &httpStatusError{channel: "telegram", status: 401, detail: canary}, "http:401"},
		{"exec exit", &execExitError{channel: "desktop", code: 2}, "exec:2"},
		{"exec permission", fmt.Errorf("desktop %s: %w: %w", canary, errExecStart, os.ErrPermission), "exec:permission"},
		{"exec enoexec", fmt.Errorf("desktop %s: %w: %w", canary, errExecStart, syscall.ENOEXEC), "exec:enoexec"},
		{"exec not found", fmt.Errorf("desktop %s: %w: %w", canary, errExecStart, os.ErrNotExist), "exec:not_found"},
		{"invalid config", fmt.Errorf("%w: %s", core.ErrInvalid, canary), "config:invalid"},
		{"generic error", errors.New("falha crua com " + canary), "channel:error"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := testkit.TempDB(t, Migrations())
			acctID := seedAccount(t, db, "pessoal", "conta pessoal")
			now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
			clk := testkit.NewFakeClock(now)

			failing := &spyChannel{name: "canal", err: tc.err}
			opt := DefaultOptions()
			opt.Location = loc
			disp := NewDispatcher(db, []Channel{failing}, clk, opt)

			_, err := db.Deadlines().Create(ctx, core.Deadline{
				AccountID: acctID,
				Kind:      core.DeadlineOutro,
				Title:     "Teste erro",
				DueAt:     now.Add(10 * time.Hour),
				Status:    core.DeadlineOpen,
				Source:    core.SourceLLM,
			})
			testkit.Must(t, err)

			_ = disp.Tick(ctx, scheduler.Job{Kind: JobTick})

			var got string
			testkit.Must(t, db.Read.QueryRowContext(ctx,
				`SELECT error FROM notification_deliveries ORDER BY id DESC LIMIT 1`,
			).Scan(&got))
			if got != tc.want {
				t.Errorf("notification_deliveries.error = %q, esperava %q", got, tc.want)
			}
			if strings.Contains(got, canary) {
				t.Errorf("vazou canário em notification_deliveries.error: %q", got)
			}
		})
	}
}
