package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

type toggleChannel struct {
	name  string
	mu    sync.Mutex
	err   error
	calls int
	sent  []core.Notification
}

func (c *toggleChannel) Name() string { return c.name }

func (c *toggleChannel) Send(_ context.Context, n core.Notification) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	if c.err != nil {
		return c.err
	}
	c.sent = append(c.sent, n)
	return nil
}

func (c *toggleChannel) SetErr(err error) {
	c.mu.Lock()
	c.err = err
	c.mu.Unlock()
}

func (c *toggleChannel) Calls() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

func (c *toggleChannel) Sent() []core.Notification {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]core.Notification(nil), c.sent...)
}

func seedB2Account(t *testing.T, db *store.DB) core.AccountID {
	t.Helper()
	ctx := testkit.Context(t)
	id, err := db.Accounts().Create(ctx, core.Account{
		Address:     "dono@carteiro.example",
		Username:    "dono",
		DisplayName: "conta pessoal",
		Provider:    core.ProviderIMAP,
		AuthKind:    core.AuthAppPassword,
		Enabled:     true,
	})
	testkit.Must(t, err)
	return id
}

func TestRetryBackoffStableBatchKeyAndExpiration(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)

	t.Run("backoff crescente em lote com chave estavel e Tick sem erro", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)

		start := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(start)
		ch := &toggleChannel{name: "ntfy", err: &httpStatusError{channel: "ntfy", status: 503}}

		opt := DefaultOptions()
		opt.Location = loc
		opt.DisableQuietHours = true
		disp := NewDispatcher(db, []Channel{ch}, clk, opt)

		// Dois prazos futuros com estágio 1d em 2026-12-02 10:00.
		for i := 1; i <= 2; i++ {
			_, err := db.Deadlines().Create(ctx, core.Deadline{
				AccountID: acctID,
				Kind:      core.DeadlineReuniao,
				Title:     fmt.Sprintf("Reuniao %d", i),
				DueAt:     time.Date(2026, 12, 3, 10, 0, 0, 0, loc),
				Status:    core.DeadlineOpen,
				Source:    core.SourceLLM,
			})
			testkit.Must(t, err)
		}
		// Planeja os lembretes em 2026-12-01 10:00 (nada devido ainda).
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if ch.Calls() != 0 {
			t.Fatalf("esperava 0 envios no planejamento, obteve %d", ch.Calls())
		}

		// Avança para 2026-12-02 10:30 (>15m de atraso nos dois -> lote catchup).
		t0 := time.Date(2026, 12, 2, 10, 30, 0, 0, loc)
		clk.Set(t0)

		// Tentativa 1 (T+0): falha, Tick devolve nil, próxima espera 1 min.
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if ch.Calls() != 1 {
			t.Fatalf("tentativa 1: calls = %d, esperava 1", ch.Calls())
		}

		// Antes de 1 min não retenta.
		clk.Set(t0.Add(30 * time.Second))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if ch.Calls() != 1 {
			t.Fatalf("antes de 1 min retentou: calls = %d", ch.Calls())
		}

		// Espera crescente: 1m, 5m, 15m, 60m, 3h, 6h.
		steps := []time.Duration{
			1 * time.Minute,
			5 * time.Minute,
			15 * time.Minute,
			60 * time.Minute,
			3 * time.Hour,
			6 * time.Hour,
		}
		cur := t0
		for i, wait := range steps {
			clk.Set(cur.Add(wait - time.Second))
			testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
			if ch.Calls() != i+1 {
				t.Fatalf("passo %d: retentou antes de %v (calls=%d, esperava %d)", i+1, wait, ch.Calls(), i+1)
			}
			cur = cur.Add(wait)
			clk.Set(cur)
			if i == len(steps)-1 {
				ch.SetErr(nil) // recupera na última tentativa
			}
			testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
			if ch.Calls() != i+2 {
				t.Fatalf("passo %d: não tentou após %v (calls=%d, esperava %d)", i+1, wait, ch.Calls(), i+2)
			}
		}

		// Deve existir uma única linha de lote catchup em notifications_log, atualizada para sent.
		var count int
		var status string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT COUNT(*), MAX(status) FROM notifications_log WHERE kind = 'catchup'`,
		).Scan(&count, &status))
		if count != 1 || status != "sent" {
			t.Fatalf("notifications_log catchup = (count=%d, status=%q), esperava (1, sent)", count, status)
		}
	})

	t.Run("erro permanente espera 1h", func(t *testing.T) {
		permErrs := []struct {
			name string
			err  error
		}{
			{"http 400", &httpStatusError{channel: "telegram", status: 400}},
			{"http 401", &httpStatusError{channel: "telegram", status: 401}},
			{"http 403", &httpStatusError{channel: "ntfy", status: 403}},
			{"http 404", &httpStatusError{channel: "ntfy", status: 404}},
			{"config invalid", fmt.Errorf("%w: token ausente", core.ErrInvalid)},
		}

		for _, tc := range permErrs {
			t.Run(tc.name, func(t *testing.T) {
				db := testkit.TempDB(t, Migrations())
				acctID := seedB2Account(t, db)
				t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
				clk := testkit.NewFakeClock(t0)
				ch := &toggleChannel{name: "canal", err: tc.err}

				opt := DefaultOptions()
				opt.Location = loc
				opt.DisableQuietHours = true
				disp := NewDispatcher(db, []Channel{ch}, clk, opt)

				_, err := db.Deadlines().Create(ctx, core.Deadline{
					AccountID: acctID,
					Kind:      core.DeadlinePagamento,
					Title:     "Boleto teste permanente",
					DueAt:     t0.Add(10 * time.Hour),
					Status:    core.DeadlineOpen,
					Source:    core.SourceHeuristic,
				})
				testkit.Must(t, err)

				testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
				if ch.Calls() != 1 {
					t.Fatalf("esperava 1 chamada inicial, obteve %d", ch.Calls())
				}

				for _, dt := range []time.Duration{time.Minute, 15 * time.Minute, 59 * time.Minute} {
					clk.Set(t0.Add(dt))
					testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
					if ch.Calls() != 1 {
						t.Fatalf("erro permanente %s retentou em %v (calls=%d)", tc.name, dt, ch.Calls())
					}
				}

				clk.Set(t0.Add(time.Hour))
				testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
				if ch.Calls() != 2 {
					t.Fatalf("erro permanente %s deveria retentar após 1h (calls=%d)", tc.name, ch.Calls())
				}
			})
		}
	})

	t.Run("lembrete atrasado alem de OverdueNotifyWindow vira skipped", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(t0)
		ch := &toggleChannel{name: "ntfy", err: errors.New("rede fora")}

		opt := DefaultOptions()
		opt.Location = loc
		opt.DisableQuietHours = true
		disp := NewDispatcher(db, []Channel{ch}, clk, opt)

		dlID, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlineResposta,
			Title:     "Responder documento",
			DueAt:     t0.Add(30 * time.Second),
			Status:    core.DeadlineOpen,
			Source:    core.SourceUser,
		})
		testkit.Must(t, err)

		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if ch.Calls() != 1 {
			t.Fatalf("esperava 1 tentativa, obteve %d", ch.Calls())
		}

		// Avança além de OverdueNotifyWindow: lembrete deve virar skipped sem reenviar.
		clk.Set(t0.Add(OverdueNotifyWindow + time.Minute))
		ch.SetErr(nil)
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if ch.Calls() != 1 {
			t.Fatalf("lembrete expirado não deveria ser enviado (calls=%d)", ch.Calls())
		}

		var remStatus, logStatus string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT status FROM reminders WHERE deadline_id = ? AND stage = 'detected'`, int64(dlID),
		).Scan(&remStatus))
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT status FROM notifications_log WHERE dedupe_key = ?`, dedupeKey(dlID, "detected"),
		).Scan(&logStatus))
		if remStatus != "skipped" || logStatus != "skipped" {
			t.Fatalf("esperava skipped/skipped, obteve reminder=%q log=%q", remStatus, logStatus)
		}
	})
}

func TestAllDayDoesNotFireAt0600OrBreakQuietHours(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)

	t.Run("AllDay nao acorda as 06:00 e avisa as 09:00", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, loc))
		spy := &spyChannel{name: "spy"}

		opt := DefaultOptions()
		opt.Location = loc
		opt.QuietStart = config.TimeOfDay{Hour: 22, Minute: 0}
		opt.QuietEnd = config.TimeOfDay{Hour: 7, Minute: 30}
		disp := NewDispatcher(db, []Channel{spy}, clk, opt)

		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlinePagamento,
			Title:     "Conta de luz",
			DueAt:     time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
			AllDay:    true,
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		// Planeja em 01/12.
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		// Consome 7d, 3d e 1d nos dias anteriores.
		for _, ts := range []time.Time{
			time.Date(2026, 12, 3, 9, 0, 0, 0, loc),
			time.Date(2026, 12, 7, 9, 0, 0, 0, loc),
			time.Date(2026, 12, 9, 9, 0, 0, 0, loc),
		} {
			clk.Set(ts)
			testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		}
		beforeDay := len(spy.Sent())
		if beforeDay != 3 {
			t.Fatalf("esperava 3 avisos (7d, 3d, 1d), obteve %d", beforeDay)
		}

		// Às 06:00:30 do dia do vencimento (silêncio): não deve disparar!
		clk.Set(time.Date(2026, 12, 10, 6, 0, 30, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != beforeDay {
			t.Fatalf("prazo AllDay disparou às 06:00 no silêncio: %+v", spy.Sent()[beforeDay:])
		}

		// Às 09:00 do dia do vencimento: dispara o aviso do dia (não urgente).
		clk.Set(time.Date(2026, 12, 10, 9, 0, 0, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		got := spy.Sent()
		if len(got) != beforeDay+1 {
			t.Fatalf("esperava aviso às 09:00, total=%d", len(got))
		}
		if got[len(got)-1].Priority == core.PriorityUrgente {
			t.Errorf("prazo AllDay não deveria ter prioridade urgente: %+v", got[len(got)-1])
		}
	})

	t.Run("seguranca urgente continua furando silencio mesmo em AllDay", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		folderID, err := db.Folders().Upsert(ctx, core.Folder{AccountID: acctID, Name: "INBOX"})
		testkit.Must(t, err)

		quietNow := time.Date(2026, 12, 10, 6, 15, 0, 0, loc)
		msgID, _, err := db.Messages().Upsert(ctx, &core.Message{
			AccountID: acctID,
			FolderID:  folderID,
			UID:       42,
			Subject:   "Acesso suspeito na conta",
			Date:      quietNow.Add(-5 * time.Minute),
		})
		testkit.Must(t, err)
		_, err = db.Classifications().Put(ctx, core.Classification{
			MessageID: msgID,
			Category:  "seguranca",
			Priority:  core.PriorityUrgente,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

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
			DueAt:     time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
			AllDay:    true,
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != 1 {
			t.Fatalf("segurança urgente AllDay deveria furar o silêncio, enviou %d", len(spy.Sent()))
		}
	})
}

func TestMissingBinaryAndZeroChannelsDoNotMarkSent(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)

	t.Run("desktop ausente com outro canal falhando mantem pending", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(now)

		missingBin := filepath.Join(t.TempDir(), "notify-send-inexistente")
		failingTg := &toggleChannel{name: "telegram", err: &httpStatusError{channel: "telegram", status: 502}}

		opt := DefaultOptions()
		opt.Location = loc
		disp := NewDispatcher(db, []Channel{NewDesktop(missingBin), failingTg}, clk, opt)

		dlID, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlinePagamento,
			Title:     "Boleto internet",
			DueAt:     now.Add(10 * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		var remStatus string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT status FROM reminders WHERE deadline_id = ? AND stage = 'detected'`, int64(dlID),
		).Scan(&remStatus))
		if remStatus != "pending" {
			t.Fatalf("lembrete virou %q com notify-send ausente e telegram falhando, esperava pending", remStatus)
		}

		var deskErr string
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT error FROM notification_deliveries WHERE channel = 'desktop' ORDER BY id DESC LIMIT 1`,
		).Scan(&deskErr))
		if deskErr != "exec:not_found" {
			t.Errorf("erro do desktop = %q, esperava exec:not_found", deskErr)
		}
	})

	t.Run("sem nenhum canal nao marca sent nem gera laco e entrega ao configurar canal", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
		clk := testkit.NewFakeClock(now)

		opt := DefaultOptions()
		opt.Location = loc
		disp := NewDispatcher(db, nil, clk, opt)

		dlID, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlinePagamento,
			Title:     "Boleto sem canal",
			DueAt:     now.Add(10 * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		for i := 0; i < 5; i++ {
			clk.Set(now.Add(time.Duration(i) * time.Minute))
			testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		}

		var remStatus string
		var logCount int
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT status FROM reminders WHERE deadline_id = ? AND stage = 'detected'`, int64(dlID),
		).Scan(&remStatus))
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM notifications_log`,
		).Scan(&logCount))
		if remStatus != "pending" {
			t.Fatalf("status sem canal = %q, esperava pending", remStatus)
		}
		if logCount != 0 {
			t.Fatalf("notifications_log sem canal = %d, esperava 0", logCount)
		}

		// Também valida Digest sem canais: não queima a chave do dia.
		testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))
		testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM notifications_log`).Scan(&logCount))
		if logCount != 0 {
			t.Fatalf("digest sem canal gravou %d linhas no log", logCount)
		}

		// Ao adicionar um canal via SetChannels, o lembrete pendente é entregue.
		spy := &spyChannel{name: "spy"}
		disp.SetChannels([]Channel{spy})
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != 1 {
			t.Fatalf("esperava entrega após configurar canal, obteve %d", len(spy.Sent()))
		}
	})
}

func TestReplanWhenDeadlineChangesPreservesSent(t *testing.T) {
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
		AccountID: acctID,
		Kind:      core.DeadlinePagamento,
		Title:     "Compromisso inicial",
		DueAt:     time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	// Planeja 7d, 3d, 1d, day em 01/12.
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	// Em 03/12 09:00, estágio 7d é enviado.
	clk.Set(time.Date(2026, 12, 3, 9, 0, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 1 {
		t.Fatalf("esperava envio de 7d, obteve %d", len(spy.Sent()))
	}

	// Em 04/12 10:00, o prazo é corrigido para reunião às 14:30 (AllDay=false, kind=reuniao).
	dl := testkit.Ok(db.Deadlines().Get(ctx, dlID))(t)
	dl.Kind = core.DeadlineReuniao
	dl.AllDay = false
	dl.DueAt = time.Date(2026, 12, 10, 14, 30, 0, 0, loc)
	testkit.Must(t, db.Deadlines().Update(ctx, dl))

	clk.Set(time.Date(2026, 12, 4, 10, 0, 0, 0, loc))
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

	// Não deve disparar nada extra na hora da edição (7d já foi enviado).
	if len(spy.Sent()) != 1 {
		t.Fatalf("replanejamento não deveria reenviar nem gerar detected espúrio: total=%d", len(spy.Sent()))
	}

	// Confere estágios pendentes: 1d (09/12 14:30), 2h (10/12 12:30), 15m (10/12 14:15).
	rows, err := db.Read.QueryContext(ctx,
		`SELECT stage, due_at, status FROM reminders WHERE deadline_id = ? ORDER BY due_at ASC`, int64(dlID),
	)
	testkit.Must(t, err)
	defer rows.Close()
	gotPending := map[string]int64{}
	gotSent := map[string]bool{}
	for rows.Next() {
		var st, status string
		var dueMS int64
		testkit.Must(t, rows.Scan(&st, &dueMS, &status))
		if status == "pending" {
			gotPending[st] = dueMS
		}
		if status == "sent" {
			gotSent[st] = true
		}
	}
	testkit.Must(t, rows.Err())

	if !gotSent["7d"] {
		t.Errorf("estágio 7d já enviado deveria permanecer sent")
	}
	wantPending := map[string]time.Time{
		"1d":  time.Date(2026, 12, 9, 14, 30, 0, 0, loc),
		"2h":  time.Date(2026, 12, 10, 12, 30, 0, 0, loc),
		"15m": time.Date(2026, 12, 10, 14, 15, 0, 0, loc),
	}
	if len(gotPending) != len(wantPending) {
		t.Fatalf("pendentes após replanejar = %v, esperava %v", gotPending, wantPending)
	}
	for st, wantAt := range wantPending {
		if gotPending[st] != wantAt.UnixMilli() {
			t.Errorf("estágio %s due_at = %d, esperava %d", st, gotPending[st], wantAt.UnixMilli())
		}
	}

	// Ao avançar para 1d, 2h e 15m da reunião, todos os novos estágios disparam.
	for _, ts := range []time.Time{
		time.Date(2026, 12, 9, 14, 30, 0, 0, loc),
		time.Date(2026, 12, 10, 12, 30, 0, 0, loc),
		time.Date(2026, 12, 10, 14, 15, 0, 0, loc),
	} {
		clk.Set(ts)
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	}
	if len(spy.Sent()) != 4 {
		t.Fatalf("esperava 4 envios no total (7d, 1d, 2h, 15m), obteve %d", len(spy.Sent()))
	}
}

func TestActionsNtfyLimitTelegramLoopbackAnd400Fallback(t *testing.T) {
	ctx := testkit.Context(t)

	fourActions := []core.Action{
		{Label: "Concluir", URL: "https://carteiro.example/a/tok1"},
		{Label: "Adiar 3h", URL: "https://carteiro.example/a/tok2"},
		{Label: "Adiar 1d", URL: "https://carteiro.example/a/tok3"},
		{Label: "Não é prazo", URL: "https://carteiro.example/a/tok4"},
	}

	t.Run("ntfy envia no maximo 3 botoes Concluir, Adiar 1d, Nao e prazo", func(t *testing.T) {
		var mu sync.Mutex
		var gotActions string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gotActions = r.Header.Get("Actions")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ch := NewNtfy(NtfyConfig{URL: srv.URL, Topic: "FAKE-TOPICO", Client: srv.Client()})
		testkit.Must(t, ch.Send(ctx, core.Notification{Title: "Aviso", Body: "Corpo", Actions: fourActions}))

		mu.Lock()
		defer mu.Unlock()
		parts := strings.Split(gotActions, "; ")
		if len(parts) != 3 {
			t.Fatalf("ntfy enviou %d ações (%q), esperava 3", len(parts), gotActions)
		}
		if strings.Contains(gotActions, "Adiar 3h") {
			t.Errorf("ntfy não deveria incluir Adiar 3h quando há 4 ações: %q", gotActions)
		}
		for _, want := range []string{"Concluir", "Adiar 1d", "Não é prazo"} {
			if !strings.Contains(gotActions, want) {
				t.Errorf("ntfy deveria incluir %q em %q", want, gotActions)
			}
		}
	})

	t.Run("ntfy retenta uma vez sem botoes quando servidor devolve 400", func(t *testing.T) {
		var mu sync.Mutex
		var reqActions []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hdr := r.Header.Get("Actions")
			mu.Lock()
			reqActions = append(reqActions, hdr)
			mu.Unlock()
			if hdr != "" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		ch := NewNtfy(NtfyConfig{URL: srv.URL, Topic: "FAKE-TOPICO", Client: srv.Client()})
		testkit.Must(t, ch.Send(ctx, core.Notification{Title: "Aviso", Body: "Corpo", Actions: fourActions}))

		mu.Lock()
		defer mu.Unlock()
		if len(reqActions) != 2 || reqActions[0] == "" || reqActions[1] != "" {
			t.Fatalf("esperava 2 requisições (com e sem Actions), obteve %q", reqActions)
		}
	})

	t.Run("telegram omite botoes em loopback ou host sem ponto", func(t *testing.T) {
		badURLs := []string{
			"http://127.0.0.1:8765/a/tok1",
			"http://localhost:8765/a/tok1",
			"http://[::1]:8765/a/tok1",
			"http://notebook:8765/a/tok1",
		}
		for _, rawURL := range badURLs {
			t.Run(rawURL, func(t *testing.T) {
				var mu sync.Mutex
				var got telegramPayload
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					_ = json.NewDecoder(r.Body).Decode(&got)
					mu.Unlock()
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"ok":true}`))
				}))
				defer srv.Close()

				ch := NewTelegram(TelegramConfig{
					Token:   "FAKE-TG-TOKEN",
					ChatID:  "12345",
					BaseURL: srv.URL,
					Client:  srv.Client(),
				})
				testkit.Must(t, ch.Send(ctx, core.Notification{
					Title:   "Aviso",
					Actions: []core.Action{{Label: "Concluir", URL: rawURL}},
				}))

				mu.Lock()
				defer mu.Unlock()
				if got.ReplyMarkup != nil {
					t.Fatalf("URL %q não deveria enviar reply_markup no Telegram: %+v", rawURL, got.ReplyMarkup)
				}
			})
		}
	})

	t.Run("telegram retenta uma vez sem botoes quando servidor devolve 400", func(t *testing.T) {
		var mu sync.Mutex
		var hadMarkup []bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var p telegramPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			hadMarkup = append(hadMarkup, p.ReplyMarkup != nil)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			if p.ReplyMarkup != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: inline keyboard button URL invalid"}`))
				return
			}
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		ch := NewTelegram(TelegramConfig{
			Token:   "FAKE-TG-TOKEN",
			ChatID:  "12345",
			BaseURL: srv.URL,
			Client:  srv.Client(),
		})
		testkit.Must(t, ch.Send(ctx, core.Notification{
			Title:   "Aviso",
			Body:    "Corpo",
			Actions: fourActions,
		}))

		mu.Lock()
		defer mu.Unlock()
		if len(hadMarkup) != 2 || !hadMarkup[0] || hadMarkup[1] {
			t.Fatalf("esperava 2 requisições (com e sem reply_markup), obteve %v", hadMarkup)
		}
	})
}

func TestOverdueNoRetroactiveRowsAndSnoozeNoFalseCatchup(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)

	t.Run("atrasado cria apenas overdue de hoje sem linhas retroativas", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 9, 0, 0, 0, loc))
		spy := &spyChannel{name: "spy"}

		opt := DefaultOptions()
		opt.Location = loc
		disp := NewDispatcher(db, []Channel{spy}, clk, opt)

		dlID, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlinePagamento,
			Title:     "Fatura vencida",
			DueAt:     time.Date(2026, 12, 1, 9, 0, 0, 0, loc),
			AllDay:    true,
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		// Dia do vencimento: envia "day".
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != 1 {
			t.Fatalf("esperava 1 aviso no dia, obteve %d", len(spy.Sent()))
		}

		// Pula 5 dias sem rodar o daemon.
		clk.Set(time.Date(2026, 12, 6, 9, 30, 0, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		// Apenas overdue:2026-12-06 deve existir (nunca 02..05).
		rows, err := db.Read.QueryContext(ctx,
			`SELECT stage FROM reminders WHERE deadline_id = ? AND stage LIKE 'overdue:%' ORDER BY stage`, int64(dlID),
		)
		testkit.Must(t, err)
		defer rows.Close()
		var stages []string
		for rows.Next() {
			var s string
			testkit.Must(t, rows.Scan(&s))
			stages = append(stages, s)
		}
		testkit.Must(t, rows.Err())
		if len(stages) != 1 || stages[0] != "overdue:2026-12-06" {
			t.Fatalf("estágios overdue = %v, esperava apenas [overdue:2026-12-06]", stages)
		}

		got := spy.Sent()
		if len(got) != 2 {
			t.Fatalf("esperava 2 avisos no total, obteve %d", len(got))
		}
		if strings.Contains(got[1].Body, "período offline") {
			t.Errorf("atrasado único não deveria gerar aviso de período offline: %+v", got[1])
		}
	})

	t.Run("retorno de adiamento de pagamento atrasado nao gera periodo offline", func(t *testing.T) {
		db := testkit.TempDB(t, Migrations())
		acctID := seedB2Account(t, db)
		clk := testkit.NewFakeClock(time.Date(2026, 12, 2, 9, 0, 0, 0, loc))
		spy := &spyChannel{name: "spy"}

		opt := DefaultOptions()
		opt.Location = loc
		disp := NewDispatcher(db, []Channel{spy}, clk, opt)

		dlID, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlinePagamento,
			Title:     "Fatura adiada 1d",
			DueAt:     time.Date(2026, 12, 1, 9, 0, 0, 0, loc),
			AllDay:    true,
			Status:    core.DeadlineOpen,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)

		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		// Usuário adia por 1 dia às 09:05.
		clk.Set(time.Date(2026, 12, 2, 9, 5, 0, 0, loc))
		testkit.Must(t, disp.ApplyAction(ctx, dlID, ActionSnooze1d))

		beforeReturn := len(spy.Sent())

		// No dia seguinte às 09:05, o adiamento vence (após 09:00 de OverdueAt).
		clk.Set(time.Date(2026, 12, 3, 9, 5, 0, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))

		got := spy.Sent()
		if len(got) != beforeReturn+1 {
			t.Fatalf("esperava 1 aviso no retorno do adiamento, obteve %d novos", len(got)-beforeReturn)
		}
		last := got[len(got)-1]
		if strings.Contains(last.Body, "período offline") || strings.Contains(last.Title, "recuperação") {
			t.Fatalf("retorno de adiamento gerou catch-up falso: title=%q body=%q", last.Title, last.Body)
		}

		// Tick seguinte no mesmo dia não deve duplicar com overdue:2026-12-03.
		clk.Set(time.Date(2026, 12, 3, 9, 6, 0, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != beforeReturn+1 {
			t.Fatalf("não deveria disparar overdue no mesmo dia do retorno do adiamento")
		}

		// No dia 04/12 às 09:00, o aviso diário volta normalmente.
		clk.Set(time.Date(2026, 12, 4, 9, 0, 0, 0, loc))
		testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
		if len(spy.Sent()) != beforeReturn+2 {
			t.Fatalf("esperava overdue normal no dia seguinte (04/12), total=%d", len(spy.Sent()))
		}
	})
}

func TestDigestQuietHoursNoSnoozedLimit10AndDailyUnique(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)

	for _, showDetails := range []bool{true, false} {
		name := "discreto"
		if showDetails {
			name = "completo"
		}
		t.Run(name, func(t *testing.T) {
			db := testkit.TempDB(t, Migrations())
			acctID := seedB2Account(t, db)

			// 06:30 dentro do silêncio (22:00–07:30).
			quietNow := time.Date(2026, 12, 10, 6, 30, 0, 0, loc)
			clk := testkit.NewFakeClock(quietNow)
			spy := &spyChannel{name: "spy"}

			// 12 prazos atrasados abertos.
			for i := 1; i <= 12; i++ {
				_, err := db.Deadlines().Create(ctx, core.Deadline{
					AccountID: acctID,
					Kind:      core.DeadlinePagamento,
					Title:     fmt.Sprintf("Conta atrasada %02d", i),
					DueAt:     time.Date(2026, 12, 9, 9, 0, 0, 0, loc),
					AllDay:    true,
					Status:    core.DeadlineOpen,
					Source:    core.SourceHeuristic,
				})
				testkit.Must(t, err)
			}

			// 1 prazo adiado para amanhã: não deve entrar no resumo.
			snoozeUntil := time.Date(2026, 12, 11, 10, 0, 0, 0, loc)
			_, err := db.Deadlines().Create(ctx, core.Deadline{
				AccountID:   acctID,
				Kind:        core.DeadlineReuniao,
				Title:       "Prazo adiado oculto",
				DueAt:       time.Date(2026, 12, 10, 15, 0, 0, 0, loc),
				Status:      core.DeadlineSnoozed,
				SnoozeUntil: &snoozeUntil,
				Source:      core.SourceHeuristic,
			})
			testkit.Must(t, err)

			opt := DefaultOptions()
			opt.Location = loc
			opt.ShowDetails = showDetails
			disp := NewDispatcher(db, []Channel{spy}, clk, opt)

			// Durante o silêncio: adia para o fim do silêncio (07:30 = +1h) sem enviar.
			err = disp.Digest(ctx, scheduler.Job{Kind: JobDigest})
			after, ok := scheduler.DeferredAfter(err)
			if !ok {
				t.Fatalf("Digest no silêncio deveria devolver scheduler.Defer, veio %v", err)
			}
			if after != time.Hour {
				t.Fatalf("Digest adiou por %v, esperava 1h até 07:30", after)
			}
			if len(spy.Sent()) != 0 {
				t.Fatalf("Digest enviou aviso durante o silêncio")
			}

			// No fim do silêncio (07:30): envia 1 resumo.
			clk.Set(time.Date(2026, 12, 10, 7, 30, 0, 0, loc))
			testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))
			if len(spy.Sent()) != 1 {
				t.Fatalf("esperava 1 resumo após fim do silêncio, obteve %d", len(spy.Sent()))
			}

			body := spy.Sent()[0].Body
			if strings.Contains(body, "Hoje") || strings.Contains(body, "Prazo adiado oculto") {
				t.Errorf("resumo listou prazo adiado:\n%s", body)
			}
			if !strings.Contains(body, "e mais 2") {
				t.Errorf("resumo deveria indicar 'e mais 2' ao exceder 10 itens:\n%s", body)
			}
			if showDetails {
				bulletCount := 0
				for _, line := range strings.Split(body, "\n") {
					if strings.HasPrefix(line, "- ") {
						bulletCount++
					}
				}
				if bulletCount != 10 {
					t.Errorf("esperava 10 itens listados na seção, obteve %d:\n%s", bulletCount, body)
				}
			} else {
				// Modo discreto: 10 itens + "e mais 2" separados por "; ".
				open := strings.Index(body, "(")
				closeIdx := strings.LastIndex(body, ")")
				if open < 0 || closeIdx <= open {
					t.Fatalf("formato discreto inesperado:\n%s", body)
				}
				parts := strings.Split(body[open+1:closeIdx], "; ")
				if len(parts) != 11 || parts[10] != "e mais 2" {
					t.Errorf("esperava 10 itens + 'e mais 2', obteve %d partes: %q", len(parts), parts)
				}
			}

			// Continua único por dia.
			clk.Set(time.Date(2026, 12, 10, 8, 30, 0, 0, loc))
			testkit.Must(t, disp.Digest(ctx, scheduler.Job{Kind: JobDigest}))
			if len(spy.Sent()) != 1 {
				t.Fatalf("resumo disparou duas vezes no mesmo dia: total=%d", len(spy.Sent()))
			}
		})
	}
}

func TestHeuristicOutroDoesNotGenerateReminders(t *testing.T) {
	ctx := testkit.Context(t)
	loc := mustSaoPaulo(t)
	db := testkit.TempDB(t, Migrations())
	acctID := seedB2Account(t, db)

	now := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)
	clk := testkit.NewFakeClock(now)
	spy := &spyChannel{name: "spy"}

	opt := DefaultOptions()
	opt.Location = loc
	disp := NewDispatcher(db, []Channel{spy}, clk, opt)

	// outro + heuristic: não gera lembrete.
	heurID, err := db.Deadlines().Create(ctx, core.Deadline{
		AccountID: acctID,
		Kind:      core.DeadlineOutro,
		Title:     "Data genérica heurística",
		DueAt:     now.Add(10 * time.Hour),
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	})
	testkit.Must(t, err)

	if got := PlanReminders(core.Deadline{
		ID:     heurID,
		Kind:   core.DeadlineOutro,
		DueAt:  now.Add(10 * time.Hour),
		Status: core.DeadlineOpen,
		Source: core.SourceHeuristic,
	}, now, DefaultPolicy()); len(got) != 0 {
		t.Fatalf("PlanReminders deveria devolver vazio para outro/heuristic, veio %+v", got)
	}

	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 0 {
		t.Fatalf("outro/heuristic não deveria gerar aviso, enviou %d", len(spy.Sent()))
	}
	var remCount int
	testkit.Must(t, db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM reminders WHERE deadline_id = ?`, int64(heurID),
	).Scan(&remCount))
	if remCount != 0 {
		t.Fatalf("outro/heuristic gravou %d lembretes, esperava 0", remCount)
	}

	// outro + user e outro + llm continuam gerando lembretes normalmente.
	for _, src := range []core.Source{core.SourceLLM, core.SourceUser} {
		_, err := db.Deadlines().Create(ctx, core.Deadline{
			AccountID: acctID,
			Kind:      core.DeadlineOutro,
			Title:     "Prazo outro " + string(src),
			DueAt:     now.Add(10 * time.Hour),
			Status:    core.DeadlineOpen,
			Source:    src,
		})
		testkit.Must(t, err)
	}
	testkit.Must(t, disp.Tick(ctx, scheduler.Job{Kind: JobTick}))
	if len(spy.Sent()) != 2 {
		t.Fatalf("outro de origem llm/user deveria gerar avisos, enviou %d", len(spy.Sent()))
	}
}
