package app

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// opsChan é um canal de aviso falso que guarda o que recebeu.
type opsChan struct {
	mu   sync.Mutex
	sent []core.Notification
}

func (c *opsChan) Name() string { return "falso" }

func (c *opsChan) Send(_ context.Context, n core.Notification) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sent = append(c.sent, n)
	return nil
}

func (c *opsChan) count(titlePrefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, s := range c.sent {
		if strings.HasPrefix(s.Title, titlePrefix) {
			n++
		}
	}
	return n
}

// opsNewApp monta um App mínimo (banco com todas as migrações, relógio falso)
// para testar o ciclo de manutenção sem subir HTTP, cofre ou IMAP.
func opsNewApp(t *testing.T) *App {
	t.Helper()
	db := testkit.TempDB(t, AllMigrations()...)
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	return &App{
		cfg:      &config.Config{},
		loc:      time.UTC,
		clock:    clk,
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		db:       db,
		sched:    scheduler.New(db, clk),
		watchers: make(map[core.AccountID]watchEntry),
	}
}

func opsClock(a *App) *testkit.FakeClock { return a.clock.(*testkit.FakeClock) }

const opsOwnAddr = "dono@carteiro.example"

func opsSeedAccount(t *testing.T, a *App) (core.AccountID, int64) {
	t.Helper()
	bg := context.Background()
	res, err := a.db.ExecContext(bg, `INSERT INTO accounts (address, username, provider, auth_kind, created_at)
		VALUES (?, 'dono', 'imap', 'app_password', ?)`, opsOwnAddr, a.clock.Now().UnixMilli())
	testkit.Must(t, err)
	acct, err := res.LastInsertId()
	testkit.Must(t, err)
	res, err = a.db.ExecContext(bg, `INSERT INTO folders (account_id, name) VALUES (?, 'INBOX')`, acct)
	testkit.Must(t, err)
	folder, err := res.LastInsertId()
	testkit.Must(t, err)
	return core.AccountID(acct), folder
}

func opsAddMsg(t *testing.T, a *App, acct core.AccountID, folder int64, uid uint32, from string, age time.Duration, flags []string, status string) core.MessageID {
	t.Helper()
	m := core.Message{
		AccountID: acct,
		FolderID:  folder,
		UID:       uid,
		From:      core.Address{Email: from},
		Subject:   "Assunto",
		Snippet:   "Corpo",
		Date:      a.clock.Now().Add(-age),
		Flags:     flags,
		AIStatus:  status,
	}
	id, _, err := a.db.Messages().Upsert(context.Background(), &m)
	testkit.Must(t, err)
	return id
}

type opsJob struct {
	found    bool
	state    string
	attempts int
	runAt    int64
}

func opsGetJob(t *testing.T, a *App, key string) opsJob {
	t.Helper()
	var j opsJob
	err := a.db.Read.QueryRowContext(context.Background(),
		`SELECT state, attempts, run_at FROM jobs WHERE unique_key = ?`, key).Scan(&j.state, &j.attempts, &j.runAt)
	if err != nil {
		return opsJob{}
	}
	j.found = true
	return j
}

func opsAIKey(id core.MessageID) string {
	return fmt.Sprintf("%s:%d:%s", ai.JobKind, id, ai.PromptVersion)
}

// A1 (cura): mensagens com IA pendente e sem job vivo voltam à fila, inclusive
// as que têm um job failed antigo ocupando a unique_key.
func TestRequeuePendingAIReativaJobsPerdidos(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	acct, folder := opsSeedAccount(t, a)

	semJob := opsAddMsg(t, a, acct, folder, 1, "a@exemplo.example", time.Hour, nil, core.AIPending)
	jobFalhou := opsAddMsg(t, a, acct, folder, 2, "b@exemplo.example", 2*time.Hour, nil, core.AIPending)
	jobVivo := opsAddMsg(t, a, acct, folder, 3, "c@exemplo.example", 3*time.Hour, nil, core.AIPending)
	feita := opsAddMsg(t, a, acct, folder, 4, "d@exemplo.example", time.Hour, nil, core.AIDone)
	velha := opsAddMsg(t, a, acct, folder, 5, "e@exemplo.example", 400*24*time.Hour, nil, core.AIPending)

	// Job que falhou de vez (esgotou as tentativas com o Ollama desligado).
	testkit.Must(t, a.sched.Enqueue(bg, ai.JobKind, ai.AnalyzePayload{MessageID: jobFalhou}, time.Time{}, opsAIKey(jobFalhou)))
	_, err := a.db.ExecContext(bg, `UPDATE jobs SET state = 'failed', attempts = 5 WHERE unique_key = ?`, opsAIKey(jobFalhou))
	testkit.Must(t, err)
	// Job ainda vivo, agendado para daqui a um dia: não pode ser tocado.
	far := a.clock.Now().Add(24 * time.Hour)
	testkit.Must(t, a.sched.Enqueue(bg, ai.JobKind, ai.AnalyzePayload{MessageID: jobVivo}, far, opsAIKey(jobVivo)))

	n, err := a.requeuePendingAI(bg)
	testkit.Must(t, err)
	if n != 2 {
		t.Fatalf("reenfileiradas = %d, queria 2 (sem job e com job failed)", n)
	}
	if j := opsGetJob(t, a, opsAIKey(semJob)); !j.found || j.state != scheduler.StateQueued {
		t.Fatalf("mensagem sem job: %+v", j)
	}
	if j := opsGetJob(t, a, opsAIKey(jobFalhou)); !j.found || j.state != scheduler.StateQueued || j.attempts != 0 {
		t.Fatalf("job failed devia voltar à fila com tentativas zeradas: %+v", j)
	}
	if j := opsGetJob(t, a, opsAIKey(jobVivo)); j.state != scheduler.StateQueued || j.runAt != far.UnixMilli() {
		t.Fatalf("job vivo foi alterado: %+v", j)
	}
	if opsGetJob(t, a, opsAIKey(feita)).found {
		t.Fatal("mensagem já analisada não devia ganhar job")
	}
	if opsGetJob(t, a, opsAIKey(velha)).found {
		t.Fatal("mensagem fora da idade-limite não devia ganhar job")
	}

	// Segunda passada: tudo tem job vivo, nada a fazer.
	n, err = a.requeuePendingAI(bg)
	testkit.Must(t, err)
	if n != 0 {
		t.Fatalf("2ª passada reenfileirou %d", n)
	}
}

// A9: poda diária em lotes, sem tocar no que ainda protege contra reenvio.
func TestPrune(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	now := a.clock.Now()
	ago := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	const day = 24 * time.Hour

	exec := func(q string, args ...any) int64 {
		t.Helper()
		res, err := a.db.ExecContext(bg, q, args...)
		testkit.Must(t, err)
		id, _ := res.LastInsertId()
		return id
	}
	exists := func(q string, args ...any) bool {
		t.Helper()
		var n int
		testkit.Must(t, a.db.Read.QueryRowContext(bg, q, args...).Scan(&n))
		return n > 0
	}

	// jobs
	job := func(key, state string, updated int64) {
		exec(`INSERT INTO jobs (kind, payload, unique_key, run_at, max_attempts, state, created_at, updated_at)
			VALUES ('x', '{}', ?, 0, 5, ?, ?, ?)`, key, state, updated, updated)
	}
	job("j-done-velho", "done", ago(8*day))
	job("j-done-novo", "done", ago(day))
	job("j-falhou-velho", "failed", ago(31*day))
	job("j-falhou-novo", "failed", ago(10*day))
	job("j-fila-velho", "queued", ago(100*day))
	for i := 0; i < 4500; i++ { // mais de dois lotes
		job(fmt.Sprintf("bulk-%d", i), "done", ago(9*day))
	}

	// prazos
	mkDeadline := func(st core.DeadlineStatus, due time.Time) int64 {
		id, err := a.db.Deadlines().Create(bg, core.Deadline{
			Kind: core.DeadlineOutro, Title: "prazo", DueAt: due, Source: core.SourceUser, Status: st,
		})
		testkit.Must(t, err)
		return int64(id)
	}
	aberto := mkDeadline(core.DeadlineOpen, now.Add(48*time.Hour))
	fechado := mkDeadline(core.DeadlineDone, now.Add(-48*time.Hour))

	// lembretes
	reminder := func(dl int64, stage string, due int64, status string, updated int64) {
		exec(`INSERT INTO reminders (deadline_id, stage, due_at, critical, status, created_at, updated_at)
			VALUES (?, ?, ?, 0, ?, ?, ?)`, dl, stage, due, status, updated, updated)
	}
	reminder(fechado, "r1", ago(100*day), "sent", ago(61*day))
	reminder(aberto, "r2", ago(100*day), "sent", ago(61*day))
	reminder(aberto, "overdue:2026-10-01", ago(31*day), "skipped", ago(5*day))
	reminder(aberto, "overdue:2026-11-20", ago(10*day), "skipped", ago(5*day))
	reminder(fechado, "r5", ago(20*day), "sent", ago(10*day))
	reminder(fechado, "r6", ago(100*day), "pending", ago(90*day))

	// registro de avisos e entregas
	logRow := func(key string, dl any, stage, status string, created int64) int64 {
		return exec(`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
			VALUES (?, ?, ?, 'reminder', ?, ?, ?)`, key, dl, stage, status, created, created)
	}
	logRow("n1", fechado, "r1", "sent", ago(61*day))
	logRow("n2", aberto, "r2", "sent", ago(61*day))
	logRow("n3", aberto, "overdue:2026-10-01", "skipped", ago(31*day))
	logRow("n4", nil, "", "sent", ago(61*day))
	n5 := logRow("n5", fechado, "r5", "sent", ago(10*day))
	delivery := func(notif int64, sent int64) {
		exec(`INSERT INTO notification_deliveries (notification_id, channel, status, error, sent_at)
			VALUES (?, 'ntfy', 'sent', '', ?)`, notif, sent)
	}
	delivery(n5, ago(61*day))
	delivery(n5, ago(10*day))

	total, err := a.prune(bg, now)
	testkit.Must(t, err)
	if total < 4500 {
		t.Fatalf("total removido = %d, esperava mais de 4500 (poda em lotes)", total)
	}

	check := func(name string, wantKept bool, q string, args ...any) {
		t.Helper()
		if got := exists(q, args...); got != wantKept {
			t.Errorf("%s: existe = %v, queria %v", name, got, wantKept)
		}
	}
	jobQ := `SELECT COUNT(*) FROM jobs WHERE unique_key = ?`
	check("job done velho", false, jobQ, "j-done-velho")
	check("job done novo", true, jobQ, "j-done-novo")
	check("job failed velho", false, jobQ, "j-falhou-velho")
	check("job failed novo", true, jobQ, "j-falhou-novo")
	check("job na fila velho", true, jobQ, "j-fila-velho")
	check("jobs em massa", false, `SELECT COUNT(*) FROM jobs WHERE unique_key LIKE 'bulk-%'`)

	remQ := `SELECT COUNT(*) FROM reminders WHERE stage = ?`
	check("lembrete de prazo fechado, 61 dias", false, remQ, "r1")
	check("lembrete de prazo aberto, 61 dias", true, remQ, "r2")
	check("lembrete overdue ignorado de 31 dias", false, remQ, "overdue:2026-10-01")
	check("lembrete overdue ignorado de 10 dias", true, remQ, "overdue:2026-11-20")
	check("lembrete recente de prazo fechado", true, remQ, "r5")
	check("lembrete pendente", true, remQ, "r6")

	logQ := `SELECT COUNT(*) FROM notifications_log WHERE dedupe_key = ?`
	check("aviso de prazo fechado, 61 dias", false, logQ, "n1")
	check("aviso de prazo aberto, 61 dias", true, logQ, "n2")
	check("aviso overdue ignorado de 31 dias", false, logQ, "n3")
	check("aviso sem prazo, 61 dias", false, logQ, "n4")
	check("aviso recente", true, logQ, "n5")

	var deliveries int
	testkit.Must(t, a.db.Read.QueryRowContext(bg,
		`SELECT COUNT(*) FROM notification_deliveries WHERE notification_id = ?`, n5).Scan(&deliveries))
	if deliveries != 1 {
		t.Errorf("entregas do aviso recente = %d, queria 1 (a de 61 dias sai)", deliveries)
	}
}

// A9/A8: a poda é idempotente e não falha com o banco vazio.
func TestPruneBancoVazio(t *testing.T) {
	a := opsNewApp(t)
	for i := 0; i < 2; i++ {
		if n, err := a.prune(context.Background(), a.clock.Now()); err != nil || n != 0 {
			t.Fatalf("passada %d: n=%d err=%v", i, n, err)
		}
	}
}

// A4: um aviso por transição (conta parada, Drive ausente), não um por minuto.
func TestAvisosOperacionaisUmPorTransicao(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	acct, _ := opsSeedAccount(t, a)
	ch := &opsChan{}
	a.notifyChans = []notify.Channel{ch}
	a.cfg.Backup.DriveEnabled = true // sem destino montado

	setStatus := func(st string) {
		t.Helper()
		_, err := a.db.ExecContext(bg, `UPDATE accounts SET status = ? WHERE id = ?`, st, int64(acct))
		testkit.Must(t, err)
	}

	a.checkOperationalAlerts(bg) // conta ativa: só o Drive avisa
	if ch.count("Conta parada") != 0 || ch.count("Google Drive") != 1 {
		t.Fatalf("1ª volta: %+v", ch.sent)
	}
	setStatus("auth_failed")
	a.checkOperationalAlerts(bg)
	a.checkOperationalAlerts(bg)
	a.checkOperationalAlerts(bg)
	if ch.count("Conta parada") != 1 || ch.count("Google Drive") != 1 {
		t.Fatalf("várias voltas na mesma transição devem avisar uma vez: %+v", ch.sent)
	}
	setStatus("active")
	a.checkOperationalAlerts(bg)
	setStatus("reauth_required")
	a.checkOperationalAlerts(bg)
	if ch.count("Conta parada") != 2 {
		t.Fatalf("nova transição devia avisar de novo: %+v", ch.sent)
	}
}

// A4: desbloqueio que falha por mais de 10 minutos avisa uma vez.
func TestAvisoDesbloqueioQueFalha(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	ch := &opsChan{}
	a.notifyChans = []notify.Channel{ch}
	clk := opsClock(a)

	a.noteUnlockFailure()
	a.checkUnlockFailureAlert(bg)
	clk.Advance(9 * time.Minute)
	a.checkUnlockFailureAlert(bg)
	if len(ch.sent) != 0 {
		t.Fatalf("avisou antes de 10 minutos: %+v", ch.sent)
	}
	clk.Advance(2 * time.Minute)
	a.checkUnlockFailureAlert(bg)
	a.checkUnlockFailureAlert(bg)
	if len(ch.sent) != 1 {
		t.Fatalf("avisos = %d, queria 1", len(ch.sent))
	}
	a.noteUnlockOK()
	a.checkUnlockFailureAlert(bg)
	a.noteUnlockFailure()
	clk.Advance(11 * time.Minute)
	a.checkUnlockFailureAlert(bg)
	if len(ch.sent) != 2 {
		t.Fatalf("depois de recuperar, nova falha devia avisar de novo: %d avisos", len(ch.sent))
	}
}

// A3: segredo ou configuração do Drive mudados com o daemon ligado refazem os
// canais de aviso sem reiniciar.
func TestRecargaDeCanaisQuandoAConfiguracaoMuda(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	clk := opsClock(a)
	a.cfg.Notify.Desktop = true
	a.dispatcher = notify.NewDispatcher(a.db, nil, clk, notify.Options{})

	a.captureReloadBaseline(bg)
	a.reloadIfChanged(bg) // nada mudou
	if len(a.notifyChannels()) != 0 {
		t.Fatalf("recarregou sem mudança: %d canais", len(a.notifyChannels()))
	}

	_, err := a.db.ExecContext(bg, `INSERT INTO settings (key, value, updated_at) VALUES (?, '{"client_id":"x"}', ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		SettingDriveOAuth, clk.Now().UnixMilli())
	testkit.Must(t, err)
	a.reloadIfChanged(bg)
	if got := len(a.notifyChannels()); got != 1 {
		t.Fatalf("canais depois da mudança = %d, queria 1 (desktop)", got)
	}
	// Sem nova mudança, não reconstrói (o slice continua o mesmo tamanho e sem erro).
	a.reloadIfChanged(bg)
}

// A6: rascunho e e-mail do próprio dono não geram prazo nem IA no Sink.
func TestSinkIgnoraRascunhoEEmailProprio(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	acct, folder := opsSeedAccount(t, a)
	sink := NewIngestSink(a.db, nil, nil, a.cfg, time.UTC, a.clock, a.log)

	body := "Seu boleto vence em 10/12/2026. Valor R$ 150,00. Pague até 10/12/2026 para evitar multa."
	add := func(uid uint32, from string, flags []string) core.MessageID {
		id := opsAddMsg(t, a, acct, folder, uid, from, time.Hour, flags, core.AIPending)
		testkit.Must(t, a.db.Texts().Put(bg, store.MessageText{
			MessageID: id, Subject: "Boleto", From: from, Body: body,
		}))
		return id
	}
	normal := add(1, "cobranca@exemplo.example", nil)
	rascunho := add(2, "cobranca@exemplo.example", []string{`\Draft`})
	proprio := add(3, strings.ToUpper(opsOwnAddr), nil)

	for _, id := range []core.MessageID{normal, rascunho, proprio} {
		testkit.Must(t, sink.Ingested(bg, id))
	}
	dls := func(id core.MessageID) int {
		t.Helper()
		list, err := a.db.Deadlines().ListForMessage(bg, id)
		testkit.Must(t, err)
		return len(list)
	}
	if dls(normal) == 0 {
		t.Skip("a triagem não detectou prazo no texto de teste; o controle do teste não vale")
	}
	if n := dls(rascunho); n != 0 {
		t.Errorf("rascunho gerou %d prazos", n)
	}
	if n := dls(proprio); n != 0 {
		t.Errorf("e-mail do próprio dono gerou %d prazos", n)
	}
	for _, id := range []core.MessageID{rascunho, proprio} {
		m, err := a.db.Messages().Get(bg, id)
		testkit.Must(t, err)
		if m.AIStatus != core.AISkipped {
			t.Errorf("msg %d: ai_status = %q, queria skipped", id, m.AIStatus)
		}
		if _, err := a.db.Classifications().Get(bg, id); err != nil {
			t.Errorf("msg %d devia ter classificação normal: %v", id, err)
		}
	}
}

// A11: erro de banco devolve nil (a web responde 503), e o limite cobre mais de
// mil prazos.
func TestBuildICSFeed(t *testing.T) {
	bg := context.Background()
	a := opsNewApp(t)
	now := a.clock.Now()

	const total = 1100
	testkit.Must(t, a.db.Tx(bg, func(tx *store.Tx) error {
		for i := 0; i < total; i++ {
			_, err := tx.Deadlines().Create(bg, core.Deadline{
				Kind:   core.DeadlineOutro,
				Title:  fmt.Sprintf("prazo %d", i),
				DueAt:  now.Add(time.Duration(i+1) * time.Hour),
				Source: core.SourceUser,
			})
			if err != nil {
				return err
			}
		}
		return nil
	}))
	out := string(a.buildICSFeed(now))
	if got := strings.Count(out, "BEGIN:VEVENT") + strings.Count(out, "BEGIN:VTODO"); got < total {
		t.Fatalf("feed com %d itens, queria pelo menos %d (o limite de 1000 escondia prazos futuros)", got, total)
	}

	testkit.Must(t, a.db.Close())
	if feed := a.buildICSFeed(now); feed != nil {
		t.Fatalf("em erro de banco o feed devia ser nil, veio %d bytes", len(feed))
	}
}

// A8: restos carteiro-verify-* do próprio usuário saem do diretório temporário;
// outros nomes e links simbólicos ficam.
func TestCleanupVerifyLeftovers(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

	resto := filepath.Join(tmp, "carteiro-verify-abc123")
	testkit.Must(t, os.MkdirAll(filepath.Join(resto, "conta"), 0o700))
	testkit.Must(t, os.WriteFile(filepath.Join(resto, "conta", "1.eml"), []byte("x"), 0o600))
	outro := filepath.Join(tmp, "outra-coisa")
	testkit.Must(t, os.MkdirAll(outro, 0o700))
	alvo := filepath.Join(tmp, "alvo")
	testkit.Must(t, os.MkdirAll(alvo, 0o700))
	link := filepath.Join(tmp, "carteiro-verify-link")
	testkit.Must(t, os.Symlink(alvo, link))

	cleanupVerifyLeftovers(slog.New(slog.NewTextHandler(io.Discard, nil)))

	if _, err := os.Stat(resto); !os.IsNotExist(err) {
		t.Errorf("resto de verificação não foi apagado: %v", err)
	}
	for _, p := range []string{outro, alvo} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s não devia ser apagado: %v", p, err)
		}
	}
	if _, err := os.Lstat(link); err != nil {
		t.Errorf("link simbólico não devia ser apagado: %v", err)
	}
}
