package ai

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// deferProv é um provedor falso: Health sempre saudável, Generate devolve err.
type deferProv struct {
	local bool
	err   error
	calls int
}

func (p *deferProv) Name() string { return "falso" }

func (p *deferProv) Local() bool { return p.local }

func (p *deferProv) Health(context.Context) error { return nil }

func (p *deferProv) Generate(context.Context, Request) (Response, error) {
	p.calls++
	return Response{}, p.err
}

type deferEnv struct {
	db     *store.DB
	an     *Analyzer
	acct   core.AccountID
	folder int64
	clk    *testkit.FakeClock
}

const deferOwnAddr = "dono@carteiro.example"

func newDeferEnv(t *testing.T, local, cloud []Provider, allowCloud bool, maxAge time.Duration) *deferEnv {
	t.Helper()
	bg := context.Background()
	db := testkit.TempDB(t, Migrations())
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))

	res, err := db.ExecContext(bg, `INSERT INTO accounts (address, username, provider, auth_kind, allow_cloud_ai, created_at)
		VALUES (?, 'dono', 'imap', 'app_password', ?, ?)`, deferOwnAddr, allowCloud, clk.Now().UnixMilli())
	testkit.Must(t, err)
	acct, err := res.LastInsertId()
	testkit.Must(t, err)
	res, err = db.ExecContext(bg, `INSERT INTO folders (account_id, name) VALUES (?, 'INBOX')`, acct)
	testkit.Must(t, err)
	folder, err := res.LastInsertId()
	testkit.Must(t, err)

	r := NewRouter(local, cloud, len(cloud) > 0)
	r.Clock = clk
	an := NewAnalyzer(db, nil, r, Options{MaxAge: maxAge, Clock: clk, Location: time.UTC})
	return &deferEnv{db: db, an: an, acct: core.AccountID(acct), folder: folder, clk: clk}
}

func (e *deferEnv) addMsg(t *testing.T, uid uint32, from string, age time.Duration, flags []string, bulk bool) core.Message {
	t.Helper()
	m := core.Message{
		AccountID: e.acct,
		FolderID:  e.folder,
		UID:       uid,
		From:      core.Address{Email: from},
		Subject:   "Assunto de teste",
		Snippet:   "Corpo de teste sem nenhuma data.",
		Date:      e.clk.Now().Add(-age),
		Flags:     flags,
		IsBulk:    bulk,
		AIStatus:  core.AIPending,
	}
	id, _, err := e.db.Messages().Upsert(context.Background(), &m)
	testkit.Must(t, err)
	m.ID = id
	return m
}

func (e *deferEnv) aiStatus(t *testing.T, id core.MessageID) string {
	t.Helper()
	m, err := e.db.Messages().Get(context.Background(), id)
	testkit.Must(t, err)
	return m.AIStatus
}

func deferJob(t *testing.T, id core.MessageID, force bool) scheduler.Job {
	t.Helper()
	p, err := json.Marshal(AnalyzePayload{MessageID: id, Force: force})
	testkit.Must(t, err)
	return scheduler.Job{ID: 1, Kind: JobKind, Payload: p, Attempt: 1, MaxAttempts: 5}
}

func errProvider503() error {
	return &ProviderError{Provider: "falso", StatusCode: 503, Retryable: true, Err: errors.New("indisponível")}
}

// A1: sem provedor saudável o job é adiado sem gastar tentativa, e a mensagem
// continua pendente (antes: erro comum, 5 tentativas e o e-mail ficava perdido).
func TestHandleSemProvedorAdiaSemGastarTentativa(t *testing.T) {
	e := newDeferEnv(t, nil, nil, false, 7*24*time.Hour)
	m := e.addMsg(t, 1, "fulano@exemplo.example", time.Hour, nil, false)

	err := e.an.Handle(context.Background(), deferJob(t, m.ID, false))
	if !errors.Is(err, ErrNoProvider) {
		t.Fatalf("erro = %v, queria ErrNoProvider", err)
	}
	after, ok := scheduler.DeferredAfter(err)
	if !ok || after != 5*time.Minute {
		t.Fatalf("DeferredAfter = (%v, %v), queria (5m, true)", after, ok)
	}
	if got := e.aiStatus(t, m.ID); got != core.AIPending {
		t.Fatalf("ai_status = %q, queria pending", got)
	}
}

// A1: passada a idade-limite (sem MaxAge, 30 dias) o e-mail vira skipped em vez
// de ser adiado para sempre.
func TestHandleSemProvedorPulaEmailVelho(t *testing.T) {
	e := newDeferEnv(t, nil, nil, false, 0)
	velho := e.addMsg(t, 1, "fulano@exemplo.example", 40*24*time.Hour, nil, false)
	novo := e.addMsg(t, 2, "fulano@exemplo.example", 20*24*time.Hour, nil, false)

	if err := e.an.Handle(context.Background(), deferJob(t, velho.ID, false)); err != nil {
		t.Fatalf("e-mail velho: erro = %v, queria nil", err)
	}
	if got := e.aiStatus(t, velho.ID); got != core.AISkipped {
		t.Fatalf("e-mail velho: ai_status = %q, queria skipped", got)
	}
	err := e.an.Handle(context.Background(), deferJob(t, novo.ID, false))
	if _, ok := scheduler.DeferredAfter(err); !ok {
		t.Fatalf("e-mail dentro de 30 dias devia ser adiado, veio %v", err)
	}
}

// A1: falha de rede/5xx do modelo LOCAL adia; a de nuvem segue gastando tentativa.
func TestHandleFalhaDoModeloLocalAdiaMasNuvemNao(t *testing.T) {
	local := &deferProv{local: true, err: errProvider503()}
	e := newDeferEnv(t, []Provider{local}, nil, false, 7*24*time.Hour)
	m := e.addMsg(t, 1, "fulano@exemplo.example", time.Hour, nil, false)
	err := e.an.Handle(context.Background(), deferJob(t, m.ID, false))
	if _, ok := scheduler.DeferredAfter(err); !ok {
		t.Fatalf("falha do modelo local devia adiar, veio %v", err)
	}
	if local.calls == 0 {
		t.Fatal("o provedor local nem foi chamado")
	}
	if got := e.aiStatus(t, m.ID); got != core.AIPending {
		t.Fatalf("ai_status = %q, queria pending", got)
	}

	cloud := &deferProv{local: false, err: errProvider503()}
	e2 := newDeferEnv(t, nil, []Provider{cloud}, true, 7*24*time.Hour)
	m2 := e2.addMsg(t, 1, "fulano@exemplo.example", time.Hour, nil, false)
	err = e2.an.Handle(context.Background(), deferJob(t, m2.ID, false))
	if err == nil {
		t.Fatal("falha da nuvem devia devolver erro")
	}
	if _, ok := scheduler.DeferredAfter(err); ok {
		t.Fatalf("falha da nuvem não devia adiar sem gastar tentativa: %v", err)
	}
	if cloud.calls == 0 {
		t.Fatal("o provedor de nuvem nem foi chamado")
	}
}

// Force ignora a idade e o corte por e-mail em massa (chega ao modelo); sem
// Force os dois ficam de fora, sem chamar o modelo.
func TestHandleForceIgnoraIdadeEMassa(t *testing.T) {
	prov := &deferProv{local: true, err: errProvider503()}
	e := newDeferEnv(t, []Provider{prov}, nil, false, 24*time.Hour)
	velho := e.addMsg(t, 1, "fulano@exemplo.example", 10*24*time.Hour, nil, false)
	massa := e.addMsg(t, 2, "fulano@exemplo.example", time.Hour, nil, true)

	for _, m := range []core.Message{velho, massa} {
		if err := e.an.Handle(context.Background(), deferJob(t, m.ID, false)); err != nil {
			t.Fatalf("msg %d sem Force: erro = %v, queria nil (skipped)", m.ID, err)
		}
		if got := e.aiStatus(t, m.ID); got != core.AISkipped {
			t.Fatalf("msg %d sem Force: ai_status = %q, queria skipped", m.ID, got)
		}
	}
	if prov.calls != 0 {
		t.Fatalf("sem Force o modelo foi chamado %d vezes", prov.calls)
	}

	for _, m := range []core.Message{velho, massa} {
		before := prov.calls
		_ = e.an.Handle(context.Background(), deferJob(t, m.ID, true))
		if prov.calls == before {
			t.Fatalf("msg %d com Force: o modelo não foi chamado", m.ID)
		}
	}
}

// A6: rascunho e e-mail do próprio dono não geram IA nem prazo.
func TestHandleRascunhoEEmailProprioNaoVaoParaIA(t *testing.T) {
	prov := &deferProv{local: true, err: errProvider503()}
	e := newDeferEnv(t, []Provider{prov}, nil, false, 7*24*time.Hour)
	rascunho := e.addMsg(t, 1, "fulano@exemplo.example", time.Hour, []string{`\Draft`}, false)
	proprio := e.addMsg(t, 2, "DONO@Carteiro.example", time.Hour, nil, false)

	for _, m := range []core.Message{rascunho, proprio} {
		if err := e.an.Handle(context.Background(), deferJob(t, m.ID, false)); err != nil {
			t.Fatalf("msg %d: erro = %v", m.ID, err)
		}
		if got := e.aiStatus(t, m.ID); got != core.AISkipped {
			t.Fatalf("msg %d: ai_status = %q, queria skipped", m.ID, got)
		}
		dls, err := e.db.Deadlines().ListForMessage(context.Background(), m.ID)
		testkit.Must(t, err)
		if len(dls) != 0 {
			t.Fatalf("msg %d gerou prazos: %+v", m.ID, dls)
		}
	}
	if prov.calls != 0 {
		t.Fatalf("o modelo foi chamado %d vezes para rascunho/e-mail próprio", prov.calls)
	}
}

func TestIsOwnOrDraft(t *testing.T) {
	cases := []struct {
		name string
		msg  core.Message
		addr string
		want bool
	}{
		{"rascunho", core.Message{Flags: []string{`\Seen`, `\Draft`}}, "a@x.example", true},
		{"próprio", core.Message{From: core.Address{Email: "A@X.example"}}, "a@x.example", true},
		{"de outro", core.Message{From: core.Address{Email: "b@x.example"}}, "a@x.example", false},
		{"sem endereço da conta", core.Message{From: core.Address{Email: "b@x.example"}}, "", false},
		{"sem remetente", core.Message{}, "a@x.example", false},
	}
	for _, c := range cases {
		if got := IsOwnOrDraft(c.msg, c.addr); got != c.want {
			t.Errorf("%s: IsOwnOrDraft = %v, queria %v", c.name, got, c.want)
		}
	}
}

// A10: o prazo da regra que o LLM não confirmou sai da lista; o confirmado, o
// do dono, o de regra, o adiado e o concluído ficam.
func TestDismissUnconfirmedHeuristic(t *testing.T) {
	bg := context.Background()
	e := newDeferEnv(t, nil, nil, false, 0)
	m := e.addMsg(t, 1, "fulano@exemplo.example", time.Hour, nil, false)
	loc := e.db.Location()
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, loc)

	mk := func(kind core.DeadlineKind, days int, src core.Source, st core.DeadlineStatus) core.DeadlineID {
		t.Helper()
		d := core.Deadline{
			MessageID: m.ID,
			AccountID: m.AccountID,
			Kind:      kind,
			Title:     "prazo",
			Source:    src,
			DueAt:     base.AddDate(0, 0, days),
			Status:    st,
		}
		if st == core.DeadlineSnoozed {
			until := base.AddDate(0, 0, 30)
			d.SnoozeUntil = &until
		}
		id, err := e.db.Deadlines().Create(bg, d)
		testkit.Must(t, err)
		return id
	}
	confirmedSame := mk(core.DeadlinePagamento, 0, core.SourceHeuristic, core.DeadlineOpen)
	confirmedAdjacent := mk(core.DeadlineEntrega, 1, core.SourceHeuristic, core.DeadlineOpen)
	otherKindSameDay := mk(core.DeadlineReuniao, 0, core.SourceHeuristic, core.DeadlineOpen)
	far := mk(core.DeadlineOutro, 5, core.SourceHeuristic, core.DeadlineOpen)
	byUser := mk(core.DeadlineOutro, 6, core.SourceUser, core.DeadlineOpen)
	byRule := mk(core.DeadlineResposta, 7, core.SourceRule, core.DeadlineOpen)
	snoozed := mk(core.DeadlineRenovacao, 8, core.SourceHeuristic, core.DeadlineSnoozed)
	done := mk(core.DeadlineRenovacao, 9, core.SourceHeuristic, core.DeadlineDone)

	llm := []core.Deadline{
		{Kind: core.DeadlinePagamento, DueAt: base},
		{Kind: core.DeadlineEntrega, DueAt: base},
	}
	run := func() {
		t.Helper()
		testkit.Must(t, e.db.Tx(bg, func(tx *store.Tx) error {
			return dismissUnconfirmedHeuristic(bg, tx, m.ID, llm, loc)
		}))
	}
	status := func(id core.DeadlineID) core.DeadlineStatus {
		t.Helper()
		d, err := e.db.Deadlines().Get(bg, id)
		testkit.Must(t, err)
		return d.Status
	}

	// Com boleto extraído nada é descartado.
	_, err := e.db.ExecContext(bg, `INSERT INTO extracts (message_id, kind, value) VALUES (?, 'boleto', '00000.00000')`, int64(m.ID))
	testkit.Must(t, err)
	run()
	if status(far) != core.DeadlineOpen || status(otherKindSameDay) != core.DeadlineOpen {
		t.Fatal("com boleto extraído nenhum prazo devia ser descartado")
	}
	_, err = e.db.ExecContext(bg, `DELETE FROM extracts WHERE message_id = ?`, int64(m.ID))
	testkit.Must(t, err)

	run()
	cases := []struct {
		name string
		id   core.DeadlineID
		want core.DeadlineStatus
	}{
		{"confirmado no mesmo dia", confirmedSame, core.DeadlineOpen},
		{"confirmado com 1 dia", confirmedAdjacent, core.DeadlineOpen},
		{"mesmo dia, outro tipo", otherKindSameDay, core.DeadlineDismissed},
		{"não confirmado", far, core.DeadlineDismissed},
		{"do dono", byUser, core.DeadlineOpen},
		{"de regra", byRule, core.DeadlineOpen},
		{"adiado", snoozed, core.DeadlineSnoozed},
		{"concluído", done, core.DeadlineDone},
	}
	for _, c := range cases {
		if got := status(c.id); got != c.want {
			t.Errorf("%s: status = %q, queria %q", c.name, got, c.want)
		}
	}
}
