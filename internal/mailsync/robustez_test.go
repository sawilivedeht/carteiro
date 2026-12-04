package mailsync

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// rbSink é um Sink falso: anota as mensagens triadas e, se classify for true,
// grava a classificação como o Sink de verdade.
type rbSink struct {
	db       *store.DB
	ids      []core.MessageID
	failOn   core.MessageID
	classify bool
}

func (k *rbSink) Ingested(ctx context.Context, id core.MessageID) error {
	if id == k.failOn {
		return errors.New("falha simulada")
	}
	k.ids = append(k.ids, id)
	if k.classify {
		_, err := k.db.Classifications().Put(ctx, core.Classification{
			MessageID: id,
			Category:  "outros",
			Priority:  core.PriorityNormal,
			Source:    core.SourceHeuristic,
			UpdatedAt: time.Now(),
		})
		return err
	}
	return nil
}

func rbSeed(t *testing.T) (*store.DB, core.AccountID, int64) {
	t.Helper()
	bg := context.Background()
	db := testkit.TempDB(t, Migrations())
	res, err := db.ExecContext(bg, `INSERT INTO accounts (address, username, provider, auth_kind, created_at)
		VALUES ('dono@carteiro.example', 'dono', 'imap', 'app_password', ?)`, time.Now().UnixMilli())
	testkit.Must(t, err)
	acct, err := res.LastInsertId()
	testkit.Must(t, err)
	res, err = db.ExecContext(bg, `INSERT INTO folders (account_id, name) VALUES (?, 'INBOX')`, acct)
	testkit.Must(t, err)
	folder, err := res.LastInsertId()
	testkit.Must(t, err)
	return db, core.AccountID(acct), folder
}

func rbAddMsg(t *testing.T, db *store.DB, acct core.AccountID, folder int64, uid uint32) core.MessageID {
	t.Helper()
	m := core.Message{
		AccountID: acct,
		FolderID:  folder,
		UID:       uid,
		From:      core.Address{Email: "fulano@exemplo.example"},
		Subject:   "Assunto",
		Date:      time.Now(),
		AIStatus:  core.AIPending,
	}
	id, _, err := db.Messages().Upsert(context.Background(), &m)
	testkit.Must(t, err)
	return id
}

// A2: mensagem gravada sem classificação (queda entre a gravação e o Sink) é
// triada na sincronização seguinte; as já classificadas e as recém-gravadas
// (podem estar num lote em andamento) ficam de fora.
func TestTriagePendingTriaMensagensSemClassificacao(t *testing.T) {
	bg := context.Background()
	db, acct, folder := rbSeed(t)
	perdida1 := rbAddMsg(t, db, acct, folder, 1)
	classificada := rbAddMsg(t, db, acct, folder, 2)
	perdida2 := rbAddMsg(t, db, acct, folder, 3)
	falha := rbAddMsg(t, db, acct, folder, 4)
	_, err := db.Classifications().Put(bg, core.Classification{
		MessageID: classificada,
		Category:  "outros",
		Priority:  core.PriorityNormal,
		Source:    core.SourceHeuristic,
		UpdatedAt: time.Now(),
	})
	testkit.Must(t, err)
	// Todas "antigas" (gravadas há uma hora)...
	_, err = db.ExecContext(bg, `UPDATE messages SET created_at = created_at - 3600000`)
	testkit.Must(t, err)
	// ...menos esta, gravada agora.
	recente := rbAddMsg(t, db, acct, folder, 5)

	sink := &rbSink{db: db, failOn: falha, classify: true}
	s := New(db, nil, nil, sink, Options{})
	n, err := s.triagePending(bg, acct)
	testkit.Must(t, err)
	if n != 2 {
		t.Fatalf("triadas = %d, queria 2 (a que falhou não conta)", n)
	}
	got := map[core.MessageID]bool{}
	for _, id := range sink.ids {
		got[id] = true
	}
	if !got[perdida1] || !got[perdida2] {
		t.Fatalf("mensagens perdidas não foram triadas: %v", sink.ids)
	}
	if got[classificada] || got[recente] {
		t.Fatalf("triou mensagem já classificada ou recente: %v", sink.ids)
	}

	// Segunda passada: as recuperadas agora têm classificação; só a que falhou volta.
	sink.ids = nil
	n, err = s.triagePending(bg, acct)
	testkit.Must(t, err)
	if n != 0 || len(sink.ids) != 0 {
		t.Fatalf("2ª passada triou de novo: n=%d ids=%v", n, sink.ids)
	}
}

func TestNextWatchAttempt(t *testing.T) {
	cases := []struct {
		name    string
		attempt int
		healthy bool
		lived   time.Duration
		want    int
	}{
		{"conexão longa e saudável zera", 5, true, 2 * time.Minute, 0},
		{"conexão curta, mesmo saudável, cresce", 5, true, 3 * time.Second, 6},
		{"falha ao conectar cresce", 0, false, 0, 1},
		{"exatamente 60 s ainda cresce", 2, true, time.Minute, 3},
	}
	for _, c := range cases {
		if got := nextWatchAttempt(c.attempt, c.healthy, c.lived); got != c.want {
			t.Errorf("%s: %d, queria %d", c.name, got, c.want)
		}
	}
}

// A12: mensagem gravada pelo Watch depois do início do SEARCH não pode ser
// marcada como removida no servidor (a marca é permanente).
func TestMissingOnServerIgnoraMensagemCriadaDepoisDoSearch(t *testing.T) {
	start := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	old := start.Add(-time.Hour).UnixMilli()
	// 1: sumiu de verdade; 2: chegou depois do SEARCH; 3: está no servidor;
	// 4: já estava marcada.
	rows := []localMsgRow{
		{ID: 1, UID: 1, CreatedMS: old},
		{ID: 2, UID: 2, CreatedMS: start.Add(time.Second).UnixMilli()},
		{ID: 3, UID: 3, CreatedMS: old},
		{ID: 4, UID: 4, CreatedMS: old, Flags: []string{FlagRemovedOnServer}},
	}
	server := map[uint32]struct{}{3: {}}
	got := missingOnServer(rows, server, start)
	if len(got) != 1 || got[0].ID != 1 {
		t.Fatalf("missing = %+v, queria só a mensagem 1", got)
	}
}

// A4: NO sem código só bloqueia depois de 3 falhas espaçadas.
func TestNoAuthStrikeExigeTresFalhasEspacadas(t *testing.T) {
	clk := testkit.NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	s := &Syncer{opt: Options{Clock: clk}}
	const id = core.AccountID(1)

	if s.noAuthStrike(id) {
		t.Fatal("1ª falha não pode bloquear")
	}
	clk.Advance(10 * time.Second) // reconexão em rajada: não conta como outra falha
	if s.noAuthStrike(id) {
		t.Fatal("falha em rajada não pode bloquear")
	}
	clk.Advance(2 * time.Minute)
	if s.noAuthStrike(id) {
		t.Fatal("2ª falha espaçada não pode bloquear")
	}
	clk.Advance(2 * time.Minute)
	if !s.noAuthStrike(id) {
		t.Fatal("3ª falha espaçada devia bloquear")
	}
	// Depois de bloquear a contagem recomeça.
	clk.Advance(2 * time.Minute)
	if s.noAuthStrike(id) {
		t.Fatal("contagem devia ter recomeçado")
	}

	// Login bem-sucedido zera a contagem.
	s2 := &Syncer{opt: Options{Clock: clk}}
	s2.noAuthStrike(id)
	clk.Advance(2 * time.Minute)
	s2.noAuthStrike(id)
	s2.noAuthReset(id)
	clk.Advance(2 * time.Minute)
	if s2.noAuthStrike(id) {
		t.Fatal("após login bem-sucedido a contagem devia recomeçar")
	}
}

func TestIsIMAPAuthExplicit(t *testing.T) {
	no := func(code imap.ResponseCode) error {
		return &imap.Error{Type: imap.StatusResponseTypeNo, Code: code, Text: "recusado"}
	}
	for _, code := range []imap.ResponseCode{
		imap.ResponseCodeAuthenticationFailed, imap.ResponseCodeAuthorizationFailed,
		imap.ResponseCodeExpired, "PRIVACYREQUIRED",
	} {
		if !isIMAPAuthExplicit(no(code)) || !isIMAPAuthError(no(code)) {
			t.Errorf("código %q devia bloquear na hora", code)
		}
	}
	if isIMAPAuthExplicit(no("")) {
		t.Error("NO sem código não é recusa explícita")
	}
	if !isIMAPAuthError(no("")) {
		t.Error("NO sem código continua sendo candidato a recusa de login")
	}
	if isIMAPAuthExplicit(no("UNAVAILABLE")) || isIMAPAuthExplicit(errors.New("rede")) {
		t.Error("UNAVAILABLE e erros de rede não são recusa explícita")
	}
}

// A7: espera esgotada (ou contexto cancelado) volta como erro, nunca em silêncio.
func TestDeactivateEsperaEsgotadaNaoEhSilenciosa(t *testing.T) {
	sc := &strayCatcher{}

	// Captura que não termina dentro do prazo.
	cp := sc.activate(nil, context.Background(), 1, true, nil, 10)
	cp.wg.Add(1)
	_, _, _, waitErr := sc.deactivate(context.Background(), cp, 20*time.Millisecond)
	if !errors.Is(waitErr, errStrayPending) {
		t.Fatalf("waitErr = %v, queria errStrayPending", waitErr)
	}
	cp.wg.Done()

	// Contexto cancelado durante a espera.
	cp2 := sc.activate(nil, context.Background(), 1, true, nil, 10)
	cp2.wg.Add(1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, _, waitErr = sc.deactivate(ctx, cp2, time.Minute)
	if !errors.Is(waitErr, context.Canceled) {
		t.Fatalf("waitErr = %v, queria context.Canceled", waitErr)
	}
	cp2.wg.Done()

	// Sem nada pendente: sem erro.
	cp3 := sc.activate(nil, context.Background(), 1, true, nil, 10)
	got, protoErr, aborted, waitErr := sc.deactivate(context.Background(), cp3, time.Second)
	if got != nil || protoErr != nil || aborted || waitErr != nil {
		t.Fatalf("deactivate sem pendências: %v %v %v %v", got, protoErr, aborted, waitErr)
	}
}

// A5: cancelar o contexto derruba a conexão VIGENTE (a de depois de uma
// reconexão), não a que foi capturada quando o gancho foi armado.
func TestKillOnCancelDerrubaAConexaoVigente(t *testing.T) {
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	t.Cleanup(func() {
		_ = a1.Close()
		_ = b1.Close()
		_ = a2.Close()
		_ = b2.Close()
	})
	g1 := &guardedConn{Conn: a1, raw: a1}
	g2 := &guardedConn{Conn: a2, raw: a2}
	c := &imapConn{guard: g1}
	c.cur.Store(g1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := c.killOnCancel(ctx)
	defer stop()

	c.cur.Store(g2) // reconexão trocou a conexão
	cancel()
	testkit.Eventually(t, 2*time.Second, g2.killed.Load, "a conexão vigente não foi derrubada ao cancelar o contexto")
	if g1.killed.Load() {
		t.Fatal("a conexão antiga não devia ser mexida")
	}

	// Gancho desarmado não derruba nada.
	g3 := &guardedConn{Conn: a1, raw: a1}
	c2 := &imapConn{guard: g3}
	c2.cur.Store(g3)
	ctx2, cancel2 := context.WithCancel(context.Background())
	stop2 := c2.killOnCancel(ctx2)
	if !stop2() {
		t.Fatal("stop devia desarmar o gancho")
	}
	cancel2()
	time.Sleep(20 * time.Millisecond)
	if g3.killed.Load() {
		t.Fatal("gancho desarmado derrubou a conexão")
	}
}
