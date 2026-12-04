package mailsync

// Testes de endurecimento contra servidor IMAP hostil. Os cenários que o
// fakeimap não reproduz (gotejamento, BODY[] antes do UID, literais que
// mentem o tamanho, SELECT travado) usam um servidor IMAP bruto sobre TLS
// (rawScript), com o certificado efêmero do fakeimap. O fakeimap.Server
// continua intacto.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-sasl"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/testkit/fakeimap"
)

var secNow = time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)

// ---------------------------------------------------------------------------
// Unidade: searchUIDs, UIDs extremos, prazos e tetos.
// ---------------------------------------------------------------------------

// fakeNumSet é um NumSet que não é imap.UIDSet.
type fakeNumSet struct {
	imap.NumSet
}

func TestSearchUIDsCases(t *testing.T) {
	tests := []struct {
		name    string
		data    *imap.SearchData
		want    []imap.UID
		wantErr error
	}{
		{name: "data nil", data: nil, want: nil},
		{name: "All nil", data: &imap.SearchData{All: nil}, want: nil},
		{name: "UIDSet vazio", data: &imap.SearchData{All: imap.UIDSet{}}, want: []imap.UID{}},
		{
			name:    "tipo inesperado em All",
			data:    &imap.SearchData{All: fakeNumSet{}},
			wantErr: ErrProtocol,
		},
		{
			name:    "faixa dinâmica 1:*",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 1, Stop: 0}}},
			wantErr: ErrProtocol,
		},
		{
			name:    "UID 0 isolado",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 0, Stop: 0}}},
			wantErr: ErrProtocol,
		},
		{
			name:    "faixa válida junto de faixa dinâmica",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 1, Stop: 3}, {Start: 5, Stop: 0}}},
			wantErr: ErrProtocol,
		},
		{
			name:    "faixa dinâmica *:5 (Start == 0)",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 0, Stop: 5}}},
			wantErr: ErrProtocol,
		},
		{
			name:    "faixa dinâmica *:1 (Start == 0)",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 0, Stop: 1}}},
			wantErr: ErrProtocol,
		},
		{
			name: "faixa invertida e duplicada",
			data: &imap.SearchData{All: imap.UIDSet{{Start: 5, Stop: 2}, {Start: 3, Stop: 6}}},
			want: []imap.UID{6, 5, 4, 3, 2},
		},
		{
			name: "UID MaxUint32 sem estouro",
			data: &imap.SearchData{All: imap.UIDSet{{Start: math.MaxUint32 - 1, Stop: math.MaxUint32}}},
			want: []imap.UID{math.MaxUint32, math.MaxUint32 - 1},
		},
		{
			name:    "acima de maxSearchUIDs",
			data:    &imap.SearchData{All: imap.UIDSet{{Start: 1, Stop: maxSearchUIDs + 1}}},
			wantErr: ErrTooManyResults,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := searchUIDs(tc.data)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || !errors.Is(err, ErrProtocol) {
					t.Fatalf("err = %v, want %v (e ErrProtocol)", err, tc.wantErr)
				}
				if got != nil {
					t.Fatalf("com erro, a lista deveria ser nil: %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("erro inesperado: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNextUIDAndFlagSyncMaxUID(t *testing.T) {
	for _, tc := range []struct{ in, want uint32 }{
		{0, 1}, {41, 42}, {math.MaxUint32 - 1, math.MaxUint32}, {math.MaxUint32, math.MaxUint32},
	} {
		if got := nextUID(tc.in); got != tc.want {
			t.Fatalf("nextUID(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
	for _, tc := range []struct{ in, want uint32 }{
		{0, 0}, {1, 0}, {2, 1}, {100, 99}, {math.MaxUint32, math.MaxUint32},
	} {
		if got := flagSyncMaxUID(tc.in); got != tc.want {
			t.Fatalf("flagSyncMaxUID(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestBatchTimeoutAndBodyBudget(t *testing.T) {
	for _, tc := range []struct {
		base  time.Duration
		n     int
		bytes int64
		want  time.Duration
	}{
		{2 * time.Minute, 0, 0, 2 * time.Minute},
		{2 * time.Minute, 50, 0, 2*time.Minute + 50*time.Second},
		{2 * time.Minute, 10_000, 0, 15 * time.Minute},
		{2 * time.Minute, 1, 32 << 20, 2*time.Minute + time.Second + 4*time.Minute},
		{2 * time.Minute, 50, 1 << 62, 15 * time.Minute},
		{120 * time.Millisecond, 10, 0, 130 * time.Millisecond},
		{30 * time.Minute, 10, 0, 30 * time.Minute},
	} {
		if got := batchTimeout(tc.base, tc.n, tc.bytes); got != tc.want {
			t.Fatalf("batchTimeout(%v, %d, %d) = %v, want %v", tc.base, tc.n, tc.bytes, got, tc.want)
		}
	}

	small50 := make([]int64, 50)
	for i := range small50 {
		small50[i] = 100
	}
	wantSmall50 := int64(50)*(100+100/16+bodyReadSlack) + maxDiscardBytes + metaReadBudget
	gotSmall50 := bodyBatchBudget(50<<20, small50)
	if gotSmall50 != wantSmall50 {
		t.Fatalf("bodyBatchBudget(50 MiB, 50x100B) = %d, want %d", gotSmall50, wantSmall50)
	}
	if gotSmall50 >= 16<<20 {
		t.Fatalf("lote de 50 mensagens de 100 B armou orçamento excessivo: %d bytes", gotSmall50)
	}

	// Mensagens acima de MaxMessageBytes são limitadas a MaxMessageBytes.
	wantClamped := int64(2048+bodyReadSlack) + maxDiscardBytes + metaReadBudget
	if got := bodyBatchBudget(2048, []int64{100 << 20}); got != wantClamped {
		t.Fatalf("bodyBatchBudget(2048, [100 MiB]) = %d, want %d", got, wantClamped)
	}

	if got := bodyBatchBudget(math.MaxInt64/2, []int64{math.MaxInt64 / 2, math.MaxInt64 / 2, math.MaxInt64 / 2}); got != math.MaxInt64 {
		t.Fatalf("bodyBatchBudget sem saturação: %d", got)
	}
}

func TestCapFlagsAndEnvelopeAt64KiB(t *testing.T) {
	small := []string{`\Seen`, "$Label"}
	if got, dropped := capFlags(small, maxFlagsBytesPerMsg); dropped != 0 || !slices.Equal(got, small) {
		t.Fatalf("flags pequenas alteradas: %v (%d)", got, dropped)
	}

	huge := make([]string, 0, 1502)
	for i := 0; i < 1500; i++ {
		huge = append(huge, fmt.Sprintf("$Kw%04d_%s", i, strings.Repeat("x", 80)))
	}
	huge = append(huge, `\Seen`, `\Flagged`) // flags de sistema no fim da lista
	flags, dropped := capFlags(huge, maxFlagsBytesPerMsg)
	if dropped == 0 || len(flags)+dropped != len(huge) {
		t.Fatalf("flags gigantes não foram cortadas: kept=%d dropped=%d", len(flags), dropped)
	}
	if !slices.Contains(flags, `\Seen`) || !slices.Contains(flags, `\Flagged`) {
		t.Fatalf("flags de sistema perdidas ao cortar (%d mantidas)", len(flags))
	}
	sum := 0
	for _, f := range flags {
		sum += len(f) + 1
	}
	if sum > maxFlagsBytesPerMsg {
		t.Fatalf("flags retidas = %d bytes, teto %d", sum, maxFlagsBytesPerMsg)
	}

	manyTo := make([]imap.Address, 0, 3000)
	for i := 0; i < 3000; i++ {
		manyTo = append(manyTo, imap.Address{Name: fmt.Sprintf("Pessoa %d", i), Mailbox: fmt.Sprintf("p%d", i), Host: "example.com"})
	}
	env := &imap.Envelope{
		Date:      secNow,
		Subject:   strings.Repeat("á", 100_000), // 200 KB em UTF-8 de 2 bytes
		From:      []imap.Address{{Name: "Remetente", Mailbox: "from", Host: "example.com"}, {Mailbox: "outro", Host: "example.com"}},
		Sender:    manyTo,
		To:        manyTo,
		Cc:        manyTo,
		MessageID: "<msg-1@example.com>",
	}
	got, cut := capEnvelope(env, maxEnvelopeBytesPerMsg)
	if !cut {
		t.Fatal("envelope acima do teto não foi marcado como cortado")
	}
	if got.MessageID != env.MessageID || !got.Date.Equal(env.Date) {
		t.Fatalf("Message-ID/Date perdidos: %+v", got)
	}
	if len(got.From) != 1 || got.From[0].Addr() != "from@example.com" {
		t.Fatalf("From[0] perdido: %+v", got.From)
	}
	if !utf8.ValidString(got.Subject) || len(got.Subject) > maxSubjectBytes {
		t.Fatalf("Subject inválido ou acima do teto (%d bytes)", len(got.Subject))
	}
	if got.Sender != nil || got.Bcc != nil {
		t.Fatal("campos não usados deveriam ficar de fora")
	}
	total := len(got.Subject) + len(got.MessageID)
	for _, list := range [][]imap.Address{got.From, got.To, got.Cc} {
		for _, a := range list {
			total += len(a.Name) + len(a.Mailbox) + len(a.Host)
		}
	}
	if total > maxEnvelopeBytesPerMsg {
		t.Fatalf("envelope retido = %d bytes, teto %d", total, maxEnvelopeBytesPerMsg)
	}
	if len(got.To) == 0 || len(got.To) >= len(manyTo) {
		t.Fatalf("To deveria ser cortado, não zerado nem integral: %d", len(got.To))
	}
}

// ---------------------------------------------------------------------------
// Unidade: guardedConn (prazo total e orçamento cumulativo).
// ---------------------------------------------------------------------------

// O cliente go-imap renova o prazo de leitura a cada resposta. Um servidor que
// goteja 1 byte a cada 20 ms não pode prender o comando além do prazo total.
func TestGuardedConnClientCannotExtendDeadline(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	g := &guardedConn{Conn: a, raw: a}
	c := &imapConn{guard: g, timeout: time.Minute}
	c.armFor(1<<20, 0, 300*time.Millisecond)

	go func() {
		defer b.Close()
		for i := 0; i < 100; i++ { // 2 s gotejando
			if _, err := b.Write([]byte{'x'}); err != nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	start := time.Now()
	buf := make([]byte, 16)
	var err error
	for err == nil {
		// Como o cliente faz a cada resposta: pede mais 30 s.
		_ = g.SetReadDeadline(time.Now().Add(30 * time.Second))
		_, err = g.Read(buf)
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want os.ErrDeadlineExceeded", err)
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("gotejamento prendeu a leitura por %v (prazo total 300 ms)", el)
	}
}

func TestGuardedConnBudgetIsCumulative(t *testing.T) {
	t.Run("total", func(t *testing.T) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		g := &guardedConn{Conn: a, raw: a}
		c := &imapConn{guard: g, timeout: time.Minute}
		c.armFor(10, 0, 5*time.Second)
		go func() { _, _ = b.Write(make([]byte, 64)) }()

		total := 0
		var err error
		buf := make([]byte, 4)
		for err == nil {
			var n int
			n, err = g.Read(buf)
			total += n
		}
		if !errors.Is(err, errReadBudget) || total != 10 || !g.exhausted.Load() {
			t.Fatalf("err=%v total=%d exhausted=%v; want errReadBudget após 10 bytes", err, total, g.exhausted.Load())
		}
	})

	t.Run("não-literal", func(t *testing.T) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		g := &guardedConn{Conn: a, raw: a}
		c := &imapConn{guard: g, timeout: time.Minute}
		c.armFor(1<<20, 8, 5*time.Second)
		go func() { _, _ = b.Write(make([]byte, 64)) }()

		total := 0
		var err error
		buf := make([]byte, 4)
		for err == nil {
			var n int
			n, err = g.Read(buf)
			total += n
		}
		if !errors.Is(err, errReadBudget) || total > 16 {
			t.Fatalf("err=%v total=%d; want errReadBudget logo após 8 bytes fora de literal", err, total)
		}
	})

	t.Run("literal não conta no teto de não-literal", func(t *testing.T) {
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		g := &guardedConn{Conn: a, raw: a}
		c := &imapConn{guard: g, timeout: time.Minute}
		c.armFor(1<<20, 8, 5*time.Second)
		go func() {
			_, _ = b.Write(make([]byte, 64))
			_ = b.Close()
		}()

		total := 0
		var err error
		buf := make([]byte, 4)
		for err == nil {
			var n int
			n, err = g.Read(buf)
			total += n
			g.lit.Add(int64(n)) // tudo foi entregue como literal BODY[]
		}
		if !errors.Is(err, io.EOF) || total != 64 {
			t.Fatalf("err=%v total=%d; want EOF após 64 bytes", err, total)
		}
	})
}

// ---------------------------------------------------------------------------
// Servidor IMAP bruto de teste.
// ---------------------------------------------------------------------------

type rawIMAPServer struct {
	host      string
	port      int
	clientTLS *tls.Config
	accepts   atomic.Int32

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startRawIMAPServer(t *testing.T, handler func(conn net.Conn, br *bufio.Reader)) *rawIMAPServer {
	t.Helper()
	serverTLS, clientTLS, err := fakeimap.EphemeralTLS()
	testkit.Must(t, err)
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	testkit.Must(t, err)
	host, portStr, err := net.SplitHostPort(tcpLn.Addr().String())
	testkit.Must(t, err)
	port, err := strconv.Atoi(portStr)
	testkit.Must(t, err)

	ln := tls.NewListener(tcpLn, serverTLS)
	s := &rawIMAPServer{host: host, port: port, clientTLS: clientTLS, conns: make(map[net.Conn]struct{})}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			s.mu.Lock()
			s.conns[c] = struct{}{}
			s.mu.Unlock()
			s.wg.Add(1)
			go func(conn net.Conn) {
				defer s.wg.Done()
				defer func() {
					_ = conn.Close()
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
				}()
				handler(conn, bufio.NewReader(conn))
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
	return s
}

// rawScript descreve as respostas do servidor bruto. Campos nil usam o padrão.
type rawScript struct {
	caps      string
	list      func(conn net.Conn) bool // false: encerra sem o OK final
	onSelect  func() bool              // false: encerra sem responder (ex.: depois de travar)
	selectRs  func() []string          // linhas não marcadas do SELECT
	search    func(arg string) string
	searchRaw func(conn net.Conn, arg string) bool // false: encerra sem o OK final

	// fetch escreve as respostas não marcadas; false encerra sem o OK final.
	fetch   func(conn net.Conn, br *bufio.Reader, kind string, uids []uint32, arg string) bool
	idle    func(conn net.Conn, br *bufio.Reader, tag string) bool
	logouts atomic.Int32
}

func (sc *rawScript) serve(conn net.Conn, br *bufio.Reader) {
	caps := "IMAP4rev1 AUTH=PLAIN"
	if sc.caps != "" {
		caps += " " + sc.caps
	}
	if !writeLine(conn, "* OK [CAPABILITY "+caps+"] ready") {
		return
	}
	for {
		tag, cmd, rest, ok := readIMAPCmd(br)
		if !ok {
			return
		}
		switch cmd {
		case "AUTHENTICATE":
			if !completePlainAuth(conn, br, tag, rest) {
				return
			}
		case "CAPABILITY":
			writeLine(conn, "* CAPABILITY "+caps)
			writeLine(conn, tag+" OK CAPABILITY done")
		case "LIST":
			if sc.list != nil {
				if !sc.list(conn) {
					return
				}
			} else {
				writeLine(conn, `* LIST () "/" "INBOX"`)
			}
			writeLine(conn, tag+" OK LIST done")
		case "SELECT", "EXAMINE":
			if sc.onSelect != nil && !sc.onSelect() {
				return
			}
			lines := []string{"* 0 EXISTS", "* OK [UIDVALIDITY 1] ok", "* OK [UIDNEXT 1] ok"}
			if sc.selectRs != nil {
				lines = sc.selectRs()
			}
			for _, l := range lines {
				writeLine(conn, l)
			}
			writeLine(conn, tag+" OK [READ-WRITE] SELECT done")
		case "NOOP":
			writeLine(conn, tag+" OK NOOP done")
		case "IDLE":
			if sc.idle == nil || !sc.idle(conn, br, tag) {
				return
			}
		case "LOGOUT":
			sc.logouts.Add(1)
			writeLine(conn, "* BYE bye")
			writeLine(conn, tag+" OK LOGOUT done")
			return
		case "UID":
			sub, arg, _ := strings.Cut(rest, " ")
			switch strings.ToUpper(sub) {
			case "SEARCH":
				if sc.searchRaw != nil {
					if !sc.searchRaw(conn, arg) {
						return
					}
					writeLine(conn, tag+" OK SEARCH done")
					break
				}
				line := "* SEARCH"
				if sc.search != nil {
					line = sc.search(arg)
				}
				writeLine(conn, line)
				writeLine(conn, tag+" OK SEARCH done")
			case "FETCH":
				if sc.fetch != nil && !sc.fetch(conn, br, fetchKind(arg), parseUIDSet(arg), arg) {
					return
				}
				writeLine(conn, tag+" OK FETCH done")
			default:
				writeLine(conn, tag+" BAD unsupported")
			}
		default:
			writeLine(conn, tag+" BAD unsupported")
		}
	}
}

func fetchKind(arg string) string {
	u := strings.ToUpper(arg)
	switch {
	case strings.Contains(u, "CHANGEDSINCE"):
		return "flags"
	case strings.Contains(u, "ENVELOPE"):
		return "meta"
	case strings.Contains(u, "BODY"):
		return "body"
	}
	return "other"
}

// parseUIDSet lê o conjunto de UIDs ("1:3,7") do início de arg.
func parseUIDSet(arg string) []uint32 {
	f := strings.Fields(arg)
	if len(f) == 0 {
		return nil
	}
	var out []uint32
	for _, part := range strings.Split(f[0], ",") {
		loS, hiS, isRange := strings.Cut(part, ":")
		lo, err := strconv.ParseUint(loS, 10, 32)
		if err != nil {
			continue
		}
		hi := lo
		if isRange {
			if hi, err = strconv.ParseUint(hiS, 10, 32); err != nil {
				continue
			}
		}
		if lo > hi {
			lo, hi = hi, lo
		}
		for u := lo; u <= hi && u-lo < 100_000; u++ {
			out = append(out, uint32(u))
		}
	}
	return out
}

func readIMAPCmd(br *bufio.Reader) (tag, cmd, rest string, ok bool) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", "", "", false
	}
	line = strings.TrimRight(line, "\r\n")
	tag, after, found := strings.Cut(line, " ")
	if !found {
		return "", "", "", false
	}
	cmd, rest, _ = strings.Cut(after, " ")
	return tag, strings.ToUpper(cmd), rest, true
}

func completePlainAuth(conn net.Conn, br *bufio.Reader, tag, rest string) bool {
	if strings.EqualFold(strings.TrimSpace(rest), "PLAIN") {
		if !writeLine(conn, "+ ") {
			return false
		}
		if _, err := br.ReadString('\n'); err != nil {
			return false
		}
	}
	return writeLine(conn, tag+" OK authenticated")
}

func writeLine(conn net.Conn, s string) bool { return writeRaw(conn, s+"\r\n") }

func writeRaw(conn net.Conn, s string) bool {
	_, err := conn.Write([]byte(s))
	return err == nil
}

// metaLine é uma resposta de metadados com envelope.
func metaLine(uid uint32, size int, subject string) string {
	return fmt.Sprintf(`* %d FETCH (UID %d FLAGS () RFC822.SIZE %d INTERNALDATE "25-Nov-2026 12:00:00 +0000" `+
		`ENVELOPE ("Wed, 25 Nov 2026 12:00:00 +0000" "%s" (("Rem" NIL "rem" "example.com")) NIL NIL `+
		`(("Dono" NIL "dono" "example.com")) NIL NIL NIL "<m%d@example.com>"))`, uid, uid, size, subject, uid)
}

type plainAuth struct{ user, pass string }

func (a plainAuth) IMAPAuth(context.Context, core.AccountID) (sasl.Client, error) {
	return sasl.NewPlainClient("", a.user, a.pass), nil
}

func newRawSyncer(t *testing.T, srv *rawIMAPServer, opt Options) (*Syncer, core.AccountID, *store.DB, *blob.Store) {
	t.Helper()
	db := testkit.TempDB(t, Migrations())
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	blobs := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
	accID, err := db.Accounts().Create(context.Background(), core.Account{
		Address:  "sec@example.com",
		Username: "sec_example.com",
		Provider: core.ProviderIMAP,
		IMAPHost: srv.host,
		IMAPPort: srv.port,
		AuthKind: core.AuthAppPassword,
		Enabled:  true,
	})
	testkit.Must(t, err)
	if opt.TLSConfig == nil {
		opt.TLSConfig = srv.clientTLS.Clone()
	}
	if opt.Clock == nil {
		opt.Clock = testkit.NewFakeClock(secNow)
	}
	s := NewWithAuth(db, blobs, plainAuth{user: "sec@example.com", pass: "FAKE-SEC-PASS"}, nil, opt)
	return s, accID, db, blobs
}

// syncWithin roda SyncAccount com um teto de tempo do próprio teste: uma
// regressão que trave a sincronização falha aqui em vez de estourar o go test.
func syncWithin(t *testing.T, s *Syncer, id core.AccountID, limit time.Duration) (Result, error) {
	t.Helper()
	type out struct {
		res Result
		err error
	}
	ctx := testkit.Context(t)
	ch := make(chan out, 1)
	go func() {
		res, err := s.SyncAccount(ctx, id)
		ch <- out{res, err}
	}()
	select {
	case o := <-ch:
		return o.res, o.err
	case <-time.After(limit):
		t.Fatalf("SyncAccount não terminou em %v", limit)
		return Result{}, nil
	}
}

func inboxID(t *testing.T, db *store.DB, accID core.AccountID) int64 {
	t.Helper()
	folders := testkit.Ok(db.Folders().List(context.Background(), accID))(t)
	if len(folders) != 1 {
		t.Fatalf("pastas = %+v, want só INBOX", folders)
	}
	return folders[0].ID
}

func shaHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Item 1: gotejamento e orçamento cumulativo nos lotes.
// ---------------------------------------------------------------------------

// Cada resposta de metadados chega 100 ms depois da anterior (bem abaixo do
// OpTimeout de 250 ms). Com o prazo renovado a cada resposta, o lote de 10
// levaria 1 s e terminaria sem erro; com o prazo total (~271 ms) ele falha.
func TestRawMetaDripHitsBatchDeadline(t *testing.T) {
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 10 EXISTS", "* OK [UIDVALIDITY 100] ok", "* OK [UIDNEXT 11] ok"}
		},
		search: func(string) string { return "* SEARCH 1 2 3 4 5 6 7 8 9 10" },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, uids []uint32, _ string) bool {
			if kind != "meta" {
				return true // corpos: nada (só o código antigo chega aqui)
			}
			for _, u := range uids {
				time.Sleep(100 * time.Millisecond)
				if !writeLine(conn, metaLine(u, 100, "Gota")) {
					return false
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, _, _ := newRawSyncer(t, srv, Options{OpTimeout: 250 * time.Millisecond})

	start := time.Now()
	_, err := syncWithin(t, s, accID, 10*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("servidor gotejando deveria estourar o prazo total do lote")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want prazo esgotado", err)
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("gotejamento prendeu o lote por %v (o lote inteiro levaria 1 s)", elapsed)
	}
}

// 20 respostas de ~600 KiB (envelope com milhares de destinatários): cada uma
// cabe no orçamento antigo de 16 MiB renovado por resposta, mas o lote soma
// ~12 MiB e passa do teto cumulativo de 8 MiB.
func TestRawMetaReadBudgetIsCumulative(t *testing.T) {
	addr := `("Pessoa" NIL "p" "example.com")`
	to := "(" + strings.Repeat(addr, (600<<10)/len(addr)) + ")"
	var uidList []string
	for i := 1; i <= 20; i++ {
		uidList = append(uidList, strconv.Itoa(i))
	}
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 20 EXISTS", "* OK [UIDVALIDITY 100] ok", "* OK [UIDNEXT 21] ok"}
		},
		search: func(string) string { return "* SEARCH " + strings.Join(uidList, " ") },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, uids []uint32, _ string) bool {
			if kind != "meta" {
				return true
			}
			for _, u := range uids {
				line := fmt.Sprintf(`* %d FETCH (UID %d FLAGS () RFC822.SIZE 100 INTERNALDATE "25-Nov-2026 12:00:00 +0000" `+
					`ENVELOPE ("Wed, 25 Nov 2026 12:00:00 +0000" "Grande" NIL NIL NIL %s NIL NIL NIL "<g%d@example.com>"))`, u, u, to, u)
				if !writeLine(conn, line) {
					return false
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, _, _ := newRawSyncer(t, srv, Options{})

	_, err := syncWithin(t, s, accID, 30*time.Second)
	if !errors.Is(err, ErrProtocol) {
		t.Fatalf("err = %v, want ErrProtocol (orçamento cumulativo do lote)", err)
	}
}

// ---------------------------------------------------------------------------
// Item 2: BODY[] antes do UID, blobs órfãos e too_large sem laço.
// ---------------------------------------------------------------------------

// O servidor manda BODY[] antes do UID. O cliente go-imap não associa essas
// respostas ao UID FETCH (ele roteia pela UID); o lote é refeito 1 UID por
// vez e a resposta capturada é atribuída ao único UID pedido. O UID 2 mente o
// RFC822.SIZE (100) e manda um literal de 8 KiB > MaxMessageBytes: vira
// too_large com os metadados, sem laço.
func TestRawBodyBeforeUIDSingleUIDRetry(t *testing.T) {
	smallRaw := testkit.NewMail().Subject("Pequena normal").Date(secNow).
		MessageID("small-1@example.com").Text("Corpo curto").Bytes()
	oversized := strings.Repeat("Z", 8192)

	var bodyFetches atomic.Int32
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 2 EXISTS", "* OK [UIDVALIDITY 200] ok", "* OK [UIDNEXT 3] ok"}
		},
		search: func(string) string { return "* SEARCH 1 2" },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, uids []uint32, _ string) bool {
			switch kind {
			case "meta":
				for _, u := range uids {
					switch u {
					case 1:
						writeLine(conn, metaLine(1, len(smallRaw), "Pequena normal"))
					case 2:
						writeLine(conn, metaLine(2, 100, "Gigante mentirosa"))
					}
				}
			case "body":
				bodyFetches.Add(1)
				for _, u := range uids {
					switch u {
					case 2:
						writeRaw(conn, fmt.Sprintf("* 2 FETCH (BODY[] {%d}\r\n%s UID 2)\r\n", len(oversized), oversized))
					case 1:
						writeRaw(conn, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s UID 1)\r\n", len(smallRaw), smallRaw))
					}
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, blobs := newRawSyncer(t, srv, Options{MaxMessageBytes: 2048})

	res1, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res1.New != 1 || res1.Skipped != 1 {
		t.Fatalf("res1 = %+v, want New=1 Skipped=1", res1)
	}
	// Lote [1,2] + refeitos 1 a 1. (Se o cliente entregasse as respostas ao
	// comando, bastaria o lote; nunca mais que isso.)
	if n := bodyFetches.Load(); n < 1 || n > 3 {
		t.Fatalf("UID FETCH de corpo = %d, want entre 1 e 3", n)
	}

	fid := inboxID(t, db, accID)
	big := testkit.Ok(db.Messages().GetByUID(context.Background(), fid, 2))(t)
	if !slices.Contains(big.Flags, FlagTooLarge) || big.BlobSHA256 != "" || big.Subject != "Gigante mentirosa" {
		t.Fatalf("UID 2 deveria ser too_large com metadados e sem blob: flags=%v blob=%q subject=%q",
			big.Flags, big.BlobSHA256, big.Subject)
	}
	small := testkit.Ok(db.Messages().GetByUID(context.Background(), fid, 1))(t)
	if small.BlobSHA256 != shaHex(smallRaw) || !blobs.Has(accID, small.BlobSHA256) {
		t.Fatalf("UID 1 sem blob correto: %q", small.BlobSHA256)
	}
	if blobs.Has(accID, shaHex([]byte(oversized))) {
		t.Fatal("literal acima do limite foi gravado em disco")
	}

	// Sem laço: a próxima sincronização não baixa nada de novo.
	before := bodyFetches.Load()
	res2, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res2.New != 0 || res2.Skipped != 0 || bodyFetches.Load() != before {
		t.Fatalf("segunda sync repetiu downloads: %+v (fetches %d -> %d)", res2, before, bodyFetches.Load())
	}
}

// Resposta com BODY[] para um UID que não foi pedido (999): o blob gravado
// durante a leitura do literal é apagado e a sincronização falha com
// ErrProtocol.
func TestRawUnsolicitedBodyLeavesNoOrphanBlob(t *testing.T) {
	unsolicited := testkit.NewMail().Subject("Não solicitada").Date(secNow).
		Text("Payload que não pode ficar em disco").Bytes()
	wanted := testkit.NewMail().Subject("Pedida").Date(secNow).Text("ok").Bytes()

	for _, tc := range []struct {
		name string
		resp string
	}{
		{"BODY antes do UID", fmt.Sprintf("* 9 FETCH (BODY[] {%d}\r\n%s UID 999)\r\n", len(unsolicited), unsolicited)},
		{"UID antes do BODY", fmt.Sprintf("* 9 FETCH (UID 999 BODY[] {%d}\r\n%s)\r\n", len(unsolicited), unsolicited)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sc := &rawScript{
				selectRs: func() []string {
					return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 300] ok", "* OK [UIDNEXT 2] ok"}
				},
				search: func(string) string { return "* SEARCH 1" },
				fetch: func(conn net.Conn, _ *bufio.Reader, kind string, _ []uint32, _ string) bool {
					switch kind {
					case "meta":
						writeLine(conn, metaLine(1, len(wanted), "Pedida"))
					case "body":
						writeRaw(conn, tc.resp)
					}
					return true
				},
			}
			srv := startRawIMAPServer(t, sc.serve)
			s, accID, _, blobs := newRawSyncer(t, srv, Options{})

			_, err := syncWithin(t, s, accID, 20*time.Second)
			if !errors.Is(err, ErrProtocol) {
				t.Fatalf("err = %v, want ErrProtocol", err)
			}
			if blobs.Has(accID, shaHex(unsolicited)) {
				t.Fatal("blob órfão da resposta não solicitada ficou em disco")
			}
		})
	}
}

// Literal acima do limite com o UID antes do BODY[] (RFC822.SIZE mentiu):
// o literal é drenado sem gravar, a mensagem vira too_large e o resto do lote
// segue na mesma conexão.
func TestRawTooLargeLiteralDrainedKeepsConnection(t *testing.T) {
	smallRaw := testkit.NewMail().Subject("Pequena").Date(secNow).Text("Oi").Bytes()
	oversized := strings.Repeat("Y", 8192)
	var bodyFetches atomic.Int32
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 2 EXISTS", "* OK [UIDVALIDITY 400] ok", "* OK [UIDNEXT 3] ok"}
		},
		search: func(string) string { return "* SEARCH 1 2" },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, uids []uint32, _ string) bool {
			switch kind {
			case "meta":
				writeLine(conn, metaLine(2, 100, "Mentirosa"))
				writeLine(conn, metaLine(1, len(smallRaw), "Pequena"))
			case "body":
				bodyFetches.Add(1)
				for _, u := range uids {
					switch u {
					case 2:
						writeRaw(conn, fmt.Sprintf("* 2 FETCH (UID 2 BODY[] {%d}\r\n%s)\r\n", len(oversized), oversized))
					case 1:
						writeRaw(conn, fmt.Sprintf("* 1 FETCH (UID 1 BODY[] {%d}\r\n%s)\r\n", len(smallRaw), smallRaw))
					}
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, _ := newRawSyncer(t, srv, Options{MaxMessageBytes: 2048})

	res, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res.New != 1 || res.Skipped != 1 {
		t.Fatalf("res = %+v, want New=1 Skipped=1", res)
	}
	if n := srv.accepts.Load(); n != 1 {
		t.Fatalf("conexões = %d, want 1 (literal drenado, sem reconectar)", n)
	}
	if n := bodyFetches.Load(); n != 1 {
		t.Fatalf("UID FETCH de corpo = %d, want 1", n)
	}
	big := testkit.Ok(db.Messages().GetByUID(context.Background(), inboxID(t, db, accID), 2))(t)
	if !slices.Contains(big.Flags, FlagTooLarge) || big.Subject != "Mentirosa" {
		t.Fatalf("UID 2: flags=%v subject=%q", big.Flags, big.Subject)
	}
}

// Literal que anuncia 64 MiB (acima do orçamento do lote, ~8,5 MB com
// MaxMessageBytes de 2 KiB): a conexão é
// derrubada sem ler o literal, a mensagem vira too_large com os metadados e
// o lote continua numa conexão nova. A sincronização seguinte não repete.
func TestRawTooLargeBeyondBudgetReconnects(t *testing.T) {
	smallRaw := testkit.NewMail().Subject("Pequena").Date(secNow).Text("Oi").Bytes()
	var bodyFetches atomic.Int32
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 2 EXISTS", "* OK [UIDVALIDITY 500] ok", "* OK [UIDNEXT 3] ok"}
		},
		search: func(string) string { return "* SEARCH 1 2" },
		fetch: func(conn net.Conn, br *bufio.Reader, kind string, uids []uint32, _ string) bool {
			switch kind {
			case "meta":
				for _, u := range uids {
					if u == 2 {
						writeLine(conn, metaLine(2, 100, "Anuncia 64 MiB"))
					} else {
						writeLine(conn, metaLine(u, len(smallRaw), "Pequena"))
					}
				}
			case "body":
				bodyFetches.Add(1)
				if slices.Contains(uids, 2) {
					writeRaw(conn, "* 2 FETCH (UID 2 BODY[] {67108864}\r\n"+strings.Repeat("Z", 1000))
					// Segura a conexão até o cliente desistir.
					_, _ = io.Copy(io.Discard, br)
					return false
				}
				for _, u := range uids {
					writeRaw(conn, fmt.Sprintf("* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n", u, u, len(smallRaw), smallRaw))
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, _ := newRawSyncer(t, srv, Options{MaxMessageBytes: 2048})

	res, err := syncWithin(t, s, accID, 30*time.Second)
	testkit.Must(t, err)
	if res.New != 1 || res.Skipped != 1 {
		t.Fatalf("res = %+v, want New=1 Skipped=1", res)
	}
	if n := srv.accepts.Load(); n != 2 {
		t.Fatalf("conexões = %d, want 2 (uma reconexão)", n)
	}
	big := testkit.Ok(db.Messages().GetByUID(context.Background(), inboxID(t, db, accID), 2))(t)
	if !slices.Contains(big.Flags, FlagTooLarge) || big.Subject != "Anuncia 64 MiB" {
		t.Fatalf("UID 2: flags=%v subject=%q", big.Flags, big.Subject)
	}

	before := bodyFetches.Load()
	res2, err := syncWithin(t, s, accID, 30*time.Second)
	testkit.Must(t, err)
	if res2.New != 0 || res2.Skipped != 0 || bodyFetches.Load() != before {
		t.Fatalf("segunda sync repetiu downloads: %+v", res2)
	}
}

// ---------------------------------------------------------------------------
// Itens 3 e 4: searchUIDs no reconcile e UID math.MaxUint32.
// ---------------------------------------------------------------------------

func TestRawReconcileSearchErrorNeverMarksRemoved(t *testing.T) {
	msgRaw := testkit.NewMail().Subject("Preservada").Date(secNow).Text("Corpo").Bytes()
	var badAll atomic.Bool
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 88] ok", "* OK [UIDNEXT 2] ok"}
		},
		search: func(string) string {
			if badAll.Load() {
				return "* SEARCH 0" // UID 0 / "*": inválido numa resposta
			}
			return "* SEARCH 1"
		},
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, _ []uint32, _ string) bool {
			switch kind {
			case "meta":
				writeLine(conn, metaLine(1, len(msgRaw), "Preservada"))
			case "body":
				writeRaw(conn, fmt.Sprintf("* 1 FETCH (UID 1 BODY[] {%d}\r\n%s)\r\n", len(msgRaw), msgRaw))
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	clk := testkit.NewFakeClock(secNow)
	s, accID, db, _ := newRawSyncer(t, srv, Options{Clock: clk, DeletedCheckInterval: time.Minute})

	res1, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res1.New != 1 {
		t.Fatalf("res1.New = %d, want 1", res1.New)
	}

	badAll.Store(true)
	clk.Advance(2 * time.Minute)
	// O tipo exato (ErrProtocol) está em TestSearchUIDsCases; aqui importa que
	// o erro interrompa a reconciliação antes de marcar qualquer coisa.
	if _, err := syncWithin(t, s, accID, 20*time.Second); err == nil {
		t.Fatal("UID SEARCH ALL inválido deveria falhar a sincronização")
	}
	m := testkit.Ok(db.Messages().GetByUID(context.Background(), inboxID(t, db, accID), 1))(t)
	if slices.Contains(m.Flags, FlagRemovedOnServer) {
		t.Fatalf("erro no UID SEARCH marcou a mensagem como removida: %v", m.Flags)
	}
}

func TestRawMaxUint32InChangedFlagsAndUIDZero(t *testing.T) {
	msgRaw := testkit.NewMail().Subject("UID máximo").Date(secNow).Text("Corpo").Bytes()
	const maxU = uint32(math.MaxUint32)
	var (
		phase2   atomic.Bool
		mu       sync.Mutex
		flagsArg string
	)
	sc := &rawScript{
		caps: "CONDSTORE",
		selectRs: func() []string {
			modseq := "10"
			if phase2.Load() {
				modseq = "20"
			}
			return []string{
				"* 1 EXISTS",
				"* OK [UIDVALIDITY 77] ok",
				fmt.Sprintf("* OK [UIDNEXT %d] ok", maxU),
				"* OK [HIGHESTMODSEQ " + modseq + "] ok",
			}
		},
		search: func(string) string { return fmt.Sprintf("* SEARCH %d", maxU) },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, _ []uint32, arg string) bool {
			switch kind {
			case "flags":
				mu.Lock()
				flagsArg = arg
				mu.Unlock()
				writeLine(conn, fmt.Sprintf(`* 1 FETCH (UID %d FLAGS (\Seen \Flagged) MODSEQ (20))`, maxU))
			case "meta":
				writeLine(conn, fmt.Sprintf(`* 1 FETCH (UID %d FLAGS () RFC822.SIZE %d INTERNALDATE "25-Nov-2026 12:00:00 +0000" MODSEQ (10))`, maxU, len(msgRaw)))
			case "body":
				writeRaw(conn, fmt.Sprintf("* 1 FETCH (UID %d FLAGS () MODSEQ (10) BODY[] {%d}\r\n%s)\r\n", maxU, len(msgRaw), msgRaw))
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, _ := newRawSyncer(t, srv, Options{})

	res1, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res1.New != 1 {
		t.Fatalf("res1.New = %d, want 1", res1.New)
	}
	folders := testkit.Ok(db.Folders().List(context.Background(), accID))(t)
	if folders[0].UIDNext != maxU {
		t.Fatalf("UIDNext = %d, want MaxUint32 (saturado, sem voltar a 0)", folders[0].UIDNext)
	}

	// UID 0 nunca é buscado (nem toca na conexão, que aqui é nil).
	fres, _, maxSeen, err := s.fetchAndIngestUIDs(context.Background(), nil, nil, core.Account{ID: accID}, folders[0], 77, []imap.UID{0})
	testkit.Must(t, err)
	if fres.New != 0 || maxSeen != 0 {
		t.Fatalf("UID 0 deveria ser ignorado: %+v maxSeen=%d", fres, maxSeen)
	}

	phase2.Store(true)
	res2, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res2.Updated != 1 {
		t.Fatalf("res2.Updated = %d, want 1", res2.Updated)
	}
	mu.Lock()
	got := flagsArg
	mu.Unlock()
	if !strings.Contains(got, strconv.FormatUint(uint64(maxU), 10)) {
		t.Fatalf("UID FETCH CHANGEDSINCE = %q: a faixa deveria incluir %d", got, maxU)
	}
	m := testkit.Ok(db.Messages().GetByUID(context.Background(), folders[0].ID, maxU))(t)
	if !slices.Contains(m.Flags, `\Seen`) || !slices.Contains(m.Flags, `\Flagged`) {
		t.Fatalf("flags do UID MaxUint32 não atualizadas: %v", m.Flags)
	}
}

// ---------------------------------------------------------------------------
// Item 6: desligamento e LOGOUT.
// ---------------------------------------------------------------------------

// O servidor entra em IDLE e nunca mais lê nem responde (conexão morta).
// Cancelar o Watch não pode travar escrevendo DONE e esperando a resposta.
func TestRawWatchIdleCancelDoesNotHangOnDeadConn(t *testing.T) {
	idling := make(chan struct{}, 1)
	unblock := make(chan struct{})
	sc := &rawScript{
		caps: "IDLE",
		idle: func(conn net.Conn, _ *bufio.Reader, _ string) bool {
			writeLine(conn, "+ idling")
			select {
			case idling <- struct{}{}:
			default:
			}
			<-unblock
			return false
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	// Registrado depois do servidor: roda antes da limpeza dele (LIFO).
	t.Cleanup(func() { close(unblock) })

	s, accID, _, _ := newRawSyncer(t, srv, Options{
		Clock:       scheduler.RealClock{},
		IdleRefresh: 25 * time.Minute,
		BackoffBase: 20 * time.Millisecond,
	})

	ctx, stop := context.WithCancel(testkit.Context(t))
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.Watch(ctx, accID) }()

	select {
	case <-idling:
	case <-time.After(10 * time.Second):
		t.Fatal("Watch não entrou em IDLE")
	}
	cancelAt := time.Now()
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Watch devolveu erro no cancelamento: %v", err)
		}
		if el := time.Since(cancelAt); el > time.Second {
			t.Fatalf("desligamento em IDLE levou %v", el)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Watch travou ao cancelar o IDLE numa conexão morta")
	}
}

// Depois de um erro (SELECT travado até o prazo), SyncAccount não envia
// LOGOUT nem espera por ele; sem erro, envia uma vez.
func TestRawSyncAccountSkipsLogoutOnError(t *testing.T) {
	var hang atomic.Bool
	hang.Store(true)
	unblock := make(chan struct{})
	sc := &rawScript{
		onSelect: func() bool {
			if hang.Load() {
				<-unblock
				return false
			}
			return true
		},
		selectRs: func() []string {
			return []string{"* 0 EXISTS", "* OK [UIDVALIDITY 66] ok", "* OK [UIDNEXT 1] ok"}
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	t.Cleanup(func() { close(unblock) })

	s, accID, _, _ := newRawSyncer(t, srv, Options{OpTimeout: 150 * time.Millisecond})

	start := time.Now()
	_, err := syncWithin(t, s, accID, 10*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("SELECT travado deveria estourar o prazo")
	}
	if n := sc.logouts.Load(); n != 0 {
		t.Fatalf("LOGOUT enviado %d vez(es) depois de erro", n)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("SyncAccount levou %v com OpTimeout de 150 ms", elapsed)
	}

	hang.Store(false)
	_, err = syncWithin(t, s, accID, 10*time.Second)
	testkit.Must(t, err)
	if n := sc.logouts.Load(); n != 1 {
		t.Fatalf("LOGOUT em sync bem-sucedida = %d, want 1", n)
	}
}

// ---------------------------------------------------------------------------
// Acabamento do endurecimento: gotejamento em flags, strayCatcher, pinos de
// blob, corridas no fallback 1-a-1, teto de descarte e cmdErr.
// ---------------------------------------------------------------------------

// Item 1: gotejamento em syncChangedFlags (CONDSTORE CHANGEDSINCE) precisa
// respeitar o prazo total do lote (~271 ms com OpTimeout=250 ms e 10 msgs),
// sem renovar o prazo a cada resposta.
func TestRawSyncChangedFlagsDripHitsBatchDeadline(t *testing.T) {
	smallRaw := testkit.NewMail().Subject("Flags").Date(secNow).Text("ok").Bytes()
	var uidList []string
	for i := 1; i <= 10; i++ {
		uidList = append(uidList, strconv.Itoa(i))
	}
	var phase2 atomic.Bool
	sc := &rawScript{
		caps: "CONDSTORE",
		selectRs: func() []string {
			modseq := "10"
			if phase2.Load() {
				modseq = "20"
			}
			return []string{
				"* 10 EXISTS",
				"* OK [UIDVALIDITY 700] ok",
				"* OK [UIDNEXT 11] ok",
				"* OK [HIGHESTMODSEQ " + modseq + "] ok",
			}
		},
		search: func(string) string { return "* SEARCH " + strings.Join(uidList, " ") },
		fetch: func(conn net.Conn, _ *bufio.Reader, kind string, uids []uint32, _ string) bool {
			switch kind {
			case "meta":
				for _, u := range uids {
					writeLine(conn, metaLine(u, len(smallRaw), "Flags"))
				}
			case "body":
				for _, u := range uids {
					writeRaw(conn, fmt.Sprintf("* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n", u, u, len(smallRaw), smallRaw))
				}
			case "flags":
				for u := 1; u <= 10; u++ {
					time.Sleep(100 * time.Millisecond)
					if !writeLine(conn, fmt.Sprintf(`* %d FETCH (UID %d FLAGS (\Seen) MODSEQ (20))`, u, u)) {
						return false
					}
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s1, accID, db, blobs := newRawSyncer(t, srv, Options{})

	res1, err := syncWithin(t, s1, accID, 20*time.Second)
	testkit.Must(t, err)
	if res1.New != 10 {
		t.Fatalf("res1.New = %d, want 10", res1.New)
	}

	phase2.Store(true)
	s2 := NewWithAuth(db, blobs, plainAuth{user: "sec@example.com", pass: "FAKE-SEC-PASS"}, nil, Options{
		TLSConfig: srv.clientTLS.Clone(),
		Clock:     testkit.NewFakeClock(secNow),
		OpTimeout: 250 * time.Millisecond,
	})
	start := time.Now()
	_, err = syncWithin(t, s2, accID, 10*time.Second)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("gotejamento em syncChangedFlags deveria estourar o prazo total")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("err = %v, want os.ErrDeadlineExceeded", err)
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("gotejamento em syncChangedFlags prendeu por %v (prazo ~271 ms)", elapsed)
	}
}

// Itens 2 e 5: BODY[] acima do orçamento/maxDiscardBytes chegando ANTES do UID
// num lote com vários UIDs. Sem aborted.Store(true) antes de kill() e espera
// do WaitGroup, o lote falhava com erro de rede em vez de cair no fallback
// 1-a-1 e marcar o UID 2 como too_large.
func TestRawBodyBeforeUIDBeyondBudgetMultiUIDFallback(t *testing.T) {
	smallRaw := testkit.NewMail().Subject("Pequena normal").Date(secNow).
		MessageID("multi-small@example.com").Text("Corpo curto").Bytes()

	var bodyFetches atomic.Int32
	sc := &rawScript{
		selectRs: func() []string {
			return []string{"* 2 EXISTS", "* OK [UIDVALIDITY 701] ok", "* OK [UIDNEXT 3] ok"}
		},
		search: func(string) string { return "* SEARCH 1 2" },
		fetch: func(conn net.Conn, br *bufio.Reader, kind string, uids []uint32, _ string) bool {
			switch kind {
			case "meta":
				for _, u := range uids {
					if u == 2 {
						writeLine(conn, metaLine(2, 100, "Gigante antes do UID"))
					} else {
						writeLine(conn, metaLine(u, len(smallRaw), "Pequena normal"))
					}
				}
			case "body":
				bodyFetches.Add(1)
				if slices.Contains(uids, 2) {
					// BODY[] > orçamento e > maxDiscardBytes ANTES do UID.
					writeRaw(conn, "* 2 FETCH (BODY[] {67108864}\r\n"+strings.Repeat("Z", 1000))
					_, _ = io.Copy(io.Discard, br)
					return false
				}
				for _, u := range uids {
					writeRaw(conn, fmt.Sprintf("* %d FETCH (BODY[] {%d}\r\n%s UID %d)\r\n", u, len(smallRaw), smallRaw, u))
				}
			}
			return true
		},
	}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, blobs := newRawSyncer(t, srv, Options{MaxMessageBytes: 2048})

	res1, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res1.New != 1 || res1.Skipped != 1 {
		t.Fatalf("res1 = %+v, want New=1 Skipped=1", res1)
	}
	fid := inboxID(t, db, accID)
	big := testkit.Ok(db.Messages().GetByUID(context.Background(), fid, 2))(t)
	if !slices.Contains(big.Flags, FlagTooLarge) || big.BlobSHA256 != "" || big.Subject != "Gigante antes do UID" {
		t.Fatalf("UID 2 deveria ser too_large com metadados e sem blob: flags=%v blob=%q subject=%q",
			big.Flags, big.BlobSHA256, big.Subject)
	}
	small := testkit.Ok(db.Messages().GetByUID(context.Background(), fid, 1))(t)
	if small.BlobSHA256 != shaHex(smallRaw) || !blobs.Has(accID, small.BlobSHA256) {
		t.Fatalf("UID 1 sem blob correto: %q", small.BlobSHA256)
	}

	// Sem laço na sincronização seguinte.
	before := bodyFetches.Load()
	res2, err := syncWithin(t, s, accID, 20*time.Second)
	testkit.Must(t, err)
	if res2.New != 0 || res2.Skipped != 0 || bodyFetches.Load() != before {
		t.Fatalf("segunda sync repetiu downloads: %+v (fetches %d -> %d)", res2, before, bodyFetches.Load())
	}
}

// Item 3: strayCatcher limita a no máximo 1 resposta com BODY[] por comando e
// impõe teto total de respostas unilaterais; acima disso derruba a conexão e
// devolve ErrProtocol sem reter texto de múltiplas respostas nem vazar blobs.
func TestRawStrayCatcherCapsBodiesAndResponses(t *testing.T) {
	t.Run("segundo BODY[] derruba com ErrProtocol sem vazar blob", func(t *testing.T) {
		first := testkit.NewMail().Subject("Primeira").Date(secNow).Text("Primeiro corpo").Bytes()
		second := testkit.NewMail().Subject("Segunda").Date(secNow).Text("Segundo corpo").Bytes()
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 702] ok", "* OK [UIDNEXT 2] ok"}
			},
			search: func(string) string { return "* SEARCH 1" },
			fetch: func(conn net.Conn, br *bufio.Reader, kind string, _ []uint32, _ string) bool {
				switch kind {
				case "meta":
					writeLine(conn, metaLine(1, len(first), "Primeira"))
				case "body":
					// 1ª resposta com BODY[] sem UID (capturada).
					if !writeRaw(conn, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n", len(first), first)) {
						return false
					}
					// 2ª resposta com BODY[] sem UID: excede o limite de 1 por comando.
					if !writeRaw(conn, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s)\r\n", len(second), second)) {
						return false
					}
					// 3ª resposta travando para garantir que o cliente derrubou a conexão.
					writeRaw(conn, "* 1 FETCH (BODY[] {4194304}\r\n"+strings.Repeat("X", 200))
					_, _ = io.Copy(io.Discard, br)
					return false
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, _, blobs := newRawSyncer(t, srv, Options{OpTimeout: 5 * time.Second})

		start := time.Now()
		_, err := syncWithin(t, s, accID, 10*time.Second)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("err = %v, want ErrProtocol", err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Fatalf("rejeição do 2º BODY[] levou %v (deveria derrubar na hora)", el)
		}
		if blobs.Has(accID, shaHex(first)) {
			t.Fatal("blob da 1ª resposta ficou órfão após erro de protocolo na 2ª")
		}
		if blobs.Has(accID, shaHex(second)) {
			t.Fatal("blob da 2ª resposta não deveria ter sido gravado")
		}
	})

	t.Run("excesso de respostas unilaterais sem BODY[] devolve ErrProtocol", func(t *testing.T) {
		small := testkit.NewMail().Subject("Normal").Date(secNow).Text("ok").Bytes()
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 703] ok", "* OK [UIDNEXT 2] ok"}
			},
			search: func(string) string { return "* SEARCH 1" },
			fetch: func(conn net.Conn, _ *bufio.Reader, kind string, _ []uint32, _ string) bool {
				switch kind {
				case "meta":
					writeLine(conn, metaLine(1, len(small), "Normal"))
				case "body":
					for i := 0; i < maxStrayResponses+20; i++ {
						if !writeLine(conn, `* 2 FETCH (FLAGS (\Seen))`) {
							return false
						}
					}
					return true
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, _, _ := newRawSyncer(t, srv, Options{})

		_, err := syncWithin(t, s, accID, 15*time.Second)
		if !errors.Is(err, ErrTooManyResults) || !errors.Is(err, ErrProtocol) {
			t.Fatalf("err = %v, want ErrTooManyResults/ErrProtocol", err)
		}
	})
}

func (s *Syncer) blobPinCount(acct core.AccountID, sha string) int {
	s.blobMu.Lock()
	defer s.blobMu.Unlock()
	return s.blobPins[blobKey{acct: acct, sha: sha}]
}

// Item 4: contador de pinos por (conta, sha) impede que dropOrphanBlob apague
// um blob válido deduplicado enquanto outra operação ainda não gravou a linha
// em messages (seja numa captura em voo ou em duas pastas concorrentes).
func TestBlobPinPreventsOrphanDeleteRace(t *testing.T) {
	t.Run("captura em voo protegida contra dropOrphanBlob concorrente", func(t *testing.T) {
		raw := testkit.NewMail().Subject("Deduplicada").Date(secNow).
			MessageID("pin-race@example.com").Text("Conteúdo compartilhado entre pastas").Bytes()
		sha := shaHex(raw)

		bodySent := make(chan struct{})
		releaseOK := make(chan struct{})
		var closeBodyOnce, closeReleaseOnce sync.Once
		t.Cleanup(func() { closeReleaseOnce.Do(func() { close(releaseOK) }) })

		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 704] ok", "* OK [UIDNEXT 2] ok"}
			},
			search: func(string) string { return "* SEARCH 1" },
			fetch: func(conn net.Conn, _ *bufio.Reader, kind string, _ []uint32, _ string) bool {
				switch kind {
				case "meta":
					writeLine(conn, metaLine(1, len(raw), "Deduplicada"))
				case "body":
					// BODY[] antes do UID: fica capturada em strayCatcher até o OK.
					writeRaw(conn, fmt.Sprintf("* 1 FETCH (BODY[] {%d}\r\n%s UID 1)\r\n", len(raw), raw))
					closeBodyOnce.Do(func() { close(bodySent) })
					<-releaseOK
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, db, blobs := newRawSyncer(t, srv, Options{})

		ctx := testkit.Context(t)
		type out struct {
			res Result
			err error
		}
		done := make(chan out, 1)
		go func() {
			res, err := s.SyncAccount(ctx, accID)
			done <- out{res, err}
		}()

		select {
		case <-bodySent:
		case <-time.After(10 * time.Second):
			t.Fatal("servidor não recebeu FETCH de corpo")
		}
		// Espera o blob estar em disco e pinado, ainda sem linha em messages.
		testkit.Eventually(t, 5*time.Second, func() bool {
			return blobs.Has(accID, sha) && s.blobPinCount(accID, sha) > 0
		}, "blob gravado e pinado em voo")

		var refs int
		testkit.Must(t, db.Read.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM messages WHERE account_id = ? AND blob_sha256 = ?`, accID, sha).Scan(&refs))
		if refs != 0 {
			t.Fatalf("esperava 0 referências no SQLite antes do OK, got %d", refs)
		}

		// Outra conexão/pasta tenta descartar o mesmo blob (simula falha no meio).
		var wg sync.WaitGroup
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.dropOrphanBlob(ctx, accID, sha)
			}()
		}
		wg.Wait()

		if !blobs.Has(accID, sha) {
			t.Fatal("dropOrphanBlob apagou blob válido enquanto estava pinado em voo")
		}

		closeReleaseOnce.Do(func() { close(releaseOK) })
		select {
		case o := <-done:
			testkit.Must(t, o.err)
			if o.res.New != 1 {
				t.Fatalf("res = %+v, want New=1", o.res)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("SyncAccount não concluiu após liberar OK")
		}

		if !blobs.Has(accID, sha) {
			t.Fatal("blob sumiu após persistência da mensagem")
		}
		rc, err := blobs.Open(ctx, accID, sha)
		testkit.Must(t, err)
		gotBytes, err := io.ReadAll(rc)
		_ = rc.Close()
		testkit.Must(t, err)
		if string(gotBytes) != string(raw) {
			t.Fatal("conteúdo do blob decifrado diverge do original")
		}
		if n := s.blobPinCount(accID, sha); n != 0 {
			t.Fatalf("pino vazou após conclusão: %d", n)
		}
	})

	t.Run("duas pastas concorrentes com falha no meio sob -race", func(t *testing.T) {
		ctx := testkit.Context(t)
		db := testkit.TempDB(t, Migrations())
		id, err := age.GenerateX25519Identity()
		testkit.Must(t, err)
		blobs := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
		accID, err := db.Accounts().Create(ctx, core.Account{
			Address:  "race@example.com",
			Username: "race_example.com",
			Provider: core.ProviderIMAP,
			IMAPHost: "127.0.0.1",
			IMAPPort: 993,
			AuthKind: core.AuthAppPassword,
			Enabled:  true,
		})
		testkit.Must(t, err)
		f1, err := db.Folders().Upsert(ctx, core.Folder{AccountID: accID, Name: "INBOX"})
		testkit.Must(t, err)
		s := NewWithAuth(db, blobs, plainAuth{user: "race@example.com", pass: "FAKE"}, nil, Options{
			Clock: testkit.NewFakeClock(secNow),
		})

		const rounds = 16
		var savedMu sync.Mutex
		saved := make(map[string][]byte)

		for k := 0; k < rounds; k++ {
			raw := testkit.NewMail().
				Subject(fmt.Sprintf("Dup concorrente %d", k)).
				Date(secNow).
				MessageID(fmt.Sprintf("dup-%d@example.com", k)).
				Text(fmt.Sprintf("Corpo igual em duas pastas %d", k)).
				Bytes()
			uid := imap.UID(k + 1)

			var wg sync.WaitGroup
			wg.Add(3)
			// Goroutine 1: pasta 1 grava blob, persiste mensagem e solta pino.
			go func() {
				defer wg.Done()
				tr := s.teeBlobAndParse(ctx, accID, strings.NewReader(string(raw)))
				if tr.putErr != nil {
					return
				}
				_, _, perr := s.persistParsedMessage(ctx, accID, f1, uid, nil, tr.size, secNow, nil, tr.sha, tr.parsed, tr.parseErr)
				if perr != nil {
					s.unpinAndDropOrphanBlob(ctx, accID, tr.sha)
					return
				}
				s.unpinBlob(accID, tr.sha)
				savedMu.Lock()
				saved[tr.sha] = raw
				savedMu.Unlock()
			}()
			// Goroutine 2: pasta 2 grava o mesmo conteúdo e falha antes de persistir.
			go func() {
				defer wg.Done()
				tr := s.teeBlobAndParse(ctx, accID, strings.NewReader(string(raw)))
				if tr.putErr != nil {
					return
				}
				s.unpinAndDropOrphanBlob(ctx, accID, tr.sha)
			}()
			// Goroutine 3: tenta limpar o blob enquanto as duas acima correm.
			go func() {
				defer wg.Done()
				sha := shaHex(raw)
				for i := 0; i < 5; i++ {
					s.dropOrphanBlob(ctx, accID, sha)
				}
			}()
			wg.Wait()
		}

		if len(saved) == 0 {
			t.Fatal("nenhuma mensagem foi persistida no teste concorrente")
		}
		for sha, raw := range saved {
			if !blobs.Has(accID, sha) {
				t.Fatalf("blob %s de mensagem persistida foi apagado por corrida", sha)
			}
			rc, err := blobs.Open(ctx, accID, sha)
			testkit.Must(t, err)
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			testkit.Must(t, err)
			if string(got) != string(raw) {
				t.Fatalf("conteúdo do blob %s corrompido", sha)
			}
		}
		s.blobMu.Lock()
		leaked := len(s.blobPins)
		s.blobMu.Unlock()
		if leaked != 0 {
			t.Fatalf("pinos vazados ao final: %d", leaked)
		}
	})
}

// Item 5: cada conexão aberta por reconnect recebe um strayCatcher exclusivo.
func TestStrayCatcherPerConnectionIsolation(t *testing.T) {
	sc := &rawScript{}
	srv := startRawIMAPServer(t, sc.serve)
	s, accID, db, _ := newRawSyncer(t, srv, Options{})

	ctx := testkit.Context(t)
	acc := testkit.Ok(db.Accounts().Get(ctx, accID))(t)
	c, release, err := s.dialAndAuth(ctx, acc, nil)
	testkit.Must(t, err)
	defer func() {
		_ = c.Close()
		release()
	}()

	first := c.strays
	if first == nil {
		t.Fatal("strayCatcher inicial nil")
	}
	testkit.Must(t, c.reconnect(ctx))
	if c.strays == nil || c.strays == first {
		t.Fatal("reconnect reutilizou o strayCatcher da conexão antiga")
	}
}

// Item 6: teto curto de descarte (maxDiscardBytes = 1 MiB), kill imediato em
// readBodyResp para resposta não solicitada e orçamento dimensionado por
// declared (não 50 × 50 MiB).
func TestRawDiscardLiteralCapAndUnsolicitedKill(t *testing.T) {
	t.Run("lote de 50 pequenas com MaxMessageBytes 50 MiB não drena literal de 60 MiB", func(t *testing.T) {
		smallRaw := testkit.NewMail().Subject("Pequena").Date(secNow).Text("ok").Bytes()
		var uidList []string
		for i := 1; i <= 50; i++ {
			uidList = append(uidList, strconv.Itoa(i))
		}
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 50 EXISTS", "* OK [UIDVALIDITY 705] ok", "* OK [UIDNEXT 51] ok"}
			},
			search: func(string) string { return "* SEARCH " + strings.Join(uidList, " ") },
			fetch: func(conn net.Conn, br *bufio.Reader, kind string, uids []uint32, _ string) bool {
				switch kind {
				case "meta":
					for _, u := range uids {
						writeLine(conn, metaLine(u, 100, fmt.Sprintf("Msg %d", u)))
					}
				case "body":
					if slices.Contains(uids, 50) {
						// Literal de 60 MiB (> MaxMessageBytes=50 MiB) que trava após 1 KB.
						writeRaw(conn, "* 50 FETCH (UID 50 BODY[] {62914560}\r\n"+strings.Repeat("Z", 1000))
						_, _ = io.Copy(io.Discard, br)
						return false
					}
					for _, u := range uids {
						writeRaw(conn, fmt.Sprintf("* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n", u, u, len(smallRaw), smallRaw))
					}
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, db, _ := newRawSyncer(t, srv, Options{MaxMessageBytes: 50 << 20, OpTimeout: 5 * time.Second})

		start := time.Now()
		res, err := syncWithin(t, s, accID, 15*time.Second)
		testkit.Must(t, err)
		if res.New != 49 || res.Skipped != 1 {
			t.Fatalf("res = %+v, want New=49 Skipped=1", res)
		}
		if n := srv.accepts.Load(); n != 2 {
			t.Fatalf("conexões = %d, want 2", n)
		}
		if el := time.Since(start); el > 5*time.Second {
			t.Fatalf("demorou %v (não deveria drenar literal mentiroso)", el)
		}
		big := testkit.Ok(db.Messages().GetByUID(context.Background(), inboxID(t, db, accID), 50))(t)
		if !slices.Contains(big.Flags, FlagTooLarge) {
			t.Fatalf("UID 50 deveria ser too_large: %v", big.Flags)
		}
	})

	t.Run("literal maior que maxDiscardBytes derruba mesmo cabendo no orçamento do lote", func(t *testing.T) {
		smallRaw := testkit.NewMail().Subject("Pequena").Date(secNow).Text("ok").Bytes()
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 2 EXISTS", "* OK [UIDVALIDITY 706] ok", "* OK [UIDNEXT 3] ok"}
			},
			search: func(string) string { return "* SEARCH 1 2" },
			fetch: func(conn net.Conn, br *bufio.Reader, kind string, uids []uint32, _ string) bool {
				switch kind {
				case "meta":
					writeLine(conn, metaLine(2, 100, "Dois MiB"))
					writeLine(conn, metaLine(1, len(smallRaw), "Pequena"))
				case "body":
					if slices.Contains(uids, 2) {
						// 2 MiB > maxDiscardBytes (1 MiB), mas < orçamento (~9 MiB).
						writeRaw(conn, "* 2 FETCH (UID 2 BODY[] {2097152}\r\n"+strings.Repeat("Z", 1000))
						_, _ = io.Copy(io.Discard, br)
						return false
					}
					for _, u := range uids {
						writeRaw(conn, fmt.Sprintf("* %d FETCH (UID %d BODY[] {%d}\r\n%s)\r\n", u, u, len(smallRaw), smallRaw))
					}
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, db, _ := newRawSyncer(t, srv, Options{MaxMessageBytes: 2048, OpTimeout: 5 * time.Second})

		start := time.Now()
		res, err := syncWithin(t, s, accID, 10*time.Second)
		testkit.Must(t, err)
		if res.New != 1 || res.Skipped != 1 {
			t.Fatalf("res = %+v, want New=1 Skipped=1", res)
		}
		if n := srv.accepts.Load(); n != 2 {
			t.Fatalf("conexões = %d, want 2 (derrubou em vez de drenar 2 MiB)", n)
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Fatalf("demorou %v (deveria derrubar imediatamente acima de maxDiscardBytes)", el)
		}
		big := testkit.Ok(db.Messages().GetByUID(context.Background(), inboxID(t, db, accID), 2))(t)
		if !slices.Contains(big.Flags, FlagTooLarge) {
			t.Fatalf("UID 2 deveria ser too_large: %v", big.Flags)
		}
	})

	t.Run("BODY[] não solicitado em readBodyResp faz kill em vez de drenar", func(t *testing.T) {
		wanted := testkit.NewMail().Subject("Pedida").Date(secNow).Text("ok").Bytes()
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 707] ok", "* OK [UIDNEXT 2] ok"}
			},
			search: func(string) string { return "* SEARCH 1" },
			fetch: func(conn net.Conn, br *bufio.Reader, kind string, _ []uint32, _ string) bool {
				switch kind {
				case "meta":
					writeLine(conn, metaLine(1, len(wanted), "Pedida"))
				case "body":
					// 512 KiB (< maxDiscardBytes) para UID 999 não pedido, travando após 100 B:
					// se tentasse drenar, esperaria até OpTimeout (5 s).
					writeRaw(conn, "* 9 FETCH (UID 999 BODY[] {524288}\r\n"+strings.Repeat("U", 100))
					_, _ = io.Copy(io.Discard, br)
					return false
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, _, _ := newRawSyncer(t, srv, Options{OpTimeout: 5 * time.Second})

		start := time.Now()
		_, err := syncWithin(t, s, accID, 10*time.Second)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("err = %v, want ErrProtocol", err)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Fatalf("resposta não solicitada demorou %v (parece ter tentado drenar)", el)
		}
	})
}

// Item 7: c.cmdErr em LIST, SELECT e UIDSearch preserva ErrProtocol e
// os.ErrDeadlineExceeded mesmo quando o go-imap não embrulha o erro da conexão.
func TestRawCmdErrOnListSelectAndSearch(t *testing.T) {
	// Orçamento menor para o teste: com 16 MiB, enviar o excedente por TLS
	// sob -race leva mais que o prazo. O mecanismo testado é o mesmo.
	// (Nenhum teste do pacote usa t.Parallel, então trocar a variável é seguro.)
	old := cmdReadBudget
	cmdReadBudget = 1 << 20
	t.Cleanup(func() { cmdReadBudget = old })

	t.Run("LIST acima do orçamento devolve ErrProtocol", func(t *testing.T) {
		pad := strings.Repeat("a", 4000)
		sc := &rawScript{
			list: func(conn net.Conn) bool {
				for i := 0; i < 500; i++ { // ~2 MiB > cmdReadBudget do teste (1 MiB)
					if !writeLine(conn, fmt.Sprintf(`* LIST () "/" "f%04d_%s"`, i, pad)) {
						return false
					}
				}
				return true
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, _, _ := newRawSyncer(t, srv, Options{})

		_, err := syncWithin(t, s, accID, 20*time.Second)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("LIST acima do orçamento: err = %v, want ErrProtocol", err)
		}
	})

	t.Run("SELECT travado devolve os.ErrDeadlineExceeded", func(t *testing.T) {
		unblock := make(chan struct{})
		sc := &rawScript{
			onSelect: func() bool {
				<-unblock
				return false
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		t.Cleanup(func() { close(unblock) })
		s, accID, _, _ := newRawSyncer(t, srv, Options{OpTimeout: 150 * time.Millisecond})

		_, err := syncWithin(t, s, accID, 10*time.Second)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("SELECT travado: err = %v, want os.ErrDeadlineExceeded", err)
		}
	})

	t.Run("UID SEARCH travado devolve os.ErrDeadlineExceeded", func(t *testing.T) {
		unblock := make(chan struct{})
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 708] ok", "* OK [UIDNEXT 2] ok"}
			},
			searchRaw: func(net.Conn, string) bool {
				<-unblock
				return false
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		t.Cleanup(func() { close(unblock) })
		s, accID, _, _ := newRawSyncer(t, srv, Options{OpTimeout: 150 * time.Millisecond})

		_, err := syncWithin(t, s, accID, 10*time.Second)
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("UID SEARCH travado: err = %v, want os.ErrDeadlineExceeded", err)
		}
	})

	t.Run("UID SEARCH acima do orçamento devolve ErrProtocol", func(t *testing.T) {
		chunk := strings.Repeat(" 1", 4096) // 8 KiB por escrita
		sc := &rawScript{
			selectRs: func() []string {
				return []string{"* 1 EXISTS", "* OK [UIDVALIDITY 709] ok", "* OK [UIDNEXT 2] ok"}
			},
			searchRaw: func(conn net.Conn, _ string) bool {
				if !writeRaw(conn, "* SEARCH") {
					return false
				}
				for i := 0; i < 250; i++ { // ~2 MiB > cmdReadBudget do teste (1 MiB)
					if !writeRaw(conn, chunk) {
						return false
					}
				}
				return writeRaw(conn, "\r\n")
			},
		}
		srv := startRawIMAPServer(t, sc.serve)
		s, accID, _, _ := newRawSyncer(t, srv, Options{})

		_, err := syncWithin(t, s, accID, 20*time.Second)
		if !errors.Is(err, ErrProtocol) {
			t.Fatalf("UID SEARCH acima do orçamento: err = %v, want ErrProtocol", err)
		}
	})
}
