package store_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

var ctx = context.Background()

func newAccount(t *testing.T, db *store.DB, addr string) core.AccountID {
	t.Helper()
	user, err := core.UsernameFromAddress(addr)
	testkit.Must(t, err)
	id, err := db.Accounts().Create(ctx, core.Account{
		Address: addr, Username: user, Provider: core.ProviderGmail, IMAPHost: "imap.gmail.com",
		AuthKind: core.AuthAppPassword, SecretRef: "acct/" + user, Enabled: true,
	})
	testkit.Must(t, err)
	return id
}

func newFolder(t *testing.T, db *store.DB, acct core.AccountID, name string) int64 {
	t.Helper()
	id, err := db.Folders().Upsert(ctx, core.Folder{AccountID: acct, Name: name, Delimiter: "/"})
	testkit.Must(t, err)
	return id
}

func newMessage(t *testing.T, db *store.DB, acct core.AccountID, folder int64, uid uint32, date time.Time, subject string) core.MessageID {
	t.Helper()
	m := &core.Message{AccountID: acct, FolderID: folder, UID: uid, Date: date, Subject: subject,
		From: core.Address{Name: "Fulano", Email: "fulano@example.com"}, Size: 1234,
		To: []core.Address{{Email: "eu@example.com"}}, Flags: []string{}, BlobSHA256: "ab"}
	id, created, err := db.Messages().Upsert(ctx, m)
	testkit.Must(t, err)
	if !created {
		t.Fatalf("mensagem %d deveria ser nova", uid)
	}
	return id
}

func TestOpenPragmasAndPerms(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := store.Open(ctx, path)
	testkit.Must(t, err)
	defer db.Close()

	var mode string
	testkit.Must(t, db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&mode))
	if mode != "wal" {
		t.Errorf("journal_mode = %q", mode)
	}
	var fk, busy, syncMode int
	testkit.Must(t, db.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	testkit.Must(t, db.QueryRowContext(ctx, `PRAGMA busy_timeout`).Scan(&busy))
	testkit.Must(t, db.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&syncMode))
	if fk != 1 || busy != 5000 || syncMode != 1 {
		t.Errorf("pragmas: foreign_keys=%d busy_timeout=%d synchronous=%d", fk, busy, syncMode)
	}
	testkit.Must(t, db.Read.QueryRowContext(ctx, `PRAGMA foreign_keys`).Scan(&fk))
	if fk != 1 {
		t.Error("pool de leitura sem foreign_keys")
	}
	if _, err := db.Read.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES ('a', 'b', 0)`); err == nil {
		t.Error("pool de leitura aceitou escrita")
	}
	if db.Stats().MaxOpenConnections != 1 {
		t.Errorf("pool de escrita com %d conexões", db.Stats().MaxOpenConnections)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		testkit.Must(t, err)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("banco com modo %o", fi.Mode().Perm())
		}
	}
}

func TestMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m.db")
	migs := []store.Migration{
		{Module: "scheduler", Version: 800, SQL: `CREATE TABLE t800 (x INTEGER); INSERT INTO t800 VALUES (1);`},
		{Module: "scheduler", Version: 801, SQL: `INSERT INTO t800 VALUES (2)`},
	}
	db, err := store.Open(ctx, path, migs, store.Migrations())
	testkit.Must(t, err)
	db.Close()
	// Reabrir não reaplica.
	db, err = store.Open(ctx, path, migs)
	testkit.Must(t, err)
	defer db.Close()
	var n int
	testkit.Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM t800`).Scan(&n))
	if n != 2 {
		t.Fatalf("migrações reaplicadas: %d linhas", n)
	}
	got, err := db.Applied(ctx, "scheduler")
	testkit.Must(t, err)
	if !reflect.DeepEqual(got, []int{800, 801}) {
		t.Fatalf("Applied = %v", got)
	}
	if v, _ := db.Applied(ctx, "store"); len(v) == 0 {
		t.Fatal("schema principal não registrado")
	}

	bad := []struct {
		name string
		set  []store.Migration
	}{
		{"fora da faixa", []store.Migration{{Module: "web", Version: 50, SQL: "SELECT 1"}}},
		{"versão repetida", []store.Migration{{Module: "x", Version: 900, SQL: "SELECT 1"}, {Module: "y", Version: 900, SQL: "SELECT 1"}}},
		{"SQL inválido", []store.Migration{{Module: "ai", Version: 400, SQL: "ISTO NÃO É SQL"}}},
		{"SQL vazio", []store.Migration{{Module: "ai", Version: 401, SQL: ""}}},
	}
	for _, b := range bad {
		if _, err := store.Open(ctx, filepath.Join(t.TempDir(), "bad.db"), b.set); err == nil {
			t.Errorf("conjunto inválido aceito: %s", b.name)
		}
	}
	if lo, hi, ok := store.ModuleRange("notify"); !ok || lo != 500 || hi != 599 {
		t.Error("ModuleRange(notify)")
	}
}

func TestTxRollback(t *testing.T) {
	db := testkit.TempDB(t)
	boom := errors.New("boom")
	err := db.Tx(ctx, func(tx *store.Tx) error {
		testkit.Must(t, tx.Settings().Set(ctx, "k", "v"))
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Tx = %v", err)
	}
	if _, ok, _ := db.Settings().Get(ctx, "k"); ok {
		t.Fatal("rollback não desfez")
	}
	testkit.Must(t, db.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.Accounts().Create(ctx, core.Account{Address: "a@b.example", Username: "a_b.example",
			Provider: core.ProviderIMAP, AuthKind: core.AuthAppPassword}); err != nil {
			return err
		}
		return tx.Settings().Set(ctx, "k", "v")
	}))
	if v, ok, _ := db.Settings().Get(ctx, "k"); !ok || v != "v" {
		t.Fatal("commit não gravou")
	}
}

func TestAccounts(t *testing.T) {
	db := testkit.TempDB(t)
	r := db.Accounts()
	id := newAccount(t, db, "Joao.Silva@gmail.example")
	a, err := r.Get(ctx, id)
	testkit.Must(t, err)
	if a.Username != "joao.silva_gmail.example" || a.Status != core.AccountActive || !a.Enabled || a.IMAPPort != 993 ||
		a.CreatedAt.IsZero() {
		t.Fatalf("conta: %+v", a)
	}
	if _, err := r.GetByAddress(ctx, "JOAO.SILVA@GMAIL.EXAMPLE"); err != nil {
		t.Fatalf("GetByAddress sem diferenciar maiúsculas: %v", err)
	}
	if _, err := r.GetByUsername(ctx, a.Username); err != nil {
		t.Fatal(err)
	}
	_, err = r.Create(ctx, core.Account{Address: "joao.silva@gmail.example", Username: "outro",
		Provider: core.ProviderGmail, AuthKind: core.AuthAppPassword})
	if !errors.Is(err, core.ErrConflict) {
		t.Fatalf("duplicada: %v", err)
	}
	for _, bad := range []core.Account{
		{Address: "x@y.example", Username: "..", Provider: core.ProviderGmail, AuthKind: core.AuthAppPassword},
		{Address: "x@y.example", Username: "x", Provider: "hotmail", AuthKind: core.AuthAppPassword},
		{Address: "semarroba", Username: "x", Provider: core.ProviderGmail, AuthKind: core.AuthAppPassword},
	} {
		if _, err := r.Create(ctx, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("conta inválida aceita: %+v (%v)", bad, err)
		}
	}
	testkit.Must(t, r.SetStatus(ctx, id, core.AccountReauth))
	a.DisplayName, a.AllowCloudAI = "Pessoal", true
	a.Status = core.AccountReauth
	testkit.Must(t, r.Update(ctx, a))
	got, _ := r.Get(ctx, id)
	if got.DisplayName != "Pessoal" || !got.AllowCloudAI || got.Status != core.AccountReauth {
		t.Fatalf("update: %+v", got)
	}
	id2 := newAccount(t, db, "maria@outlook.example")
	list, err := r.List(ctx)
	testkit.Must(t, err)
	if len(list) != 2 || list[1].ID != id2 {
		t.Fatalf("List: %+v", list)
	}
	testkit.Must(t, r.Delete(ctx, id2))
	if _, err := r.Get(ctx, id2); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Get após Delete: %v", err)
	}
	if err := r.Delete(ctx, id2); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Delete repetido: %v", err)
	}
}

func TestFolders(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	r := db.Folders()
	id := newFolder(t, db, acct, "INBOX")
	at := time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC)
	testkit.Must(t, r.UpdateSyncState(ctx, id, 42, 100, 1<<40, at))
	// Upsert de novo preserva o estado e devolve o mesmo ID.
	id2, err := r.Upsert(ctx, core.Folder{AccountID: acct, Name: "INBOX", Delimiter: ".", SpecialUse: `\Inbox`})
	testkit.Must(t, err)
	if id2 != id {
		t.Fatalf("Upsert mudou o ID: %d %d", id, id2)
	}
	f, err := r.GetByName(ctx, acct, "INBOX")
	testkit.Must(t, err)
	if f.UIDValidity != 42 || f.UIDNext != 100 || f.HighestModSeq != 1<<40 || !f.LastSyncAt.Equal(at) ||
		f.Delimiter != "." || f.SpecialUse != `\Inbox` {
		t.Fatalf("pasta: %+v", f)
	}
	newMessage(t, db, acct, id, 1, at, "um")
	testkit.Must(t, r.Reset(ctx, id, 43))
	if n, _ := db.Messages().Count(ctx, acct); n != 0 {
		t.Fatal("Reset não apagou mensagens")
	}
	f, _ = r.Get(ctx, id)
	if f.UIDValidity != 43 || f.UIDNext != 0 {
		t.Fatalf("Reset: %+v", f)
	}
	newFolder(t, db, acct, "Arquivo")
	list, err := r.List(ctx, acct)
	testkit.Must(t, err)
	if len(list) != 2 || list[0].Name != "Arquivo" {
		t.Fatalf("List: %+v", list)
	}
	testkit.Must(t, db.Accounts().Delete(ctx, acct))
	if list, _ := r.List(ctx, acct); len(list) != 0 {
		t.Fatal("cascata da conta não apagou pastas")
	}
}

func TestMessagesUpsert(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	folder := newFolder(t, db, acct, "INBOX")
	date := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	m := &core.Message{AccountID: acct, FolderID: folder, UID: 7, GmailMsgID: 1 << 62, Date: date,
		Subject: "Olá", MessageIDHeader: "<a@b>", ThreadKey: "t1", From: core.Address{Name: "Ana", Email: "ana@x.example"},
		To: []core.Address{{Email: "eu@x.example"}}, Cc: []core.Address{{Name: "B", Email: "b@x.example"}},
		Labels: []string{`\Important`}, HasAttachments: true, BlobSHA256: "abc", Snippet: "Oi"}
	id, created, err := db.Messages().Upsert(ctx, m)
	testkit.Must(t, err)
	if !created || id == 0 || m.ID != id {
		t.Fatalf("Upsert: %d %v", id, created)
	}
	testkit.Must(t, db.Messages().SetAIStatus(ctx, id, core.AIDone))

	m2 := *m
	m2.Flags = []string{`\Seen`}
	m2.BlobSHA256, m2.Snippet, m2.AIStatus = "", "", ""
	id2, created, err := db.Messages().Upsert(ctx, &m2)
	testkit.Must(t, err)
	if created || id2 != id {
		t.Fatalf("segundo Upsert: %d %v", id2, created)
	}
	got, err := db.Messages().Get(ctx, id)
	testkit.Must(t, err)
	if got.BlobSHA256 != "abc" || got.Snippet != "Oi" || got.AIStatus != core.AIDone || !got.Seen() ||
		got.GmailMsgID != 1<<62 || got.UID != 7 || !got.Date.Equal(date) || got.From.Name != "Ana" ||
		len(got.Cc) != 1 || got.Cc[0].Email != "b@x.example" || got.Labels[0] != `\Important` || !got.HasAttachments {
		t.Fatalf("mensagem: %+v", got)
	}
	if _, err := db.Messages().GetByUID(ctx, folder, 7); err != nil {
		t.Fatal(err)
	}
	newMessage(t, db, acct, folder, 9, date, "nove")
	uids, _ := db.Messages().UIDs(ctx, folder)
	if !reflect.DeepEqual(uids, []uint32{7, 9}) {
		t.Fatalf("UIDs: %v", uids)
	}
	n, err := db.Messages().DeleteUIDs(ctx, folder, []uint32{9, 99})
	testkit.Must(t, err)
	if n != 1 {
		t.Fatalf("DeleteUIDs = %d", n)
	}
	testkit.Must(t, db.Messages().SetFlags(ctx, id, nil))
	got, _ = db.Messages().Get(ctx, id)
	if got.Seen() {
		t.Fatal("SetFlags não limpou \\Seen")
	}
	if _, _, err := db.Messages().Upsert(ctx, &core.Message{AccountID: acct}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("mensagem sem pasta aceita: %v", err)
	}
	testkit.Must(t, db.Messages().SetAIStatus(ctx, id, core.AIPending))
	if p, _ := db.Messages().PendingAI(ctx, 10); len(p) != 1 || p[0] != id {
		t.Fatalf("PendingAI: %v", p)
	}
}

func TestInbox(t *testing.T) {
	db := testkit.TempDB(t)
	a1 := newAccount(t, db, "a@x.example")
	a2 := newAccount(t, db, "b@y.example")
	f1 := newFolder(t, db, a1, "INBOX")
	f2 := newFolder(t, db, a2, "INBOX")
	base := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	var ids []core.MessageID
	for i := 0; i < 30; i++ {
		acct, folder := a1, f1
		if i%3 == 0 {
			acct, folder = a2, f2
		}
		// Duas mensagens com a mesma data por par, para exercitar o desempate por id.
		ids = append(ids, newMessage(t, db, acct, folder, uint32(i+1), base.Add(time.Duration(i/2)*time.Hour), "m"))
	}
	// Paginação completa sem repetir nem pular.
	seen := map[core.MessageID]bool{}
	var cursor string
	pages := 0
	for {
		p, err := db.Messages().Inbox(ctx, store.InboxQuery{Limit: 7, Cursor: cursor})
		testkit.Must(t, err)
		pages++
		for i, it := range p.Items {
			if seen[it.ID] {
				t.Fatalf("repetida: %d", it.ID)
			}
			seen[it.ID] = true
			if i > 0 {
				prev := p.Items[i-1]
				if it.Date.After(prev.Date) || (it.Date.Equal(prev.Date) && it.ID > prev.ID) {
					t.Fatal("ordem (date, id) decrescente violada")
				}
			}
			if it.Priority != core.PriorityNormal {
				t.Fatal("sem classificação deveria valer normal")
			}
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if len(seen) != 30 || pages != 5 {
		t.Fatalf("paginação: %d itens em %d páginas", len(seen), pages)
	}

	// Filtros.
	p, _ := db.Messages().Inbox(ctx, store.InboxQuery{AccountIDs: []core.AccountID{a2}, Limit: 100})
	if len(p.Items) != 10 {
		t.Fatalf("filtro por conta: %d", len(p.Items))
	}
	_, err := db.Classifications().Put(ctx, core.Classification{MessageID: ids[1], Category: "financas",
		Priority: core.PriorityUrgente, Source: core.SourceHeuristic})
	testkit.Must(t, err)
	_, err = db.Classifications().Put(ctx, core.Classification{MessageID: ids[2], Category: "newsletters",
		Priority: core.PriorityBaixa, Source: core.SourceHeuristic})
	testkit.Must(t, err)
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{Category: "financas"})
	if len(p.Items) != 1 || p.Items[0].ID != ids[1] || p.Items[0].Priority != core.PriorityUrgente {
		t.Fatalf("filtro por categoria: %+v", p.Items)
	}
	alta := core.PriorityAlta
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{MinPriority: &alta})
	if len(p.Items) != 1 {
		t.Fatalf("prioridade mínima: %d", len(p.Items))
	}
	normal := core.PriorityNormal
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{MinPriority: &normal, Limit: 100})
	if len(p.Items) != 29 {
		t.Fatalf("prioridade mínima normal: %d", len(p.Items))
	}
	testkit.Must(t, db.Messages().SetFlags(ctx, ids[0], []string{`\Seen`}))
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{UnreadOnly: true, Limit: 100})
	if len(p.Items) != 29 {
		t.Fatalf("não lidos: %d", len(p.Items))
	}
	due := base.Add(72 * time.Hour)
	_, _, err = db.Deadlines().Upsert(ctx, core.Deadline{MessageID: ids[4], AccountID: a1, Kind: core.DeadlinePagamento,
		Title: "Fatura", DueAt: due, Source: core.SourceHeuristic})
	testkit.Must(t, err)
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{WithDeadline: true})
	if len(p.Items) != 1 || p.Items[0].ID != ids[4] || p.Items[0].NextDeadline == nil || !p.Items[0].NextDeadline.Equal(due) {
		t.Fatalf("com prazo: %+v", p.Items)
	}
	_, err = db.Summaries().Put(ctx, core.Summary{MessageID: ids[4], Text: "Fatura vence", Source: core.SourceHeuristic})
	testkit.Must(t, err)
	p, _ = db.Messages().Inbox(ctx, store.InboxQuery{WithDeadline: true})
	if p.Items[0].Summary != "Fatura vence" {
		t.Fatalf("resumo: %q", p.Items[0].Summary)
	}
	if _, err := db.Messages().Inbox(ctx, store.InboxQuery{Cursor: "%%%"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("cursor inválido: %v", err)
	}
}

func TestFTS(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	folder := newFolder(t, db, acct, "INBOX")
	date := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	m1 := newMessage(t, db, acct, folder, 1, date, "Fatura")
	m2 := newMessage(t, db, acct, folder, 2, date.Add(time.Hour), "Reunião")
	m3 := newMessage(t, db, acct, folder, 3, date.Add(2*time.Hour), "Outro")
	texts := db.Texts()
	testkit.Must(t, texts.Put(ctx, store.MessageText{MessageID: m1, Subject: "Fatura de novembro",
		From: "Banco <cobranca@banco.example>", Body: "Sua fatura vence amanhã. Pague com PIX."}))
	testkit.Must(t, texts.Put(ctx, store.MessageText{MessageID: m2, Subject: "Reunião de condomínio",
		From: "Síndico", Body: "A reunião será na sexta-feira."}))
	testkit.Must(t, texts.Put(ctx, store.MessageText{MessageID: m3, Subject: "x", Body: "nada"}))

	search := func(q string) []core.MessageID {
		t.Helper()
		ids, err := texts.Search(ctx, q, 10)
		testkit.Must(t, err)
		return ids
	}
	if got := search("fatura"); len(got) != 1 || got[0] != m1 {
		t.Fatalf("fatura: %v", got)
	}
	// remove_diacritics: "reuniao" acha "Reunião"; prefixo: "condo" acha "condomínio".
	if got := search("reuniao condo"); len(got) != 1 || got[0] != m2 {
		t.Fatalf("diacríticos/prefixo: %v", got)
	}
	if got := search("banco"); len(got) != 1 || got[0] != m1 {
		t.Fatalf("remetente: %v", got)
	}
	// Sintaxe FTS5 do usuário não quebra a consulta.
	for _, q := range []string{`"`, `fatura OR`, `NEAR(`, `*`, `-x`, `a:b`, `^`} {
		if _, err := texts.Search(ctx, q, 10); err != nil {
			t.Errorf("consulta %q quebrou: %v", q, err)
		}
	}
	if got := search("   "); got != nil {
		t.Fatalf("busca vazia: %v", got)
	}
	// Atualização reindexa.
	testkit.Must(t, texts.Put(ctx, store.MessageText{MessageID: m1, Subject: "Boleto", Body: "vencimento"}))
	if got := search("fatura"); len(got) != 0 {
		t.Fatalf("índice desatualizado: %v", got)
	}
	if got := search("boleto"); len(got) != 1 {
		t.Fatalf("reindexação: %v", got)
	}
	// Inbox com texto.
	p, err := db.Messages().Inbox(ctx, store.InboxQuery{Text: "sexta"})
	testkit.Must(t, err)
	if len(p.Items) != 1 || p.Items[0].ID != m2 {
		t.Fatalf("Inbox FTS: %+v", p.Items)
	}
	// Apagar a mensagem apaga o texto e a entrada no FTS.
	testkit.Must(t, db.Messages().Delete(ctx, m2))
	if got := search("sexta"); len(got) != 0 {
		t.Fatalf("FTS após delete: %v", got)
	}
	if _, err := texts.Get(ctx, m2); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("texto após delete: %v", err)
	}
	var n int
	_, err = db.ExecContext(ctx, `INSERT INTO messages_fts(messages_fts) VALUES ('integrity-check')`)
	testkit.Must(t, err)
	testkit.Must(t, db.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages_fts`).Scan(&n))
	if n != 2 {
		t.Fatalf("linhas no FTS: %d", n)
	}
}

func TestFTSQuery(t *testing.T) {
	cases := map[string]string{
		"":                 "",
		"fatura":           `"fatura"*`,
		`fatura "vence"`:   `"fatura"* "vence"*`,
		"a:b NEAR(x)":      `"a"* "b"* "NEAR"* "x"*`,
		"-menos +mais ^aa": `"menos"* "mais"* "aa"*`,
	}
	for in, want := range cases {
		if got := store.FTSQuery(in); got != want {
			t.Errorf("FTSQuery(%q) = %q, quer %q", in, got, want)
		}
	}
}

func FuzzFTSQuery(f *testing.F) {
	db := testkit.TempDB(f)
	for _, s := range []string{"fatura", `"a" OR b*`, "NEAR(a b)", "çãõ"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if _, err := db.Texts().Search(ctx, s, 5); err != nil {
			t.Fatalf("Search(%q): %v", s, err)
		}
	})
}

func TestAttachments(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	msg := newMessage(t, db, acct, newFolder(t, db, acct, "INBOX"), 1, time.Now(), "anexos")
	r := db.Attachments()
	testkit.Must(t, r.Replace(ctx, msg, []store.Attachment{
		{PartPath: "2", Filename: "boleto.pdf", MIME: "application/pdf", Size: 10, SHA256: "aa"},
		{PartPath: "1.2", Filename: "logo.png", Inline: true, ContentID: "logo@x"},
	}))
	list, err := r.List(ctx, msg)
	testkit.Must(t, err)
	if len(list) != 2 || list[0].PartPath != "1.2" || !list[0].Inline || list[0].MIME != "application/octet-stream" ||
		list[1].Filename != "boleto.pdf" {
		t.Fatalf("anexos: %+v", list)
	}
	a, err := r.Get(ctx, list[1].ID)
	testkit.Must(t, err)
	if a.SHA256 != "aa" || a.MessageID != msg {
		t.Fatalf("Get: %+v", a)
	}
	testkit.Must(t, r.Replace(ctx, msg, nil))
	if list, _ := r.List(ctx, msg); len(list) != 0 {
		t.Fatal("Replace(nil) não limpou")
	}
}

func TestClassificationPrecedence(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	msg := newMessage(t, db, acct, newFolder(t, db, acct, "INBOX"), 1, time.Now(), "x")
	r := db.Classifications()
	put := func(src core.Source, cat string) bool {
		t.Helper()
		ok, err := r.Put(ctx, core.Classification{MessageID: msg, Category: cat, Priority: core.PriorityAlta, Source: src})
		testkit.Must(t, err)
		return ok
	}
	if !put(core.SourceHeuristic, "outros") || !put(core.SourceLLM, "financas") {
		t.Fatal("origens crescentes deveriam gravar")
	}
	if put(core.SourceHeuristic, "compras") {
		t.Fatal("heurística não pode sobrescrever LLM")
	}
	if !put(core.SourceUser, "pessoal") || put(core.SourceRule, "trabalho") || put(core.SourceLLM, "x") {
		t.Fatal("usuário deveria vencer tudo")
	}
	if !put(core.SourceUser, "trabalho") {
		t.Fatal("usuário pode corrigir de novo")
	}
	c, err := r.Get(ctx, msg)
	testkit.Must(t, err)
	if c.Category != "trabalho" || c.Source != core.SourceUser || c.UpdatedAt.IsZero() {
		t.Fatalf("classificação: %+v", c)
	}
	if _, err := r.Put(ctx, core.Classification{MessageID: msg, Category: "x", Priority: 7, Source: core.SourceUser}); err == nil {
		t.Fatal("prioridade inválida aceita")
	}

	s := db.Summaries()
	if ok, _ := s.Put(ctx, core.Summary{MessageID: msg, Text: "LLM", Source: core.SourceLLM, Model: "gemma"}); !ok {
		t.Fatal("resumo LLM")
	}
	if ok, _ := s.Put(ctx, core.Summary{MessageID: msg, Text: "heur", Source: core.SourceHeuristic}); ok {
		t.Fatal("heurística sobrescreveu resumo LLM")
	}
	sum, err := s.Get(ctx, msg)
	testkit.Must(t, err)
	if sum.Text != "LLM" || sum.Model != "gemma" {
		t.Fatalf("resumo: %+v", sum)
	}
	if _, err := s.Get(ctx, 9999); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("resumo inexistente: %v", err)
	}
}

func TestDeadlines(t *testing.T) {
	db := testkit.TempDB(t)
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	db.SetLocation(loc)
	acct := newAccount(t, db, "a@x.example")
	msg := newMessage(t, db, acct, newFolder(t, db, acct, "INBOX"), 1, time.Now(), "x")
	r := db.Deadlines()
	amount := int64(12345)
	due := time.Date(2026, 12, 10, 18, 0, 0, 0, loc)
	d := core.Deadline{MessageID: msg, AccountID: acct, Kind: core.DeadlinePagamento, Title: "Fatura",
		DueAt: due, SourceQuote: "vence dia 10", AmountCents: &amount, Source: core.SourceHeuristic, Confidence: 0.6}
	id, created, err := r.Upsert(ctx, d)
	testkit.Must(t, err)
	if !created {
		t.Fatal("primeiro Upsert deveria criar")
	}
	// Mesmo dia local, outra hora, origem LLM: atualiza, não duplica.
	d2 := d
	d2.DueAt = time.Date(2026, 12, 10, 23, 59, 0, 0, loc) // 02:59 UTC do dia 11
	d2.Source, d2.Title, d2.Confidence = core.SourceLLM, "Fatura do cartão", 0.9
	id2, created, err := r.Upsert(ctx, d2)
	testkit.Must(t, err)
	if created || id2 != id {
		t.Fatalf("deduplicação por dia local falhou: %d %d %v", id, id2, created)
	}
	got, _ := r.Get(ctx, id)
	if got.Title != "Fatura do cartão" || got.Source != core.SourceLLM || *got.AmountCents != 12345 ||
		got.Status != core.DeadlineOpen || got.AccountID != acct || got.MessageID != msg {
		t.Fatalf("após LLM: %+v", got)
	}
	// Heurística não rebaixa o LLM.
	d3 := d
	d3.Title = "rebaixado"
	r.Upsert(ctx, d3)
	if got, _ := r.Get(ctx, id); got.Title != "Fatura do cartão" {
		t.Fatal("heurística sobrescreveu LLM")
	}
	// Status do usuário é preservado em novo Upsert.
	until := due.Add(-24 * time.Hour)
	testkit.Must(t, r.SetStatus(ctx, id, core.DeadlineSnoozed, &until))
	d4 := d2
	d4.Title = "LLM de novo"
	r.Upsert(ctx, d4)
	got, _ = r.Get(ctx, id)
	if got.Status != core.DeadlineSnoozed || got.SnoozeUntil == nil || !got.SnoozeUntil.Equal(until) || got.Title != "LLM de novo" {
		t.Fatalf("status não preservado: %+v", got)
	}
	// Edição do usuário congela o prazo.
	got.Title = "Minha fatura"
	testkit.Must(t, r.Update(ctx, got))
	r.Upsert(ctx, d4)
	got, _ = r.Get(ctx, id)
	if got.Title != "Minha fatura" || got.Source != core.SourceUser {
		t.Fatalf("source user não preservado: %+v", got)
	}
	// Outro dia ou outro tipo: prazo novo.
	d5 := d
	d5.DueAt = due.Add(24 * time.Hour)
	if _, created, _ := r.Upsert(ctx, d5); !created {
		t.Fatal("outro dia deveria criar")
	}
	d6 := d
	d6.Kind = core.DeadlineRenovacao
	if _, created, _ := r.Upsert(ctx, d6); !created {
		t.Fatal("outro tipo deveria criar")
	}
	// Prazo manual (sem mensagem).
	manual, err := r.Create(ctx, core.Deadline{Kind: core.DeadlineOutro, Title: "IPVA", AllDay: true,
		DueAt: time.Date(2026, 12, 1, 0, 0, 0, 0, loc), Source: core.SourceUser})
	testkit.Must(t, err)

	open, err := r.ListOpen(ctx, 0)
	testkit.Must(t, err)
	if len(open) != 3 || open[0].ID != manual {
		t.Fatalf("ListOpen (por due_at): %+v", open)
	}
	for i := 1; i < len(open); i++ {
		if open[i].DueAt.Before(open[i-1].DueAt) {
			t.Fatal("ListOpen fora de ordem")
		}
	}
	active, _ := r.ListActive(ctx, 0)
	if len(active) != 4 {
		t.Fatalf("ListActive: %d", len(active))
	}
	// Janela [17:00, 24:00) do dia 10: o renovacao das 18:00 e o original (23:59).
	between, _ := r.ListDueBetween(ctx, due.Add(-time.Hour), due.Add(6*time.Hour))
	if len(between) != 2 {
		t.Fatalf("ListDueBetween: %d", len(between))
	}
	testkit.Must(t, r.SetStatus(ctx, manual, core.DeadlineDone, &until))
	done, _ := r.ListByStatus(ctx, core.DeadlineDone, 0)
	if len(done) != 1 || done[0].SnoozeUntil != nil || !done[0].AllDay {
		t.Fatalf("done: %+v", done)
	}
	if err := r.SetStatus(ctx, manual, core.DeadlineSnoozed, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("snooze sem data: %v", err)
	}
	if err := r.SetStatus(ctx, manual, "fechado", nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("status inválido: %v", err)
	}
	if _, _, err := r.Upsert(ctx, core.Deadline{MessageID: msg, Kind: "x", Title: "t", DueAt: due, Source: core.SourceLLM}); err == nil {
		t.Fatal("tipo inválido aceito")
	}
	forMsg, _ := r.ListForMessage(ctx, msg)
	if len(forMsg) != 3 {
		t.Fatalf("ListForMessage: %d", len(forMsg))
	}
	testkit.Must(t, db.Messages().Delete(ctx, msg))
	if forMsg, _ := r.ListForMessage(ctx, msg); len(forMsg) != 0 {
		t.Fatal("cascata da mensagem não apagou prazos")
	}
	testkit.Must(t, r.Delete(ctx, manual))
}

func TestExtractsRulesSettings(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	msg := newMessage(t, db, acct, newFolder(t, db, acct, "INBOX"), 1, time.Now(), "x")

	ex := db.Extracts()
	testkit.Must(t, ex.Put(ctx, core.Extract{MessageID: msg, Kind: core.ExtractPix, Value: "chave"}))
	testkit.Must(t, ex.Put(ctx, core.Extract{MessageID: msg, Kind: core.ExtractPix, Value: "chave"}))
	testkit.Must(t, ex.Put(ctx, core.Extract{MessageID: msg, Kind: core.ExtractRastreio, Value: "AA123456789BR"}))
	if err := ex.Put(ctx, core.Extract{MessageID: msg, Kind: "cpf", Value: "x"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("extração inválida: %v", err)
	}
	list, _ := ex.List(ctx, msg)
	if len(list) != 2 || list[0].Kind != core.ExtractPix {
		t.Fatalf("extrações: %+v", list)
	}

	rules := db.Rules()
	alta := core.PriorityAlta
	r1, err := rules.Create(ctx, core.Rule{Name: "chefe", Enabled: true, Position: 2, Field: core.RuleFrom,
		Op: core.RuleEquals, Value: "chefe@empresa.example", Priority: &alta, Category: "trabalho"})
	testkit.Must(t, err)
	r2, err := rules.Create(ctx, core.Rule{AccountID: acct, Enabled: true, Position: 1, Field: core.RuleListID,
		Op: core.RuleContains, Value: "news", MarkBulk: true, SkipAI: true})
	testkit.Must(t, err)
	_, err = rules.Create(ctx, core.Rule{Enabled: false, Field: core.RuleSubject, Op: core.RulePrefix, Value: "x"})
	testkit.Must(t, err)
	if _, err := rules.Create(ctx, core.Rule{Field: "header", Op: core.RuleEquals, Value: "x"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("regra inválida: %v", err)
	}
	got, err := rules.List(ctx, acct, true)
	testkit.Must(t, err)
	if len(got) != 2 || got[0].ID != r2 || got[1].ID != r1 || *got[1].Priority != core.PriorityAlta ||
		!got[0].MarkBulk || !got[0].SkipAI || got[0].AccountID != acct {
		t.Fatalf("regras: %+v", got)
	}
	all, _ := rules.List(ctx, 0, false)
	if len(all) != 3 {
		t.Fatalf("todas as regras: %d", len(all))
	}
	x, _ := rules.Get(ctx, r1)
	x.Priority = nil
	testkit.Must(t, rules.Update(ctx, x))
	if x, _ := rules.Get(ctx, r1); x.Priority != nil {
		t.Fatal("Update não limpou prioridade")
	}
	testkit.Must(t, rules.Delete(ctx, r1))

	st := db.Settings()
	if _, ok, err := st.Get(ctx, "nada"); ok || err != nil {
		t.Fatal("chave inexistente")
	}
	testkit.Must(t, st.SetJSON(ctx, "ui", map[string]int{"page": 25}))
	var v map[string]int
	ok, err := st.GetJSON(ctx, "ui", &v)
	if !ok || err != nil || v["page"] != 25 {
		t.Fatalf("GetJSON: %v %v %v", v, ok, err)
	}
	testkit.Must(t, st.Delete(ctx, "ui"))
	if ok, _ := st.GetJSON(ctx, "ui", &v); ok {
		t.Fatal("Delete")
	}
}

func TestConcurrentReadersAndWriter(t *testing.T) {
	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	folder := newFolder(t, db, acct, "INBOX")
	done := make(chan error, 4)
	for w := 0; w < 2; w++ {
		go func(w int) {
			for i := 0; i < 50; i++ {
				m := &core.Message{AccountID: acct, FolderID: folder, UID: uint32(w*1000 + i + 1), Date: time.Now()}
				if _, _, err := db.Messages().Upsert(ctx, m); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}(w)
	}
	for r := 0; r < 2; r++ {
		go func() {
			for i := 0; i < 50; i++ {
				if _, err := db.Messages().Inbox(ctx, store.InboxQuery{}); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for i := 0; i < 4; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := db.Messages().Count(ctx, 0); n != 100 {
		t.Fatalf("Count = %d", n)
	}
}
