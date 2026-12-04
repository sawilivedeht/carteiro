package mailsync_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-sasl"
	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/mailsync"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/testkit/fakeimap"
)

type staticAuth struct {
	mu    sync.Mutex
	creds map[core.AccountID][2]string
}

func (a *staticAuth) IMAPAuth(_ context.Context, id core.AccountID) (sasl.Client, error) {
	a.mu.Lock()
	c, ok := a.creds[id]
	a.mu.Unlock()
	if !ok {
		return nil, core.ErrNotFound
	}
	return sasl.NewPlainClient("", c[0], c[1]), nil
}

type recordSink struct {
	mu  sync.Mutex
	ids []core.MessageID
}

func (r *recordSink) Ingested(_ context.Context, id core.MessageID) error {
	r.mu.Lock()
	r.ids = append(r.ids, id)
	r.mu.Unlock()
	return nil
}

func (r *recordSink) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.ids)
}

func (r *recordSink) snapshot() []core.MessageID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]core.MessageID(nil), r.ids...)
}

type syncFixture struct {
	db    *store.DB
	blobs *blob.Store
	srv   *fakeimap.Server
	auth  *staticAuth
	sink  *recordSink
	clock *testkit.FakeClock
	accID core.AccountID
	user  string
}

func newFixture(t testing.TB, provider core.Provider) *syncFixture {
	t.Helper()
	db := testkit.TempDB(t, mailsync.Migrations())
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	blobs := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
	srv := fakeimap.Start(t)

	user := "dono@example.com"
	pass := "FAKE-APP-PASS"
	testkit.Must(t, srv.AddUser(user, pass))

	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(now)

	accID, err := db.Accounts().Create(context.Background(), core.Account{
		Address:  user,
		Username: "dono_example.com",
		Provider: provider,
		IMAPHost: srv.Host(),
		IMAPPort: srv.Port(),
		AuthKind: core.AuthAppPassword,
		Enabled:  true,
	})
	testkit.Must(t, err)

	auth := &staticAuth{creds: map[core.AccountID][2]string{accID: {user, pass}}}
	return &syncFixture{
		db:    db,
		blobs: blobs,
		srv:   srv,
		auth:  auth,
		sink:  &recordSink{},
		clock: clk,
		accID: accID,
		user:  user,
	}
}

func (f *syncFixture) newSyncer(opt mailsync.Options) *mailsync.Syncer {
	if opt.TLSConfig == nil {
		opt.TLSConfig = f.srv.TLSConfig()
	}
	if opt.Clock == nil {
		opt.Clock = f.clock
	}
	return mailsync.NewWithAuth(f.db, f.blobs, f.auth, f.sink, opt)
}

func TestInitialWindowThenBackfill(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)
	now := fx.clock.Now()

	// 5 mensagens antigas (> 14 dias) e 3 recentes (<= 14 dias).
	for i := 1; i <= 5; i++ {
		dt := now.AddDate(0, 0, -(30 - i))
		raw := testkit.NewMail().
			Subject(fmt.Sprintf("Antiga %d", i)).
			Date(dt).
			MessageID(fmt.Sprintf("old-%d@example.com", i)).
			Text(fmt.Sprintf("Corpo antigo %d", i)).
			Bytes()
		_, err := fx.srv.Inject(fx.user, "INBOX", raw, dt)
		testkit.Must(t, err)
	}
	for i := 1; i <= 3; i++ {
		dt := now.AddDate(0, 0, -(5 - i))
		raw := testkit.NewMail().
			Subject(fmt.Sprintf("Recente %d", i)).
			Date(dt).
			MessageID(fmt.Sprintf("new-%d@example.com", i)).
			Text(fmt.Sprintf("Corpo recente %d", i)).
			Bytes()
		_, err := fx.srv.Inject(fx.user, "INBOX", raw, dt)
		testkit.Must(t, err)
	}

	s := fx.newSyncer(mailsync.Options{
		InitialDays:      14,
		HistoryBatchSize: 2, // força vários lotes retomáveis
	})

	// Primeira sincronização baixa apenas a janela de 14 dias (3 mensagens).
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.New != 3 {
		t.Fatalf("SyncAccount inicial New = %d, want 3", res.New)
	}
	if fx.sink.count() != 3 {
		t.Fatalf("Sink chamado %d vezes, want 3", fx.sink.count())
	}

	// Confere ordem mais nova -> mais antiga na ingestão inicial (UID 8, 7, 6).
	ids := fx.sink.snapshot()
	m0, err := fx.db.Messages().Get(ctx, ids[0])
	testkit.Must(t, err)
	m2, err := fx.db.Messages().Get(ctx, ids[2])
	testkit.Must(t, err)
	if m0.UID < m2.UID {
		t.Fatalf("esperava ordem mais novo -> mais antigo: primeiro UID=%d, último UID=%d", m0.UID, m2.UID)
	}

	// Primeiro lote de backfill baixa 2 das 5 antigas e ainda não termina.
	bf1, done1, err := s.SyncBackfillBatch(ctx, fx.accID)
	testkit.Must(t, err)
	if bf1.New != 2 || done1 {
		t.Fatalf("backfill lote 1: New=%d done=%v, want 2/false", bf1.New, done1)
	}

	// Restante do backfill completa as outras 3 antigas.
	bfRest, err := s.SyncBackfill(ctx, fx.accID)
	testkit.Must(t, err)
	if bfRest.New != 3 {
		t.Fatalf("backfill restante New=%d, want 3", bfRest.New)
	}

	totalCount := testkit.Ok(fx.db.Messages().Count(ctx, fx.accID))(t)
	if totalCount != 8 {
		t.Fatalf("total no banco = %d, want 8", totalCount)
	}
	if fx.sink.count() != 8 {
		t.Fatalf("Sink total = %d, want 8", fx.sink.count())
	}

	// Verifica FTS5 indexado corretamente.
	hits := testkit.Ok(fx.db.Texts().Search(ctx, "recente", 10))(t)
	if len(hits) != 3 {
		t.Fatalf("FTS hits = %d, want 3", len(hits))
	}

	// Verifica blob decifrável sem ter sido decifrado durante a ingestão.
	rc, err := fx.blobs.Open(ctx, fx.accID, m0.BlobSHA256)
	testkit.Must(t, err)
	rawBlob, err := io.ReadAll(rc)
	_ = rc.Close()
	testkit.Must(t, err)
	if !strings.Contains(string(rawBlob), "Corpo recente") {
		t.Fatalf("blob não contém corpo original")
	}
}

func TestPeekPreservesUnseen(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	raw := testkit.NewMail().Subject("Não lida").Text("Conteúdo").Bytes()
	uid, err := fx.srv.Inject(fx.user, "INBOX", raw, fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{})
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.New != 1 {
		t.Fatalf("New = %d, want 1", res.New)
	}

	flags, err := fx.srv.Flags(fx.user, "INBOX", uid)
	testkit.Must(t, err)
	if slices.Contains(flags, imap.FlagSeen) {
		t.Fatalf("BODY.PEEK[] marcou \\Seen no servidor: %v", flags)
	}
}

func TestTooLargeMetadataOnly(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	big := testkit.NewMail().
		Subject("Anexo gigante").
		Text(strings.Repeat("X", 20_000)).
		Bytes()
	small := testkit.NewMail().
		Subject("Pequena").
		Text("Oi").
		Bytes()
	_, err := fx.srv.Inject(fx.user, "INBOX", big, fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "INBOX", small, fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{MaxMessageBytes: 4096})
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.New != 1 || res.Skipped != 1 {
		t.Fatalf("res = %+v, want New=1 Skipped=1", res)
	}

	folders := testkit.Ok(fx.db.Folders().List(ctx, fx.accID))(t)
	mBig := testkit.Ok(fx.db.Messages().GetByUID(ctx, folders[0].ID, 1))(t)
	if mBig.BlobSHA256 != "" {
		t.Fatalf("mensagem too_large baixou blob: %q", mBig.BlobSHA256)
	}
	if !slices.Contains(mBig.Flags, mailsync.FlagTooLarge) {
		t.Fatalf("flag too_large ausente: %v", mBig.Flags)
	}
	if mBig.Subject != "Anexo gigante" {
		t.Fatalf("metadado Subject perdido: %q", mBig.Subject)
	}
}

func TestUIDValidityChangeInvalidatesAndResyncs(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Original").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{})
	res1, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res1.New != 1 {
		t.Fatalf("res1.New = %d", res1.New)
	}

	// Simula mudança de UIDVALIDITY no servidor com nova mensagem.
	fx.srv.BumpUIDValidity(fx.user, "INBOX")
	_, err = fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Depois da mudança").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	res2, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res2.New != 2 {
		t.Fatalf("após UIDVALIDITY esperava ressincronizar 2 mensagens, got %d", res2.New)
	}

	// A mensagem antiga permaneceu no banco como backup marcada uid_invalid (uid negativo).
	var invalidCount int
	testkit.Must(t, fx.db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mailsync_message_flags WHERE uid_invalid = 1`).Scan(&invalidCount))
	if invalidCount != 1 {
		t.Fatalf("mensagens invalidadas = %d, want 1", invalidCount)
	}
}

func TestRemovedOnServerKeepsLocalBackup(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	uid1, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Fica").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	uid2, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Apagada no servidor").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{DeletedCheckInterval: time.Minute})
	_, err = s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)

	// Remove uid2 no servidor e avança o relógio além do intervalo de checagem.
	testkit.Must(t, fx.srv.DeleteMessage(fx.user, "INBOX", uid2))
	fx.clock.Advance(2 * time.Minute)

	res2, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res2.Deleted != 1 {
		t.Fatalf("res2.Deleted = %d, want 1", res2.Deleted)
	}

	// A cópia local da mensagem removida permanece no banco (backup), só marcada.
	folders := testkit.Ok(fx.db.Folders().List(ctx, fx.accID))(t)
	m1 := testkit.Ok(fx.db.Messages().GetByUID(ctx, folders[0].ID, uint32(uid1)))(t)
	m2 := testkit.Ok(fx.db.Messages().GetByUID(ctx, folders[0].ID, uint32(uid2)))(t)
	if slices.Contains(m1.Flags, mailsync.FlagRemovedOnServer) {
		t.Fatalf("m1 não deveria estar marcada removed_on_server: %v", m1.Flags)
	}
	if !slices.Contains(m2.Flags, mailsync.FlagRemovedOnServer) {
		t.Fatalf("m2 deveria estar marcada removed_on_server: %v", m2.Flags)
	}
	if m2.BlobSHA256 == "" || !fx.blobs.Has(fx.accID, m2.BlobSHA256) {
		t.Fatal("blob da mensagem removida no servidor deveria continuar no backup local")
	}
}

func TestIdempotentSinkOnResync(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	for i := 0; i < 3; i++ {
		_, err := fx.srv.Inject(fx.user, "INBOX",
			testkit.NewMail().Subject(fmt.Sprintf("Msg %d", i)).Bytes(), fx.clock.Now())
		testkit.Must(t, err)
	}

	s := fx.newSyncer(mailsync.Options{})
	res1, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	res2, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	res3, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)

	if res1.New != 3 || res2.New != 0 || res3.New != 0 {
		t.Fatalf("res = %d, %d, %d", res1.New, res2.New, res3.New)
	}
	if fx.sink.count() != 3 {
		t.Fatalf("Sink chamado %d vezes, want 3 (uma vez por mensagem)", fx.sink.count())
	}
}

func TestAuthFailureSetsStatusAndDoesNotLoop(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)
	fx.auth.creds[fx.accID] = [2]string{fx.user, "SENHA-ERRADA"}

	s := fx.newSyncer(mailsync.Options{BackoffBase: 5 * time.Millisecond})

	err := s.Watch(ctx, fx.accID)
	if !errors.Is(err, mailsync.ErrAuthFailed) || !errors.Is(err, core.ErrReauthRequired) {
		t.Fatalf("Watch err = %v, want ErrAuthFailed", err)
	}
	acc := testkit.Ok(fx.db.Accounts().Get(ctx, fx.accID))(t)
	if acc.Status != mailsync.AccountAuthFailed {
		t.Fatalf("account status = %q, want %q", acc.Status, mailsync.AccountAuthFailed)
	}
	if dials := fx.srv.DialCount(); dials > 1 {
		t.Fatalf("Watch repetiu em loop após erro de autenticação (%d conexões)", dials)
	}

	// auth_failed bloqueia novas tentativas (sync manual, backfill, Watch) sem
	// abrir conexão, mesmo depois de a credencial "voltar a funcionar".
	fx.auth.mu.Lock()
	fx.auth.creds[fx.accID] = [2]string{fx.user, "FAKE-APP-PASS"}
	fx.auth.mu.Unlock()
	dialsBefore := fx.srv.DialCount()
	if _, err := s.SyncAccount(ctx, fx.accID); !errors.Is(err, mailsync.ErrAuthFailed) {
		t.Fatalf("SyncAccount em auth_failed = %v, want ErrAuthFailed", err)
	}
	if _, _, err := s.SyncBackfillBatch(ctx, fx.accID); err != nil && !errors.Is(err, mailsync.ErrAuthFailed) {
		t.Fatalf("SyncBackfillBatch em auth_failed = %v", err)
	}
	if err := s.Watch(ctx, fx.accID); !errors.Is(err, mailsync.ErrAuthFailed) {
		t.Fatalf("Watch em auth_failed = %v, want ErrAuthFailed", err)
	}
	if d := fx.srv.DialCount(); d != dialsBefore {
		t.Fatalf("conta em auth_failed abriu %d conexão(ões)", d-dialsBefore)
	}

	// Ação explícita do dono (nova senha → status ativo) libera a conta.
	testkit.Must(t, fx.db.Accounts().SetStatus(ctx, fx.accID, core.AccountActive))
	if _, err := s.SyncAccount(ctx, fx.accID); err != nil {
		t.Fatalf("SyncAccount após reativação: %v", err)
	}
}

func folderByName(t *testing.T, fx *syncFixture, name string) core.Folder {
	t.Helper()
	folders := testkit.Ok(fx.db.Folders().List(context.Background(), fx.accID))(t)
	for _, f := range folders {
		if f.Name == name {
			return f
		}
	}
	t.Fatalf("pasta %q não encontrada em %+v", name, folders)
	return core.Folder{}
}

func TestUIDValidityZeroNeverOverwritesSaved(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Original").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{})
	res1, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res1.New != 1 {
		t.Fatalf("res1.New = %d", res1.New)
	}
	saved := folderByName(t, fx, "INBOX").UIDValidity
	if saved == 0 {
		t.Fatal("UIDVALIDITY real não foi gravada")
	}

	// Servidor passa a anunciar UIDVALIDITY 0: a pasta não é sincronizada e o
	// valor salvo continua intacto.
	fx.srv.ForceUIDValidity(fx.user, "INBOX", 0)
	_, err = fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Durante o zero").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	res2, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res2.New != 0 {
		t.Fatalf("pasta com UIDVALIDITY 0 foi sincronizada: New=%d", res2.New)
	}
	if got := folderByName(t, fx, "INBOX").UIDValidity; got != saved {
		t.Fatalf("UIDVALIDITY salva = %d, want %d (0 nunca sobrescreve)", got, saved)
	}

	// Na sincronização seguinte com uma UIDVALIDITY nova e real, a
	// invalidação ainda dispara (o ataque do relatório não funciona).
	fx.srv.ForceUIDValidity(fx.user, "INBOX", saved+1000)
	res3, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res3.New != 2 {
		t.Fatalf("após nova UIDVALIDITY esperava ressincronizar 2 mensagens, got %d", res3.New)
	}
	var invalidCount int
	testkit.Must(t, fx.db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM mailsync_message_flags WHERE uid_invalid = 1`).Scan(&invalidCount))
	if invalidCount != 1 {
		t.Fatalf("mensagens invalidadas = %d, want 1", invalidCount)
	}
	if got := folderByName(t, fx, "INBOX").UIDValidity; got != saved+1000 {
		t.Fatalf("UIDVALIDITY após invalidação = %d, want %d", got, saved+1000)
	}
}

func TestUIDValidityZeroOnFirstSyncSkipsFolder(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Primeira").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	fx.srv.ForceUIDValidity(fx.user, "INBOX", 0)

	s := fx.newSyncer(mailsync.Options{})
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.New != 0 || fx.sink.count() != 0 {
		t.Fatalf("UIDVALIDITY 0 na primeira sync ingeriu mensagens: %+v", res)
	}
	if got := folderByName(t, fx, "INBOX").UIDValidity; got != 0 {
		t.Fatalf("UIDVALIDITY gravada = %d, want 0 (nunca sincronizada)", got)
	}

	// IDLE na pasta com UIDVALIDITY 0 também recusa e não ingere nada.
	watchCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ws := fx.newSyncer(mailsync.Options{
		Clock:       scheduler.RealClock{},
		BackoffBase: 50 * time.Millisecond,
		BackoffMax:  100 * time.Millisecond,
	})
	_ = ws.Watch(watchCtx, fx.accID)
	if fx.sink.count() != 0 {
		t.Fatalf("Watch ingeriu %d mensagens com UIDVALIDITY 0", fx.sink.count())
	}

	fx.srv.ClearUIDValidity(fx.user, "INBOX")
	res2, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res2.New != 1 {
		t.Fatalf("após UIDVALIDITY válida New = %d, want 1", res2.New)
	}
	if folderByName(t, fx, "INBOX").UIDValidity == 0 {
		t.Fatal("UIDVALIDITY válida não foi gravada")
	}
}

func TestInvalidGrantSingleOAuthCallAcrossSyncsAndRestart(t *testing.T) {
	ctx := testkit.Context(t)

	var tokenCalls atomic.Int32
	oauthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":             "invalid_grant",
			"error_description": "Token has been expired or revoked.",
		})
	}))
	defer oauthSrv.Close()

	db := testkit.TempDB(t, mailsync.Migrations(), secrets.Migrations(), accounts.Migrations())
	vault, err := secrets.Open(filepath.Join(t.TempDir(), "vault"), db)
	testkit.Must(t, err)
	_, err = vault.Init([]byte("FAKE-TEST-MASTER-PASS"))
	testkit.Must(t, err)
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	blobs := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
	srv := fakeimap.Start(t)
	clk := testkit.NewFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))

	oauthCfg := accounts.OAuthConfig{
		ClientID: "FAKE-GMAIL-CLIENT",
		TokenURL: oauthSrv.URL + "/token",
		Scopes:   []string{accounts.ScopeGmailIMAP},
	}
	svc1 := accounts.NewService(db, vault, oauthSrv.Client())
	acct, err := svc1.Add(ctx, accounts.Spec{
		Address:  "revogado@gmail.example",
		Provider: core.ProviderGmail,
		IMAPHost: srv.Host(),
		IMAPPort: srv.Port(),
		AuthKind: core.AuthOAuthGoogle,
		Token: &oauth2.Token{
			AccessToken:  "FAKE-EXPIRED-ACCESS",
			TokenType:    "Bearer",
			RefreshToken: "FAKE-REVOKED-REFRESH",
			Expiry:       time.Now().Add(-time.Hour),
		},
		OAuth: &oauthCfg,
	})
	testkit.Must(t, err)

	newSyncer := func(svc *accounts.Service) *mailsync.Syncer {
		return mailsync.New(db, blobs, svc, &recordSink{}, mailsync.Options{
			TLSConfig:   srv.TLSConfig(),
			Clock:       clk,
			BackoffBase: 5 * time.Millisecond,
		})
	}

	// Sincronizações repetidas no mesmo processo.
	s1 := newSyncer(svc1)
	for i := 0; i < 3; i++ {
		if _, err := s1.SyncAccount(ctx, acct.ID); !errors.Is(err, mailsync.ErrAuthFailed) {
			t.Fatalf("SyncAccount #%d = %v, want ErrAuthFailed", i+1, err)
		}
	}
	got := testkit.Ok(db.Accounts().Get(ctx, acct.ID))(t)
	if got.Status != core.AccountReauth {
		t.Fatalf("status = %q, want %q (markAuthFailed não pode sobrescrever)", got.Status, core.AccountReauth)
	}

	// "Reinício": serviço e syncer novos sobre o mesmo banco e cofre.
	svc2 := accounts.NewService(db, vault, oauthSrv.Client())
	s2 := newSyncer(svc2)
	for i := 0; i < 2; i++ {
		if _, err := s2.SyncAccount(ctx, acct.ID); !errors.Is(err, mailsync.ErrAuthFailed) {
			t.Fatalf("SyncAccount pós-reinício #%d = %v", i+1, err)
		}
	}
	if err := s2.Watch(ctx, acct.ID); !errors.Is(err, mailsync.ErrAuthFailed) {
		t.Fatalf("Watch pós-reinício = %v, want ErrAuthFailed", err)
	}
	if _, _, err := s2.SyncBackfillBatch(ctx, acct.ID); err != nil && !errors.Is(err, mailsync.ErrAuthFailed) {
		t.Fatalf("SyncBackfillBatch pós-reinício = %v", err)
	}

	if n := tokenCalls.Load(); n != 1 {
		t.Fatalf("servidor OAuth chamado %d vezes, want exatamente 1", n)
	}
	if d := srv.DialCount(); d != 0 {
		t.Fatalf("conta sem credencial válida abriu %d conexão(ões) IMAP", d)
	}
	got = testkit.Ok(db.Accounts().Get(ctx, acct.ID))(t)
	if got.Status != core.AccountReauth {
		t.Fatalf("status final = %q, want %q", got.Status, core.AccountReauth)
	}
}

func TestGmailAllMailOnly(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderGmail)

	allMail := "[Gmail]/Todos os e-mails"
	testkit.Must(t, fx.srv.AddFolder(fx.user, allMail, imap.MailboxAttrAll))
	testkit.Must(t, fx.srv.AddFolder(fx.user, "Trabalho"))
	testkit.Must(t, fx.srv.AddFolder(fx.user, "[Gmail]/Lixeira", imap.MailboxAttrTrash))

	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Na INBOX").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, allMail, testkit.NewMail().Subject("No All Mail").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "Trabalho", testkit.NewMail().Subject("Em Trabalho").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{})
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.Folders != 1 || res.New != 1 {
		t.Fatalf("Gmail deveria sincronizar só \\All: %+v", res)
	}
	folders := testkit.Ok(fx.db.Folders().List(ctx, fx.accID))(t)
	if len(folders) != 1 || folders[0].Name != allMail {
		t.Fatalf("pastas sincronizadas = %+v, want [%s]", folders, allMail)
	}
}

func TestOtherProviderExcludesTrashJunkDrafts(t *testing.T) {
	ctx := testkit.Context(t)
	fx := newFixture(t, core.ProviderIMAP)

	testkit.Must(t, fx.srv.AddFolder(fx.user, "Trabalho"))
	testkit.Must(t, fx.srv.AddFolder(fx.user, "Trash", imap.MailboxAttrTrash))
	testkit.Must(t, fx.srv.AddFolder(fx.user, "Spam", imap.MailboxAttrJunk))
	testkit.Must(t, fx.srv.AddFolder(fx.user, "Drafts", imap.MailboxAttrDrafts))

	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Inbox").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "Trabalho", testkit.NewMail().Subject("Trabalho").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "Trash", testkit.NewMail().Subject("Lixo").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "Spam", testkit.NewMail().Subject("Spam").Bytes(), fx.clock.Now())
	testkit.Must(t, err)
	_, err = fx.srv.Inject(fx.user, "Drafts", testkit.NewMail().Subject("Rascunho").Bytes(), fx.clock.Now())
	testkit.Must(t, err)

	s := fx.newSyncer(mailsync.Options{})
	res, err := s.SyncAccount(ctx, fx.accID)
	testkit.Must(t, err)
	if res.Folders != 2 || res.New != 2 {
		t.Fatalf("deveria sincronizar INBOX e Trabalho apenas: %+v", res)
	}
}

func TestWatchIdleNewMessageAndReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	fx := newFixture(t, core.ProviderIMAP)
	_, err := fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Inicial").Bytes(), time.Now().UTC())
	testkit.Must(t, err)

	// Usa relógio real com backoff curto para exercitar IDLE e reconexão de verdade.
	s := fx.newSyncer(mailsync.Options{
		Clock:          scheduler.RealClock{},
		IdleRefresh:    25 * time.Minute,
		ResyncInterval: 15 * time.Minute,
		BackoffBase:    20 * time.Millisecond,
		BackoffMax:     100 * time.Millisecond,
	})

	watchCtx, stopWatch := context.WithCancel(ctx)
	watchDone := make(chan error, 1)
	go func() {
		watchDone <- s.Watch(watchCtx, fx.accID)
	}()

	// Espera sincronização inicial completar.
	testkit.Eventually(t, 5*time.Second, func() bool {
		return fx.sink.count() >= 1
	}, "mensagem inicial ingerida")

	// Aguarda conexão IDLE subir.
	testkit.Eventually(t, 5*time.Second, func() bool {
		return fx.srv.DialCount() >= 2
	}, "conexão IDLE estabelecida")

	// Injeta nova mensagem enquanto está em IDLE; EXISTS deve disparar sync imediato.
	_, err = fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Chegou por IDLE").Bytes(), time.Now().UTC())
	testkit.Must(t, err)

	testkit.Eventually(t, 5*time.Second, func() bool {
		return fx.sink.count() >= 2
	}, "mensagem nova recebida via IDLE")

	// Derruba a conexão ativa e força 1 falha transitória; Watch deve reconectar.
	dialsBefore := fx.srv.DialCount()
	fx.srv.SetFailNext("connect", 1, errors.New("falha transitória simulada"))
	fx.srv.DropConnections()

	testkit.Eventually(t, 5*time.Second, func() bool {
		return fx.srv.DialCount() > dialsBefore+1
	}, "reconexão após queda")

	_, err = fx.srv.Inject(fx.user, "INBOX", testkit.NewMail().Subject("Após reconexão").Bytes(), time.Now().UTC())
	testkit.Must(t, err)

	testkit.Eventually(t, 5*time.Second, func() bool {
		return fx.sink.count() >= 3
	}, "mensagem após reconexão recebida")

	stopWatch()
	if err := <-watchDone; err != nil {
		t.Fatalf("Watch retornou erro no desligamento: %v", err)
	}
}

func BenchmarkSync2000(b *testing.B) {
	const numMsgs = 2000
	body30K := strings.Repeat("Linha típica de e-mail para benchmark de sincronização. ", 520)

	// Monta o servidor uma vez com 2.000 mensagens de ~30 KiB.
	srv := fakeimap.Start(b)
	user := "bench@example.com"
	pass := "FAKE-BENCH-PASS"
	testkit.Must(b, srv.AddUser(user, pass))

	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var totalBytes int64
	for i := 0; i < numMsgs; i++ {
		raw := testkit.NewMail().
			Subject(fmt.Sprintf("Mensagem de benchmark #%d", i)).
			MessageID(fmt.Sprintf("bench-%d@example.com", i)).
			Date(now.Add(-time.Duration(i) * time.Minute)).
			Text(body30K).
			Bytes()
		totalBytes += int64(len(raw))
		_, err := srv.Inject(user, "INBOX", raw, now.Add(-time.Duration(i)*time.Minute))
		testkit.Must(b, err)
	}

	id, err := age.GenerateX25519Identity()
	testkit.Must(b, err)

	b.SetBytes(totalBytes)
	b.ReportAllocs()
	b.ResetTimer()

	for iter := 0; iter < b.N; iter++ {
		b.StopTimer()
		db := testkit.TempDB(b, mailsync.Migrations())
		blobs := blob.New(b.TempDir(), []age.Recipient{id.Recipient()}, id)
		accID, err := db.Accounts().Create(context.Background(), core.Account{
			Address:  user,
			Username: "bench_example.com",
			Provider: core.ProviderIMAP,
			IMAPHost: srv.Host(),
			IMAPPort: srv.Port(),
			AuthKind: core.AuthAppPassword,
			Enabled:  true,
		})
		testkit.Must(b, err)
		auth := &staticAuth{creds: map[core.AccountID][2]string{accID: {user, pass}}}
		s := mailsync.NewWithAuth(db, blobs, auth, nil, mailsync.Options{
			TLSConfig: srv.TLSConfig(),
			Clock:     testkit.NewFakeClock(now),
		})
		b.StartTimer()

		res, err := s.SyncAccount(context.Background(), accID)
		if err != nil {
			b.Fatal(err)
		}
		if res.New != numMsgs {
			b.Fatalf("res.New = %d, want %d", res.New, numMsgs)
		}
	}
}
