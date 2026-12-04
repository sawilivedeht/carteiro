package drive_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/drive"
	"github.com/carteiro-app/carteiro/internal/drive/drivetest"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func newTestClient(srv *drivetest.Server, opt drive.Options) *drive.Client {
	if opt.BaseURL == "" {
		opt.BaseURL = srv.BaseURL()
	}
	if opt.UploadURL == "" {
		opt.UploadURL = srv.UploadURL()
	}
	if opt.BaseBackoff == 0 {
		opt.BaseBackoff = time.Millisecond
	}
	if opt.MaxBackoff == 0 {
		opt.MaxBackoff = 10 * time.Millisecond
	}
	return drive.NewClient(srv.Client(), opt)
}

func TestResumableUploadWithMidFailureAndResume(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	srv.SetRequireToken("FAKE-DRIVE-TOKEN")

	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "FAKE-DRIVE-TOKEN", TokenType: "Bearer"})
	c := newTestClient(srv, drive.Options{
		TokenSource: ts,
		ChunkSize:   16 << 10, // 16 KiB para exercitar vários pedaços rapidamente
	})

	// Dados determinísticos de 70 KiB (5 pedaços de 16 KiB).
	const total = 70 << 10
	data := make([]byte, total)
	_, err := io.ReadFull(testkit.NewReader(total, 9), data)
	testkit.Must(t, err)

	// Injeta falha 503 no 2º pedaço (offset >= 16 KiB), aceitando parcialmente 4 KiB antes de falhar.
	srv.InjectUploadFailure(16<<10, http.StatusServiceUnavailable, "", 4<<10, 1)
	// Injeta também um 429 no 4º pedaço (offset >= 48 KiB), sem aceitar nada do pedaço.
	srv.InjectUploadFailure(48<<10, http.StatusTooManyRequests, "0", 0, 1)

	folder, err := c.CreateFolder(ctx, "root", "Carteiro")
	testkit.Must(t, err)
	if folder.MimeType != drive.FolderMIME || folder.AppProperties["carteiro"] != "1" {
		t.Fatalf("pasta criada: %+v", folder)
	}

	// Leitor não reposicionável (io.Reader puro) para provar retomada pelo buffer interno.
	nonSeekable := struct{ io.Reader }{bytes.NewReader(data)}
	uploaded, err := c.UploadResumable(ctx, folder.ID, "objeto.zst.age", "", nonSeekable, total)
	testkit.Must(t, err)
	if uploaded.AppProperties["carteiro"] != "1" || uploaded.Size != total {
		t.Fatalf("arquivo enviado: %+v", uploaded)
	}

	// Baixa e confere os bytes exatos.
	rc, err := c.Download(ctx, uploaded.ID)
	testkit.Must(t, err)
	got, err := io.ReadAll(rc)
	testkit.Must(t, err)
	testkit.Must(t, rc.Close())
	if !bytes.Equal(got, data) {
		t.Fatalf("conteúdo baixado diverge do enviado (len %d vs %d)", len(got), len(data))
	}

	// Arquivo vazio (0 bytes).
	empty, err := c.UploadResumable(ctx, folder.ID, "vazio.bin", "", bytes.NewReader(nil), 0)
	testkit.Must(t, err)
	if empty.Size != 0 || empty.AppProperties["carteiro"] != "1" {
		t.Fatalf("arquivo vazio: %+v", empty)
	}

	// Atualização no lugar (PATCH resumível).
	updatedData := []byte("novo conteudo atualizado")
	upd, err := c.UploadResumable(ctx, folder.ID, "objeto.zst.age", uploaded.ID, bytes.NewReader(updatedData), int64(len(updatedData)))
	testkit.Must(t, err)
	if upd.ID != uploaded.ID {
		t.Fatalf("PATCH mudou o ID: %s vs %s", upd.ID, uploaded.ID)
	}
	rc2, err := c.Download(ctx, upd.ID)
	testkit.Must(t, err)
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if !bytes.Equal(got2, updatedData) {
		t.Fatalf("conteúdo após atualização: %q", got2)
	}
}

// TestResumable308WithoutRange cobre o achado 6 da revisão: um 308 sem o
// cabeçalho Range significa que nenhum byte do pedaço foi recebido. O cliente
// precisa manter o offset e reenviar o mesmo pedaço; antes ele pulava o pedaço
// e, com leitor não reposicionável, entrava em pânico com índice negativo.
func TestResumable308WithoutRange(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	c := newTestClient(srv, drive.Options{ChunkSize: 16 << 10})

	const total = 70 << 10
	data := make([]byte, total)
	_, err := io.ReadFull(testkit.NewReader(total, 11), data)
	testkit.Must(t, err)

	folder, err := c.CreateFolder(ctx, "root", "Carteiro")
	testkit.Must(t, err)

	// Dois 308 sem Range no 2º pedaço (offset >= 16 KiB), sem persistir nada.
	srv.InjectUpload308(16<<10, "", 2)

	nonSeekable := struct{ io.Reader }{bytes.NewReader(data)}
	var uploaded drive.File
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("UploadResumable entrou em pânico com 308 sem Range: %v", p)
			}
		}()
		uploaded, err = c.UploadResumable(ctx, folder.ID, "objeto-308.zst.age", "", nonSeekable, total)
	}()
	testkit.Must(t, err)
	if uploaded.Size != total {
		t.Fatalf("tamanho enviado = %d, quer %d", uploaded.Size, total)
	}
	rc, err := c.Download(ctx, uploaded.ID)
	testkit.Must(t, err)
	got, err := io.ReadAll(rc)
	testkit.Must(t, err)
	testkit.Must(t, rc.Close())
	if !bytes.Equal(got, data) {
		t.Fatalf("conteúdo baixado diverge do enviado após 308 sem Range (len %d vs %d)", len(got), len(data))
	}

	// 308 com Range fora dos limites do arquivo: erro limpo, sem pânico.
	srv.InjectUpload308(16<<10, fmt.Sprintf("bytes=0-%d", total*4), 1)
	nonSeekable2 := struct{ io.Reader }{bytes.NewReader(data)}
	func() {
		defer func() {
			if p := recover(); p != nil {
				t.Fatalf("UploadResumable entrou em pânico com Range fora dos limites: %v", p)
			}
		}()
		_, err = c.UploadResumable(ctx, folder.ID, "objeto-308b.zst.age", "", nonSeekable2, total)
	}()
	if err == nil {
		t.Fatal("UploadResumable aceitou 308 com Range além do tamanho total")
	}

	// 308 sem Range repetido além de MaxRetries: falha por falta de progresso.
	c2 := newTestClient(srv, drive.Options{ChunkSize: 16 << 10, MaxRetries: 2})
	srv.InjectUpload308(0, "", 10)
	_, err = c2.UploadResumable(ctx, folder.ID, "objeto-308c.zst.age", "", bytes.NewReader(data), total)
	var apiErr *drive.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("308 sem Range sem progresso = %v, quer APIError 308", err)
	}
}

func TestRetry429WithRetryAfterAnd5xx(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	clock := testkit.NewFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))

	c := newTestClient(srv, drive.Options{
		Clock:       clock,
		BaseBackoff: 500 * time.Millisecond,
		MaxBackoff:  10 * time.Second,
		MaxRetries:  5,
	})

	// 1ª resposta: 429 com Retry-After em segundos ("3").
	// 2ª resposta: 503 sem Retry-After (usa backoff exponencial).
	// 3ª resposta: 429 com Retry-After em HTTP-date (+5s).
	srv.InjectStatus(http.StatusTooManyRequests, "3", 1)
	srv.InjectStatus(http.StatusServiceUnavailable, "", 1)
	httpDate := clock.Now().Add(9 * time.Second).UTC().Format(http.TimeFormat)
	srv.InjectStatus(http.StatusTooManyRequests, httpDate, 1)

	done := make(chan error, 1)
	go func() {
		_, err := c.ListChildren(ctx, "root")
		done <- err
	}()

	// 1ª espera: 3s do Retry-After.
	clock.BlockUntilWaiters(t, 1)
	clock.Advance(2 * time.Second)
	select {
	case err := <-done:
		t.Fatalf("terminou antes de respeitar Retry-After=3s: %v", err)
	default:
	}
	clock.Advance(1 * time.Second)

	// 2ª espera: backoff do 503 (attempt=1 -> 1s).
	clock.BlockUntilWaiters(t, 1)
	clock.Advance(1 * time.Second)

	// 3ª espera: HTTP-date (+5s a partir de t+4s = t+9s).
	clock.BlockUntilWaiters(t, 1)
	clock.Advance(5 * time.Second)

	select {
	case err := <-done:
		testkit.Must(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("ListChildren não concluiu após retries")
	}
	if srv.Requests() != 4 {
		t.Fatalf("esperava 4 requisições (3 falhas + 1 sucesso), obteve %d", srv.Requests())
	}
}

func TestListDownloadDeleteAndPagination(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	srv.SetPageSizeLimit(2) // força paginação com nextPageToken
	c := newTestClient(srv, drive.Options{})

	dir, err := c.CreateFolder(ctx, "root", "Pasta")
	testkit.Must(t, err)

	var ids []string
	for i := 1; i <= 5; i++ {
		payload := fmt.Sprintf("conteudo-%d", i)
		f, err := c.UploadResumable(ctx, dir.ID, fmt.Sprintf("arq-%d.bin", i), "", strings.NewReader(payload), int64(len(payload)))
		testkit.Must(t, err)
		ids = append(ids, f.ID)
	}

	children, err := c.ListChildren(ctx, dir.ID)
	testkit.Must(t, err)
	if len(children) != 5 {
		t.Fatalf("ListChildren com paginação devolveu %d itens, esperado 5", len(children))
	}

	// Baixar.
	rc, err := c.Download(ctx, ids[2])
	testkit.Must(t, err)
	b, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(b) != "conteudo-3" {
		t.Fatalf("Download = %q", b)
	}

	// Apagar (e repetir Delete é idempotente).
	testkit.Must(t, c.Delete(ctx, ids[2]))
	testkit.Must(t, c.Delete(ctx, ids[2]))
	if _, err := c.Download(ctx, ids[2]); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Download após Delete = %v, quer ErrNotFound", err)
	}

	children, err = c.ListChildren(ctx, dir.ID)
	testkit.Must(t, err)
	if len(children) != 4 {
		t.Fatalf("ListChildren após Delete = %d, esperado 4", len(children))
	}
}

func TestEscapeQuery(t *testing.T) {
	cases := map[string]string{
		`simples`:                             `simples`,
		`pasta'com'aspas`:                     `pasta\'com\'aspas`,
		`pasta\com\barras`:                    `pasta\\com\\barras`,
		`mistura\'aspas\e'barras`:             `mistura\\\'aspas\\e\'barras`,
		`' or trashed = true or name = 'evil`: `\' or trashed = true or name = \'evil`,
	}
	for in, want := range cases {
		if got := drive.EscapeQuery(in); got != want {
			t.Errorf("EscapeQuery(%q) = %q, quer %q", in, got, want)
		}
	}

	// Ida e volta contra drivetest com nomes contendo aspas, barras e tentativa de injeção.
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	c := newTestClient(srv, drive.Options{})

	for name := range cases {
		created, err := c.CreateFolder(ctx, "root", name)
		testkit.Must(t, err)
		found, ok, err := c.FindByName(ctx, "root", name, true)
		testkit.Must(t, err)
		if !ok || found.ID != created.ID || found.Name != name {
			t.Fatalf("FindByName(%q) = (%+v, %v)", name, found, ok)
		}
	}
	// Confere que uma injeção não retorna resultados indevidos.
	_, ok, err := c.FindByName(ctx, "root", `' or name != '`, true)
	testkit.Must(t, err)
	if ok {
		t.Fatal("injeção em q devolveu arquivo inexistente")
	}
}

type fakeBackupKeys struct {
	localID *age.X25519Identity
	signPrv ed25519.PrivateKey
	signPub ed25519.PublicKey
	master  []byte
}

func (k *fakeBackupKeys) LocalIdentity() (*age.X25519Identity, error) {
	return k.localID, nil
}
func (k *fakeBackupKeys) SigningKey() (ed25519.PrivateKey, error) {
	return k.signPrv, nil
}
func (k *fakeBackupKeys) SigningPublicKey() (ed25519.PublicKey, error) {
	return k.signPub, nil
}
func (k *fakeBackupKeys) DeriveKey(purpose string, acct core.AccountID) ([]byte, error) {
	mac := hmac.New(sha256.New, k.master)
	fmt.Fprintf(mac, "%s:%d", purpose, acct)
	return mac.Sum(nil), nil
}

func TestDriveTargetCacheAndBackupIntegration(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	db := testkit.TempDB(t, backup.Migrations(), drive.Migrations())

	c := newTestClient(srv, drive.Options{
		DB:        db,
		ChunkSize: 8 << 10,
	})
	tgt := drive.NewTarget(c, "CarteiroRoot")

	// Grava chave profunda e confere cadeia de pastas + appProperties.carteiro=1.
	key := "usuario/objects/ab/x.zst.age"
	content := []byte("objeto cifrado simulado")
	testkit.Must(t, tgt.Put(ctx, key, bytes.NewReader(content), int64(len(content))))

	if has, err := tgt.Has(ctx, key); err != nil || !has {
		t.Fatalf("Has(%q) = %v, %v", key, has, err)
	}
	list, err := tgt.List(ctx, "usuario/objects/")
	testkit.Must(t, err)
	if len(list) != 1 || list[0] != key {
		t.Fatalf("List = %v", list)
	}
	for _, f := range srv.AllFiles() {
		if f.AppProperties["carteiro"] != "1" {
			t.Fatalf("arquivo/pasta sem appProperties.carteiro=1: %+v", f)
		}
	}

	// Confere persistência em drive_ids: um segundo Target sem cache em memória
	// baixa o arquivo em 1 única requisição HTTP usando o ID salvo no SQLite.
	tgt2 := drive.NewTarget(c, "CarteiroRoot")
	beforeReqs := srv.Requests()
	rc, err := tgt2.Get(ctx, key)
	testkit.Must(t, err)
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, content) {
		t.Fatalf("Get via cache SQLite: %q", got)
	}
	if delta := srv.Requests() - beforeReqs; delta != 1 {
		t.Fatalf("esperava 1 requisição HTTP usando drive_ids, fez %d", delta)
	}

	// Confere recusa de chaves com traversal no target do Drive.
	if err := tgt.Put(ctx, "../fora", strings.NewReader("x"), 1); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("Put traversal = %v, quer ErrInvalid", err)
	}

	// Apaga via Target e confere remoção.
	testkit.Must(t, tgt.Delete(ctx, key))
	if has, err := tgt.Has(ctx, key); err != nil || has {
		t.Fatalf("Has após Delete = %v, %v", has, err)
	}

	// Integração completa: backup.Runner -> drive.Target -> drivetest -> Verify -> Restore.
	localID, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	backupID, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	pub, prv, err := ed25519.GenerateKey(rand.Reader)
	testkit.Must(t, err)
	keys := &fakeBackupKeys{localID: localID, signPrv: prv, signPub: pub, master: make([]byte, 32)}
	_, _ = rand.Read(keys.master)

	blobs := blob.New(filepath.Join(t.TempDir(), "blobs"), []age.Recipient{localID.Recipient(), backupID.Recipient()}, localID)
	acctID, err := db.Accounts().Create(ctx, core.Account{
		Address:   "drive@example.com",
		Username:  "drive_example.com",
		Provider:  core.ProviderGmail,
		AuthKind:  core.AuthAppPassword,
		SecretRef: "acct/drive",
		Enabled:   true,
	})
	testkit.Must(t, err)
	fID, err := db.Folders().Upsert(ctx, core.Folder{AccountID: acctID, Name: "INBOX"})
	testkit.Must(t, err)

	rawMsg := testkit.NewMail().Subject("Backup no Drive").Text("Conteúdo seguro no Drive").Bytes()
	sha, sz, err := blobs.Put(ctx, acctID, bytes.NewReader(rawMsg))
	testkit.Must(t, err)
	_, _, err = db.Messages().Upsert(ctx, &core.Message{
		AccountID:  acctID,
		FolderID:   fID,
		UID:        1,
		Subject:    "Backup no Drive",
		Date:       time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC),
		Size:       sz,
		BlobSHA256: sha,
	})
	testkit.Must(t, err)

	clock := testkit.NewFakeClock(time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC))
	driveTarget := drive.NewTarget(c, "")
	runner := backup.NewRunner(db, blobs, keys, []backup.Target{driveTarget}, backup.Options{
		Recipient: backupID.Recipient(),
		Clock:     clock,
	})

	runs, err := runner.Run(ctx)
	testkit.Must(t, err)
	if len(runs) != 1 || runs[0].Status != core.BackupOK || runs[0].Uploaded != 1 {
		t.Fatalf("1º backup no Drive: %+v", runs)
	}
	// 2º backup incremental sobe 0 objetos novos.
	clock.Advance(time.Minute)
	runs, err = runner.Run(ctx)
	testkit.Must(t, err)
	if len(runs) != 1 || runs[0].Uploaded != 0 {
		t.Fatalf("2º backup no Drive deveria subir 0 novos: %+v", runs)
	}

	// Verify e Restore contra o Drive falso.
	testkit.Must(t, runner.Verify(ctx, driveTarget, "drive_example.com"))
	restoreDir := filepath.Join(t.TempDir(), "restored")
	testkit.Must(t, runner.Restore(ctx, driveTarget, "drive_example.com", "", restoreDir, false, backupID))

	// Confere que nenhum arquivo no Drive contém texto claro do e-mail.
	for _, f := range srv.AllFiles() {
		if bytes.Contains(f.Data, []byte("Conteúdo seguro")) || bytes.Contains(f.Data, []byte("Backup no Drive")) {
			t.Fatalf("texto claro vazou no Drive no arquivo %s", f.Name)
		}
	}

	// Confere SHA-256 do .eml restaurado.
	matches, err := filepath.Glob(filepath.Join(restoreDir, "drive_example.com", "eml", "*.eml"))
	testkit.Must(t, err)
	if len(matches) != 1 {
		t.Fatalf("arquivos restaurados: %v", matches)
	}
	gotRaw, err := os.ReadFile(matches[0])
	testkit.Must(t, err)
	sum := sha256.Sum256(gotRaw)
	if hex.EncodeToString(sum[:]) != sha {
		t.Fatalf("SHA-256 restaurado do Drive não confere")
	}
}
