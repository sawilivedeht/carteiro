package backup_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

type fakeKeys struct {
	localID *age.X25519Identity
	signPrv ed25519.PrivateKey
	signPub ed25519.PublicKey
	master  []byte
}

func newFakeKeys(t testing.TB) *fakeKeys {
	t.Helper()
	localID, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	pub, prv, err := ed25519.GenerateKey(rand.Reader)
	testkit.Must(t, err)
	master := make([]byte, 32)
	_, err = rand.Read(master)
	testkit.Must(t, err)
	return &fakeKeys{
		localID: localID,
		signPrv: prv,
		signPub: pub,
		master:  master,
	}
}

func (k *fakeKeys) LocalIdentity() (*age.X25519Identity, error) {
	return k.localID, nil
}

func (k *fakeKeys) SigningKey() (ed25519.PrivateKey, error) {
	return k.signPrv, nil
}

func (k *fakeKeys) SigningPublicKey() (ed25519.PublicKey, error) {
	return k.signPub, nil
}

func (k *fakeKeys) DeriveKey(purpose string, acct core.AccountID) ([]byte, error) {
	mac := hmac.New(sha256.New, k.master)
	fmt.Fprintf(mac, "%s:%d", purpose, acct)
	return mac.Sum(nil), nil
}

type env struct {
	db        *store.DB
	blobs     *blob.Store
	keys      *fakeKeys
	backupID  *age.X25519Identity
	clock     *testkit.FakeClock
	localRoot string
	target    backup.Target
}

func newEnv(t testing.TB, start time.Time) *env {
	t.Helper()
	db := testkit.TempDB(t, backup.Migrations())
	keys := newFakeKeys(t)
	backupID, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	blobs := blob.New(
		filepath.Join(t.TempDir(), "blobs"),
		[]age.Recipient{keys.localID.Recipient(), backupID.Recipient()},
		keys.localID,
	)
	localRoot := filepath.Join(t.TempDir(), "local-backup")
	return &env{
		db:        db,
		blobs:     blobs,
		keys:      keys,
		backupID:  backupID,
		clock:     testkit.NewFakeClock(start),
		localRoot: localRoot,
		target:    backup.NewLocalTarget(localRoot),
	}
}

func (e *env) newRunner(targets []backup.Target, opt backup.Options) *backup.Runner {
	if opt.Recipient == nil {
		opt.Recipient = e.backupID.Recipient()
	}
	if opt.Clock == nil {
		opt.Clock = e.clock
	}
	return backup.NewRunner(e.db, e.blobs, e.keys, targets, opt)
}

func (e *env) addAccount(t testing.TB, addr string) core.Account {
	t.Helper()
	ctx := context.Background()
	user, err := core.UsernameFromAddress(addr)
	testkit.Must(t, err)
	acct := core.Account{
		Address:   addr,
		Username:  user,
		Provider:  core.ProviderGmail,
		IMAPHost:  "imap.gmail.com",
		AuthKind:  core.AuthAppPassword,
		SecretRef: "acct/" + user,
		Enabled:   true,
	}
	id, err := e.db.Accounts().Create(ctx, acct)
	testkit.Must(t, err)
	acct.ID = id
	return acct
}

func (e *env) addMessage(t testing.TB, acct core.AccountID, folderID int64, uid uint32, raw []byte, subject, category string, date time.Time, atts []store.Attachment) (core.MessageID, string) {
	t.Helper()
	ctx := context.Background()
	sha, size, err := e.blobs.Put(ctx, acct, bytes.NewReader(raw))
	testkit.Must(t, err)
	msg := &core.Message{
		AccountID:       acct,
		FolderID:        folderID,
		UID:             uid,
		MessageIDHeader: fmt.Sprintf("<msg-%d-%d@carteiro.test>", acct, uid),
		Subject:         subject,
		Date:            date,
		Size:            size,
		Flags:           []string{`\Seen`},
		Labels:          []string{"INBOX"},
		HasAttachments:  len(atts) > 0,
		BlobSHA256:      sha,
	}
	msgID, _, err := e.db.Messages().Upsert(ctx, msg)
	testkit.Must(t, err)
	if category != "" {
		_, err = e.db.Classifications().Put(ctx, core.Classification{
			MessageID: msgID,
			Category:  category,
			Priority:  core.PriorityNormal,
			Source:    core.SourceHeuristic,
		})
		testkit.Must(t, err)
	}
	if len(atts) > 0 {
		testkit.Must(t, e.db.Attachments().Replace(ctx, msgID, atts))
	}
	return msgID, sha
}

type failingTarget struct {
	name string
	err  error
}

func (f failingTarget) Name() string {
	return f.name
}

func (f failingTarget) Has(context.Context, string) (bool, error) {
	return false, f.err
}

func (f failingTarget) Put(context.Context, string, io.Reader, int64) error {
	return f.err
}

func (f failingTarget) Get(context.Context, string) (io.ReadCloser, error) {
	return nil, f.err
}

func (f failingTarget) List(context.Context, string) ([]string, error) {
	return nil, f.err
}

func (f failingTarget) Delete(context.Context, string) error {
	return f.err
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestLocalRoundTrip(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "joao@example.com")
	folderID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	wantSHA := make(map[string][]byte)
	pdfData := []byte("%PDF-1.4 boleto de teste")
	for i := 1; i <= 5; i++ {
		subj := fmt.Sprintf("Fatura de novembro #%d", i)
		mb := testkit.NewMail().
			Subject(subj).
			Date(time.Date(2026, 11, i, 9, 0, 0, 0, time.UTC)).
			Text(fmt.Sprintf("Corpo da mensagem %d", i))
		var atts []store.Attachment
		if i == 1 {
			mb.Attach("boleto-nov.pdf", "application/pdf", pdfData)
			atts = []store.Attachment{{PartPath: "2", Filename: "boleto-nov.pdf", MIME: "application/pdf", Size: int64(len(pdfData))}}
		}
		raw := mb.Bytes()
		_, sha := e.addMessage(t, acct.ID, folderID, uint32(i), raw, subj, "financas", time.Date(2026, 11, i, 9, 0, 0, 0, time.UTC), atts)
		wantSHA[sha] = raw
	}

	var gotResults []core.BackupRun
	badTarget := failingTarget{name: "broken", err: errors.New("rede fora")}
	runner := e.newRunner([]backup.Target{badTarget, e.target}, backup.Options{
		OnResult: func(run core.BackupRun) {
			gotResults = append(gotResults, run)
		},
	})

	// 1ª execução: destino quebrado falha, mas local conclui e sobe os 5 objetos.
	runs, err := runner.Run(ctx)
	if err == nil {
		t.Fatal("esperava erro parcial do destino quebrado")
	}
	if len(runs) != 2 || len(gotResults) != 2 {
		t.Fatalf("runs=%d onResult=%d", len(runs), len(gotResults))
	}
	if runs[0].Status != core.BackupFailed || runs[1].Status != core.BackupOK {
		t.Fatalf("status inesperados: %+v", runs)
	}
	if runs[1].Objects != 5 || runs[1].Uploaded != 5 || runs[1].Seq != 1 {
		t.Fatalf("1ª execução: %+v", runs[1])
	}

	// 2ª execução sem novidades: sobe 0 objetos novos.
	runnerLocal := e.newRunner([]backup.Target{e.target}, backup.Options{})
	e.clock.Advance(time.Minute)
	runs, err = runnerLocal.Run(ctx)
	testkit.Must(t, err)
	if len(runs) != 1 || runs[0].Uploaded != 0 || runs[0].Objects != 5 || runs[0].Seq != 2 {
		t.Fatalf("2ª execução deveria subir 0 novos: %+v", runs)
	}

	// Acrescenta 10 mensagens novas: 3ª execução sobe exatamente 10 objetos.
	for i := 6; i <= 15; i++ {
		subj := fmt.Sprintf("Assunto extra %d", i)
		raw := testkit.NewMail().Subject(subj).Text(fmt.Sprintf("Mensagem nova %d", i)).Bytes()
		_, sha := e.addMessage(t, acct.ID, folderID, uint32(i), raw, subj, "trabalho", time.Date(2026, 11, i, 12, 0, 0, 0, time.UTC), nil)
		wantSHA[sha] = raw
	}
	e.clock.Advance(time.Minute)
	runs, err = runnerLocal.Run(ctx)
	testkit.Must(t, err)
	if len(runs) != 1 || runs[0].Uploaded != 10 || runs[0].Objects != 15 || runs[0].Seq != 3 {
		t.Fatalf("3ª execução deveria subir 10 novos: %+v", runs)
	}

	// Restauração bruta usando a identidade OFFLINE de backup.
	rawDest := filepath.Join(t.TempDir(), "restore-raw")
	testkit.Must(t, runnerLocal.Restore(ctx, e.target, acct.Username, "", rawDest, false, e.backupID))
	rawGot := make(map[string]bool)
	err = filepath.WalkDir(filepath.Join(rawDest, acct.Username, "eml"), func(p string, d fs.DirEntry, wErr error) error {
		testkit.Must(t, wErr)
		if d.IsDir() {
			if runtime.GOOS != "windows" {
				fi, _ := d.Info()
				if fi.Mode().Perm() != 0o700 {
					t.Errorf("dir %s com modo %o", p, fi.Mode().Perm())
				}
			}
			return nil
		}
		if runtime.GOOS != "windows" {
			fi, _ := d.Info()
			if fi.Mode().Perm() != 0o600 {
				t.Errorf("arquivo %s com modo %o", p, fi.Mode().Perm())
			}
		}
		b, rErr := os.ReadFile(p)
		testkit.Must(t, rErr)
		rawGot[sha256Hex(b)] = true
		return nil
	})
	testkit.Must(t, err)
	if len(rawGot) != len(wantSHA) {
		t.Fatalf("restauração bruta: %d arquivos, esperado %d", len(rawGot), len(wantSHA))
	}
	for sha := range wantSHA {
		if !rawGot[sha] {
			t.Fatalf("sha %s faltando na restauração bruta", sha)
		}
	}

	// Restauração legível usando a identidade LOCAL.
	readDest := filepath.Join(t.TempDir(), "restore-readable")
	testkit.Must(t, runnerLocal.Restore(ctx, e.target, acct.Username, "", readDest, true, e.keys.localID))
	readGot := make(map[string]bool)
	var foundPDF []byte
	err = filepath.WalkDir(filepath.Join(readDest, acct.Username), func(p string, d fs.DirEntry, wErr error) error {
		testkit.Must(t, wErr)
		if d.IsDir() {
			return nil
		}
		b, rErr := os.ReadFile(p)
		testkit.Must(t, rErr)
		switch {
		case strings.HasSuffix(p, ".eml"):
			readGot[sha256Hex(b)] = true
		case strings.HasSuffix(p, "boleto-nov.pdf"):
			if !strings.Contains(p, filepath.Join("financas", "2026-11", "anexos")) {
				t.Errorf("caminho do anexo inesperado: %s", p)
			}
			foundPDF = b
		}
		return nil
	})
	testkit.Must(t, err)
	if len(readGot) != len(wantSHA) {
		t.Fatalf("restauração legível: %d .eml, esperado %d", len(readGot), len(wantSHA))
	}
	for sha := range wantSHA {
		if !readGot[sha] {
			t.Fatalf("sha %s faltando na restauração legível", sha)
		}
	}
	if !bytes.Equal(foundPDF, pdfData) {
		t.Fatalf("anexo restaurado não confere: %q", foundPDF)
	}
}

func TestRetentionAndOrphanGC10Weeks(t *testing.T) {
	ctx := testkit.Context(t)
	// Segunda-feira 2026-01-05 (semana 2 de jan).
	e := newEnv(t, time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "maria@example.com")
	folderID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{
		KeepWeekly:  4,
		KeepMonthly: 3,
	})

	// Mensagem permanente presente em todas as semanas.
	_, permanentSHA := e.addMessage(t, acct.ID, folderID, 1,
		testkit.NewMail().Subject("Permanente").Text("fica sempre").Bytes(),
		"Permanente", "pessoal", e.clock.Now(), nil)

	// Mensagem exclusiva da semana 1 (será apagada na semana 2 -> vira órfã quando W1 expirar).
	w1MsgID, w1SHA := e.addMessage(t, acct.ID, folderID, 2,
		testkit.NewMail().Subject("So semana 1").Text("expira na retencao").Bytes(),
		"So semana 1", "outros", e.clock.Now(), nil)

	var w4MsgID core.MessageID
	var w4SHA string

	for week := 1; week <= 10; week++ {
		if week == 2 {
			testkit.Must(t, e.db.Messages().Delete(ctx, w1MsgID))
		}
		if week == 4 {
			// Última semana de janeiro (2026-01-26) -> mantida pelo mensal de janeiro!
			w4MsgID, w4SHA = e.addMessage(t, acct.ID, folderID, 3,
				testkit.NewMail().Subject("Mensal janeiro").Text("guardada em janeiro").Bytes(),
				"Mensal janeiro", "financas", e.clock.Now(), nil)
		}
		if week == 5 {
			testkit.Must(t, e.db.Messages().Delete(ctx, w4MsgID))
		}

		runs, runErr := runner.Run(ctx)
		testkit.Must(t, runErr)
		if len(runs) != 1 || runs[0].Status != core.BackupOK {
			t.Fatalf("semana %d falhou: %+v", week, runs)
		}
		if week < 10 {
			e.clock.Advance(7 * 24 * time.Hour)
		}
	}

	// Após 10 semanas (5 jan .. 9 mar):
	// Semanais (4): W10 (09/03), W9 (02/03), W8 (23/02), W7 (16/02)
	// Mensais  (3): Mar (W10), Fev (W8), Jan (W4 = 26/01)
	// União: 5 snapshots mantidos.
	snaps, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/")
	testkit.Must(t, err)
	if len(snaps) != 5 {
		t.Fatalf("esperava 5 snapshots mantidos após 10 semanas, obteve %d: %v", len(snaps), snaps)
	}
	metas, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/meta/")
	testkit.Must(t, err)
	if len(metas) != 5 {
		t.Fatalf("esperava 5 arquivos de meta mantidos, obteve %d: %v", len(metas), metas)
	}

	// Confere coleta de órfãos: objeto exclusivo de W1 foi removido; permanente e W4 (mensal jan) continuam.
	dedupKey, err := e.keys.DeriveKey("backup-dedup", acct.ID)
	testkit.Must(t, err)
	hmacOf := func(shaHex string) string {
		raw, _ := hex.DecodeString(shaHex)
		m := hmac.New(sha256.New, dedupKey)
		m.Write(raw)
		return hex.EncodeToString(m.Sum(nil))
	}
	objKey := func(h string) string {
		return fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, h[:2], h)
	}

	if has, _ := e.target.Has(ctx, objKey(hmacOf(w1SHA))); has {
		t.Fatal("objeto órfão da semana 1 não foi coletado")
	}
	if has, _ := e.target.Has(ctx, objKey(hmacOf(w4SHA))); !has {
		t.Fatal("objeto do snapshot mensal de janeiro (W4) foi apagado indevidamente")
	}
	if has, _ := e.target.Has(ctx, objKey(hmacOf(permanentSHA))); !has {
		t.Fatal("objeto permanente foi apagado indevidamente")
	}

	// Avança mais 8 semanas (até maio): janeiro sai dos 3 mensais e o objeto de W4 é coletado.
	for i := 0; i < 8; i++ {
		e.clock.Advance(7 * 24 * time.Hour)
		_, runErr := runner.Run(ctx)
		testkit.Must(t, runErr)
	}
	if has, _ := e.target.Has(ctx, objKey(hmacOf(w4SHA))); has {
		t.Fatal("objeto de janeiro deveria ter sido coletado após expirar dos 3 mensais")
	}
}

func TestTamperingRejected(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC))
	acctA := e.addAccount(t, "alice@example.com")
	acctB := e.addAccount(t, "bob@example.com")
	fA, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acctA.ID, Name: "INBOX"})
	testkit.Must(t, err)
	fB, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acctB.ID, Name: "INBOX"})
	testkit.Must(t, err)

	e.addMessage(t, acctA.ID, fA, 1, testkit.NewMail().Subject("Msg A").Text("segredo A").Bytes(), "Msg A", "pessoal", e.clock.Now(), nil)
	e.addMessage(t, acctB.ID, fB, 1, testkit.NewMail().Subject("Msg B").Text("segredo B").Bytes(), "Msg B", "pessoal", e.clock.Now(), nil)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	// Guarda snapshot seq=1 da conta A para testar rollback mais tarde.
	snapsA1, err := e.target.List(ctx, "Carteiro/"+acctA.Username+"/snapshots/")
	testkit.Must(t, err)
	if len(snapsA1) != 1 {
		t.Fatalf("snapshots A: %v", snapsA1)
	}
	snap1Key := snapsA1[0]
	snap1Bytes := readTargetBytes(t, e.target, snap1Key)

	// Roda 2ª vez (seq=2) para avançar o último seq visto localmente.
	e.clock.Advance(time.Hour)
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	snapsA2, err := e.target.List(ctx, "Carteiro/"+acctA.Username+"/snapshots/")
	testkit.Must(t, err)
	snap2Key := snapsA2[len(snapsA2)-1]
	snap2Bytes := readTargetBytes(t, e.target, snap2Key)

	// 1) 1 bit adulterado no texto cifrado do manifesto (payload e cabeçalho age).
	badCipher := bytes.Clone(snap2Bytes)
	badCipher[len(badCipher)/2] ^= 0x01
	writeTargetBytes(t, e.target, snap2Key, badCipher)
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com 1 bit no texto cifrado = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com 1 bit no texto cifrado = %v, quer ErrInvalidSignature", err)
	}
	badHeader := bytes.Clone(snap2Bytes)
	badHeader[0] ^= 0x01
	writeTargetBytes(t, e.target, snap2Key, badHeader)
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com 1 bit no cabeçalho age = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com 1 bit no cabeçalho age = %v, quer ErrInvalidSignature", err)
	}

	// Decifra o envelope de snap2 para adulterar 1 bit no corpo e na assinatura (mantendo age válido).
	plainEnv := decryptAge(t, snap2Bytes, e.backupID)
	var envObj backup.ManifestEnvelope
	testkit.Must(t, json.Unmarshal(plainEnv, &envObj))

	// 2) 1 bit adulterado no corpo JSON (re-cifrado com age válido).
	tamperedBodyEnv := envObj
	tamperedBody := bytes.Clone(envObj.Body)
	tamperedBody[len(tamperedBody)-2] ^= 0x01
	tamperedBodyEnv.Body = tamperedBody
	bBody, _ := json.Marshal(tamperedBodyEnv)
	writeTargetBytes(t, e.target, snap2Key, encryptAge(t, bBody, e.backupID.Recipient(), e.keys.localID.Recipient()))
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com 1 bit no corpo = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com 1 bit no corpo = %v, quer ErrInvalidSignature", err)
	}

	// 2b) JSON corrompido não vazio dentro de age válido.
	writeTargetBytes(t, e.target, snap2Key, encryptAge(t, []byte(`{"body":`), e.backupID.Recipient(), e.keys.localID.Recipient()))
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com JSON corrompido = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com JSON corrompido = %v, quer ErrInvalidSignature", err)
	}

	// 2c) 1 bit adulterado dentro de campo válido do corpo JSON (JSON sintaticamente válido, assinatura inválida).
	subjIdx := bytes.Index(envObj.Body, []byte("Msg A"))
	if subjIdx < 0 {
		t.Fatalf("corpo do manifesto sem assunto esperado: %s", envObj.Body)
	}
	validTamperedBody := bytes.Clone(envObj.Body)
	validTamperedBody[subjIdx] ^= 0x01 // 'M' -> 'L', mantém JSON válido
	validTamperedEnv := envObj
	validTamperedEnv.Body = validTamperedBody
	bValidBody, err := json.Marshal(validTamperedEnv)
	testkit.Must(t, err)
	writeTargetBytes(t, e.target, snap2Key, encryptAge(t, bValidBody, e.backupID.Recipient(), e.keys.localID.Recipient()))
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com 1 bit válido no corpo = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com 1 bit válido no corpo = %v, quer ErrInvalidSignature", err)
	}

	// 3) 1 bit adulterado na assinatura Ed25519 (re-cifrado com age válido).
	sigRaw, err := base64.StdEncoding.DecodeString(envObj.Sig)
	testkit.Must(t, err)
	sigRaw[0] ^= 0x01
	tamperedSigEnv := envObj
	tamperedSigEnv.Sig = base64.StdEncoding.EncodeToString(sigRaw)
	bSig, _ := json.Marshal(tamperedSigEnv)
	writeTargetBytes(t, e.target, snap2Key, encryptAge(t, bSig, e.backupID.Recipient(), e.keys.localID.Recipient()))
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com 1 bit na assinatura = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com 1 bit na assinatura = %v, quer ErrInvalidSignature", err)
	}

	// 4) Troca de manifesto válido da conta B na pasta da conta A.
	snapsB, err := e.target.List(ctx, "Carteiro/"+acctB.Username+"/snapshots/")
	testkit.Must(t, err)
	snapBBytes := readTargetBytes(t, e.target, snapsB[len(snapsB)-1])
	writeTargetBytes(t, e.target, snap2Key, snapBBytes)
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrAccountMismatch) {
		t.Fatalf("Verify com manifesto de outra conta = %v, quer ErrAccountMismatch", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrAccountMismatch) {
		t.Fatalf("Restore com manifesto de outra conta = %v, quer ErrAccountMismatch", err)
	}

	// 5) Rollback de seq: remove snap2 e deixa apenas snap1 (seq=1 < last_seq=2).
	testkit.Must(t, e.target.Delete(ctx, snap2Key))
	writeTargetBytes(t, e.target, snap1Key, snap1Bytes)
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrRollback) {
		t.Fatalf("Verify com rollback = %v, quer ErrRollback", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrRollback) {
		t.Fatalf("Restore com rollback = %v, quer ErrRollback", err)
	}

	// Restaura snap2 válido e adultera 1 bit no objeto cifrado.
	writeTargetBytes(t, e.target, snap2Key, snap2Bytes)
	objsA, err := e.target.List(ctx, "Carteiro/"+acctA.Username+"/objects/")
	testkit.Must(t, err)
	if len(objsA) != 1 {
		t.Fatalf("objetos A: %v", objsA)
	}
	origObj := readTargetBytes(t, e.target, objsA[0])
	badObj := bytes.Clone(origObj)
	badObj[len(badObj)/2] ^= 0x01
	writeTargetBytes(t, e.target, objsA[0], badObj)
	if err := runner.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Verify com objeto adulterado = %v, quer ErrCorrupt", err)
	}
	if err := runner.Restore(ctx, e.target, acctA.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Restore com objeto adulterado = %v, quer ErrCorrupt", err)
	}

	// Restaura objeto válido; com cofre, uma Options.SigningPublicKey divergente
	// da chave do cofre é recusada (nunca substitui a chave do cofre).
	writeTargetBytes(t, e.target, objsA[0], origObj)
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	testkit.Must(t, err)
	runnerWrongPub := e.newRunner([]backup.Target{e.target}, backup.Options{
		SigningPublicKey: otherPub,
	})
	if err := runnerWrongPub.Verify(ctx, e.target, acctA.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Options.SigningPublicKey divergente do cofre deveria falhar: %v", err)
	}
	// Verifica que com a chave do cofre passa.
	testkit.Must(t, runner.Verify(ctx, e.target, acctA.Username))
	ver, err := runner.LastVerification(ctx, e.target.Name(), acctA.Username)
	testkit.Must(t, err)
	if ver.Status != core.BackupOK || ver.Checked != 1 || ver.Seq != 2 {
		t.Fatalf("LastVerification = %+v", ver)
	}
}

type readFailTarget struct {
	backup.Target
	match string
	err   error
}

type errReadCloser struct {
	err error
}

func (e errReadCloser) Read([]byte) (int, error) {
	return 0, e.err
}

func (e errReadCloser) Close() error {
	return nil
}

func (r readFailTarget) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if strings.Contains(key, r.match) {
		return errReadCloser{err: r.err}, nil
	}
	return r.Target.Get(ctx, key)
}

func TestNetworkErrorNotClassifiedAsTampering(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 12, 12, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "net@example.com")
	fID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)
	e.addMessage(t, acct.ID, fID, 1, testkit.NewMail().Subject("Teste rede").Text("corpo").Bytes(), "Teste rede", "pessoal", e.clock.Now(), nil)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	netErr := errors.New("conexão interrompida")

	// Falha de leitura de rede ao baixar manifesto não pode virar ErrInvalidSignature.
	snapFail := readFailTarget{Target: e.target, match: "/snapshots/", err: netErr}
	if err := runner.Verify(ctx, snapFail, acct.Username); !errors.Is(err, netErr) || errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com erro de rede no manifesto = %v, quer %v sem ErrInvalidSignature", err, netErr)
	}
	if err := runner.Restore(ctx, snapFail, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, netErr) || errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com erro de rede no manifesto = %v, quer %v sem ErrInvalidSignature", err, netErr)
	}

	// Falha de leitura de rede ao baixar objeto não pode virar ErrCorrupt.
	objFail := readFailTarget{Target: e.target, match: "/objects/", err: netErr}
	if err := runner.Verify(ctx, objFail, acct.Username); !errors.Is(err, netErr) || errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Verify com erro de rede no objeto = %v, quer %v sem ErrCorrupt", err, netErr)
	}
	if err := runner.Restore(ctx, objFail, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, netErr) || errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Restore com erro de rede no objeto = %v, quer %v sem ErrCorrupt", err, netErr)
	}
}

func TestAccountIsolation(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC))
	acctA := e.addAccount(t, "conta-a@example.com")
	acctB := e.addAccount(t, "conta-b@example.com")
	fA, _ := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acctA.ID, Name: "INBOX"})
	fB, _ := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acctB.ID, Name: "INBOX"})

	// Mesmo conteúdo bruto nas duas contas: HMACs devem ser diferentes (sem dedup entre contas).
	sameRaw := testkit.NewMail().Subject("Mesmo email").Text("conteudo identico").Bytes()
	mA, _ := e.addMessage(t, acctA.ID, fA, 1, sameRaw, "Mesmo email", "financas", e.clock.Now(), nil)
	mB, _ := e.addMessage(t, acctB.ID, fB, 1, sameRaw, "Mesmo email", "pessoal", e.clock.Now(), nil)

	// Metadados exclusivos de B que jamais podem vazar no export de A.
	_, err := e.db.Summaries().Put(ctx, core.Summary{MessageID: mB, Text: "SEGREDO-EXCLUSIVO-CONTA-B", Source: core.SourceHeuristic})
	testkit.Must(t, err)
	_, _, err = e.db.Deadlines().Upsert(ctx, core.Deadline{
		MessageID: mB, AccountID: acctB.ID, Kind: core.DeadlinePagamento,
		Title: "PRAZO-EXCLUSIVO-B", DueAt: e.clock.Now().Add(48 * time.Hour), Source: core.SourceHeuristic,
	})
	testkit.Must(t, err)
	testkit.Must(t, e.db.Extracts().Put(ctx, core.Extract{MessageID: mB, Kind: core.ExtractPix, Value: "PIX-EXCLUSIVO-B"}))
	_, err = e.db.Summaries().Put(ctx, core.Summary{MessageID: mA, Text: "RESUMO-A", Source: core.SourceHeuristic})
	testkit.Must(t, err)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	snapsA, _ := e.target.List(ctx, "Carteiro/"+acctA.Username+"/snapshots/")
	snapsB, _ := e.target.List(ctx, "Carteiro/"+acctB.Username+"/snapshots/")
	if len(snapsA) != 1 || len(snapsB) != 1 {
		t.Fatalf("snapshots: A=%v B=%v", snapsA, snapsB)
	}
	manA := readManifest(t, e.target, snapsA[0], e.backupID, e.keys.signPub, acctA.Username)
	manB := readManifest(t, e.target, snapsB[0], e.backupID, e.keys.signPub, acctB.Username)

	objsB := make(map[string]bool)
	for _, entry := range manB.Entries {
		objsB[entry.HMAC] = true
	}
	for _, entry := range manA.Entries {
		if objsB[entry.HMAC] {
			t.Fatalf("conta A referenciou o mesmo HMAC de objeto da conta B (%s)", entry.HMAC)
		}
	}

	// Confere pastas separadas.
	allA, _ := e.target.List(ctx, "Carteiro/"+acctA.Username+"/")
	allB, _ := e.target.List(ctx, "Carteiro/"+acctB.Username+"/")
	for _, k := range allA {
		if strings.Contains(k, acctB.Username) {
			t.Fatalf("chave de A mistura conta B: %s", k)
		}
	}
	for _, k := range allB {
		if strings.Contains(k, acctA.Username) {
			t.Fatalf("chave de B mistura conta A: %s", k)
		}
	}

	// Confere que o meta JSONL de A não contém nenhum dado da conta B.
	metaBytes := readTargetBytes(t, e.target, "Carteiro/"+acctA.Username+"/"+manA.MetaObject)
	metaPlain := decryptAndDecompress(t, metaBytes, e.backupID)
	metaText := string(metaPlain)
	for _, forbidden := range []string{"SEGREDO-EXCLUSIVO-CONTA-B", "PRAZO-EXCLUSIVO-B", "PIX-EXCLUSIVO-B"} {
		if strings.Contains(metaText, forbidden) {
			t.Fatalf("meta da conta A vazou dado da conta B (%q)", forbidden)
		}
	}
	if !strings.Contains(metaText, "RESUMO-A") {
		t.Fatal("meta da conta A não contém resumo da conta A")
	}
	// Verifica que cada linha é JSON válido.
	sc := bufio.NewScanner(bytes.NewReader(metaPlain))
	lines := 0
	for sc.Scan() {
		var obj map[string]any
		if err := json.Unmarshal(sc.Bytes(), &obj); err != nil {
			t.Fatalf("linha JSONL inválida: %v", err)
		}
		lines++
	}
	if lines < 2 {
		t.Fatalf("meta JSONL de A com poucas linhas: %d", lines)
	}
}

func TestPathTraversal(t *testing.T) {
	ctx := testkit.Context(t)

	// 1) Chaves hostis no localTarget.
	lt := backup.NewLocalTarget(t.TempDir())
	badKeys := []string{
		"",
		".",
		"..",
		"../fora",
		"a/../../fora",
		"/etc/passwd",
		"a//b",
		"a/b/",
		"a\x00b",
		`a\b`,
		`..\..\evil`,
	}
	for _, k := range badKeys {
		if err := lt.Put(ctx, k, strings.NewReader("x"), 1); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("localTarget.Put(%q) = %v, quer ErrInvalid", k, err)
		}
		if _, err := lt.Has(ctx, k); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("localTarget.Has(%q) = %v, quer ErrInvalid", k, err)
		}
		if _, err := lt.Get(ctx, k); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("localTarget.Get(%q) = %v, quer ErrInvalid", k, err)
		}
		if err := lt.Delete(ctx, k); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("localTarget.Delete(%q) = %v, quer ErrInvalid", k, err)
		}
	}
	for _, p := range []string{"..", "../x", "/abs", "a\x00b", `a\b`} {
		if _, err := lt.List(ctx, p); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("localTarget.List(%q) = %v, quer ErrInvalid", p, err)
		}
	}

	// 2) Slug de assunto: estritamente [a-z0-9-] até 60 caracteres.
	slugRe := regexp.MustCompile(`^[a-z0-9-]{1,60}$`)
	hostileSubjects := []string{
		"",
		"../../../etc/passwd",
		`..\..\windows\system32`,
		"Assunto com Acentuação & Símbolos!!!",
		"a\x00b\u202ec",
		strings.Repeat("x", 200),
	}
	for _, s := range hostileSubjects {
		got := backup.SubjectSlug(s)
		if !slugRe.MatchString(got) {
			t.Errorf("SubjectSlug(%q) = %q fora de ^[a-z0-9-]{1,60}$", s, got)
		}
	}

	// 3) Restauração legível com assunto e nomes de anexos hostis + sanitizador malicioso.
	e := newEnv(t, time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "sec@example.com")
	fID, _ := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})

	raw := testkit.NewMail().
		Subject("../../../../etc/cron.d/evil").
		Text("teste").
		Bytes()
	e.addMessage(t, acct.ID, fID, 1, raw, "../../../../etc/cron.d/evil", "../../fora", e.clock.Now(), nil)

	hostileAtts := []backup.ExtractedAttachment{
		{Filename: "../../.termux/boot/x", Data: []byte("1")},
		{Filename: `..\..\windows\cmd.exe`, Data: []byte("2")},
		{Filename: "/etc/passwd", Data: []byte("3")},
		{Filename: "a\x00b.pdf", Data: []byte("4")},
		{Filename: "falso\u202efdp.exe", Data: []byte("5")},
		{Filename: "CON.txt", Data: []byte("6")},
		{Filename: "NUL", Data: []byte("7")},
		{Filename: "...", Data: []byte("8")},
		{Filename: strings.Repeat("a", 300) + ".pdf", Data: []byte("9")},
	}

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{
		ExtractAttachments: func(io.Reader) ([]backup.ExtractedAttachment, error) {
			return hostileAtts, nil
		},
		// Sanitizador defeituoso que devolve traversal: Restore precisa bloquear e cair no slug estrito.
		SanitizeFilename: func(name string) string { return name },
	})
	_, err := runner.Run(ctx)
	testkit.Must(t, err)

	parent := t.TempDir()
	dest := filepath.Join(parent, "dest")
	testkit.Must(t, runner.Restore(ctx, e.target, acct.Username, "", dest, true, e.backupID))

	// Nada pode ter escapado para fora de dest.
	entries, err := os.ReadDir(parent)
	testkit.Must(t, err)
	if len(entries) != 1 || entries[0].Name() != "dest" {
		t.Fatalf("arquivos escaparam de dest: %v", entries)
	}

	// Confere que todos os 9 anexos foram gravados dentro de dest/<user>/.../anexos/...
	attCount := 0
	testkit.Must(t, filepath.WalkDir(dest, func(p string, d fs.DirEntry, wErr error) error {
		testkit.Must(t, wErr)
		if d.IsDir() {
			return nil
		}
		if strings.Contains(p, string(filepath.Separator)+"anexos"+string(filepath.Separator)) {
			attCount++
			if len(d.Name()) > 130 || strings.Contains(d.Name(), "..") || strings.ContainsRune(d.Name(), '\u202e') {
				t.Errorf("nome de anexo inseguro gravado: %q", d.Name())
			}
		}
		return nil
	}))
	if attCount != len(hostileAtts) {
		t.Fatalf("anexos restaurados = %d, esperado %d", attCount, len(hostileAtts))
	}

	// 4) Symlink pré-existente dentro de dest deve ser recusado (sem seguir).
	if runtime.GOOS != "windows" {
		outside := t.TempDir()
		symDest := filepath.Join(t.TempDir(), "sym-dest")
		testkit.Must(t, os.MkdirAll(symDest, 0o700))
		testkit.Must(t, os.Symlink(outside, filepath.Join(symDest, acct.Username)))
		if err := runner.Restore(ctx, e.target, acct.Username, "", symDest, false, e.backupID); err == nil {
			t.Fatal("Restore seguiu symlink dentro de dest")
		}
		outEntries, _ := os.ReadDir(outside)
		if len(outEntries) != 0 {
			t.Fatalf("Restore escreveu através do symlink: %v", outEntries)
		}
	}
}

func TestEnsureRepoAndHandleWeekly(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))

	repo, err := backup.EnsureRepo(ctx, e.target, e.backupID.Recipient(), e.keys.signPub)
	testkit.Must(t, err)
	if repo.Version != backup.RepoVersion || repo.Recipient != e.backupID.Recipient().String() {
		t.Fatalf("repo: %+v", repo)
	}
	// Idempotente com as mesmas chaves.
	repo2, err := backup.EnsureRepo(ctx, e.target, e.backupID.Recipient(), e.keys.signPub)
	testkit.Must(t, err)
	if repo2.SigningPublicKey != repo.SigningPublicKey {
		t.Fatalf("repo2 diferente: %+v", repo2)
	}
	// Recusa conflito de chaves.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := backup.EnsureRepo(ctx, e.target, e.backupID.Recipient(), otherPub); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("EnsureRepo com chave conflitante = %v, quer ErrConflict", err)
	}

	// HandleWeekly executa o backup.
	acct := e.addAccount(t, "weekly@example.com")
	fID, _ := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	e.addMessage(t, acct.ID, fID, 1, testkit.NewMail().Subject("Semanal").Bytes(), "Semanal", "outros", e.clock.Now(), nil)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	testkit.Must(t, runner.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	runs, err := runner.ListRuns(ctx, 10)
	testkit.Must(t, err)
	if len(runs) != 1 || runs[0].Status != core.BackupOK {
		t.Fatalf("ListRuns após HandleWeekly: %+v", runs)
	}
}

func FuzzManifest(f *testing.F) {
	pub, prv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	body, _ := json.Marshal(backup.Manifest{
		Version:   backup.ManifestVersion,
		Account:   "user_example.com",
		Seq:       1,
		CreatedAt: time.Date(2026, 11, 25, 0, 0, 0, 0, time.UTC),
	})
	sig := ed25519.Sign(prv, body)
	validEnv, _ := json.Marshal(backup.ManifestEnvelope{
		Body: body,
		Sig:  base64.StdEncoding.EncodeToString(sig),
	})
	f.Add(validEnv)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"body":null,"sig":"abc"}`))
	f.Add([]byte(`not json`))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = backup.VerifyManifestEnvelope(data, pub, "user_example.com")
	})
}

// BenchmarkIncremental10kObjects mede o backup incremental com 10.000 objetos
// já enviados e 100 novos (meta no celular de referência: ≤ 2 min).
func BenchmarkIncremental10kObjects(b *testing.B) {
	ctx := context.Background()
	e := newEnv(b, time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC))
	acct := e.addAccount(b, "bench@example.com")
	folderID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(b, err)

	dedupKey, err := e.keys.DeriveKey("backup-dedup", acct.ID)
	testkit.Must(b, err)
	hmacOf := func(shaHex string) string {
		raw, _ := hex.DecodeString(shaHex)
		m := hmac.New(sha256.New, dedupKey)
		m.Write(raw)
		return hex.EncodeToString(m.Sum(nil))
	}

	// Prepara 10.000 objetos já enviados no banco e no destino local.
	const existingCount = 10_000
	const newCount = 100
	baseTime := e.clock.Now().UnixMilli()
	testkit.Must(b, e.db.Tx(ctx, func(tx *store.Tx) error {
		for i := 1; i <= existingCount; i++ {
			sum := sha256.Sum256([]byte(fmt.Sprintf("existing-msg-%d", i)))
			shaHex := hex.EncodeToString(sum[:])
			h := hmacOf(shaHex)
			objKey := fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, h[:2], h)
			if _, err := tx.ExecContext(ctx, `INSERT INTO messages (account_id, folder_id, uid, subject, date, size,
				blob_sha256, ai_status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, 'done', ?, ?)`,
				acct.ID, folderID, i, "Antiga", baseTime, 4096, shaHex, baseTime, baseTime); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO backup_objects (target, key, size, uploaded_at)
				VALUES ('local', ?, 2048, ?)`, objKey, baseTime); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO backup_state (target, account, last_seq, reconciled, updated_at)
			VALUES ('local', ?, 0, 1, ?)`, acct.Username, baseTime)
		return err
	}))

	// Cria os 100 novos blobs reais cifrados no blob.Store e registra no SQLite.
	newObjKeys := make([]string, 0, newCount)
	payload := strings.Repeat("linha de e-mail realista para benchmark do Carteiro\n", 40)
	for i := 1; i <= newCount; i++ {
		raw := testkit.NewMail().Subject(fmt.Sprintf("Nova %d", i)).Text(fmt.Sprintf("%d: %s", i, payload)).Bytes()
		_, sha := e.addMessage(b, acct.ID, folderID, uint32(existingCount+i), raw, fmt.Sprintf("Nova %d", i), "trabalho", e.clock.Now(), nil)
		h := hmacOf(sha)
		newObjKeys = append(newObjKeys, fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, h[:2], h))
	}

	_, err = backup.EnsureRepo(ctx, e.target, e.backupID.Recipient(), e.keys.signPub)
	testkit.Must(b, err)
	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		e.clock.Advance(time.Second)
		// Limpa os 100 novos objetos e snapshots anteriores para medir sempre 10.000 existentes + 100 novos.
		testkit.Must(b, e.db.Tx(ctx, func(tx *store.Tx) error {
			for _, k := range newObjKeys {
				if _, err := tx.ExecContext(ctx, `DELETE FROM backup_objects WHERE target = 'local' AND key = ?`, k); err != nil {
					return err
				}
			}
			return nil
		}))
		for _, k := range newObjKeys {
			_ = e.target.Delete(ctx, k)
		}
		if snaps, _ := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/"); len(snaps) > 0 {
			for _, s := range snaps {
				_ = e.target.Delete(ctx, s)
			}
		}
		if metas, _ := e.target.List(ctx, "Carteiro/"+acct.Username+"/meta/"); len(metas) > 0 {
			for _, m := range metas {
				_ = e.target.Delete(ctx, m)
			}
		}
		b.StartTimer()

		runs, runErr := runner.Run(ctx)
		if runErr != nil {
			b.Fatal(runErr)
		}
		if len(runs) != 1 || runs[0].Objects != existingCount+newCount || runs[0].Uploaded != newCount {
			b.Fatalf("resultado inesperado: %+v", runs)
		}
	}
}

// --- Ajudantes de teste ---

func readTargetBytes(t testing.TB, target backup.Target, key string) []byte {
	t.Helper()
	rc, err := target.Get(context.Background(), key)
	testkit.Must(t, err)
	defer rc.Close()
	b, err := io.ReadAll(rc)
	testkit.Must(t, err)
	return b
}

func writeTargetBytes(t testing.TB, target backup.Target, key string, data []byte) {
	t.Helper()
	testkit.Must(t, target.Put(context.Background(), key, bytes.NewReader(data), int64(len(data))))
}

func encryptAge(t testing.TB, plain []byte, recips ...age.Recipient) []byte {
	t.Helper()
	var buf bytes.Buffer
	aw, err := age.Encrypt(&buf, recips...)
	testkit.Must(t, err)
	_, err = aw.Write(plain)
	testkit.Must(t, err)
	testkit.Must(t, aw.Close())
	return buf.Bytes()
}

func decryptAge(t testing.TB, cipher []byte, id age.Identity) []byte {
	t.Helper()
	ar, err := age.Decrypt(bytes.NewReader(cipher), id)
	testkit.Must(t, err)
	b, err := io.ReadAll(ar)
	testkit.Must(t, err)
	return b
}

func decryptAndDecompress(t testing.TB, cipher []byte, id age.Identity) []byte {
	t.Helper()
	ar, err := age.Decrypt(bytes.NewReader(cipher), id)
	testkit.Must(t, err)
	zr, err := zstd.NewReader(ar)
	testkit.Must(t, err)
	defer zr.Close()
	b, err := io.ReadAll(zr)
	testkit.Must(t, err)
	return b
}

func readManifest(t testing.TB, target backup.Target, key string, id age.Identity, pub ed25519.PublicKey, acct string) backup.Manifest {
	t.Helper()
	raw := readTargetBytes(t, target, key)
	plain := decryptAge(t, raw, id)
	m, err := backup.VerifyManifestEnvelope(plain, pub, acct)
	testkit.Must(t, err)
	return m
}

func compressAndEncryptAge(t testing.TB, plain []byte, recips ...age.Recipient) []byte {
	t.Helper()
	var buf bytes.Buffer
	aw, err := age.Encrypt(&buf, recips...)
	testkit.Must(t, err)
	zw, err := zstd.NewWriter(aw)
	testkit.Must(t, err)
	_, err = zw.Write(plain)
	testkit.Must(t, err)
	testkit.Must(t, zw.Close())
	testkit.Must(t, aw.Close())
	return buf.Bytes()
}

func sealManifestForTest(t testing.TB, m backup.Manifest, priv ed25519.PrivateKey, recips ...age.Recipient) []byte {
	t.Helper()
	body, err := json.Marshal(m)
	testkit.Must(t, err)
	sig := ed25519.Sign(priv, body)
	plain, err := json.Marshal(backup.ManifestEnvelope{
		Body: body,
		Sig:  base64.StdEncoding.EncodeToString(sig),
	})
	testkit.Must(t, err)
	return encryptAge(t, plain, recips...)
}

type slowTarget struct {
	backup.Target
	delay time.Duration
}

func (s slowTarget) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.Target.Put(ctx, key, r, size)
}

func (s slowTarget) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.Target.Get(ctx, key)
}

func (s slowTarget) Delete(ctx context.Context, key string) error {
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	return s.Target.Delete(ctx, key)
}

// TestForgedRepoAndManifestRejected cobre o achado 1 (substituição de repo.json
// + manifesto forjado assinado por chave do atacante) e o defeito 2 (Restore
// com cofre aberto sem banco local falha fechado).
func TestForgedRepoAndManifestRejected(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "forja@example.com")
	fID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	origRaw := testkit.NewMail().Subject("Legitimo").Text("conteudo original").Bytes()
	e.addMessage(t, acct.ID, fID, 1, origRaw, "Legitimo", "pessoal", e.clock.Now(), nil)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	origRepoBytes := readTargetBytes(t, e.target, "Carteiro/repo.json")
	legitSnaps, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/")
	testkit.Must(t, err)
	if len(legitSnaps) != 1 {
		t.Fatalf("snapshots legítimos = %v", legitSnaps)
	}

	// Atacante gera par Ed25519 próprio, cifra objeto e manifesto forjados para
	// o destinatário público do backup e troca a chave no repo.json.
	atkPub, atkPrv, err := ed25519.GenerateKey(rand.Reader)
	testkit.Must(t, err)

	forgedRaw := testkit.NewMail().Subject("Forjado").Text("ataque no destino").Bytes()
	forgedSHA := sha256Hex(forgedRaw)
	forgedHMAC := strings.Repeat("f", 64)
	forgedObj := compressAndEncryptAge(t, forgedRaw, e.backupID.Recipient())
	writeTargetBytes(t, e.target, fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, forgedHMAC[:2], forgedHMAC), forgedObj)

	forgedTime := e.clock.Now().Add(time.Hour).UTC()
	forgedID := forgedTime.Format("2006-01-02T15-04-05Z")
	forgedSnapKey := fmt.Sprintf("Carteiro/%s/snapshots/%s.json.age", acct.Username, forgedID)
	forgedMan := backup.Manifest{
		Version:   backup.ManifestVersion,
		Account:   acct.Username,
		Seq:       99,
		CreatedAt: forgedTime,
		Entries: []backup.ManifestEntry{{
			HMAC:    forgedHMAC,
			SHA256:  forgedSHA,
			Size:    int64(len(forgedRaw)),
			Folder:  "INBOX",
			UID:     99,
			Subject: "Forjado",
			Date:    forgedTime,
		}},
	}
	writeTargetBytes(t, e.target, forgedSnapKey, sealManifestForTest(t, forgedMan, atkPrv, e.backupID.Recipient()))

	atkRepo, err := backup.NewRepo(e.backupID.Recipient(), atkPub, forgedTime)
	testkit.Must(t, err)
	atkRepoBytes, err := json.MarshalIndent(atkRepo, "", "  ")
	testkit.Must(t, err)
	writeTargetBytes(t, e.target, "Carteiro/repo.json", atkRepoBytes)

	// 1) Restauração offline sem SigningPublicKey recusa confiar no repo.json.
	offlineNoKey := backup.NewRunner(nil, nil, nil, nil, backup.Options{})
	if err := offlineNoKey.Restore(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrSigningKeyRequired) {
		t.Fatalf("Restore offline sem chave = %v, quer ErrSigningKeyRequired", err)
	}

	// 2) Restauração offline com a chave legítima rejeita o repo.json trocado.
	offlineWithKey := backup.NewRunner(nil, nil, nil, nil, backup.Options{SigningPublicKey: e.keys.signPub})
	if err := offlineWithKey.Restore(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore offline com repo.json trocado = %v, quer ErrInvalidSignature", err)
	}

	// 3) Com cofre, Verify e Restore também rejeitam o repo.json trocado.
	if err := runner.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com repo.json trocado = %v, quer ErrInvalidSignature", err)
	}
	if err := runner.Restore(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore com repo.json trocado = %v, quer ErrInvalidSignature", err)
	}

	// 4) Com repo.json original restaurado, o manifesto forjado ainda é rejeitado:
	// Verify falha; Restore ignora o forjado com aviso e restaura só o Seq=1 legítimo.
	writeTargetBytes(t, e.target, "Carteiro/repo.json", origRepoBytes)
	if err := runner.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com manifesto forjado = %v, quer ErrInvalidSignature", err)
	}
	var rejected []string
	offlineWarn := backup.NewRunner(nil, nil, nil, nil, backup.Options{
		SigningPublicKey: e.keys.signPub,
		OnManifestRejected: func(sid string, _ error) {
			rejected = append(rejected, sid)
		},
	})
	res, err := offlineWarn.RestoreWithResult(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID)
	testkit.Must(t, err)
	if res.Seq != 1 || res.Rejected != 1 || res.Messages != 1 || len(rejected) != 1 || rejected[0] != forgedID {
		t.Fatalf("Restore com manifesto forjado deveria restaurar Seq=1 e avisar rejeição: res=%+v rejected=%v", res, rejected)
	}

	// Apagando o snapshot legítimo, só resta o forjado -> falha com ErrInvalidSignature.
	testkit.Must(t, e.target.Delete(ctx, legitSnaps[0]))
	if err := offlineWithKey.Restore(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Restore só com manifesto forjado = %v, quer ErrInvalidSignature", err)
	}

	// 5) Cofre aberto sem DB (anti-rollback indisponível) deve falhar fechado.
	vaultNoDB := backup.NewRunner(nil, nil, e.keys, nil, backup.Options{})
	if err := vaultNoDB.Restore(ctx, e.target, acct.Username, "", t.TempDir(), false, e.backupID); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("Restore com cofre aberto e db=nil = %v, quer core.ErrInvalid", err)
	}
}

// TestRenamedSnapshot2099RejectedAndHighestSeqSelected cobre o achado 2:
// snapshot antigo renomeado para 2099 não é escolhido, gera aviso, o callback
// OnSnapshotSelected roda antes de criar arquivos e o maior Seq assinado vence.
func TestRenamedSnapshot2099RejectedAndHighestSeqSelected(t *testing.T) {
	ctx := testkit.Context(t)
	t1 := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC)
	e := newEnv(t, t1)
	acct := e.addAccount(t, "roll@example.com")
	fID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	e.addMessage(t, acct.ID, fID, 1, testkit.NewMail().Subject("Msg 1").Text("um").Bytes(), "Msg 1", "pessoal", t1, nil)
	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	snaps1, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/")
	testkit.Must(t, err)
	if len(snaps1) != 1 {
		t.Fatalf("snapshots após 1ª execução = %v", snaps1)
	}
	snap1Bytes := readTargetBytes(t, e.target, snaps1[0])

	t2 := t1.Add(time.Hour)
	e.clock.Set(t2)
	e.addMessage(t, acct.ID, fID, 2, testkit.NewMail().Subject("Msg 2").Text("dois").Bytes(), "Msg 2", "pessoal", t2, nil)
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	// Atacante copia o snapshot antigo (Seq=1) para um nome futuro em 2099.
	const fake2099ID = "2099-12-31T23-59-59Z"
	fake2099Key := fmt.Sprintf("Carteiro/%s/snapshots/%s.json.age", acct.Username, fake2099ID)
	writeTargetBytes(t, e.target, fake2099Key, snap1Bytes)

	// Verify rejeita qualquer manifesto com nome divergente.
	if err := runner.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrInvalidSignature) {
		t.Fatalf("Verify com snapshot 2099 = %v, quer ErrInvalidSignature", err)
	}

	// Restore offline ignora o 2099 com aviso, seleciona Seq=2 e chama
	// OnSnapshotSelected ANTES de criar o diretório/arquivos em dest.
	dest := filepath.Join(t.TempDir(), "out")
	var (
		selectedCalled        bool
		selectedSeq           int64
		selectedAt            time.Time
		existedBeforeCallback bool
		rejectedIDs           []string
	)
	offline := backup.NewRunner(nil, nil, nil, nil, backup.Options{
		SigningPublicKey: e.keys.signPub,
		OnSnapshotSelected: func(seq int64, createdAt time.Time) {
			selectedCalled = true
			selectedSeq = seq
			selectedAt = createdAt
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				existedBeforeCallback = true
			}
		},
		OnManifestRejected: func(sid string, _ error) {
			rejectedIDs = append(rejectedIDs, sid)
		},
	})
	res, err := offline.RestoreWithResult(ctx, e.target, acct.Username, "", dest, false, e.backupID)
	testkit.Must(t, err)
	if !selectedCalled {
		t.Fatal("OnSnapshotSelected não foi chamado")
	}
	if existedBeforeCallback {
		t.Fatal("OnSnapshotSelected foi chamado depois da criação de arquivos em dest")
	}
	if selectedSeq != 2 || !selectedAt.Equal(t2) {
		t.Fatalf("OnSnapshotSelected recebeu seq=%d at=%s, quer seq=2 at=%s", selectedSeq, selectedAt, t2)
	}
	if res.Seq != 2 || res.Snapshot == fake2099ID || res.Rejected != 1 || res.Messages != 2 {
		t.Fatalf("RestoreWithResult inesperado: %+v", res)
	}
	if len(rejectedIDs) != 1 || rejectedIDs[0] != fake2099ID {
		t.Fatalf("manifestos rejeitados = %v, quer [%s]", rejectedIDs, fake2099ID)
	}

	// Mesmo que um snapshot com Seq maior tenha data/nome anterior (relógio atrasado
	// em outra semana mantida pela retenção), o maior Seq assinado continua vencendo.
	testkit.Must(t, e.target.Delete(ctx, fake2099Key))
	t3 := t1.Add(-8 * 24 * time.Hour)
	e.clock.Set(t3)
	e.addMessage(t, acct.ID, fID, 3, testkit.NewMail().Subject("Msg 3").Text("tres").Bytes(), "Msg 3", "pessoal", t3, nil)
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	snapsAfter, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/")
	testkit.Must(t, err)
	if len(snapsAfter) != 2 {
		t.Fatalf("esperava 2 snapshots mantidos (Seq=2 e Seq=3), obteve %v", snapsAfter)
	}

	res3, err := offline.RestoreWithResult(ctx, e.target, acct.Username, "", filepath.Join(t.TempDir(), "out3"), false, e.backupID)
	testkit.Must(t, err)
	if res3.Seq != 3 || res3.Messages != 3 {
		t.Fatalf("maior Seq assinado deveria vencer nome lexicográfico: %+v", res3)
	}
}

// TestZstdBombRejectedWithErrCorrupt cobre o achado 3: um objeto que expande
// além do Size assinado (ou além de Options.MaxMessageBytes quando Size <= 0)
// falha com ErrCorrupt em Verify e Restore.
func TestZstdBombRejectedWithErrCorrupt(t *testing.T) {
	ctx := testkit.Context(t)
	t1 := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	e := newEnv(t, t1)
	acct := e.addAccount(t, "bomb@example.com")
	fID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	raw := testkit.NewMail().Subject("Pequeno").Text("oi").Bytes()
	e.addMessage(t, acct.ID, fID, 1, raw, "Pequeno", "pessoal", t1, nil)

	runner := e.newRunner([]backup.Target{e.target}, backup.Options{})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	objs, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/objects/")
	testkit.Must(t, err)
	if len(objs) != 1 {
		t.Fatalf("objetos = %v", objs)
	}

	// Substitui o objeto pequeno por uma bomba zstd de 2 MiB (alta compressão).
	bombPlain := bytes.Repeat([]byte("A"), 2<<20)
	bombObj := compressAndEncryptAge(t, bombPlain, e.backupID.Recipient(), e.keys.localID.Recipient())
	writeTargetBytes(t, e.target, objs[0], bombObj)

	if err := runner.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Verify com bomba zstd = %v, quer ErrCorrupt", err)
	}
	restoreDest := filepath.Join(t.TempDir(), "restore-bomb")
	if err := runner.Restore(ctx, e.target, acct.Username, "", restoreDest, false, e.backupID); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Restore com bomba zstd = %v, quer ErrCorrupt", err)
	}

	// Testa o teto de reserva (Size <= 0) controlado por Options.MaxMessageBytes:
	// monta manifesto legitimamente assinado com Size=0 e SHA-256/HMAC reais da
	// bomba de 2 MiB; com MaxMessageBytes=64 KiB deve falhar com ErrCorrupt.
	dedupKey, err := e.keys.DeriveKey("backup-dedup", acct.ID)
	testkit.Must(t, err)
	bombSHA := sha256Hex(bombPlain)
	bombRawSHA, err := hex.DecodeString(bombSHA)
	testkit.Must(t, err)
	m := hmac.New(sha256.New, dedupKey)
	m.Write(bombRawSHA)
	bombHMAC := hex.EncodeToString(m.Sum(nil))
	writeTargetBytes(t, e.target, fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, bombHMAC[:2], bombHMAC), bombObj)

	t2 := t1.Add(time.Hour)
	snap2ID := t2.Format("2006-01-02T15-04-05Z")
	manZeroSize := backup.Manifest{
		Version:   backup.ManifestVersion,
		Account:   acct.Username,
		Seq:       2,
		CreatedAt: t2,
		Entries: []backup.ManifestEntry{{
			HMAC:    bombHMAC,
			SHA256:  bombSHA,
			Size:    0,
			Folder:  "INBOX",
			UID:     2,
			Subject: "Sem tamanho",
			Date:    t2,
		}},
	}
	writeTargetBytes(t, e.target, fmt.Sprintf("Carteiro/%s/snapshots/%s.json.age", acct.Username, snap2ID),
		sealManifestForTest(t, manZeroSize, e.keys.signPrv, e.backupID.Recipient(), e.keys.localID.Recipient()))

	cappedRunner := e.newRunner([]backup.Target{e.target}, backup.Options{MaxMessageBytes: 64 << 10})
	if err := cappedRunner.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Verify com Size=0 acima de MaxMessageBytes = %v, quer ErrCorrupt", err)
	}
	if err := cappedRunner.Restore(ctx, e.target, acct.Username, "", filepath.Join(t.TempDir(), "restore-cap"), false, e.backupID); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Restore com Size=0 acima de MaxMessageBytes = %v, quer ErrCorrupt", err)
	}
}

// TestConcurrentRunAndRestorePreserveObjects cobre o achado 4 e os defeitos 3 e 4:
// duas Run concorrentes e um Restore concorrente com Run (sob retenção que roda
// GC) concluem sem corrida (-race) e preservam todos os objetos referenciados.
func TestConcurrentRunAndRestorePreserveObjects(t *testing.T) {
	ctx := testkit.Context(t)
	e := newEnv(t, time.Date(2026, 11, 22, 10, 0, 0, 0, time.UTC))
	acct := e.addAccount(t, "race@example.com")
	fID, err := e.db.Folders().Upsert(ctx, core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)

	var msgIDs []core.MessageID
	addMsg := func(uid uint32, body string) core.MessageID {
		raw := testkit.NewMail().Subject(fmt.Sprintf("Msg %d", uid)).Text(body).Bytes()
		id, _ := e.addMessage(t, acct.ID, fID, uid, raw, fmt.Sprintf("Msg %d", uid), "pessoal", e.clock.Now(), nil)
		return id
	}
	msgIDs = append(msgIDs, addMsg(1, "inicial"))

	st := slowTarget{Target: e.target, delay: time.Millisecond}
	runner := e.newRunner([]backup.Target{st}, backup.Options{
		KeepWeekly:  1,
		KeepMonthly: 1,
	})
	_, err = runner.Run(ctx)
	testkit.Must(t, err)

	assertAllReferencedObjectsExist := func() {
		t.Helper()
		snaps, err := e.target.List(ctx, "Carteiro/"+acct.Username+"/snapshots/")
		testkit.Must(t, err)
		if len(snaps) == 0 {
			t.Fatal("nenhum snapshot restante")
		}
		for _, sk := range snaps {
			man := readManifest(t, e.target, sk, e.backupID, e.keys.signPub, acct.Username)
			for _, ent := range man.Entries {
				objKey := fmt.Sprintf("Carteiro/%s/objects/%s/%s.zst.age", acct.Username, ent.HMAC[:2], ent.HMAC)
				has, hasErr := e.target.Has(ctx, objKey)
				testkit.Must(t, hasErr)
				if !has {
					t.Fatalf("objeto %s referenciado por %s (seq=%d) sumiu após GC concorrente", objKey, sk, man.Seq)
				}
			}
		}
	}

	nextUID := uint32(2)

	// 1) Duas Run concorrentes com novas mensagens chegando entre rodadas.
	for round := 0; round < 4; round++ {
		e.clock.Advance(time.Second)
		msgIDs = append(msgIDs, addMsg(nextUID, fmt.Sprintf("run-concorrente-%d", round)))
		nextUID++

		start := make(chan struct{})
		type runOut struct {
			runs []core.BackupRun
			err  error
		}
		resCh := make(chan runOut, 2)
		var wg sync.WaitGroup
		for g := 0; g < 2; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				runs, runErr := runner.Run(ctx)
				resCh <- runOut{runs: runs, err: runErr}
			}()
		}
		close(start)
		wg.Wait()
		close(resCh)

		seenSeq := make(map[int64]bool)
		for out := range resCh {
			if out.err != nil {
				t.Fatalf("rodada %d Run concorrente falhou: %v", round, out.err)
			}
			if len(out.runs) != 1 || out.runs[0].Status != core.BackupOK {
				t.Fatalf("rodada %d Run concorrente resultado inesperado: %+v", round, out.runs)
			}
			if seenSeq[out.runs[0].Seq] {
				t.Fatalf("rodada %d duas Run concorrentes gravaram o mesmo Seq=%d", round, out.runs[0].Seq)
			}
			seenSeq[out.runs[0].Seq] = true
		}
		assertAllReferencedObjectsExist()
	}

	// 2) Restore concorrente com Run que apaga mensagem antiga e dispara GC.
	for round := 0; round < 4; round++ {
		e.clock.Advance(time.Second)
		testkit.Must(t, e.db.Messages().Delete(ctx, msgIDs[0]))
		msgIDs = msgIDs[1:]
		msgIDs = append(msgIDs, addMsg(nextUID, fmt.Sprintf("restore-concorrente-%d", round)))
		nextUID++

		restoreDest := t.TempDir()
		start := make(chan struct{})
		var (
			wg      sync.WaitGroup
			runErr  error
			restRes backup.RestoreResult
			restErr error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, runErr = runner.Run(ctx)
		}()
		go func() {
			defer wg.Done()
			<-start
			restRes, restErr = runner.RestoreWithResult(ctx, st, acct.Username, "", restoreDest, false, e.backupID)
		}()
		close(start)
		wg.Wait()

		if runErr != nil {
			t.Fatalf("rodada %d Run concorrente com Restore falhou: %v", round, runErr)
		}
		if restErr != nil {
			t.Fatalf("rodada %d Restore concorrente com Run falhou: %v", round, restErr)
		}
		if restRes.Messages == 0 {
			t.Fatalf("rodada %d Restore concorrente devolveu 0 mensagens", round)
		}
		assertAllReferencedObjectsExist()
	}

	testkit.Must(t, runner.Verify(ctx, e.target, acct.Username))
}

// cancelTarget imita o desligamento do daemon no meio do envio: cancela o
// contexto depois de n objetos enviados.
type cancelTarget struct {
	backup.Target
	n      int
	cancel context.CancelFunc
	puts   int
}

func (c *cancelTarget) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := c.Target.Put(ctx, key, r, size); err != nil {
		return err
	}
	if strings.Contains(key, "/objects/") {
		c.puts++
		if c.puts == c.n {
			c.cancel()
		}
	}
	return nil
}

// TestInterruptedRunIsNotFailureAndResumes: desligar o daemon no meio do envio
// (visto em 2026-11-30: alerta "Falha no backup" a cada reinício) não é falha,
// não alerta, e o próximo envio não repete o que já foi.
func TestInterruptedRunIsNotFailureAndResumes(t *testing.T) {
	start := time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC)
	e := newEnv(t, start)
	acct := e.addAccount(t, "dono@example.com")
	fid, err := e.db.Folders().Upsert(context.Background(), core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)
	const total, stopAt = 30, 13
	for i := 1; i <= total; i++ {
		raw := []byte(fmt.Sprintf("Subject: m%d\r\n\r\ncorpo %d", i, i))
		e.addMessage(t, acct.ID, fid, uint32(i), raw, fmt.Sprintf("m%d", i), "outros", start, nil)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	local := backup.NewLocalTarget(t.TempDir())
	ct := &cancelTarget{Target: local, n: stopAt, cancel: cancel}

	var results []core.BackupRun
	opt := backup.Options{OnResult: func(r core.BackupRun) { results = append(results, r) }}
	r1 := e.newRunner([]backup.Target{ct}, opt)
	_, _ = r1.Run(ctx)
	if len(results) != 1 || results[0].Status != core.BackupInterrupted {
		t.Fatalf("esperado status interrupted, veio %+v", results)
	}
	runs := testkit.Ok(r1.ListRuns(context.Background(), 5))(t)
	if len(runs) != 1 || runs[0].Status != core.BackupInterrupted || runs[0].FinishedAt.IsZero() || runs[0].Uploaded != stopAt {
		t.Fatalf("a execução interrompida deveria ficar gravada com o progresso: %+v", runs)
	}

	// Uma linha "running" órfã (queda abrupta) é encerrada pela próxima execução.
	_, err = e.db.ExecContext(context.Background(), `INSERT INTO backup_runs (target, account, started_at, status) VALUES (?, ?, ?, 'running')`,
		ct.Name(), acct.Username, start.UnixMilli())
	testkit.Must(t, err)

	ct2 := &cancelTarget{Target: local, n: -1, cancel: func() {}}
	results = nil
	r2 := e.newRunner([]backup.Target{ct2}, opt)
	_, err = r2.Run(context.Background())
	testkit.Must(t, err)
	if ct2.puts != total-stopAt {
		t.Fatalf("a retomada deveria enviar só %d objetos, enviou %d", total-stopAt, ct2.puts)
	}
	if len(results) != 1 || results[0].Status != core.BackupOK {
		t.Fatalf("retomada: %+v", results)
	}
	for _, run := range testkit.Ok(r2.ListRuns(context.Background(), 10))(t) {
		if run.Status == core.BackupRunning {
			t.Fatalf("sobrou execução \"running\": %+v", run)
		}
	}
}

// TestRealFailureStillFails: erro de verdade do destino continua sendo falha.
func TestRealFailureStillFails(t *testing.T) {
	e := newEnv(t, time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC))
	e.addAccount(t, "dono@example.com")
	var results []core.BackupRun
	r := e.newRunner([]backup.Target{failingTarget{name: "falho", err: errors.New("drive: HTTP 403")}}, backup.Options{OnResult: func(r core.BackupRun) { results = append(results, r) }})
	_, _ = r.Run(context.Background())
	if len(results) != 1 || results[0].Status != core.BackupFailed {
		t.Fatalf("falha real deveria ser failed: %+v", results)
	}
}

// parallelTarget declara envios simultâneos e mede quantos acontecem de fato.
type parallelTarget struct {
	backup.Target
	n      int
	failAt int // n-ésimo objeto que falha (0 = nenhum)
	onPut  func(i int)

	mu        sync.Mutex
	cur, peak int
	started   int
	perKey    map[string]int
}

func (p *parallelTarget) Parallelism() int { return p.n }

func (p *parallelTarget) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if !strings.Contains(key, "/objects/") {
		return p.Target.Put(ctx, key, r, size)
	}
	p.mu.Lock()
	p.cur++
	p.started++
	i := p.started
	p.peak = max(p.peak, p.cur)
	if p.perKey == nil {
		p.perKey = map[string]int{}
	}
	p.perKey[key]++
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.cur--; p.mu.Unlock() }()
	if p.onPut != nil {
		p.onPut(i)
	}
	select {
	case <-time.After(5 * time.Millisecond):
	case <-ctx.Done():
		return ctx.Err()
	}
	if p.failAt != 0 && i == p.failAt {
		return errors.New("drive: HTTP 403: storageQuotaExceeded")
	}
	return p.Target.Put(ctx, key, r, size)
}

func seedMessages(t *testing.T, e *env, n int) core.Account {
	t.Helper()
	acct := e.addAccount(t, "dono@example.com")
	fid, err := e.db.Folders().Upsert(context.Background(), core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)
	for i := 1; i <= n; i++ {
		e.addMessage(t, acct.ID, fid, uint32(i), []byte(fmt.Sprintf("Subject: m%d\r\n\r\ncorpo %d", i, i)),
			fmt.Sprintf("m%d", i), "outros", time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC), nil)
	}
	return acct
}

func countObjects(t *testing.T, e *env, target string) int {
	t.Helper()
	var n int
	testkit.Must(t, e.db.QueryRowContext(context.Background(), `SELECT count(*) FROM backup_objects WHERE target = ?`, target).Scan(&n))
	return n
}

func TestParallelUploads(t *testing.T) {
	const total = 120
	for _, tc := range []struct{ declared, want int }{{1, 1}, {4, 4}, {99, 8}, {0, 1}} {
		e := newEnv(t, time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC))
		seedMessages(t, e, total)
		pt := &parallelTarget{Target: backup.NewLocalTarget(t.TempDir()), n: tc.declared}
		runs, err := e.newRunner([]backup.Target{pt}, backup.Options{}).Run(context.Background())
		testkit.Must(t, err)
		if runs[0].Status != core.BackupOK || runs[0].Uploaded != total || countObjects(t, e, pt.Name()) != total {
			t.Fatalf("paralelo=%d: %+v", tc.declared, runs[0])
		}
		if pt.peak != tc.want {
			t.Errorf("paralelo=%d: pico de envios simultâneos %d, esperado %d", tc.declared, pt.peak, tc.want)
		}
		for k, c := range pt.perKey {
			if c != 1 {
				t.Errorf("%s enviado %d vezes", k, c)
			}
		}
	}
}

// TestParallelUploadErrorStopsAndKeepsProgress: um envio falha; os outros param,
// o que chegou fica registrado, o manifesto não é gravado e a retomada completa.
func TestParallelUploadErrorStopsAndKeepsProgress(t *testing.T) {
	const total = 100
	e := newEnv(t, time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC))
	acct := seedMessages(t, e, total)
	local := backup.NewLocalTarget(t.TempDir())
	pt := &parallelTarget{Target: local, n: 4, failAt: 40}
	runs, err := e.newRunner([]backup.Target{pt}, backup.Options{}).Run(context.Background())
	if err == nil || runs[0].Status != core.BackupFailed || !strings.Contains(runs[0].Error, "storageQuotaExceeded") {
		t.Fatalf("o primeiro erro real deveria aparecer: %v %+v", err, runs[0])
	}
	if pt.started > 48 {
		t.Errorf("depois do erro começaram envios demais: %d", pt.started)
	}
	if got := countObjects(t, e, pt.Name()); got != runs[0].Uploaded || got < 30 {
		t.Fatalf("progresso registrado %d, enviado %d", got, runs[0].Uploaded)
	}
	snaps := testkit.Ok(local.List(context.Background(), acct.Username))(t)
	for _, k := range snaps {
		if strings.Contains(k, "/snapshots/") {
			t.Fatalf("manifesto gravado apesar da falha: %s", k)
		}
	}
	done := runs[0].Uploaded
	again := &parallelTarget{Target: local, n: 4}
	runs, err = e.newRunner([]backup.Target{again}, backup.Options{}).Run(context.Background())
	testkit.Must(t, err)
	if runs[0].Uploaded != total-done {
		t.Fatalf("a retomada enviou %d, esperado %d", runs[0].Uploaded, total-done)
	}
}

func TestParallelUploadInterrupted(t *testing.T) {
	e := newEnv(t, time.Date(2026, 11, 30, 22, 0, 0, 0, time.UTC))
	seedMessages(t, e, 100)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pt := &parallelTarget{Target: backup.NewLocalTarget(t.TempDir()), n: 4, onPut: func(i int) {
		if i == 30 {
			cancel()
		}
	}}
	runs, _ := e.newRunner([]backup.Target{pt}, backup.Options{}).Run(ctx)
	if runs[0].Status != core.BackupInterrupted || countObjects(t, e, pt.Name()) != runs[0].Uploaded {
		t.Fatalf("interrupção em paralelo: %+v registrados=%d", runs[0], countObjects(t, e, pt.Name()))
	}
}
