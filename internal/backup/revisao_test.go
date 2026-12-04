package backup_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func revisaoEnv(t *testing.T, n int) (*env, core.Account) {
	t.Helper()
	e := newEnv(t, time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	return e, seedMessages(t, e, n)
}

func manualJob() scheduler.Job {
	return scheduler.Job{Kind: backup.JobKind, Payload: json.RawMessage(`{"manual":true}`)}
}

// Interrompido precisa voltar como erro de contexto: é ele que faz o scheduler
// recolocar o job na fila, em vez de dá-lo por feito até a semana seguinte.
func TestRunInterruptedReturnsContextErrorAndSkipsNextTarget(t *testing.T) {
	e, _ := revisaoEnv(t, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := &cancelTarget{Target: backup.NewLocalTarget(t.TempDir()), n: 3, cancel: cancel}
	second := &cancelTarget{Target: failingTarget{name: "segundo", err: errors.New("não deveria ser chamado")}, n: -1, cancel: func() {}}
	var results []core.BackupRun
	r := e.newRunner([]backup.Target{first, second}, backup.Options{OnResult: func(r core.BackupRun) { results = append(results, r) }})
	err := r.Handle(ctx, manualJob())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupção devolveu %v", err)
	}
	for _, res := range results {
		if res.Status == core.BackupFailed {
			t.Fatalf("interrupção virou falha: %+v", res)
		}
	}
}

// Trocar a pasta de destino (ou apagar o conteúdo dela) não pode deixar o
// backup "ok" com objetos que só existiam no destino antigo.
func TestTargetSwitchOrWipeResendsObjects(t *testing.T) {
	ctx := testkit.Context(t)
	const n = 5
	for _, tc := range []string{"outra pasta", "pasta esvaziada"} {
		t.Run(tc, func(t *testing.T) {
			e, acct := revisaoEnv(t, n)
			dirA := t.TempDir()
			a := backup.NewLocalTarget(dirA)
			testkit.Must(t, e.newRunner([]backup.Target{a}, backup.Options{}).Handle(ctx, manualJob()))

			next := a
			if tc == "outra pasta" {
				next = backup.NewLocalTarget(t.TempDir())
			} else {
				ents, err := os.ReadDir(dirA)
				testkit.Must(t, err)
				for _, ent := range ents {
					testkit.Must(t, os.RemoveAll(filepath.Join(dirA, ent.Name())))
				}
			}
			e.clock.Advance(time.Hour)
			r := e.newRunner([]backup.Target{next}, backup.Options{})
			testkit.Must(t, r.Handle(ctx, manualJob()))
			runs := testkit.Ok(r.ListRuns(ctx, 1))(t)
			if len(runs) != 1 || runs[0].Uploaded != n {
				t.Fatalf("esperava reenviar %d objetos: %+v", n, runs)
			}
			testkit.Must(t, r.Verify(ctx, next, acct.Username))

			// Sem troca, nada é reenviado.
			e.clock.Advance(time.Hour)
			testkit.Must(t, r.Handle(ctx, manualJob()))
			if runs := testkit.Ok(r.ListRuns(ctx, 1))(t); runs[0].Uploaded != 0 {
				t.Fatalf("reenviou sem troca de destino: %+v", runs)
			}
		})
	}
}

func metaKeys(t *testing.T, target backup.Target) []string {
	t.Helper()
	keys, err := target.List(context.Background(), "")
	testkit.Must(t, err)
	var out []string
	for _, k := range keys {
		if strings.Contains(k, "/meta/") {
			out = append(out, k)
		}
	}
	return out
}

func TestMetaSignedVerifiedAndRestoredReadable(t *testing.T) {
	ctx := testkit.Context(t)
	e, acct := revisaoEnv(t, 2)
	_, err := e.db.Rules().Create(ctx, core.Rule{Name: "Regra de teste", Enabled: true, Field: core.RuleFrom, Op: core.RuleEquals,
		Value: "banco@banco.example", Category: "financas", CreatedAt: e.clock.Now()})
	testkit.Must(t, err)
	_, err = e.db.Deadlines().Create(ctx, core.Deadline{Kind: core.DeadlineOutro, Title: "Prazo manual sem conta",
		DueAt: e.clock.Now().Add(48 * time.Hour), Status: core.DeadlineOpen, Source: core.SourceUser})
	testkit.Must(t, err)
	testkit.Must(t, e.db.Settings().Set(ctx, "notify.telegram.token", "FAKE-TOKEN-QUE-NAO-PODE-SAIR"))
	testkit.Must(t, e.db.Settings().Set(ctx, "triage.taxonomy", `["financas","outros"]`))

	r := e.newRunner([]backup.Target{e.target}, backup.Options{})
	testkit.Must(t, r.Handle(ctx, manualJob()))
	testkit.Must(t, r.Verify(ctx, e.target, acct.Username))

	dest := t.TempDir()
	res, err := r.RestoreWithResult(ctx, e.target, acct.Username, "", dest, true, e.backupID)
	testkit.Must(t, err)
	if res.MetaErr != nil || res.MetaFile == "" {
		t.Fatalf("meta não restaurada: %+v", res)
	}
	plain, err := os.ReadFile(filepath.Join(dest, filepath.FromSlash(res.MetaFile)))
	testkit.Must(t, err)
	for _, want := range []string{`"type":"rule"`, "Regra de teste", "Prazo manual sem conta", `"type":"account"`, `"type":"setting"`, "triage.taxonomy"} {
		if !bytes.Contains(plain, []byte(want)) {
			t.Errorf("meta.jsonl sem %q", want)
		}
	}
	for _, bad := range []string{"FAKE-TOKEN", "secret_ref", acct.SecretRef} {
		if bytes.Contains(plain, []byte(bad)) {
			t.Errorf("meta.jsonl vazou %q", bad)
		}
	}

	// Trocar o meta por outro válido (cifrado para a mesma chave) é detectado.
	keys := metaKeys(t, e.target)
	if len(keys) != 1 {
		t.Fatalf("metas no destino: %v", keys)
	}
	forged := compressAndEncryptAge(t, []byte(`{"type":"deadline","title":"forjado"}`+"\n"), e.keys.localID.Recipient(), e.backupID.Recipient())
	writeTargetBytes(t, e.target, keys[0], forged)
	if err := r.Verify(ctx, e.target, acct.Username); !errors.Is(err, backup.ErrCorrupt) {
		t.Fatalf("Verify aceitou meta trocada: %v", err)
	}
	dest2 := t.TempDir()
	// Adulteração não passa como aviso: a restauração falha, mas os e-mails
	// (conferidos um a um) ficam no disco.
	res, err = r.RestoreWithResult(ctx, e.target, acct.Username, "", dest2, true, e.backupID)
	if !errors.Is(err, backup.ErrCorrupt) || res.Messages != 2 {
		t.Fatalf("meta forjada deveria falhar a restauração com os e-mails gravados: err=%v %+v", err, res)
	}
	if _, err := os.Stat(filepath.Join(dest2, acct.Username, "meta.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("meta forjada foi gravada: %v", err)
	}

	// Meta apagada também falha na verificação.
	testkit.Must(t, e.target.Delete(ctx, keys[0]))
	if err := r.Verify(ctx, e.target, acct.Username); err == nil {
		t.Fatal("Verify aceitou meta ausente")
	}
}

func TestReadableRestoreSurvivesAttachmentFailure(t *testing.T) {
	ctx := testkit.Context(t)
	e, acct := revisaoEnv(t, 3)
	r := e.newRunner([]backup.Target{e.target}, backup.Options{
		ExtractAttachments: func(io.Reader) ([]backup.ExtractedAttachment, error) { return nil, errors.New("MIME quebrado") },
	})
	testkit.Must(t, r.Handle(ctx, manualJob()))
	res, err := r.RestoreWithResult(ctx, e.target, acct.Username, "", t.TempDir(), true, e.backupID)
	testkit.Must(t, err)
	if res.Messages != 3 || res.AttachmentFailures != 3 {
		t.Fatalf("restauração parou no anexo: %+v", res)
	}
}

type listCounter struct {
	backup.Target
	objectLists int
	failDelete  string
}

func (l *listCounter) List(ctx context.Context, prefix string) ([]string, error) {
	if strings.HasSuffix(prefix, "/objects/") {
		l.objectLists++
	}
	return l.Target.List(ctx, prefix)
}

func (l *listCounter) Delete(ctx context.Context, key string) error {
	if l.failDelete != "" && strings.HasSuffix(key, l.failDelete) {
		return errors.New("destino caiu")
	}
	return l.Target.Delete(ctx, key)
}

func TestOrphanSweepIsRareAndForgetsPartialDeletes(t *testing.T) {
	ctx := testkit.Context(t)
	e, acct := revisaoEnv(t, 2)
	lc := &listCounter{Target: e.target}
	r := e.newRunner([]backup.Target{lc}, backup.Options{})
	testkit.Must(t, r.Handle(ctx, manualJob())) // reconcilia e coleta pela primeira vez
	base := lc.objectLists
	e.clock.Advance(7 * 24 * time.Hour) // outra semana: nenhum snapshot é podado
	testkit.Must(t, r.Handle(ctx, manualJob()))
	if lc.objectLists != base {
		t.Fatalf("listou os objetos de novo sem snapshot podado (%d -> %d)", base, lc.objectLists)
	}

	// Dois órfãos registrados; o segundo falha ao apagar.
	var orphans []string
	for i, h := range []string{strings.Repeat("0", 64), strings.Repeat("f", 64)} {
		key := fmt.Sprintf("carteiro-backup/%s/objects/%s/%s.zst.age", acct.Username, h[:2], h)
		existing, err := e.target.List(ctx, "")
		testkit.Must(t, err)
		for _, k := range existing {
			if j := strings.Index(k, "/objects/"); j > 0 {
				key = fmt.Sprintf("%s/objects/%s/%s%s", k[:j], h[:2], h, k[strings.LastIndex(k, "/")+1+64:])
				break
			}
		}
		writeTargetBytes(t, e.target, key, []byte(fmt.Sprintf("orfao %d", i)))
		_, err = e.db.ExecContext(ctx, `INSERT INTO backup_objects (target, key, size, uploaded_at) VALUES (?, ?, 1, 0)`, lc.Name(), key)
		testkit.Must(t, err)
		orphans = append(orphans, key)
	}
	lc.failDelete = orphans[1][strings.LastIndex(orphans[1], "/")+1:]
	e.clock.Advance(31 * 24 * time.Hour)
	_ = r.Handle(ctx, manualJob())
	if lc.objectLists == base {
		t.Fatal("depois de 30 dias deveria coletar")
	}
	for i, want := range []int{0, 1} {
		var n int
		testkit.Must(t, e.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_objects WHERE key = ?`, orphans[i]).Scan(&n))
		if n != want {
			t.Errorf("órfão %d no registro = %d, quer %d", i, n, want)
		}
	}
}

func TestAutomaticRunSkipsRecentOK(t *testing.T) {
	ctx := testkit.Context(t)
	e, _ := revisaoEnv(t, 1)
	r := e.newRunner([]backup.Target{e.target}, backup.Options{})
	count := func() int { return len(testkit.Ok(r.ListRuns(ctx, 50))(t)) }

	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	if count() != 1 {
		t.Fatalf("primeira execução: %d", count())
	}
	e.clock.Advance(11 * time.Hour)
	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	if count() != 1 {
		t.Fatal("automática repetiu um backup de menos de 12 h")
	}
	testkit.Must(t, r.Handle(ctx, manualJob()))
	if count() != 2 {
		t.Fatal("manual foi pulada")
	}
	e.clock.Advance(13 * time.Hour)
	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	if count() != 3 {
		t.Fatal("automática deveria rodar depois de 12 h")
	}
}
