package backup_test

import (
	"context"
	"errors"
	"fmt"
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

// Disco externo desmontado: o backup grava na pasta vazia do ponto de montagem.
// Quando o disco volta no mesmo caminho, os e-mails novos não estão nele e
// precisam ser enviados de novo, em vez de o registro dizer que já existem.
func TestLocalDiskSwappedAtSamePathResendsMissing(t *testing.T) {
	ctx := testkit.Context(t)
	e, acct := revisaoEnv(t, 3)
	dir := filepath.Join(t.TempDir(), "disco")
	testkit.Must(t, os.Mkdir(dir, 0o700))
	r := e.newRunner([]backup.Target{backup.NewLocalTarget(dir)}, backup.Options{})
	testkit.Must(t, r.Handle(ctx, manualJob()))

	fora := dir + ".fora"
	testkit.Must(t, os.Rename(dir, fora))
	testkit.Must(t, os.Mkdir(dir, 0o700))
	fid, err := e.db.Folders().Upsert(context.Background(), core.Folder{AccountID: acct.ID, Name: "INBOX"})
	testkit.Must(t, err)
	for i := 4; i <= 5; i++ {
		e.addMessage(t, acct.ID, fid, uint32(i), []byte(fmt.Sprintf("Subject: m%d\r\n\r\ncorpo %d", i, i)),
			fmt.Sprintf("m%d", i), "outros", time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC), nil)
	}
	e.clock.Advance(time.Hour)
	testkit.Must(t, r.Handle(ctx, manualJob()))

	testkit.Must(t, os.RemoveAll(dir))
	testkit.Must(t, os.Rename(fora, dir))
	e.clock.Advance(time.Hour)
	testkit.Must(t, r.Handle(ctx, manualJob()))
	runs := testkit.Ok(r.ListRuns(ctx, 1))(t)
	if len(runs) != 1 || runs[0].Uploaded != 2 {
		t.Fatalf("esperava reenviar os 2 e-mails que faltam no disco remontado: %+v", runs)
	}
	testkit.Must(t, r.Verify(ctx, backup.NewLocalTarget(dir), acct.Username))
}

// Com backup a cada 6 h, a janela de 12 h pulava uma execução sim, outra não.
func TestSkipRecentWindowFollowsShortInterval(t *testing.T) {
	ctx := testkit.Context(t)
	e, _ := revisaoEnv(t, 1)
	r := e.newRunner([]backup.Target{e.target}, backup.Options{SkipRecentWithin: 3 * time.Hour})
	count := func() int { return len(testkit.Ok(r.ListRuns(ctx, 50))(t)) }
	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	e.clock.Advance(2 * time.Hour)
	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	if count() != 1 {
		t.Fatalf("repetiu dentro da janela: %d execuções", count())
	}
	e.clock.Advance(4 * time.Hour)
	testkit.Must(t, r.HandleWeekly(ctx, scheduler.Job{Kind: backup.JobKind}))
	if count() != 2 {
		t.Fatalf("pulou a execução de 6 h depois: %d execuções", count())
	}
}

// Destino que apaga o objeto mas responde erro (timeout depois de apagar).
type ambiguousDelete struct {
	backup.Target
	suffix string
}

func (a *ambiguousDelete) Delete(ctx context.Context, key string) error {
	err := a.Target.Delete(ctx, key)
	if a.suffix != "" && strings.HasSuffix(key, a.suffix) {
		return errors.New("timeout depois de apagar")
	}
	return err
}

// Coleta que falha no meio não pode deixar o registro dizendo que um objeto
// apagado ainda existe: o backup seguinte reconcilia pela listagem.
func TestOrphanSweepFailureForcesReconcile(t *testing.T) {
	ctx := testkit.Context(t)
	e, acct := revisaoEnv(t, 2)
	amb := &ambiguousDelete{Target: e.target}
	r := e.newRunner([]backup.Target{amb}, backup.Options{})
	testkit.Must(t, r.Handle(ctx, manualJob()))

	h := strings.Repeat("0", 64)
	var key string
	existing, err := e.target.List(ctx, "")
	testkit.Must(t, err)
	for _, k := range existing {
		if j := strings.Index(k, "/objects/"); j > 0 {
			key = fmt.Sprintf("%s/objects/%s/%s%s", k[:j], h[:2], h, k[strings.LastIndex(k, "/")+1+64:])
			break
		}
	}
	if key == "" {
		t.Fatal("nenhum objeto no destino")
	}
	writeTargetBytes(t, e.target, key, []byte("orfao"))
	_, err = e.db.ExecContext(ctx, `INSERT INTO backup_objects (target, key, size, uploaded_at) VALUES (?, ?, 1, 0)`, amb.Name(), key)
	testkit.Must(t, err)

	amb.suffix = key[strings.LastIndex(key, "/")+1:]
	e.clock.Advance(31 * 24 * time.Hour)
	_ = r.Handle(ctx, manualJob())
	amb.suffix = ""

	e.clock.Advance(time.Hour)
	testkit.Must(t, r.Handle(ctx, manualJob()))
	var n int
	testkit.Must(t, e.db.Read.QueryRowContext(ctx, `SELECT COUNT(*) FROM backup_objects WHERE key = ?`, key).Scan(&n))
	if n != 0 {
		t.Fatal("objeto apagado no destino continua no registro depois da coleta interrompida")
	}
	testkit.Must(t, r.Verify(ctx, e.target, acct.Username))
}
