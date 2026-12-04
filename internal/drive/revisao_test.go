package drive_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/drive"
	"github.com/carteiro-app/carteiro/internal/drive/drivetest"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func targetID(t *testing.T, ctx context.Context, tgt backup.Target, root string) string {
	t.Helper()
	ider, ok := tgt.(interface {
		TargetID(ctx context.Context, root string) (string, error)
	})
	if !ok {
		t.Fatalf("%T não identifica o destino", tgt)
	}
	id, err := ider.TargetID(ctx, root)
	testkit.Must(t, err)
	return id
}

func folderID(t *testing.T, srv *drivetest.Server, name string) string {
	t.Helper()
	for _, f := range srv.AllFiles() {
		if f.Name == name && f.MimeType == drive.FolderMIME && !f.Trashed {
			return f.ID
		}
	}
	return ""
}

// O dono apagou (ou mandou para a lixeira) a pasta no Drive: o próximo envio
// recria a cadeia, em vez de falhar com 404 ou gravar dentro da lixeira.
func TestPutRecreatesRemovedParentFolder(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	db := testkit.TempDB(t, backup.Migrations(), drive.Migrations())
	tgt := drive.NewTarget(newTestClient(srv, drive.Options{DB: db, ChunkSize: 8 << 10}), "Carteiro")

	data := bytes.Repeat([]byte("x"), 20<<10)
	testkit.Must(t, tgt.Put(ctx, "u/objects/aa/1.zst.age", bytes.NewReader(data), int64(len(data))))
	if !srv.Remove(folderID(t, srv, "u")) {
		t.Fatal("pasta u não encontrada")
	}
	testkit.Must(t, tgt.Put(ctx, "u/objects/aa/2.zst.age", bytes.NewReader(data), int64(len(data))))
	has, err := tgt.Has(ctx, "u/objects/aa/2.zst.age")
	testkit.Must(t, err)
	if !has {
		t.Fatal("objeto não chegou depois de recriar a pasta")
	}
}

func TestTrashedRootIsRecreatedAndIdentityChanges(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	db := testkit.TempDB(t, backup.Migrations(), drive.Migrations())
	client := newTestClient(srv, drive.Options{DB: db, ChunkSize: 8 << 10})
	tgt := drive.NewTarget(client, "Carteiro")
	testkit.Must(t, tgt.Put(ctx, "raiz/repo.json", bytes.NewReader([]byte("{}")), 2))
	old := folderID(t, srv, "raiz")
	id1 := targetID(t, ctx, tgt, "raiz")
	if id1 != old {
		t.Fatalf("identidade = %q, quer o ID da pasta %q", id1, old)
	}
	if again := targetID(t, ctx, tgt, "raiz"); again != id1 {
		t.Fatalf("identidade mudou sem troca: %q -> %q", id1, again)
	}

	srv.SetTrashed(old, true)
	id2 := targetID(t, ctx, tgt, "raiz")
	if id2 == "" || id2 == old {
		t.Fatalf("pasta na lixeira continuou valendo: %q", id2)
	}
	testkit.Must(t, tgt.Put(ctx, "raiz/repo.json", bytes.NewReader([]byte("{}")), 2))
	f, ok := srv.FileByID(id2)
	if !ok || f.Trashed {
		t.Fatalf("pasta nova inválida: %+v", f)
	}
}

func TestResetCacheForgetsPreviousDrive(t *testing.T) {
	ctx := testkit.Context(t)
	srv := drivetest.New(t)
	db := testkit.TempDB(t, backup.Migrations(), drive.Migrations())
	tgt := drive.NewTarget(newTestClient(srv, drive.Options{DB: db, ChunkSize: 8 << 10}), "Carteiro")
	testkit.Must(t, tgt.Put(ctx, "raiz/repo.json", bytes.NewReader([]byte("{}")), 2))
	for _, q := range []string{
		`INSERT INTO backup_objects (target, key, size, uploaded_at) VALUES ('drive', 'k', 1, 0), ('local', 'k', 1, 0)`,
		`INSERT INTO backup_state (target, account, last_seq, reconciled, target_id, updated_at) VALUES ('drive', 'u', 7, 1, 'id', 0)`,
	} {
		_, err := db.ExecContext(ctx, q)
		testkit.Must(t, err)
	}
	testkit.Must(t, drive.ResetCache(ctx, db))
	var ids, objs, local, reconciled, seq int
	testkit.Must(t, db.Read.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM drive_ids),
		(SELECT COUNT(*) FROM backup_objects WHERE target = 'drive'), (SELECT COUNT(*) FROM backup_objects WHERE target = 'local'),
		reconciled, last_seq FROM backup_state WHERE target = 'drive'`).Scan(&ids, &objs, &local, &reconciled, &seq))
	if ids != 0 || objs != 0 || local != 1 || reconciled != 0 || seq != 7 {
		t.Fatalf("ids=%d drive=%d local=%d reconciled=%d seq=%d", ids, objs, local, reconciled, seq)
	}
}
