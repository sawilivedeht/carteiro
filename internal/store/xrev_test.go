package store_test

import (
	"math"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// Troca de UIDVALIDITY grava uid = -id: a leitura não pode virar um UID falso
// como 4294967295 (que iria para o manifesto e o meta do backup).
func TestInvalidatedUIDReadsAsZero(t *testing.T) {
	for v, want := range map[int64]uint32{-7: 0, 0: 0, 1: 1, math.MaxUint32: math.MaxUint32, math.MaxUint32 + 1: 0} {
		if got := store.UIDFromDB(v); got != want {
			t.Errorf("UIDFromDB(%d) = %d, quer %d", v, got, want)
		}
	}

	db := testkit.TempDB(t)
	acct := newAccount(t, db, "a@x.example")
	folder := newFolder(t, db, acct, "INBOX")
	date := time.Date(2026, 11, 20, 8, 0, 0, 0, time.UTC)
	keep := newMessage(t, db, acct, folder, 5, date, "fica")
	gone := newMessage(t, db, acct, folder, 6, date, "invalidada")
	_, err := db.ExecContext(ctx, `UPDATE messages SET uid = -id WHERE id = ?`, int64(gone))
	testkit.Must(t, err)

	m := testkit.Ok(db.Messages().Get(ctx, gone))(t)
	if m.UID != 0 {
		t.Fatalf("uid de mensagem invalidada = %d", m.UID)
	}
	uids := testkit.Ok(db.Messages().UIDs(ctx, folder))(t)
	if len(uids) != 1 || uids[0] != 5 {
		t.Fatalf("UIDs = %v, quer só [5] (mensagem %d)", uids, keep)
	}
}
