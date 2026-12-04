package mailsync

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Flags sintéticas gravadas localmente para estado de sincronização.
const (
	FlagRemovedOnServer = "removed_on_server"
	FlagTooLarge        = "too_large"
	FlagUIDInvalid      = "uid_invalid"
)

// Migrations devolve as migrações de mailsync (faixa 300–399).
func Migrations() []store.Migration {
	return []store.Migration{{
		Module:  "mailsync",
		Version: 300,
		SQL:     schemaV300,
	}}
}

const schemaV300 = `
CREATE TABLE mailsync_folder_state (
	folder_id             INTEGER PRIMARY KEY REFERENCES folders(id) ON DELETE CASCADE,
	initial_done          INTEGER NOT NULL DEFAULT 0,
	backfill_cursor_uid   INTEGER NOT NULL DEFAULT 0,
	backfill_done         INTEGER NOT NULL DEFAULT 0,
	last_removed_check_at INTEGER NOT NULL DEFAULT 0,
	uidvalidity_epoch     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE mailsync_message_flags (
	message_id        INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
	removed_on_server INTEGER NOT NULL DEFAULT 0,
	too_large         INTEGER NOT NULL DEFAULT 0,
	uid_invalid       INTEGER NOT NULL DEFAULT 0,
	invalidated_at    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX mailsync_message_flags_removed ON mailsync_message_flags (removed_on_server) WHERE removed_on_server = 1;
CREATE INDEX mailsync_message_flags_invalid ON mailsync_message_flags (uid_invalid) WHERE uid_invalid = 1;
`

type folderSyncState struct {
	FolderID           int64
	InitialDone        bool
	BackfillCursorUID  uint32
	BackfillDone       bool
	LastRemovedCheckAt time.Time
	UIDValidityEpoch   int
}

type localMsgRow struct {
	ID    core.MessageID
	UID   uint32
	Flags []string
	// CreatedMS é o instante em que a linha foi gravada (Unix, ms).
	CreatedMS int64
}

func loadFolderState(ctx context.Context, q store.Querier, folderID int64) (folderSyncState, error) {
	var st folderSyncState
	st.FolderID = folderID
	var initDone, cursorUID, bfDone, lastCheck int64
	err := q.QueryRowContext(ctx,
		`SELECT initial_done, backfill_cursor_uid, backfill_done, last_removed_check_at, uidvalidity_epoch
		FROM mailsync_folder_state WHERE folder_id = ?`, folderID).
		Scan(&initDone, &cursorUID, &bfDone, &lastCheck, &st.UIDValidityEpoch)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	st.InitialDone = initDone != 0
	// #nosec G115 -- valor gravado por este programa a partir do mesmo tipo sem sinal; a conversão só desfaz a ida
	st.BackfillCursorUID = uint32(cursorUID)
	st.BackfillDone = bfDone != 0
	if lastCheck > 0 {
		st.LastRemovedCheckAt = time.UnixMilli(lastCheck).UTC()
	}
	return st, nil
}

func saveFolderState(ctx context.Context, q store.Querier, st folderSyncState) error {
	var lastMS int64
	if !st.LastRemovedCheckAt.IsZero() {
		lastMS = st.LastRemovedCheckAt.UnixMilli()
	}
	_, err := q.ExecContext(ctx,
		`INSERT INTO mailsync_folder_state (folder_id, initial_done, backfill_cursor_uid, backfill_done,
			last_removed_check_at, uidvalidity_epoch)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (folder_id) DO UPDATE SET
			initial_done = excluded.initial_done,
			backfill_cursor_uid = excluded.backfill_cursor_uid,
			backfill_done = excluded.backfill_done,
			last_removed_check_at = excluded.last_removed_check_at,
			uidvalidity_epoch = excluded.uidvalidity_epoch`,
		st.FolderID, boolToInt(st.InitialDone), int64(st.BackfillCursorUID),
		boolToInt(st.BackfillDone), lastMS, st.UIDValidityEpoch)
	return err
}

// loadActiveMessages devolve as mensagens ativas (uid > 0) de uma pasta.
func loadActiveMessages(ctx context.Context, db *store.DB, folderID int64) ([]localMsgRow, error) {
	rows, err := db.Read.QueryContext(ctx,
		`SELECT id, uid, flags_json, created_at FROM messages WHERE folder_id = ? AND uid > 0 ORDER BY uid`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []localMsgRow
	for rows.Next() {
		var r localMsgRow
		var uid int64
		var flagsJSON string
		if err := rows.Scan(&r.ID, &uid, &flagsJSON, &r.CreatedMS); err != nil {
			return nil, err
		}
		// #nosec G115 -- valor gravado por este programa a partir do mesmo tipo sem sinal; a conversão só desfaz a ida
		r.UID = uint32(uid)
		_ = json.Unmarshal([]byte(flagsJSON), &r.Flags)
		out = append(out, r)
	}
	return out, rows.Err()
}

// invalidateFolderMessages marca todas as mensagens ativas da pasta como
// inválidas (mudança de UIDVALIDITY), preserva as cópias locais e desloca
// uid para -id para liberar a chave UNIQUE(folder_id, uid) na ressincronização.
func invalidateFolderMessages(ctx context.Context, db *store.DB, folderID int64, newUIDValidity uint32, now time.Time) (int, error) {
	var invalidated int
	err := db.Tx(ctx, func(tx *store.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT id, flags_json FROM messages WHERE folder_id = ? AND uid > 0`, folderID)
		if err != nil {
			return err
		}
		type item struct {
			id    core.MessageID
			flags []string
		}
		var list []item
		for rows.Next() {
			var it item
			var flagsJSON string
			if err := rows.Scan(&it.id, &flagsJSON); err != nil {
				_ = rows.Close()
				return err
			}
			_ = json.Unmarshal([]byte(flagsJSON), &it.flags)
			list = append(list, it)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		_ = rows.Close()

		nowMS := now.UnixMilli()
		for _, it := range list {
			flags := appendUniqueFlag(it.flags, FlagUIDInvalid)
			fb, _ := json.Marshal(flags)
			if _, err := tx.ExecContext(ctx,
				`UPDATE messages SET uid = -id, flags_json = ?, updated_at = ? WHERE id = ?`,
				string(fb), nowMS, it.id); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO mailsync_message_flags (message_id, uid_invalid, invalidated_at)
				VALUES (?, 1, ?)
				ON CONFLICT (message_id) DO UPDATE SET uid_invalid = 1, invalidated_at = excluded.invalidated_at`,
				it.id, nowMS); err != nil {
				return err
			}
			invalidated++
		}

		if _, err := tx.ExecContext(ctx,
			`UPDATE folders SET uidvalidity = ?, uidnext = 0, highestmodseq = 0 WHERE id = ?`,
			int64(newUIDValidity), folderID); err != nil {
			return err
		}

		_, err = tx.ExecContext(ctx,
			`INSERT INTO mailsync_folder_state (folder_id, initial_done, backfill_cursor_uid, backfill_done,
				last_removed_check_at, uidvalidity_epoch)
			VALUES (?, 0, 0, 0, 0, 1)
			ON CONFLICT (folder_id) DO UPDATE SET
				initial_done = 0,
				backfill_cursor_uid = 0,
				backfill_done = 0,
				last_removed_check_at = 0,
				uidvalidity_epoch = mailsync_folder_state.uidvalidity_epoch + 1`,
			folderID)
		return err
	})
	return invalidated, err
}

func markRemovedOnServer(ctx context.Context, db *store.DB, rows []localMsgRow, now time.Time) (int, error) {
	if len(rows) == 0 {
		return 0, nil
	}
	marked := 0
	err := db.Tx(ctx, func(tx *store.Tx) error {
		nowMS := now.UnixMilli()
		for _, r := range rows {
			if hasFlag(r.Flags, FlagRemovedOnServer) {
				continue
			}
			flags := appendUniqueFlag(r.Flags, FlagRemovedOnServer)
			fb, _ := json.Marshal(flags)
			if _, err := tx.ExecContext(ctx,
				`UPDATE messages SET flags_json = ?, updated_at = ? WHERE id = ?`,
				string(fb), nowMS, r.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO mailsync_message_flags (message_id, removed_on_server)
				VALUES (?, 1)
				ON CONFLICT (message_id) DO UPDATE SET removed_on_server = 1`,
				r.ID); err != nil {
				return err
			}
			marked++
		}
		return nil
	})
	return marked, err
}

func markTooLargeTx(ctx context.Context, tx *store.Tx, id core.MessageID) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO mailsync_message_flags (message_id, too_large)
		VALUES (?, 1)
		ON CONFLICT (message_id) DO UPDATE SET too_large = 1`,
		id)
	return err
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if f == target {
			return true
		}
	}
	return false
}

func appendUniqueFlag(flags []string, f string) []string {
	if hasFlag(flags, f) {
		return flags
	}
	out := make([]string, len(flags)+1)
	copy(out, flags)
	out[len(flags)] = f
	return out
}

func mergeServerFlags(existing []string, serverFlags []string) []string {
	out := make([]string, 0, len(serverFlags)+3)
	out = append(out, serverFlags...)
	for _, synthetic := range []string{FlagRemovedOnServer, FlagTooLarge, FlagUIDInvalid} {
		if hasFlag(existing, synthetic) {
			out = appendUniqueFlag(out, synthetic)
		}
	}
	return out
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
