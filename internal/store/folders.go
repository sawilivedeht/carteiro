package store

import (
	"context"
	"fmt"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

// FolderRepo guarda as pastas IMAP e o estado de sincronização.
type FolderRepo struct{ q queries }

const folderCols = `id, account_id, name, delimiter, special_use, uidvalidity, uidnext, highestmodseq, last_sync_at`

func scanFolder(s rowScanner) (core.Folder, error) {
	var f core.Folder
	var uidvalidity, uidnext, modseq, last int64
	err := s.Scan(&f.ID, &f.AccountID, &f.Name, &f.Delimiter, &f.SpecialUse, &uidvalidity, &uidnext, &modseq, &last)
	// #nosec G115 -- valor gravado por este programa a partir do mesmo tipo sem sinal; a conversão só desfaz a ida
	f.UIDValidity, f.UIDNext, f.HighestModSeq = uint32(uidvalidity), uint32(uidnext), uint64(modseq)
	f.LastSyncAt = fromMS(last)
	return f, err
}

// Upsert cria a pasta (account_id, name) ou atualiza delimitador e
// special-use, preservando o estado de sincronização. Devolve o ID.
func (r *FolderRepo) Upsert(ctx context.Context, f core.Folder) (int64, error) {
	if f.AccountID == 0 || f.Name == "" {
		return 0, fmt.Errorf("%w: pasta sem conta ou nome", core.ErrInvalid)
	}
	var id int64
	err := r.q.w.QueryRowContext(ctx, `INSERT INTO folders (account_id, name, delimiter, special_use)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (account_id, name) DO UPDATE SET delimiter = excluded.delimiter,
			special_use = excluded.special_use
		RETURNING id`, f.AccountID, f.Name, f.Delimiter, f.SpecialUse).Scan(&id)
	return id, err
}

// Get busca pelo ID.
func (r *FolderRepo) Get(ctx context.Context, id int64) (core.Folder, error) {
	f, err := scanFolder(r.q.r.QueryRowContext(ctx, `SELECT `+folderCols+` FROM folders WHERE id = ?`, id))
	return f, notFound(err)
}

// GetByName busca a pasta de uma conta pelo nome.
func (r *FolderRepo) GetByName(ctx context.Context, acct core.AccountID, name string) (core.Folder, error) {
	f, err := scanFolder(r.q.r.QueryRowContext(ctx,
		`SELECT `+folderCols+` FROM folders WHERE account_id = ? AND name = ?`, acct, name))
	return f, notFound(err)
}

// List devolve as pastas de uma conta por nome.
func (r *FolderRepo) List(ctx context.Context, acct core.AccountID) ([]core.Folder, error) {
	rows, err := r.q.r.QueryContext(ctx,
		`SELECT `+folderCols+` FROM folders WHERE account_id = ? ORDER BY name`, acct)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Folder
	for rows.Next() {
		f, err := scanFolder(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// UpdateSyncState grava UIDVALIDITY, UIDNEXT, HIGHESTMODSEQ e o instante.
func (r *FolderRepo) UpdateSyncState(ctx context.Context, id int64, uidvalidity, uidnext uint32, modseq uint64, at time.Time) error {
	// #nosec G115 -- HIGHESTMODSEQ tem 63 bits por definição (RFC 7162)
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE folders SET uidvalidity = ?, uidnext = ?, highestmodseq = ?,
		last_sync_at = ? WHERE id = ?`, int64(uidvalidity), int64(uidnext), int64(modseq), ms(at), id))
}

// Reset apaga as mensagens da pasta e grava a nova UIDVALIDITY (o servidor
// renumerou os UIDs).
func (r *FolderRepo) Reset(ctx context.Context, id int64, uidvalidity uint32) error {
	return r.q.atomic(ctx, func(q queries) error {
		if _, err := q.w.ExecContext(ctx, `DELETE FROM messages WHERE folder_id = ?`, id); err != nil {
			return err
		}
		return mustAffect(q.w.ExecContext(ctx, `UPDATE folders SET uidvalidity = ?, uidnext = 0,
			highestmodseq = 0 WHERE id = ?`, int64(uidvalidity), id))
	})
}

// Delete remove a pasta e as mensagens dela.
func (r *FolderRepo) Delete(ctx context.Context, id int64) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM folders WHERE id = ?`, id))
}
