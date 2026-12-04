package drive

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

// ResetCache limpa o cache de IDs do Drive (drive_ids), os objetos registrados
// para o destino "drive" em backup_objects e zera reconciled/target_id do Drive
// em backup_state. Deve ser chamada após reconectar o Drive (ex.: "carteiro
// drive connect") para não herdar IDs de outra conta.
func ResetCache(ctx context.Context, db *store.DB) error {
	if db == nil {
		return nil
	}
	return db.Tx(ctx, func(tx *store.Tx) error {
		if ok, err := tableExistsTx(ctx, tx, "drive_ids"); err != nil {
			return err
		} else if ok {
			if _, err := tx.ExecContext(ctx, `DELETE FROM drive_ids`); err != nil {
				return err
			}
		}
		if ok, err := tableExistsTx(ctx, tx, "backup_objects"); err != nil {
			return err
		} else if ok {
			if _, err := tx.ExecContext(ctx, `DELETE FROM backup_objects WHERE target = 'drive'`); err != nil {
				return err
			}
		}
		if ok, err := tableExistsTx(ctx, tx, "backup_state"); err != nil {
			return err
		} else if ok {
			hasTargetID, err := columnExistsTx(ctx, tx, "backup_state", "target_id")
			if err != nil {
				return err
			}
			if hasTargetID {
				if _, err := tx.ExecContext(ctx,
					`UPDATE backup_state SET reconciled = 0, target_id = '' WHERE target = 'drive'`); err != nil {
					return err
				}
			} else {
				if _, err := tx.ExecContext(ctx,
					`UPDATE backup_state SET reconciled = 0 WHERE target = 'drive'`); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func tableExistsTx(ctx context.Context, tx *store.Tx, name string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	return n > 0, err
}

func columnExistsTx(ctx context.Context, tx *store.Tx, table, col string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n)
	return n > 0, err
}

// NewTarget cria o destino de backup na pasta rootFolder do Drive.
// Se c foi criado com Options.DB, o cache de IDs também é persistido na tabela drive_ids.
func NewTarget(c *Client, rootFolder string) backup.Target {
	var db *store.DB
	if c != nil {
		db = c.opt.DB
	}
	return NewTargetWithDB(c, rootFolder, db)
}

// NewTargetWithDB cria o destino de backup usando explicitamente db para o cache drive_ids.
func NewTargetWithDB(c *Client, rootFolder string, db *store.DB) backup.Target {
	return &target{
		c:    c,
		root: strings.Trim(rootFolder, "/"),
		db:   db,
		mem:  make(map[string]string),
	}
}

type target struct {
	c    *Client
	root string
	db   *store.DB

	dirMu sync.Mutex
	mu    sync.RWMutex
	mem   map[string]string
}

func (t *target) Name() string { return "drive" }

// Parallelism informa ao backup quantos envios simultâneos usar.
func (t *target) Parallelism() int { return t.c.opt.Parallel }

// TargetID confere se a pasta raiz do backup existe no Drive e não está na
// lixeira (trashed); se foi apagada ou movida à lixeira, invalida o cache sob
// ela e a recria. Devolve o ID da pasta raiz para identificar o destino em
// backup_state.
func (t *target) TargetID(ctx context.Context, root string) (string, error) {
	segs := t.fullSegments(root)
	if len(segs) == 0 {
		return "root", nil
	}

	t.dirMu.Lock()
	defer t.dirMu.Unlock()

	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		id := t.getCache(ctx, cur)
		if id == "" {
			break
		}
		f, err := t.c.GetFile(ctx, id)
		if errors.Is(err, core.ErrNotFound) || (err == nil && (f.Trashed || f.MimeType != FolderMIME)) {
			t.invalidateSubtreeLocked(ctx, cur)
			break
		}
		if err != nil {
			return "", err
		}
	}

	id, err := t.ensureFolderPathLocked(ctx, segs)
	if isNotFoundAPIError(err) {
		t.invalidateChainLocked(ctx, segs)
		id, err = t.ensureFolderPathLocked(ctx, segs)
	}
	return id, err
}

func (t *target) fullSegments(key string) []string {
	var segs []string
	if t.root != "" {
		for _, s := range strings.Split(t.root, "/") {
			if s != "" {
				segs = append(segs, s)
			}
		}
	}
	if key != "" {
		segs = append(segs, strings.Split(key, "/")...)
	}
	return segs
}

func (t *target) Has(ctx context.Context, key string) (bool, error) {
	if err := backup.ValidateKey(key); err != nil {
		return false, err
	}
	segs := t.fullSegments(key)
	parentID, found, err := t.resolveFolderPath(ctx, segs[:len(segs)-1])
	if err != nil || !found {
		return false, err
	}
	leafName := segs[len(segs)-1]
	f, ok, err := t.c.FindByName(ctx, parentID, leafName, false)
	if err != nil {
		return false, err
	}
	fullPath := strings.Join(segs, "/")
	if !ok {
		t.delCache(ctx, fullPath)
		return false, nil
	}
	t.setCache(ctx, fullPath, f.ID)
	return f.MimeType != FolderMIME, nil
}

func (t *target) Put(ctx context.Context, key string, r io.Reader, size int64) error {
	if err := backup.ValidateKey(key); err != nil {
		return err
	}
	segs := t.fullSegments(key)
	parentSegs := segs[:len(segs)-1]
	leafName := segs[len(segs)-1]
	fullPath := strings.Join(segs, "/")

	parentID, err := t.ensureFolderPath(ctx, parentSegs)
	if err != nil {
		return err
	}

	existingID := t.getCache(ctx, fullPath)
	if existingID == "" {
		if f, ok, err := t.c.FindByName(ctx, parentID, leafName, false); err != nil {
			return err
		} else if ok && f.MimeType != FolderMIME {
			existingID = f.ID
		}
	}

	uploaded, err := t.c.UploadResumable(ctx, parentID, leafName, existingID, r, size)
	if isNotFoundAPIError(err) {
		if existingID != "" {
			t.delCache(ctx, fullPath)
			if seekErr := rewindReader(r); seekErr != nil {
				return seekErr
			}
			uploaded, err = t.c.UploadResumable(ctx, parentID, leafName, "", r, size)
		}
		if isNotFoundAPIError(err) && len(parentSegs) > 0 {
			// Pasta pai (ou ancestral) em cache foi removida no Drive:
			// invalida a cadeia em cache e tenta mais uma vez.
			t.invalidateChainIfMatch(ctx, parentSegs, parentID)
			t.delCache(ctx, fullPath)
			parentID, err = t.ensureFolderPath(ctx, parentSegs)
			if err == nil {
				if seekErr := rewindReader(r); seekErr != nil {
					return seekErr
				}
				uploaded, err = t.c.UploadResumable(ctx, parentID, leafName, "", r, size)
			}
		}
	}
	if err != nil {
		return err
	}
	t.setCache(ctx, fullPath, uploaded.ID)
	return nil
}

func (t *target) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := backup.ValidateKey(key); err != nil {
		return nil, err
	}
	segs := t.fullSegments(key)
	fullPath := strings.Join(segs, "/")

	if id := t.getCache(ctx, fullPath); id != "" {
		rc, err := t.c.Download(ctx, id)
		if err == nil {
			return rc, nil
		}
		if !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
		// Cache obsoleto: remove e resolve novamente.
		t.delCache(ctx, fullPath)
	}

	parentID, found, err := t.resolveFolderPath(ctx, segs[:len(segs)-1])
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, core.ErrNotFound
	}
	f, ok, err := t.c.FindByName(ctx, parentID, segs[len(segs)-1], false)
	if err != nil {
		return nil, err
	}
	if !ok || f.MimeType == FolderMIME {
		return nil, core.ErrNotFound
	}
	t.setCache(ctx, fullPath, f.ID)
	return t.c.Download(ctx, f.ID)
}

func (t *target) List(ctx context.Context, prefix string) ([]string, error) {
	if err := backup.ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	clean := strings.TrimSuffix(prefix, "/")
	trailingSlash := strings.HasSuffix(prefix, "/")

	rootSegs := t.fullSegments("")
	var startID string
	var startRel string
	filterPrefix := prefix

	if clean == "" {
		id, found, err := t.resolveFolderPath(ctx, rootSegs)
		if err != nil || !found {
			return nil, err
		}
		startID = id
		startRel = ""
	} else {
		allSegs := t.fullSegments(clean)
		id, found, err := t.resolveFolderPath(ctx, allSegs)
		if err != nil {
			return nil, err
		}
		if found {
			startID = id
			startRel = clean
		} else {
			if trailingSlash {
				return nil, nil
			}
			// Prefixo parcial (ex.: "usuario/snapshots/2026-"): lista pasta pai e filtra.
			parentSegs := allSegs[:len(allSegs)-1]
			pid, pfound, err := t.resolveFolderPath(ctx, parentSegs)
			if err != nil || !pfound {
				return nil, err
			}
			startID = pid
			if idx := strings.LastIndexByte(clean, '/'); idx >= 0 {
				startRel = clean[:idx]
			}
		}
	}

	var keys []string
	var cacheBatch []cacheEntry
	if err := t.walkFolder(ctx, startID, startRel, filterPrefix, &keys, &cacheBatch); err != nil {
		return nil, err
	}
	t.setCacheBatch(ctx, cacheBatch)
	sort.Strings(keys)
	return keys, nil
}

func (t *target) walkFolder(ctx context.Context, folderID, relDir, filterPrefix string, out *[]string, cacheBatch *[]cacheEntry) error {
	children, err := t.c.ListChildren(ctx, folderID)
	if err != nil {
		return err
	}
	for _, ch := range children {
		if err := ctx.Err(); err != nil {
			return err
		}
		childRel := ch.Name
		if relDir != "" {
			childRel = relDir + "/" + ch.Name
		}
		fullPath := strings.Join(t.fullSegments(childRel), "/")
		*cacheBatch = append(*cacheBatch, cacheEntry{path: fullPath, id: ch.ID})

		if ch.MimeType == FolderMIME {
			if err := t.walkFolder(ctx, ch.ID, childRel, filterPrefix, out, cacheBatch); err != nil {
				return err
			}
			continue
		}
		if filterPrefix != "" && !strings.HasPrefix(childRel, filterPrefix) {
			continue
		}
		*out = append(*out, childRel)
	}
	return nil
}

func (t *target) Delete(ctx context.Context, key string) error {
	if err := backup.ValidateKey(key); err != nil {
		return err
	}
	segs := t.fullSegments(key)
	fullPath := strings.Join(segs, "/")

	id := t.getCache(ctx, fullPath)
	if id == "" {
		parentID, found, err := t.resolveFolderPath(ctx, segs[:len(segs)-1])
		if err != nil || !found {
			return err
		}
		f, ok, err := t.c.FindByName(ctx, parentID, segs[len(segs)-1], false)
		if err != nil || !ok {
			return err
		}
		id = f.ID
	}
	if err := t.c.Delete(ctx, id); err != nil {
		return err
	}
	t.delCache(ctx, fullPath)
	return nil
}

func (t *target) ensureFolderPath(ctx context.Context, segs []string) (string, error) {
	if len(segs) == 0 {
		return "root", nil
	}
	full := strings.Join(segs, "/")
	if id := t.getCache(ctx, full); id != "" {
		return id, nil
	}

	t.dirMu.Lock()
	defer t.dirMu.Unlock()

	id, err := t.ensureFolderPathLocked(ctx, segs)
	if isNotFoundAPIError(err) {
		t.invalidateChainLocked(ctx, segs)
		id, err = t.ensureFolderPathLocked(ctx, segs)
	}
	return id, err
}

func (t *target) ensureFolderPathLocked(ctx context.Context, segs []string) (string, error) {
	parentID := "root"
	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if id := t.getCache(ctx, cur); id != "" {
			parentID = id
			continue
		}
		f, ok, err := t.c.FindByName(ctx, parentID, seg, true)
		if err != nil {
			return "", err
		}
		if !ok {
			f, err = t.c.CreateFolder(ctx, parentID, seg)
			if err != nil {
				return "", err
			}
		}
		t.setCache(ctx, cur, f.ID)
		parentID = f.ID
	}
	return parentID, nil
}

func (t *target) resolveFolderPath(ctx context.Context, segs []string) (string, bool, error) {
	if len(segs) == 0 {
		return "root", true, nil
	}
	full := strings.Join(segs, "/")
	if id := t.getCache(ctx, full); id != "" {
		return id, true, nil
	}
	parentID := "root"
	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if id := t.getCache(ctx, cur); id != "" {
			parentID = id
			continue
		}
		f, ok, err := t.c.FindByName(ctx, parentID, seg, true)
		if err != nil {
			return "", false, err
		}
		if !ok {
			return "", false, nil
		}
		t.setCache(ctx, cur, f.ID)
		parentID = f.ID
	}
	return parentID, true, nil
}

func (t *target) getCache(ctx context.Context, p string) string {
	t.mu.RLock()
	id, ok := t.mem[p]
	t.mu.RUnlock()
	if ok {
		return id
	}
	if t.db == nil {
		return ""
	}
	var dbID string
	err := t.db.Read.QueryRowContext(ctx, `SELECT id FROM drive_ids WHERE path = ?`, p).Scan(&dbID)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return ""
		}
		return ""
	}
	t.mu.Lock()
	t.mem[p] = dbID
	t.mu.Unlock()
	return dbID
}

func (t *target) setCache(ctx context.Context, p, id string) {
	t.mu.Lock()
	t.mem[p] = id
	t.mu.Unlock()
	if t.db == nil {
		return
	}
	nowMS := t.c.opt.Clock.Now().UTC().UnixMilli()
	_, _ = t.db.ExecContext(ctx,
		`INSERT INTO drive_ids (path, id, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (path) DO UPDATE SET id = excluded.id, updated_at = excluded.updated_at`,
		p, id, nowMS)
}

func (t *target) delCache(ctx context.Context, p string) {
	t.mu.Lock()
	delete(t.mem, p)
	t.mu.Unlock()
	if t.db == nil {
		return
	}
	_, _ = t.db.ExecContext(ctx, `DELETE FROM drive_ids WHERE path = ?`, p)
}

type cacheEntry struct {
	path string
	id   string
}

func (t *target) setCacheBatch(ctx context.Context, entries []cacheEntry) {
	if len(entries) == 0 {
		return
	}
	t.mu.Lock()
	for _, e := range entries {
		t.mem[e.path] = e.id
	}
	t.mu.Unlock()
	if t.db == nil {
		return
	}
	nowMS := t.c.opt.Clock.Now().UTC().UnixMilli()
	_ = t.db.Tx(ctx, func(tx *store.Tx) error {
		stmt, err := tx.PrepareContext(ctx,
			`INSERT INTO drive_ids (path, id, updated_at) VALUES (?, ?, ?)
			ON CONFLICT (path) DO UPDATE SET id = excluded.id, updated_at = excluded.updated_at`)
		if err != nil {
			return err
		}
		defer stmt.Close()
		for _, e := range entries {
			if _, err := stmt.ExecContext(ctx, e.path, e.id, nowMS); err != nil {
				return err
			}
		}
		return nil
	})
}

func (t *target) invalidateChainIfMatch(ctx context.Context, segs []string, staleID string) {
	t.dirMu.Lock()
	defer t.dirMu.Unlock()
	full := strings.Join(segs, "/")
	if cur := t.getCache(ctx, full); cur != "" && cur != staleID {
		return
	}
	t.invalidateChainLocked(ctx, segs)
}

func (t *target) invalidateChainLocked(ctx context.Context, segs []string) {
	if len(segs) == 0 {
		return
	}
	paths := make([]string, 0, len(segs))
	cur := ""
	for _, seg := range segs {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		paths = append(paths, cur)
	}
	t.mu.Lock()
	for _, p := range paths {
		delete(t.mem, p)
	}
	t.mu.Unlock()
	if t.db == nil {
		return
	}
	_ = t.db.Tx(ctx, func(tx *store.Tx) error {
		for _, p := range paths {
			if _, err := tx.ExecContext(ctx, `DELETE FROM drive_ids WHERE path = ?`, p); err != nil {
				return err
			}
		}
		return nil
	})
}

func (t *target) invalidateSubtreeLocked(ctx context.Context, prefix string) {
	slashPrefix := prefix + "/"
	t.mu.Lock()
	delete(t.mem, prefix)
	for k := range t.mem {
		if strings.HasPrefix(k, slashPrefix) {
			delete(t.mem, k)
		}
	}
	t.mu.Unlock()
	if t.db == nil {
		return
	}
	hi := prefix + "0"
	_, _ = t.db.ExecContext(ctx,
		`DELETE FROM drive_ids WHERE path = ? OR (path >= ? AND path < ?)`,
		prefix, slashPrefix, hi)
}

func isNotFoundAPIError(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

func rewindReader(r io.Reader) error {
	if s, ok := r.(io.Seeker); ok {
		_, err := s.Seek(0, io.SeekStart)
		return err
	}
	return nil
}
