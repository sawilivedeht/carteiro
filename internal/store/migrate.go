package store

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// Migration é um passo de schema de um módulo. Version é global e cada módulo
// usa a sua faixa (store 1–99, secrets 100–199, accounts 200–299, mailsync
// 300–399, ai 400–499, notify 500–599, backup 600–699, web 700–799,
// scheduler 800–899). SQL pode ter vários comandos; cada migração roda numa
// transação própria e nunca é reaplicada.
type Migration struct {
	Module  string
	Version int
	SQL     string
}

// ModuleRange devolve a faixa de versões reservada a um módulo (ok=false se
// o módulo não tiver faixa registrada).
func ModuleRange(module string) (lo, hi int, ok bool) {
	r, ok := moduleRanges[module]
	return r[0], r[1], ok
}

var moduleRanges = map[string][2]int{
	"store":     {1, 99},
	"secrets":   {100, 199},
	"accounts":  {200, 299},
	"mailsync":  {300, 399},
	"ai":        {400, 499},
	"notify":    {500, 599},
	"backup":    {600, 699},
	"web":       {700, 799},
	"scheduler": {800, 899},
}

const schemaMigrationsDDL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	module     TEXT    NOT NULL,
	version    INTEGER NOT NULL,
	applied_at INTEGER NOT NULL,
	PRIMARY KEY (module, version)
)`

func (db *DB) migrate(ctx context.Context, sets ...[]Migration) error {
	if _, err := db.ExecContext(ctx, schemaMigrationsDDL); err != nil {
		return fmt.Errorf("store: schema_migrations: %w", err)
	}
	type key struct {
		module  string
		version int
	}
	seen := map[key]string{}
	byVersion := map[int]string{}
	var all []Migration
	for _, set := range sets {
		for _, m := range set {
			if m.Module == "" || m.Version <= 0 || m.SQL == "" {
				return fmt.Errorf("store: migração inválida %q v%d", m.Module, m.Version)
			}
			if lo, hi, ok := ModuleRange(m.Module); ok && (m.Version < lo || m.Version > hi) {
				return fmt.Errorf("store: migração %s v%d fora da faixa %d–%d", m.Module, m.Version, lo, hi)
			}
			k := key{m.Module, m.Version}
			if sqlText, dup := seen[k]; dup {
				if sqlText != m.SQL {
					return fmt.Errorf("store: migração %s v%d registrada duas vezes com SQL diferente", m.Module, m.Version)
				}
				continue // o mesmo conjunto passado duas vezes
			}
			if other, dup := byVersion[m.Version]; dup {
				return fmt.Errorf("store: versão %d usada por %s e %s", m.Version, other, m.Module)
			}
			seen[k] = m.SQL
			byVersion[m.Version] = m.Module
			all = append(all, m)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Version < all[j].Version })

	applied := map[key]bool{}
	rows, err := db.QueryContext(ctx, `SELECT module, version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("store: ler migrações: %w", err)
	}
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.module, &k.version); err != nil {
			_ = rows.Close()
			return err
		}
		applied[k] = true
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, m := range all {
		if applied[key{m.Module, m.Version}] {
			continue
		}
		err := db.Tx(ctx, func(tx *Tx) error {
			if _, err := tx.ExecContext(ctx, m.SQL); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO schema_migrations (module, version, applied_at) VALUES (?, ?, ?)`,
				m.Module, m.Version, time.Now().UnixMilli())
			return err
		})
		if err != nil {
			return fmt.Errorf("store: migração %s v%d: %w", m.Module, m.Version, err)
		}
	}
	return nil
}

// Applied devolve as migrações já aplicadas de um módulo, em ordem.
func (db *DB) Applied(ctx context.Context, module string) ([]int, error) {
	rows, err := db.Read.QueryContext(ctx,
		`SELECT version FROM schema_migrations WHERE module = ? ORDER BY version`, module)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int
	for rows.Next() {
		var v int
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
