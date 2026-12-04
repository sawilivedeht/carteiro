package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

// rowScanner é *sql.Row ou *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

// ms converte um instante em milissegundos Unix (zero → 0).
func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// fromMS converte milissegundos Unix em time.Time UTC (0 → zero).
func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func nullMS(t *time.Time) sql.NullInt64 {
	if t == nil || t.IsZero() {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

func fromNullMS(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

func nullInt(p *int64) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: *p, Valid: true}
}

func fromNullInt(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	x := v.Int64
	return &x
}

// nullID grava 0 como NULL (chaves estrangeiras opcionais).
func nullID(id int64) sql.NullInt64 {
	if id == 0 {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: id, Valid: true}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func toJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func jsonStrings(v []string) string {
	if v == nil {
		v = []string{}
	}
	return toJSON(v)
}

func jsonAddrs(v []core.Address) string {
	if v == nil {
		v = []core.Address{}
	}
	return toJSON(v)
}

func parseStrings(s string) []string {
	var v []string
	_ = json.Unmarshal([]byte(s), &v)
	return v
}

func parseAddrs(s string) []core.Address {
	var v []core.Address
	_ = json.Unmarshal([]byte(s), &v)
	return v
}

// notFound traduz sql.ErrNoRows em core.ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return core.ErrNotFound
	}
	return err
}

// mustAffect devolve core.ErrNotFound se nenhuma linha foi afetada.
func mustAffect(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return core.ErrNotFound
	}
	return nil
}

// now é substituível em testes do pacote.
var now = func() time.Time { return time.Now() }
