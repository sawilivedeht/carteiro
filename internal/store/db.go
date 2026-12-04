// Package store é a camada SQLite do Carteiro (modernc.org/sqlite, Go puro).
//
// O banco abre em WAL com dois pools: um de escrita com uma única conexão (o
// SQLite só admite um escritor) e um de leitura. Cada módulo registra as
// próprias migrações por Migrations() []store.Migration, na sua faixa de versão.
//
// Cuidado com o pool de escrita de uma conexão: dentro de Tx(ctx, fn) use só o
// *Tx recebido. Chamar db.ExecContext (ou um repositório de db) dentro de fn
// espera pela conexão que a própria transação segura e trava.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	_ "modernc.org/sqlite" // driver "sqlite"
	_ "time/tzdata"
)

// DB é o banco aberto. Embute o pool de escrita (*sql.DB com 1 conexão);
// Read é o pool de leitura.
type DB struct {
	*sql.DB
	Read *sql.DB

	path string
	mu   sync.RWMutex
	loc  *time.Location
}

// Querier é o que os repositórios usam: *sql.DB, *sql.Tx ou *Tx.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// Tx é uma transação de escrita (BEGIN IMMEDIATE). Os repositórios obtidos
// dela (tx.Messages(), ...) leem e escrevem dentro da transação.
type Tx struct {
	*sql.Tx
	db *DB
}

// Open abre (ou cria, em 0600) o banco em path e aplica as migrações do
// schema principal e de migs, em ordem de versão.
func Open(ctx context.Context, path string, migs ...[]Migration) (*DB, error) {
	if path == "" {
		return nil, errors.New("store: caminho do banco vazio")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := touchPrivate(abs); err != nil {
		return nil, err
	}

	pragmas := []string{
		"busy_timeout(5000)",
		"journal_mode(WAL)",
		"foreign_keys(1)",
		"synchronous(NORMAL)",
	}
	w, err := sql.Open("sqlite", dsn(abs, pragmas, "immediate"))
	if err != nil {
		return nil, fmt.Errorf("store: abrir escrita: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	w.SetConnMaxIdleTime(0)

	r, err := sql.Open("sqlite", dsn(abs, append(pragmas, "query_only(1)"), ""))
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("store: abrir leitura: %w", err)
	}
	r.SetMaxOpenConns(4)
	r.SetMaxIdleConns(2)
	r.SetConnMaxIdleTime(5 * time.Minute)

	db := &DB{DB: w, Read: r, path: abs, loc: defaultLocation()}
	if err := w.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	all := append([][]Migration{Migrations()}, migs...)
	if err := db.migrate(ctx, all...); err != nil {
		_ = db.Close()
		return nil, err
	}
	// Os arquivos -wal e -shm herdam o modo do banco, mas garantimos.
	for _, suf := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(abs + suf); err == nil {
			_ = os.Chmod(abs+suf, 0o600)
		}
	}
	return db, nil
}

func dsn(path string, pragmas []string, txlock string) string {
	q := url.Values{}
	for _, p := range pragmas {
		q.Add("_pragma", p)
	}
	if txlock != "" {
		q.Set("_txlock", txlock)
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: q.Encode()}
	return u.String()
}

func touchPrivate(path string) error {
	// #nosec G304 -- arquivo do banco dentro do diretório privado do programa
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func defaultLocation() *time.Location {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		return time.UTC
	}
	return loc
}

// Path devolve o caminho absoluto do banco.
func (db *DB) Path() string { return db.path }

// SetLocation define o fuso usado para calcular o dia de um prazo na chave de
// deduplicação (message_id, kind, date(due_at)). Padrão: America/Sao_Paulo.
func (db *DB) SetLocation(loc *time.Location) {
	if loc == nil {
		return
	}
	db.mu.Lock()
	db.loc = loc
	db.mu.Unlock()
}

// Location devolve o fuso de SetLocation.
func (db *DB) Location() *time.Location {
	db.mu.RLock()
	defer db.mu.RUnlock()
	return db.loc
}

// Close fecha os dois pools.
func (db *DB) Close() error {
	return errors.Join(db.Read.Close(), db.DB.Close())
}

// Tx executa fn numa transação de escrita. Se fn devolver erro (ou entrar em
// pânico), a transação é desfeita.
func (db *DB) Tx(ctx context.Context, fn func(tx *Tx) error) (err error) {
	sqlTx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: iniciar transação: %w", err)
	}
	tx := &Tx{Tx: sqlTx, db: db}
	defer func() {
		if p := recover(); p != nil {
			_ = sqlTx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = sqlTx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return sqlTx.Commit()
}

// DB devolve o banco de onde a transação veio.
func (tx *Tx) DB() *DB { return tx.db }

// queries é o par (escrita, leitura) usado pelos repositórios. db é não nil
// quando o repositório está fora de uma transação (pode abrir uma própria).
type queries struct {
	w, r Querier
	db   *DB
	loc  *time.Location
}

func (db *DB) q() queries { return queries{w: db.DB, r: db.Read, db: db, loc: db.Location()} }
func (tx *Tx) q() queries { return queries{w: tx.Tx, r: tx.Tx, loc: tx.db.Location()} }

// atomic executa fn numa transação (ou na transação corrente).
func (q queries) atomic(ctx context.Context, fn func(q queries) error) error {
	if q.db == nil {
		return fn(q)
	}
	return q.db.Tx(ctx, func(tx *Tx) error { return fn(tx.q()) })
}
