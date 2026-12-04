// Package testkit reúne ajudantes de teste: banco temporário, relógio falso,
// construtor de e-mails sintéticos e utilidades. Servidores falsos (IMAP,
// Drive, ntfy, LLM) ficam nos próprios módulos.
//
// Só use em arquivos _test.go.
package testkit

import (
	"context"
	"io"
	"math/rand/v2"
	"path/filepath"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/store"
)

// TempDB abre um banco novo num diretório temporário com o schema principal
// e as migrações dadas (ex.: testkit.TempDB(t, scheduler.Migrations())).
// O banco é fechado no fim do teste.
func TempDB(t testing.TB, migs ...[]store.Migration) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "carteiro.db"), migs...)
	if err != nil {
		t.Fatalf("testkit.TempDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// Context devolve um contexto cancelado no fim do teste, com prazo de 30 s.
func Context(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// Must falha o teste se err não for nil.
func Must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// Must1 devolve v ou falha o teste se err não for nil.
func Must1[T any](t testing.TB, v T, err error) T {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Ok aceita diretamente uma chamada de dois valores e devolve uma função que
// falha o teste se err não for nil: v := testkit.Ok(repo.Get(ctx, id))(t).
func Ok[T any](v T, err error) func(testing.TB) T {
	return func(t testing.TB) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// Eventually repete cond até ela valer ou o prazo acabar (tempo real).
func Eventually(t testing.TB, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("testkit.Eventually: %s", msg)
}

// Reader é uma fonte determinística de bytes pseudoaleatórios de tamanho n,
// gerada sob demanda (sem ocupar memória). OnRead, se não for nil, é chamado
// com o total já lido antes de cada leitura.
type Reader struct {
	N      int64
	OnRead func(read int64)
	read   int64
	rng    *rand.ChaCha8
}

// NewReader cria um Reader com a semente dada.
func NewReader(n int64, seed byte) *Reader {
	var s [32]byte
	for i := range s {
		s[i] = seed
	}
	return &Reader{N: n, rng: rand.NewChaCha8(s)}
}

// Read implementa io.Reader.
func (r *Reader) Read(p []byte) (int, error) {
	if r.read >= r.N {
		return 0, io.EOF
	}
	if r.OnRead != nil {
		r.OnRead(r.read)
	}
	if rem := r.N - r.read; int64(len(p)) > rem {
		p = p[:rem]
	}
	n, _ := r.rng.Read(p)
	r.read += int64(n)
	return n, nil
}
