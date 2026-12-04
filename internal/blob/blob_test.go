package blob_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

var ctx = context.Background()

func identity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	testkit.Must(t, err)
	return id
}

func readAll(t *testing.T, s *blob.Store, acct core.AccountID, sha string) ([]byte, error) {
	t.Helper()
	rc, err := s.Open(ctx, acct, sha)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}

func TestRoundTripAndBackupIdentity(t *testing.T) {
	local, backup := identity(t), identity(t)
	root := t.TempDir()
	s := blob.New(root, []age.Recipient{local.Recipient(), backup.Recipient()}, local)
	msg := testkit.NewMail().Subject("Olá").Text(strings.Repeat("conteúdo repetido ", 1000)).Bytes()

	sha, size, err := s.Put(ctx, 1, bytes.NewReader(msg))
	testkit.Must(t, err)
	sum := sha256.Sum256(msg)
	if sha != hex.EncodeToString(sum[:]) || size != int64(len(msg)) {
		t.Fatalf("sha/size: %s %d", sha, size)
	}
	p := s.Path(1, sha)
	if p != filepath.Join(root, "1", sha[:2], sha+blob.Ext) {
		t.Fatalf("Path = %s", p)
	}
	raw, err := os.ReadFile(p)
	testkit.Must(t, err)
	if bytes.Contains(raw, []byte("conteúdo")) || !bytes.HasPrefix(raw, []byte("age-encryption.org/v1")) {
		t.Fatal("objeto não está cifrado com age")
	}
	if len(raw) >= len(msg) {
		t.Errorf("zstd não comprimiu: %d >= %d", len(raw), len(msg))
	}
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("objeto com modo %o", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(p))
		if di.Mode().Perm() != 0o700 {
			t.Errorf("diretório com modo %o", di.Mode().Perm())
		}
	}

	got, err := readAll(t, s, 1, sha)
	testkit.Must(t, err)
	if !bytes.Equal(got, msg) {
		t.Fatal("ida e volta diferente")
	}
	// A identidade de backup (a privada fica offline) também abre o objeto.
	viaBackup := blob.New(root, nil, backup)
	got, err = readAll(t, viaBackup, 1, sha)
	testkit.Must(t, err)
	if !bytes.Equal(got, msg) {
		t.Fatal("identidade de backup não abriu")
	}
	// Uma identidade estranha não abre.
	if _, err := readAll(t, blob.New(root, nil, identity(t)), 1, sha); err == nil {
		t.Fatal("identidade estranha abriu o objeto")
	}
	// Sem identidade: bloqueado.
	if _, err := blob.New(root, nil, nil).Open(ctx, 1, sha); !errors.Is(err, core.ErrLocked) {
		t.Fatalf("sem identidade: %v", err)
	}
	if _, _, err := blob.New(root, nil, local).Put(ctx, 1, strings.NewReader("x")); err == nil {
		t.Fatal("Put sem destinatários deveria falhar")
	}
	// Nada de temporário sobrando.
	left, _ := filepath.Glob(filepath.Join(root, "1", ".tmp-*"))
	if len(left) != 0 {
		t.Fatalf("temporários sobrando: %v", left)
	}
}

func TestTamperDetected(t *testing.T) {
	id := identity(t)
	s := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
	data := make([]byte, 200_000)
	_, _ = io.ReadFull(testkit.NewReader(int64(len(data)), 3), data)
	sha, _, err := s.Put(ctx, 1, bytes.NewReader(data))
	testkit.Must(t, err)
	p := s.Path(1, sha)
	raw, _ := os.ReadFile(p)

	// 1 bit trocado no meio do texto cifrado.
	bad := bytes.Clone(raw)
	bad[len(bad)/2] ^= 0x01
	testkit.Must(t, os.WriteFile(p, bad, 0o600))
	if _, err := readAll(t, s, 1, sha); err == nil {
		t.Fatal("adulteração não detectada")
	}

	// Objeto válido de outro conteúdo renomeado para este hash.
	other, _, err := s.Put(ctx, 1, strings.NewReader("outro conteúdo"))
	testkit.Must(t, err)
	otherRaw, _ := os.ReadFile(s.Path(1, other))
	testkit.Must(t, os.WriteFile(p, otherRaw, 0o600))
	if _, err := readAll(t, s, 1, sha); !errors.Is(err, blob.ErrCorrupt) {
		t.Fatalf("troca de objeto: %v", err)
	}

	// Truncado.
	testkit.Must(t, os.WriteFile(p, raw[:len(raw)-100], 0o600))
	if _, err := readAll(t, s, 1, sha); err == nil {
		t.Fatal("truncamento não detectado")
	}
}

func TestDedupAndAccountIsolation(t *testing.T) {
	id := identity(t)
	root := t.TempDir()
	s := blob.New(root, []age.Recipient{id.Recipient()}, id)
	content := []byte("mesmo e-mail nas duas contas")

	sha1, _, err := s.Put(ctx, 1, bytes.NewReader(content))
	testkit.Must(t, err)
	p := s.Path(1, sha1)
	before, _ := os.ReadFile(p)
	sha1b, _, err := s.Put(ctx, 1, bytes.NewReader(content))
	testkit.Must(t, err)
	after, _ := os.ReadFile(p)
	if sha1b != sha1 || !bytes.Equal(before, after) {
		t.Fatal("deduplicação na mesma conta deveria manter o objeto original")
	}
	files, _ := filepath.Glob(filepath.Join(root, "1", "*", "*"+blob.Ext))
	if len(files) != 1 {
		t.Fatalf("objetos na conta 1: %v", files)
	}

	sha2, _, err := s.Put(ctx, 2, bytes.NewReader(content))
	testkit.Must(t, err)
	if sha2 != sha1 {
		t.Fatal("mesmo conteúdo, hash diferente")
	}
	if s.Path(2, sha2) == p || !s.Has(2, sha2) || !s.Has(1, sha1) {
		t.Fatal("contas deveriam ter objetos separados")
	}
	// Uma conta não enxerga o objeto de outra.
	if s.Has(3, sha1) {
		t.Fatal("conta 3 enxerga objeto alheio")
	}
	if _, err := s.Open(ctx, 3, sha1); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("Open em conta alheia: %v", err)
	}
	testkit.Must(t, s.RemoveAccount(2))
	if s.Has(2, sha2) || !s.Has(1, sha1) {
		t.Fatal("RemoveAccount apagou a conta errada")
	}
	testkit.Must(t, s.Remove(1, sha1))
	testkit.Must(t, s.Remove(1, sha1))
	if s.Has(1, sha1) {
		t.Fatal("Remove")
	}
}

func TestInvalidInputs(t *testing.T) {
	id := identity(t)
	s := blob.New(t.TempDir(), []age.Recipient{id.Recipient()}, id)
	for _, sha := range []string{"", "../../etc/passwd", strings.Repeat("A", 64), strings.Repeat("a", 63)} {
		if s.Path(1, sha) != "" {
			t.Errorf("Path aceitou %q", sha)
		}
		if _, err := s.Open(ctx, 1, sha); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("Open(%q) = %v", sha, err)
		}
	}
	if s.Path(0, strings.Repeat("a", 64)) != "" || s.Path(-1, strings.Repeat("a", 64)) != "" {
		t.Error("Path aceitou conta inválida")
	}
	if _, _, err := s.Put(ctx, 0, strings.NewReader("x")); !errors.Is(err, core.ErrInvalid) {
		t.Errorf("Put conta 0: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := s.Put(cctx, 1, strings.NewReader("x")); !errors.Is(err, context.Canceled) {
		t.Errorf("Put com contexto cancelado: %v", err)
	}
}

// TestLargeStreaming grava 5 MiB e confere que o arquivo cifrado já cresce
// no disco enquanto a entrada ainda está sendo lida (não há buffer do
// conteúdo inteiro na memória); depois lê de volta em streaming.
func TestLargeStreaming(t *testing.T) {
	const total = 5 << 20
	id := identity(t)
	root := t.TempDir()
	s := blob.New(root, []age.Recipient{id.Recipient()}, id)

	src := testkit.NewReader(total, 42)
	var midSize int64 = -1
	src.OnRead = func(read int64) {
		if midSize >= 0 || read < 4<<20 {
			return
		}
		tmps, _ := filepath.Glob(filepath.Join(root, "1", ".tmp-*"))
		if len(tmps) == 1 {
			if fi, err := os.Stat(tmps[0]); err == nil {
				midSize = fi.Size()
			}
		}
	}
	h := sha256.New()
	sha, size, err := s.Put(ctx, 1, io.TeeReader(src, h))
	testkit.Must(t, err)
	if size != total || sha != hex.EncodeToString(h.Sum(nil)) {
		t.Fatalf("size/sha: %d %s", size, sha)
	}
	if midSize <= 0 {
		t.Fatalf("o arquivo temporário não cresceu durante a leitura (tamanho %d): Put não está em streaming", midSize)
	}

	rc, err := s.Open(ctx, 1, sha)
	testkit.Must(t, err)
	defer rc.Close()
	h2 := sha256.New()
	n, err := io.CopyBuffer(h2, rc, make([]byte, 32<<10))
	testkit.Must(t, err)
	if n != total || hex.EncodeToString(h2.Sum(nil)) != sha {
		t.Fatalf("leitura: %d bytes", n)
	}
}
