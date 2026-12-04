// Package blob guarda o conteúdo bruto dos e-mails (.eml) por conta e por
// conteúdo: blobs/<conta>/<hh>/<sha256>.zst.age, onde sha256 é o hash do
// texto claro e hh são os dois primeiros caracteres dele.
//
// Cada objeto é comprimido (zstd) e cifrado uma única vez com age para N
// destinatários (a identidade local e a chave pública de backup). O backup
// copia esses arquivos sem decifrar. A gravação é em streaming (memória
// constante), num arquivo temporário no mesmo diretório, com fsync e rename.
// A deduplicação vale só dentro da mesma conta.
package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

// Ext é a extensão dos objetos.
const Ext = ".zst.age"

// ErrCorrupt indica um objeto que não confere com o próprio hash.
var ErrCorrupt = errors.New("blob: conteúdo não confere com o hash")

// Store é o armazenamento de blobs.
type Store struct {
	root       string
	recipients []age.Recipient
	id         age.Identity
}

// New cria o armazenamento em root. recipients cifram (Put); id decifra (Open).
// Qualquer um dos dois pode faltar: sem recipients, Put falha; sem id, Open
// devolve core.ErrLocked.
func New(root string, recipients []age.Recipient, id age.Identity) *Store {
	return &Store{root: root, recipients: append([]age.Recipient(nil), recipients...), id: id}
}

// Root devolve o diretório raiz.
func (s *Store) Root() string { return s.root }

// ValidSHA informa se sha é um SHA-256 em hexadecimal minúsculo.
func ValidSHA(sha string) bool {
	if len(sha) != 64 {
		return false
	}
	for i := 0; i < len(sha); i++ {
		c := sha[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Store) accountDir(acct core.AccountID) string {
	return filepath.Join(s.root, strconv.FormatInt(int64(acct), 10))
}

// Path devolve o caminho do objeto cifrado (usado pelo backup). Não confere
// se o arquivo existe. Devolve "" para conta ou hash inválidos.
func (s *Store) Path(acct core.AccountID, sha string) string {
	if acct <= 0 || !ValidSHA(sha) {
		return ""
	}
	return filepath.Join(s.accountDir(acct), sha[:2], sha+Ext)
}

// Has informa se o objeto existe.
func (s *Store) Has(acct core.AccountID, sha string) bool {
	p := s.Path(acct, sha)
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// Put grava o conteúdo de r e devolve o SHA-256 do texto claro e o tamanho
// em bytes. Se o objeto já existir na conta, o arquivo novo é descartado.
func (s *Store) Put(ctx context.Context, acct core.AccountID, r io.Reader) (sha string, size int64, err error) {
	if acct <= 0 {
		return "", 0, fmt.Errorf("%w: conta %d", core.ErrInvalid, acct)
	}
	if len(s.recipients) == 0 {
		return "", 0, errors.New("blob: nenhum destinatário age configurado")
	}
	dir := s.accountDir(acct)
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return "", 0, err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return "", 0, err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	size, err = encode(ctx, tmp, io.TeeReader(r, h), s.recipients)
	if err != nil {
		return "", 0, err
	}
	if err = tmp.Sync(); err != nil {
		return "", 0, err
	}
	if err = tmp.Close(); err != nil {
		return "", 0, err
	}
	sha = hex.EncodeToString(h.Sum(nil))
	final := s.Path(acct, sha)
	if _, statErr := os.Stat(final); statErr == nil {
		_ = os.Remove(tmpName) // deduplicado
		return sha, size, nil
	}
	if err = platform.EnsurePrivateDir(filepath.Dir(final)); err != nil {
		return "", 0, err
	}
	if err = os.Chmod(tmpName, 0o600); err != nil {
		return "", 0, err
	}
	if err = os.Rename(tmpName, final); err != nil {
		return "", 0, err
	}
	syncDir(filepath.Dir(final))
	return sha, size, nil
}

// encode faz r → zstd → age → w e devolve os bytes lidos de r.
func encode(ctx context.Context, w io.Writer, r io.Reader, recipients []age.Recipient) (int64, error) {
	aw, err := age.Encrypt(w, recipients...)
	if err != nil {
		return 0, fmt.Errorf("blob: age: %w", err)
	}
	zw, err := zstd.NewWriter(aw,
		zstd.WithEncoderLevel(zstd.SpeedDefault),
		zstd.WithEncoderConcurrency(1),
		zstd.WithWindowSize(1<<20),
		zstd.WithLowerEncoderMem(true))
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(zw, &ctxReader{ctx: ctx, r: r})
	if err != nil {
		_ = zw.Close()
		return n, err
	}
	if err := zw.Close(); err != nil {
		return n, err
	}
	if err := aw.Close(); err != nil {
		return n, err
	}
	return n, nil
}

// Open decifra e descomprime o objeto. A leitura confere o SHA-256 no fim e
// devolve ErrCorrupt se não bater (objeto trocado ou adulterado). Adulteração
// do texto cifrado é detectada pelo age já durante a leitura.
func (s *Store) Open(ctx context.Context, acct core.AccountID, sha string) (io.ReadCloser, error) {
	if s.id == nil {
		return nil, core.ErrLocked
	}
	p := s.Path(acct, sha)
	if p == "" {
		return nil, fmt.Errorf("%w: conta ou hash", core.ErrInvalid)
	}
	// #nosec G304 -- caminho formado por SHA-256 validado dentro do diretório de blobs
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, core.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ar, err := age.Decrypt(f, s.id)
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("blob: decifrar: %w", err)
	}
	zr, err := zstd.NewReader(ar,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &reader{ctx: ctx, f: f, zr: zr, h: sha256.New(), want: sha}, nil
}

// Remove apaga o objeto (ausente não é erro).
func (s *Store) Remove(acct core.AccountID, sha string) error {
	p := s.Path(acct, sha)
	if p == "" {
		return fmt.Errorf("%w: conta ou hash", core.ErrInvalid)
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// RemoveAccount apaga todos os objetos de uma conta.
func (s *Store) RemoveAccount(acct core.AccountID) error {
	if acct <= 0 {
		return fmt.Errorf("%w: conta %d", core.ErrInvalid, acct)
	}
	return os.RemoveAll(s.accountDir(acct))
}

type reader struct {
	ctx  context.Context
	f    *os.File
	zr   *zstd.Decoder
	h    hash.Hash
	want string
	done bool
}

func (r *reader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := r.zr.Read(p)
	r.h.Write(p[:n])
	if errors.Is(err, io.EOF) && !r.done {
		r.done = true
		if hex.EncodeToString(r.h.Sum(nil)) != r.want {
			return n, ErrCorrupt
		}
	}
	return n, err
}

func (r *reader) Close() error {
	r.zr.Close()
	return r.f.Close()
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func syncDir(dir string) {
	// #nosec G304 -- caminho formado por SHA-256 validado dentro do diretório de blobs
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
