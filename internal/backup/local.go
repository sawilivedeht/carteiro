package backup

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

// ValidateKey valida uma chave de Target (separada por "/", relativa, sem "..",
// sem caminho absoluto, sem barra invertida e sem NUL).
func ValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: chave vazia", core.ErrInvalid)
	}
	if strings.ContainsRune(key, 0) || strings.ContainsRune(key, '\\') {
		return fmt.Errorf("%w: chave contém caractere proibido", core.ErrInvalid)
	}
	if strings.HasPrefix(key, "/") || strings.HasSuffix(key, "/") {
		return fmt.Errorf("%w: chave absoluta ou terminada em barra", core.ErrInvalid)
	}
	for _, seg := range strings.Split(key, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: segmento de chave proibido", core.ErrInvalid)
		}
	}
	if !filepath.IsLocal(key) {
		return fmt.Errorf("%w: chave fora da raiz", core.ErrInvalid)
	}
	return nil
}

// ValidatePrefix valida um prefixo de List (vazio ou chave válida, opcionalmente
// terminada em "/").
func ValidatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	clean := strings.TrimSuffix(prefix, "/")
	if clean == "" {
		return fmt.Errorf("%w: prefixo inválido", core.ErrInvalid)
	}
	return ValidateKey(clean)
}

// NewLocalTarget cria um destino num diretório local usando os.OpenRoot,
// gravação atômica (temporário + rename) e permissões 0600/0700.
func NewLocalTarget(root string) Target { return &localTarget{root: root} }

type localTarget struct{ root string }

func (l *localTarget) Name() string { return "local" }

// TargetID devolve o caminho absoluto do diretório local, usado em
// backup_state para detectar troca de destino.
func (l *localTarget) TargetID(_ context.Context, _ string) (string, error) {
	if l.root == "" {
		return "", nil
	}
	return filepath.Abs(l.root)
}

func (l *localTarget) Has(ctx context.Context, key string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if err := ValidateKey(key); err != nil {
		return false, err
	}
	root, err := os.OpenRoot(l.root)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer root.Close()
	fi, err := root.Lstat(key)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return fi.Mode().IsRegular(), nil
}

func (l *localTarget) Put(ctx context.Context, key string, r io.Reader, _ int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		return err
	}
	if err := platform.EnsurePrivateDir(l.root); err != nil {
		return err
	}
	root, err := os.OpenRoot(l.root)
	if err != nil {
		return err
	}
	defer root.Close()
	return writeFileAtomicRoot(ctx, root, key, r)
}

func (l *localTarget) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(l.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, core.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	fi, err := root.Lstat(key)
	if errors.Is(err, os.ErrNotExist) {
		_ = root.Close()
		return nil, core.ErrNotFound
	}
	if err != nil {
		_ = root.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = root.Close()
		return nil, fmt.Errorf("%w: destino não é arquivo regular", core.ErrInvalid)
	}
	f, err := root.Open(key)
	if err != nil {
		_ = root.Close()
		if errors.Is(err, os.ErrNotExist) {
			return nil, core.ErrNotFound
		}
		return nil, err
	}
	return &rootFileCloser{File: f, root: root}, nil
}

func (l *localTarget) List(ctx context.Context, prefix string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidatePrefix(prefix); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(l.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()

	clean := strings.TrimSuffix(prefix, "/")
	startDir := "."
	filterPrefix := prefix
	if clean != "" {
		fi, statErr := root.Lstat(clean)
		switch {
		case statErr == nil && fi.IsDir():
			startDir = clean
		case statErr == nil && fi.Mode().IsRegular():
			if !strings.HasSuffix(prefix, "/") && !isTempName(path.Base(clean)) {
				return []string{clean}, nil
			}
			return nil, nil
		case errors.Is(statErr, os.ErrNotExist):
			if strings.HasSuffix(prefix, "/") {
				return nil, nil
			}
			parent := path.Dir(clean)
			if pfi, perr := root.Lstat(parent); perr != nil || !pfi.IsDir() {
				return nil, nil
			}
			startDir = parent
		case statErr != nil:
			return nil, statErr
		default:
			return nil, nil
		}
	}

	var keys []string
	err = fs.WalkDir(root.FS(), startDir, func(p string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		if p == "." {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || isTempName(d.Name()) {
			return nil
		}
		if filterPrefix != "" && !strings.HasPrefix(p, filterPrefix) {
			return nil
		}
		keys = append(keys, p)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(keys)
	return keys, nil
}

func (l *localTarget) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateKey(key); err != nil {
		return err
	}
	root, err := os.OpenRoot(l.root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Remove(key); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

type rootFileCloser struct {
	*os.File
	root *os.Root
}

func (c *rootFileCloser) Close() error {
	return errors.Join(c.File.Close(), c.root.Close())
}

// mkdirAllRoot cria todos os segmentos de dir dentro de root com modo 0700,
// recusando symlinks e arquivos no caminho.
func mkdirAllRoot(root *os.Root, dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return fmt.Errorf("%w: diretório inválido", core.ErrInvalid)
		}
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		fi, err := root.Lstat(cur)
		switch {
		case err == nil:
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink não permitido no caminho", core.ErrInvalid)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: componente do caminho não é diretório", core.ErrInvalid)
			}
		case errors.Is(err, os.ErrNotExist):
			if err := root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			if err := root.Chmod(cur, 0o700); err != nil {
				return err
			}
		default:
			return err
		}
	}
	return nil
}

// writeFileAtomicRoot grava r em relPath dentro de root de forma atômica
// (temporário + fsync + rename) com modo 0600 e diretórios 0700.
func writeFileAtomicRoot(ctx context.Context, root *os.Root, relPath string, r io.Reader) error {
	if err := ValidateKey(relPath); err != nil {
		return err
	}
	dir := path.Dir(relPath)
	if err := mkdirAllRoot(root, dir); err != nil {
		return err
	}
	// Recusa sobrescrever symlink existente no destino.
	if fi, err := root.Lstat(relPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: destino é symlink", core.ErrInvalid)
		}
		if fi.IsDir() {
			return fmt.Errorf("%w: destino é diretório", core.ErrInvalid)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmpName := ".tmp-" + randHex(8)
	tmpRel := tmpName
	if dir != "." {
		tmpRel = dir + "/" + tmpName
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = root.Remove(tmpRel)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := io.Copy(f, &ctxReader{ctx: ctx, r: r}); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		return err
	}
	ok = true
	return nil
}

func isTempName(name string) bool {
	return strings.HasPrefix(name, ".tmp-")
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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
