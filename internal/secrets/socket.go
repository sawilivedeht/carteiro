package secrets

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

const (
	socketMaxAttemptsPerMin = 3
	socketRateWindow        = time.Minute
	socketMaxLineBytes      = 64 << 10
	socketConnTimeout       = 15 * time.Second
	socketDialTimeout       = 5 * time.Second
	socketClientTimeout     = 30 * time.Second
)

type unlockRequest struct {
	Passphrase string `json:"passphrase"`
}

type unlockResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type attemptLimiter struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	now      func() time.Time
	attempts []time.Time
}

func newAttemptLimiter(max int, window time.Duration, now func() time.Time) *attemptLimiter {
	if now == nil {
		now = time.Now
	}
	return &attemptLimiter{max: max, window: window, now: now}
}

func (l *attemptLimiter) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	t := l.now()
	cutoff := t.Add(-l.window)
	kept := l.attempts[:0]
	for _, ts := range l.attempts {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	l.attempts = kept
	if len(l.attempts) >= l.max {
		return false
	}
	l.attempts = append(l.attempts, t)
	return true
}

// ServeUnlockSocket atende pedidos de desbloqueio no socket Unix path (0600),
// conferindo SO_PEERCRED (mesmo UID) e limitando a 3 tentativas por minuto.
func ServeUnlockSocket(ctx context.Context, path string, v *Vault) error {
	return serveUnlockSocket(ctx, path, v, time.Now)
}

func serveUnlockSocket(ctx context.Context, path string, v *Vault, now func() time.Time) error {
	if path == "" {
		return fmt.Errorf("%w: caminho do socket vazio", core.ErrInvalid)
	}
	if v == nil {
		return fmt.Errorf("%w: cofre ausente", core.ErrInvalid)
	}
	if err := platform.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("secrets: diretório do socket: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("secrets: %s existe e não é um socket Unix", path)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("secrets: remover socket antigo: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("secrets: escutar socket Unix: %w", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(path)
	}()

	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("secrets: chmod socket: %w", err)
	}

	limiter := newAttemptLimiter(socketMaxAttemptsPerMin, socketRateWindow, now)
	var wg sync.WaitGroup

	stopDone := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopDone:
		}
	}()
	defer close(stopDone)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			handleUnlockConn(c, v, limiter)
		}(conn)
	}
}

func handleUnlockConn(conn net.Conn, v *Vault, limiter *attemptLimiter) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(socketConnTimeout))

	if err := checkPeerUID(conn); err != nil {
		writeUnlockResp(conn, unlockResponse{OK: false, Error: "acesso negado"})
		return
	}

	reader := bufio.NewReader(io.LimitReader(conn, socketMaxLineBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		writeUnlockResp(conn, unlockResponse{OK: false, Error: "erro ao ler pedido"})
		return
	}
	if len(line) == 0 {
		writeUnlockResp(conn, unlockResponse{OK: false, Error: "pedido vazio"})
		return
	}

	var req unlockRequest
	if err := json.Unmarshal(line, &req); err != nil {
		writeUnlockResp(conn, unlockResponse{OK: false, Error: "JSON inválido"})
		return
	}

	if !limiter.allow() {
		writeUnlockResp(conn, unlockResponse{OK: false, Error: ErrRateLimited.Error()})
		return
	}

	pass := []byte(req.Passphrase)
	defer zeroBytes(pass)

	if err := v.Unlock(pass); err != nil {
		msg := "senha incorreta"
		if errors.Is(err, ErrNotInitialized) {
			msg = "cofre não inicializado"
		}
		writeUnlockResp(conn, unlockResponse{OK: false, Error: msg})
		return
	}

	writeUnlockResp(conn, unlockResponse{OK: true})
}

func writeUnlockResp(w io.Writer, resp unlockResponse) {
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	b = append(b, '\n')
	_, _ = w.Write(b)
}

// UnlockViaSocket envia a senha ao daemon pelo socket Unix de desbloqueio.
func UnlockViaSocket(path string, pass []byte) error {
	if path == "" {
		return fmt.Errorf("%w: caminho do socket vazio", core.ErrInvalid)
	}
	conn, err := net.DialTimeout("unix", path, socketDialTimeout)
	if err != nil {
		return fmt.Errorf("secrets: conectar ao socket: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(socketClientTimeout))

	payload, err := json.Marshal(unlockRequest{Passphrase: string(pass)})
	if err != nil {
		return fmt.Errorf("secrets: codificar pedido: %w", err)
	}
	defer zeroBytes(payload)
	payload = append(payload, '\n')

	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("secrets: enviar pedido: %w", err)
	}

	reader := bufio.NewReader(io.LimitReader(conn, socketMaxLineBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("secrets: ler resposta: %w", err)
	}
	if len(line) == 0 {
		return errors.New("secrets: resposta vazia do socket")
	}

	var resp unlockResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("secrets: resposta inválida do socket: %w", err)
	}
	if !resp.OK {
		if resp.Error == ErrRateLimited.Error() {
			return ErrRateLimited
		}
		if resp.Error == "senha incorreta" {
			return ErrWrongPassphrase
		}
		return fmt.Errorf("secrets: desbloqueio recusado: %s", resp.Error)
	}
	return nil
}
