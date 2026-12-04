package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

const execTimeout = 10 * time.Second

var errExecStart = errors.New("falha ao iniciar processo")

type execExitError struct {
	channel string
	code    int
}

func (e *execExitError) Error() string {
	return fmt.Sprintf("%s: executar aviso: código de saída %d", e.channel, e.code)
}

// DesktopChannel envia avisos via notify-send (sem shell).
type DesktopChannel struct {
	bin string
}

// NewDesktop cria o canal de desktop. bin vazio usa "notify-send".
func NewDesktop(bin string) *DesktopChannel {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		bin = "notify-send"
	}
	return &DesktopChannel{bin: bin}
}

// Name devolve o nome do canal.
func (c *DesktopChannel) Name() string { return "desktop" }

// Available informa se o binário configurado existe e pode ser localizado.
func (c *DesktopChannel) Available() bool {
	_, err := exec.LookPath(c.bin)
	return err == nil
}

// Send executa notify-send com argumentos em array, devolvendo erro se o binário não existir.
func (c *DesktopChannel) Send(ctx context.Context, n core.Notification) error {
	path, err := exec.LookPath(c.bin)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("desktop: %w: %w", errExecStart, os.ErrNotExist)
		}
		return fmt.Errorf("desktop: localizar binário: %w", err)
	}

	urgency := "normal"
	switch n.Priority {
	case core.PriorityBaixa:
		urgency = "low"
	case core.PriorityUrgente:
		urgency = "critical"
	}

	args := []string{"-a", "Carteiro", "-u", urgency, "--", n.Title}
	if n.Body != "" {
		args = append(args, n.Body)
	}
	return runExecCommand(ctx, "desktop", path, args)
}

// TermuxChannel envia avisos via termux-notification (sem shell).
type TermuxChannel struct {
	bin string
}

// NewTermux cria o canal Termux. bin vazio usa "termux-notification".
func NewTermux(bin string) *TermuxChannel {
	bin = strings.TrimSpace(bin)
	if bin == "" {
		bin = "termux-notification"
	}
	return &TermuxChannel{bin: bin}
}

// Name devolve o nome do canal.
func (c *TermuxChannel) Name() string { return "termux" }

// Available informa se o binário configurado existe e pode ser localizado.
func (c *TermuxChannel) Available() bool {
	_, err := exec.LookPath(c.bin)
	return err == nil
}

// Send executa termux-notification com argumentos em array, devolvendo erro se o binário não existir.
func (c *TermuxChannel) Send(ctx context.Context, n core.Notification) error {
	path, err := exec.LookPath(c.bin)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("termux: %w: %w", errExecStart, os.ErrNotExist)
		}
		return fmt.Errorf("termux: localizar binário: %w", err)
	}

	prio := "default"
	switch n.Priority {
	case core.PriorityBaixa:
		prio = "low"
	case core.PriorityAlta:
		prio = "high"
	case core.PriorityUrgente:
		prio = "max"
	}

	content := n.Body
	if content == "" {
		content = n.Title
	}

	args := []string{
		"--title", sanitizeTermuxValue(n.Title),
		"--content", sanitizeTermuxValue(content),
		"--priority", prio,
	}
	if id := sanitizeTermuxID(n.Key); id != "" {
		args = append(args, "--id", id)
	}
	return runExecCommand(ctx, "termux", path, args)
}

// sanitizeTermuxValue impede que valores iniciados por '-' sejam interpretados
// como opções pelo script termux-notification, mantendo o formato padrão
// "--flag <valor>" aceito tanto por case/shift quanto por getopt.
func sanitizeTermuxValue(s string) string {
	if strings.HasPrefix(strings.TrimLeft(s, " \t\r\n"), "-") {
		return "\u200b" + s
	}
	return s
}

func sanitizeTermuxID(id string) string {
	id = strings.TrimSpace(id)
	if strings.HasPrefix(id, "-") {
		return "id:" + id
	}
	return id
}

func runExecCommand(ctx context.Context, label, path string, args []string) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, execTimeout)
		defer cancel()
	}
	// #nosec G204 -- caminho de LookPath com nome fixo; argumentos em array, sem shell
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	err := cmd.Run()
	if err == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s: tempo esgotado: %w", label, context.DeadlineExceeded)
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return fmt.Errorf("%s: cancelado: %w", label, context.Canceled)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &execExitError{channel: label, code: ee.ExitCode()}
	}
	var errno syscall.Errno
	switch {
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("%s: %w: %w", label, errExecStart, os.ErrPermission)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("%s: %w: %w", label, errExecStart, os.ErrNotExist)
	case errors.As(err, &errno):
		return fmt.Errorf("%s: %w: %w", label, errExecStart, errno)
	default:
		return fmt.Errorf("%s: executar aviso: %w", label, errExecStart)
	}
}
