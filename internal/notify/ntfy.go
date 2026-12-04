package notify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

// NtfyConfig configura o canal ntfy.
type NtfyConfig struct {
	URL    string
	Topic  string
	Token  string
	Client *http.Client
}

// NtfyChannel envia notificações via servidor ntfy.
type NtfyChannel struct {
	url    string
	topic  string
	token  string
	client *http.Client
}

// NewNtfy cria o canal ntfy com cliente HTTP injetado.
func NewNtfy(cfg NtfyConfig) *NtfyChannel {
	c := cfg.Client
	if c == nil {
		c = platform.HTTPClient(15 * time.Second)
	}
	return &NtfyChannel{
		url:    strings.TrimRight(strings.TrimSpace(cfg.URL), "/"),
		topic:  strings.TrimSpace(cfg.Topic),
		token:  cfg.Token,
		client: c,
	}
}

// Name devolve o nome do canal.
func (c *NtfyChannel) Name() string { return "ntfy" }

// Send envia uma notificação por POST {url}/{topic}. Se o envio com botões de
// ação falhar com HTTP 400, tenta uma vez sem botões.
func (c *NtfyChannel) Send(ctx context.Context, n core.Notification) error {
	if c.url == "" || c.topic == "" {
		return fmt.Errorf("%w: ntfy sem URL ou tópico", core.ErrInvalid)
	}
	actionsHeader := formatNtfyActions(n.Actions)
	err := c.sendOnce(ctx, n, actionsHeader)
	if err != nil && actionsHeader != "" {
		var he *httpStatusError
		if errors.As(err, &he) && he.status == http.StatusBadRequest {
			return c.sendOnce(ctx, n, "")
		}
	}
	return err
}

func (c *NtfyChannel) sendOnce(ctx context.Context, n core.Notification, actionsHeader string) error {
	endpoint := c.url + "/" + url.PathEscape(c.topic)

	body := n.Body
	if body == "" {
		body = n.Title
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return redactNtfyError(err, c.topic, c.token)
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if title := encodeHTTPHeader(n.Title); title != "" {
		req.Header.Set("Title", title)
	}
	req.Header.Set("Priority", ntfyPriority(n.Priority))
	req.Header.Set("Tags", ntfyTags(n.Priority))
	if actionsHeader != "" {
		req.Header.Set("Actions", actionsHeader)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return redactNtfyError(err, c.topic, c.token)
	}
	defer resp.Body.Close()

	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{channel: "ntfy", status: resp.StatusCode}
	}
	return nil
}

func ntfyPriority(p core.Priority) string {
	switch p {
	case core.PriorityBaixa:
		return "2"
	case core.PriorityNormal:
		return "3"
	case core.PriorityAlta:
		return "4"
	case core.PriorityUrgente:
		return "5"
	default:
		return "3"
	}
}

func ntfyTags(p core.Priority) string {
	switch p {
	case core.PriorityUrgente:
		return "rotating_light,carteiro"
	case core.PriorityAlta:
		return "warning,carteiro"
	case core.PriorityBaixa:
		return "information_source,carteiro"
	default:
		return "envelope,carteiro"
	}
}

// encodeHTTPHeader remove caracteres de controle e codifica valores não-ASCII
// segundo RFC 2047 para envio seguro em cabeçalhos HTTP.
func encodeHTTPHeader(s string) string {
	s = sanitizeHeaderLine(s)
	if s == "" {
		return ""
	}
	if isPrintableASCII(s) {
		return s
	}
	return mime.QEncoding.Encode("utf-8", s)
}

func sanitizeHeaderLine(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

func isPrintableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

const ntfyMaxActions = 3

func formatNtfyActions(actions []core.Action) string {
	if len(actions) == 0 {
		return ""
	}
	type cleanAction struct {
		rawLabel string
		label    string
		url      string
	}
	valid := make([]cleanAction, 0, len(actions))
	for _, a := range actions {
		label := sanitizeNtfyField(a.Label)
		u := sanitizeNtfyField(a.URL)
		if label == "" || u == "" {
			continue
		}
		valid = append(valid, cleanAction{rawLabel: a.Label, label: label, url: u})
	}
	if len(valid) == 0 {
		return ""
	}
	// O ntfy aceita no máximo 3 ações por notificação; quando houver mais,
	// descarta "Adiar 3h" primeiro para preservar Concluir, Adiar 1d e Não é prazo.
	if len(valid) > ntfyMaxActions {
		excess := len(valid) - ntfyMaxActions
		filtered := make([]cleanAction, 0, ntfyMaxActions)
		for _, a := range valid {
			if excess > 0 && strings.EqualFold(strings.TrimSpace(a.rawLabel), "Adiar 3h") {
				excess--
				continue
			}
			filtered = append(filtered, a)
			if len(filtered) == ntfyMaxActions {
				break
			}
		}
		valid = filtered
	}
	parts := make([]string, 0, len(valid))
	for _, a := range valid {
		entry := fmt.Sprintf("http, %s, %s, method=POST", a.label, a.url)
		if shouldClearNtfy(a.rawLabel) {
			entry += ", clear=true"
		}
		parts = append(parts, entry)
	}
	return strings.Join(parts, "; ")
}

func shouldClearNtfy(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	return l == "concluir" || strings.Contains(l, "não é prazo") || strings.Contains(l, "nao e prazo")
}

func sanitizeNtfyField(s string) string {
	s = sanitizeHeaderLine(s)
	s = strings.ReplaceAll(s, ";", " ")
	s = strings.ReplaceAll(s, ",", " ")
	return strings.TrimSpace(s)
}

// redactNtfyError constrói um erro seguro sem o tópico secreto nem o token
// (incluindo URLs dentro de *url.Error).
func redactNtfyError(err error, topic, token string) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("ntfy: requisição cancelada: %w", context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("ntfy: tempo esgotado: %w", context.DeadlineExceeded)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := redactNtfyURL(ue.URL, topic, token)
		if ue.Timeout() {
			return fmt.Errorf("ntfy: %s %s: %w", ue.Op, safeURL, errChannelTimeout)
		}
		inner := ""
		if ue.Err != nil {
			inner = redactNtfyString(ue.Err.Error(), topic, token)
		}
		if inner != "" {
			return fmt.Errorf("ntfy: %s %s: %w: %s", ue.Op, safeURL, errChannelNetwork, inner)
		}
		return fmt.Errorf("ntfy: %s %s: %w", ue.Op, safeURL, errChannelNetwork)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("ntfy: tempo esgotado: %w", errChannelTimeout)
	}
	return fmt.Errorf("ntfy: %s", redactNtfyString(err.Error(), topic, token))
}

var (
	ntfyURLUserInfoRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^\s/@"'<>)\]}]+@`)
	ntfyURLQueryRe    = regexp.MustCompile(`(?i)((?:[a-z][a-z0-9+.-]*://|/)[^\s"'<>)\]}?#]+)([?#])[^\s"'<>)\]}]+`)
)

func redactNtfyURL(rawURL, topic, token string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Scheme != "" && u.Host != "" {
		return redactNtfyString(u.Scheme+"://"+u.Host+"/[redigido]", topic, token)
	}
	return "[url-invalida]"
}

func redactNtfyString(s, topic, token string) string {
	if topic != "" {
		for _, variant := range []string{url.PathEscape(topic), url.QueryEscape(topic), topic} {
			if variant != "" {
				s = strings.ReplaceAll(s, variant, "[redigido]")
			}
		}
	}
	if token != "" {
		for _, variant := range []string{url.PathEscape(token), url.QueryEscape(token), token} {
			if variant != "" {
				s = strings.ReplaceAll(s, variant, "[redigido]")
			}
		}
	}
	s = ntfyURLUserInfoRe.ReplaceAllString(s, "$1[redigido]@")
	s = ntfyURLQueryRe.ReplaceAllString(s, "$1$2[redigido]")
	return s
}
