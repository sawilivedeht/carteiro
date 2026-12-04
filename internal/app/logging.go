package app

import (
	"context"
	"io"
	"log/slog"
	"math"
	"regexp"
	"strings"
)

// AllowedLogKeys são os únicos campos que chegam ao log (§7.6 do plano): IDs
// opacos, contagens, durações e estados. Assunto, endereço, corpo, token e
// prompt nunca entram. Um campo fora da lista aparece como "[omitido]".
// Para acrescentar um campo, edite esta lista (dono: lead) e o teste canário.
var AllowedLogKeys = keySet(
	"account_id", "message_id", "deadline_id", "job_id", "folder_id",
	"kind", "attempt", "count", "new", "updated", "deleted",
	"bytes", "dur_ms", "status", "state", "module", "component",
	"version", "addr", "listen", "target", "stage", "provider",
	"model", "goos", "goarch", "pid", "err", "signal", "path",
)

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

// Expressões lineares (RE2) para redação de dados sensíveis que escapem em
// mensagens de erro ou texto de log.
var (
	authHeaderRe = regexp.MustCompile(
		`(?i)(?:"\bauthorization\b"|'\bauthorization\b'|\bauthorization\b)\s*:\s*` +
			`(?:` +
			`"(?:(?:bearer|basic|token|digest|ntlm)\s+)?[^"]*"` +
			`|'(?:(?:bearer|basic|token|digest|ntlm)\s+)?[^']*'` +
			`|\[(?:(?:bearer|basic|token|digest|ntlm)\s+)?[^\]]*\]` +
			`|(?:(?:bearer|basic|token|digest|ntlm)\s+)?(?:\[redigido\]|[^\s"',;)\]}])+` +
			`)`,
	)
	apiKeyHeaderRe = regexp.MustCompile(
		`(?i)(?:"\bx-api-key\b"|'\bx-api-key\b'|\bx-api-key\b)\s*:\s*` +
			`(?:` +
			`"[^"]*"` +
			`|'[^']*'` +
			`|\[[^\]]*\]` +
			`|(?:\[redigido\]|[^\s"',;)\]}])+` +
			`)`,
	)
	bearerRe           = regexp.MustCompile(`(?i)\bbearer\s+(?:\[redigido\]|[^\s"',;)\]}])+`)
	urlQueryRe         = regexp.MustCompile(`(?i)((?:[a-z][a-z0-9+.-]*://|/)[A-Za-z0-9._~:/@!$&'*+,;=%-]+)([?#])(?:\[redigido\]|[^\s"'<>)\]}])+`)
	telegramBotRe      = regexp.MustCompile(`/bot(?:\[redigido\]|[^\s/"'<>)\]}?#])+(?:/|$|\s|["'<>)\]}?#])`)
	httpURLPathRe      = regexp.MustCompile(`(?i)https?://(?:\[redigido\]|[^/\s"'<>)\]}])+/(?:\[redigido\]|[^\s"'<>)\]}?#])+`)
	urlUserInfoRe      = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)(?:\[redigido\]|[^\s/@"'<>)\]}])+@`)
	emailRe            = regexp.MustCompile(`[^\s<>"'(),;:@/\[\]]+@[^\s<>"'(),;:@/\[\]]+\.[^\s<>"'(),;:@/\[\]]+`)
	highEntropyTokenRe = regexp.MustCompile(`[A-Za-z0-9_+/=.:-]{24,}`)
	isoTimestampRe     = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}`)
)

var safeURLPathSegments = map[string]bool{
	"api":           true,
	"auth":          true,
	"authorize":     true,
	"bot[redigido]": true,
	"callback":      true,
	"chat":          true,
	"completions":   true,
	"healthz":       true,
	"messages":      true,
	"oauth":         true,
	"oauth2":        true,
	"sendmessage":   true,
	"tags":          true,
	"token":         true,
	"v1":            true,
	"v2":            true,
}

// scrub aplica as passadas de redação até um ponto fixo (no máximo 4
// rodadas): uma passada pode expor um padrão para outra (por exemplo, o
// caminho do Telegram depois da query), e o resultado precisa ser idempotente,
// porque mensagens já redigidas são redigidas de novo ao serem re-logadas.
func scrub(s string) string {
	for i := 0; i < 4; i++ {
		n := scrubOnce(s)
		if n == s {
			return n
		}
		s = n
	}
	return s
}

func scrubOnce(s string) string {
	if s == "" {
		return ""
	}
	s = redactAuthHeaders(s)
	s = redactURLQueries(s)
	s = redactTelegramURLs(s)
	s = redactURLPaths(s)
	s = urlUserInfoRe.ReplaceAllString(s, "$1[redigido]@")
	s = emailRe.ReplaceAllString(s, "[e-mail]")
	s = redactHighEntropyTokens(s)
	return s
}

func redactAuthHeaders(s string) string {
	s = authHeaderRe.ReplaceAllStringFunc(s, func(m string) string {
		return replaceHeaderMatch(m, "Authorization")
	})
	s = apiKeyHeaderRe.ReplaceAllStringFunc(s, func(m string) string {
		return replaceHeaderMatch(m, "X-Api-Key")
	})
	s = bearerRe.ReplaceAllString(s, "Bearer [redigido]")
	return s
}

func replaceHeaderMatch(m, name string) string {
	switch m[0] {
	case '"':
		return `"` + name + `": "[redigido]"`
	case '\'':
		return `'` + name + `': '[redigido]'`
	default:
		return name + `: [redigido]`
	}
}

func redactURLQueries(s string) string {
	return urlQueryRe.ReplaceAllString(s, "$1$2[redigido]")
}

func redactTelegramURLs(s string) string {
	return telegramBotRe.ReplaceAllStringFunc(s, func(m string) string {
		last := m[len(m)-1]
		switch last {
		case '/', '?', '#', '"', '\'', '<', '>', ')', ']', '}', ' ', '\t', '\r', '\n':
			if strings.HasSuffix(m, "[redigido]") {
				return "/bot[redigido]"
			}
			return "/bot[redigido]" + string(last)
		default:
			return "/bot[redigido]"
		}
	})
}

func redactURLPaths(s string) string {
	return httpURLPathRe.ReplaceAllStringFunc(s, func(m string) string {
		schemeEnd := strings.Index(m, "://")
		if schemeEnd < 0 {
			return m
		}
		slash := strings.IndexByte(m[schemeEnd+3:], '/')
		if slash < 0 {
			return m
		}
		pathIdx := schemeEnd + 3 + slash
		host := strings.ToLower(m[schemeEnd+3 : pathIdx])
		path := m[pathIdx:]
		if path == "/[redigido]" {
			return m
		}
		if strings.Contains(host, "ntfy") || strings.Contains(host, "push") || strings.Contains(host, "notify") {
			return m[:pathIdx] + "/[redigido]"
		}
		if isSafeURLPath(path) {
			return m
		}
		return m[:pathIdx] + "/[redigido]"
	})
}

func isSafeURLPath(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "") {
		return true
	}
	for _, p := range parts {
		if p == "" {
			continue
		}
		if !safeURLPathSegments[strings.ToLower(p)] {
			return false
		}
	}
	return true
}

func redactHighEntropyTokens(s string) string {
	return highEntropyTokenRe.ReplaceAllStringFunc(s, func(tok string) string {
		trimmed := strings.TrimRight(tok, ".:")
		suffix := tok[len(trimmed):]
		if len(trimmed) < 24 {
			return tok
		}
		if strings.Contains(trimmed, "://") {
			return tok
		}
		if strings.HasPrefix(trimmed, "/") && strings.Count(trimmed, "/") >= 2 && !strings.ContainsAny(trimmed, "+=") {
			return tok
		}
		if isoTimestampRe.MatchString(trimmed) {
			return tok
		}
		if isHighEntropyToken(trimmed) {
			return "[token]" + suffix
		}
		return tok
	})
}

func isHighEntropyToken(s string) bool {
	if len(s) < 24 {
		return false
	}
	var hasLower, hasUpper, hasDigit bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	h := shannonEntropy(s)
	if classes >= 2 && h >= 3.3 {
		return true
	}
	return classes >= 1 && h >= 4.0
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [128]int
	for i := 0; i < len(s); i++ {
		if s[i] < 128 {
			counts[s[i]]++
		}
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// NewLogger cria o logger texto com o nível dado ("debug", "info", "warn",
// "error") e o filtro de campos.
func NewLogger(w io.Writer, level string) *slog.Logger {
	var lv slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	inner := slog.NewTextHandler(w, &slog.HandlerOptions{Level: lv})
	return slog.New(NewSafeHandler(inner, AllowedLogKeys))
}

// SafeHandler é um slog.Handler que só deixa passar campos da lista
// permitida e mascara e-mails nos valores de texto e na mensagem.
type SafeHandler struct {
	inner   slog.Handler
	allowed map[string]bool
}

// NewSafeHandler envolve inner com o filtro de campos.
func NewSafeHandler(inner slog.Handler, allowed map[string]bool) *SafeHandler {
	cp := make(map[string]bool, len(allowed))
	for k, v := range allowed {
		if v {
			cp[k] = true
		}
	}
	return &SafeHandler{inner: inner, allowed: cp}
}

// Enabled implementa slog.Handler.
func (h *SafeHandler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

// Handle implementa slog.Handler.
func (h *SafeHandler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, scrub(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(h.filter(a))
		return true
	})
	return h.inner.Handle(ctx, out)
}

// WithAttrs implementa slog.Handler.
func (h *SafeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clean := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		clean[i] = h.filter(a)
	}
	return &SafeHandler{inner: h.inner.WithAttrs(clean), allowed: h.allowed}
}

// WithGroup implementa slog.Handler (nome do grupo é redigido e os campos são filtrados pela chave).
func (h *SafeHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &SafeHandler{inner: h.inner.WithGroup(scrub(name)), allowed: h.allowed}
}

func (h *SafeHandler) filter(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		attrs := v.Group()
		clean := make([]any, len(attrs))
		for i, g := range attrs {
			clean[i] = h.filter(g)
		}
		return slog.Group(scrub(a.Key), clean...)
	}
	if !h.allowed[a.Key] {
		return slog.String(a.Key, "[omitido]")
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, scrub(v.String()))
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			return slog.String(a.Key, scrub(err.Error()))
		}
		return slog.String(a.Key, scrub(v.String()))
	}
	return slog.Attr{Key: a.Key, Value: v}
}
