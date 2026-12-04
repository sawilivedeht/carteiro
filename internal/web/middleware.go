package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/store"
)

const (
	maxBodyBytes        = 1 << 20
	sessionTTL          = 12 * time.Hour
	sessionMaxAge       = 7 * 24 * time.Hour
	sessionMaxCount     = 10
	sessionTouchPersist = time.Minute
	loginMaxAttempts    = 5
	loginWindow         = time.Minute
	kdfWaitTimeout      = 10 * time.Second

	cspApp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; frame-src 'self'; form-action 'self'; base-uri 'none'; " +
		"frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'"

	// Links do e-mail abrem em outra aba; script, mesma origem, formulário e
	// navegação do topo continuam bloqueados.
	cspEmailBody  = "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'"
	cspAttachment = "sandbox"

	permissionsPolicy = "accelerometer=(), autoplay=(), camera=(), display-capture=(), " +
		"geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
)

var errKDFBusy = errors.New("web: limite de KDF simultâneo atingido")

type sessionCtxKey struct{}

type session struct {
	TokenHash string
	CSRFToken string
	CreatedAt int64
	ExpiresAt int64
}

type sessionMem struct {
	expiresAt int64
	lastWrite int64
}

func sessionFromContext(ctx context.Context) *session {
	v, _ := ctx.Value(sessionCtxKey{}).(*session)
	return v
}

// 1. Middleware de Host permitido (proteção contra DNS rebinding).
func (s *server) hostMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var allowed []string
		var publicURL string
		if s.cfg != nil {
			allowed = s.cfg.Server.AllowedHosts
			publicURL = s.cfg.Server.PublicURL
		}
		if !isAllowedHost(r.Host, allowed) && !isPublicURLHost(r.Host, publicURL) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.WriteHeader(http.StatusMisdirectedRequest)
			_, _ = w.Write([]byte("Host não permitido.\n"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isPublicURLHost(rawHost, publicURL string) bool {
	raw := strings.TrimSpace(publicURL)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || u.Host == "" {
		return false
	}
	return isAllowedHost(rawHost, []string{u.Host})
}

func isAllowedHost(rawHost string, allowed []string) bool {
	h := strings.ToLower(strings.TrimSpace(rawHost))
	if h == "" || strings.ContainsAny(h, " \t\r\n/@\\") {
		return false
	}
	hostOnly, ok := extractHostName(h)
	if !ok {
		return false
	}
	if hostOnly == "localhost" || hostOnly == "127.0.0.1" {
		return true
	}
	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(e); err == nil {
			if h == e {
				return true
			}
			continue
		}
		if hostOnly == strings.Trim(e, "[]") {
			return true
		}
	}
	return false
}

func extractHostName(h string) (string, bool) {
	if strings.HasPrefix(h, "[") {
		if host, port, err := net.SplitHostPort(h); err == nil {
			if !validPort(port) {
				return "", false
			}
			return strings.Trim(host, "[]"), true
		}
		if strings.HasSuffix(h, "]") {
			return h[1 : len(h)-1], true
		}
		return "", false
	}
	if strings.Count(h, ":") == 1 {
		host, port, err := net.SplitHostPort(h)
		if err != nil || host == "" || !validPort(port) {
			return "", false
		}
		return host, true
	}
	if strings.Contains(h, ":") {
		return "", false
	}
	return h, true
}

func validPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// 2. Middleware de cabeçalhos de segurança em toda resposta.
func (s *server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", cspApp)
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, e não no-referrer: com no-referrer os navegadores mandam
		// "Origin: null" nos formulários e o csrfMiddleware recusaria todos. Para
		// outras origens continua sem Referer (e o corpo do e-mail segue com
		// no-referrer em handleMessageBody).
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Permissions-Policy", permissionsPolicy)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// 3. Middleware de limite de corpo (1 MiB).
func (s *server) bodyLimitMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

// 4. Middleware de ciclo de vida (não inicializado / trancado) e sessão.
func (s *server) sessionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if isPublicExemptPath(p) {
			next.ServeHTTP(w, r)
			return
		}
		if s.vault == nil {
			s.renderError(w, r, http.StatusServiceUnavailable, "Cofre indisponível.")
			return
		}

		if !s.vault.Initialized() {
			if p == "/configurar" {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, "/configurar", http.StatusSeeOther)
				return
			}
			s.renderError(w, r, http.StatusServiceUnavailable, "Cofre ainda não configurado.")
			return
		}

		if s.vault.Locked() {
			if p == "/desbloquear" {
				next.ServeHTTP(w, r)
				return
			}
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, authRedirectURL("/desbloquear", r), http.StatusSeeOther)
				return
			}
			s.renderErrorWithAction(w, r, http.StatusLocked,
				"Cofre bloqueado. Desbloqueie o Carteiro e envie o formulário novamente.",
				refererAuthURL("/desbloquear", r), "Desbloquear")
			return
		}

		sess := s.loadSession(r)

		if p == "/configurar" || p == "/desbloquear" {
			if sess != nil {
				dest := "/"
				if n := safeAuthNext(r.URL.Query().Get("next")); n != "" {
					dest = n
				}
				// #nosec G710 -- dest passou por safeAuthNext: só caminho local
				http.Redirect(w, r, dest, http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, authRedirectURL("/entrar", r), http.StatusSeeOther)
			return
		}

		if p == "/entrar" {
			if r.Method == http.MethodGet && sess != nil {
				dest := "/"
				if n := safeAuthNext(r.URL.Query().Get("next")); n != "" {
					dest = n
				}
				// #nosec G710 -- dest passou por safeAuthNext: só caminho local
				http.Redirect(w, r, dest, http.StatusSeeOther)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if sess == nil {
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				http.Redirect(w, r, authRedirectURL("/entrar", r), http.StatusSeeOther)
				return
			}
			s.renderErrorWithAction(w, r, http.StatusUnauthorized,
				"Sua sessão expirou ou foi encerrada. Entre novamente e reenvie o formulário.",
				refererAuthURL("/entrar", r), "Entrar novamente")
			return
		}

		ctx := context.WithValue(r.Context(), sessionCtxKey{}, sess)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isPublicExemptPath(p string) bool {
	switch p {
	case "/healthz", "/static/app.css", "/static/app.js", "/manifest.webmanifest", "/sw.js", "/offline", "/calendario.ics":
		return true
	}
	return strings.HasPrefix(p, "/a/")
}

// 5. Middleware de CSRF: Origin/Sec-Fetch-Site em todo POST + token sincronizado
// por sessão em rotas autenticadas. Nenhum GET altera estado.
func (s *server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		if !checkSameOrigin(r) {
			s.renderError(w, r, http.StatusForbidden, "Origem da requisição não permitida.")
			return
		}

		if sess := sessionFromContext(r.Context()); sess != nil {
			token := strings.TrimSpace(r.Header.Get("X-CSRF-Token"))
			if token == "" {
				if !s.parseForm(w, r) {
					return
				}
				token = r.PostFormValue("csrf_token")
			}
			if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(sess.CSRFToken)) != 1 {
				s.renderErrorWithAction(w, r, http.StatusForbidden,
					"O formulário expirou ou o token CSRF é inválido. Entre novamente ou recarregue a página antes de enviar.",
					refererAuthURL("/entrar", r), "Entrar novamente")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func checkSameOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))
	if origin == "" && sfs == "" {
		return false
	}
	if sfs != "" && !strings.EqualFold(sfs, "same-origin") {
		return false
	}
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return false
		}
		if !sameHost(u.Scheme, u.Host, r.Host) {
			return false
		}
	}
	return true
}

func sameHost(scheme, originHost, reqHost string) bool {
	oh := normalizeDefaultPort(scheme, strings.ToLower(strings.TrimSpace(originHost)))
	rh := normalizeDefaultPort(scheme, strings.ToLower(strings.TrimSpace(reqHost)))
	return oh != "" && oh == rh
}

func normalizeDefaultPort(scheme, hostport string) string {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	if (scheme == "http" && p == "80") || (scheme == "https" && p == "443") {
		if strings.Contains(h, ":") {
			return "[" + h + "]"
		}
		return h
	}
	return hostport
}

func safeAuthNext(raw string) string {
	n := safeNext(raw, "")
	if n == "" || n == "/" {
		return ""
	}
	u, err := url.Parse(n)
	if err != nil {
		return ""
	}
	switch u.Path {
	case "/entrar", "/desbloquear", "/configurar", "/sair":
		return ""
	}
	return n
}

func authRedirectURL(target string, r *http.Request) string {
	if r == nil || r.URL == nil {
		return target
	}
	var candidate string
	switch r.URL.Path {
	case "/entrar", "/desbloquear", "/configurar", "/sair":
		candidate = r.URL.Query().Get("next")
	default:
		candidate = r.URL.RequestURI()
	}
	if next := safeAuthNext(candidate); next != "" {
		return target + "?next=" + url.QueryEscape(next)
	}
	return target
}

func refererAuthURL(target string, r *http.Request) string {
	if r == nil {
		return target
	}
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref != "" {
		if u, err := url.Parse(ref); err == nil &&
			(strings.EqualFold(u.Scheme, "http") || strings.EqualFold(u.Scheme, "https")) &&
			sameHost(strings.ToLower(u.Scheme), u.Host, r.Host) {
			if next := safeAuthNext(u.RequestURI()); next != "" {
				return target + "?next=" + url.QueryEscape(next)
			}
		}
	}
	return target
}

func (s *server) parseForm(w http.ResponseWriter, r *http.Request) bool {
	if err := r.ParseForm(); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.renderError(w, r, http.StatusRequestEntityTooLarge, "Corpo da requisição excede o limite de 1 MiB.")
			return false
		}
		s.renderError(w, r, http.StatusBadRequest, "Formulário inválido.")
		return false
	}
	return true
}

// 6. Limite de login: 5 tentativas por minuto por IP; a 6ª responde 429.
// A tentativa é reservada atomicamente antes do KDF e só é liberada em caso de sucesso.
func (s *server) withLoginRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !s.reserveLoginAttempt(r.Context(), ip) {
			w.Header().Set("Retry-After", "60")
			s.renderError(w, r, http.StatusTooManyRequests, "Muitas tentativas de acesso. Aguarde um minuto e tente novamente.")
			return
		}
		next(w, r)
	}
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func (s *server) reserveLoginAttempt(ctx context.Context, ip string) bool {
	now := s.now()
	nowMS := now.UnixMilli()
	cutoff := now.Add(-loginWindow).UnixMilli()
	purgeBefore := now.Add(-10 * time.Minute).UnixMilli()

	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	if s.db != nil {
		allowed := false
		err := s.db.Tx(ctx, func(tx *store.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM login_attempts WHERE attempted_at <= ?`, purgeBefore); err != nil {
				return err
			}
			var count int
			if err := tx.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM login_attempts WHERE ip = ? AND attempted_at > ?`,
				ip, cutoff).Scan(&count); err != nil {
				return err
			}
			if count >= loginMaxAttempts {
				return nil
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO login_attempts (ip, attempted_at) VALUES (?, ?)`,
				ip, nowMS); err != nil {
				return err
			}
			allowed = true
			return nil
		})
		if err != nil {
			s.log.Warn("falha ao reservar tentativa de login", "err", err)
			return false
		}
		return allowed
	}

	list := s.memAttempts[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts > cutoff {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= loginMaxAttempts {
		s.memAttempts[ip] = kept
		return false
	}
	s.memAttempts[ip] = append(kept, nowMS)
	return true
}

func (s *server) clearLoginAttempts(ctx context.Context, ip string) {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if s.db != nil {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM login_attempts WHERE ip = ?`, ip)
	}
	delete(s.memAttempts, ip)
}

func (s *server) acquireKDFSem(ctx context.Context) (func(), bool) {
	if ctx.Err() != nil {
		return nil, false
	}
	select {
	case s.kdfSem <- struct{}{}:
		return func() { <-s.kdfSem }, true
	default:
	}
	select {
	case s.kdfSem <- struct{}{}:
		return func() { <-s.kdfSem }, true
	case <-s.clock.After(kdfWaitTimeout):
		return nil, false
	case <-ctx.Done():
		return nil, false
	}
}

func (s *server) runKDF(ctx context.Context, fn func() error) error {
	release, ok := s.acquireKDFSem(ctx)
	if !ok {
		return errKDFBusy
	}
	defer release()
	return fn()
}

// --- Gerenciamento de sessões ---

func (s *server) createSession(ctx context.Context, w http.ResponseWriter, r *http.Request) (*session, error) {
	rawToken, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrfToken, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	now := s.now()
	nowMS := now.UnixMilli()
	expMS := now.Add(sessionTTL).UnixMilli()
	maxCreatedCutoff := now.Add(-sessionMaxAge).UnixMilli()
	hash := hashToken(rawToken)

	if s.db != nil {
		err = s.db.Tx(ctx, func(tx *store.Tx) error {
			// Remove apenas sessões vencidas; mantém sessões ativas de outros aparelhos.
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM sessions WHERE expires_at <= ? OR created_at <= ?`,
				nowMS, maxCreatedCutoff); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO sessions (token_hash, csrf_token, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?)`,
				hash, csrfToken, nowMS, nowMS, expMS); err != nil {
				return err
			}
			// Mantém no máximo sessionMaxCount sessões ativas, descartando as mais antigas.
			_, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash NOT IN (
				SELECT token_hash FROM sessions ORDER BY created_at DESC, rowid DESC LIMIT ?
			)`, sessionMaxCount)
			return err
		})
		if err != nil {
			return nil, err
		}
	}

	s.sessMu.Lock()
	for k, m := range s.sessionTouch {
		if m.expiresAt <= nowMS {
			delete(s.sessionTouch, k)
		}
	}
	s.sessionTouch[hash] = sessionMem{expiresAt: expMS, lastWrite: nowMS}
	s.sessMu.Unlock()

	s.setSessionCookie(w, r, rawToken)
	return &session{
		TokenHash: hash,
		CSRFToken: csrfToken,
		CreatedAt: nowMS,
		ExpiresAt: expMS,
	}, nil
}

// loadSession lê a sessão via pool de leitura e renova a janela deslizante de
// 12 h (limitada a 7 dias a partir do created_at), persistindo last_seen_at e
// expires_at no SQLite no máximo uma vez por minuto.
func (s *server) loadSession(r *http.Request) *session {
	if s.db == nil {
		return nil
	}
	c, err := r.Cookie(s.cookieName(r))
	if err != nil || c == nil || len(c.Value) < 16 {
		return nil
	}
	hash := hashToken(c.Value)
	var sess session
	var lastSeen int64
	err = s.db.Read.QueryRowContext(r.Context(),
		`SELECT token_hash, csrf_token, created_at, last_seen_at, expires_at FROM sessions WHERE token_hash = ?`,
		hash).Scan(&sess.TokenHash, &sess.CSRFToken, &sess.CreatedAt, &lastSeen, &sess.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) || err != nil {
		s.sessMu.Lock()
		delete(s.sessionTouch, hash)
		s.sessMu.Unlock()
		return nil
	}

	now := s.now()
	nowMS := now.UnixMilli()
	maxExpMS := time.UnixMilli(sess.CreatedAt).Add(sessionMaxAge).UnixMilli()
	if nowMS >= maxExpMS {
		s.sessMu.Lock()
		delete(s.sessionTouch, hash)
		s.sessMu.Unlock()
		return nil
	}

	effectiveExp := sess.ExpiresAt
	var shouldPersist bool
	var newExp int64
	s.sessMu.Lock()
	mem, hasMem := s.sessionTouch[hash]
	if hasMem && mem.expiresAt > effectiveExp {
		effectiveExp = mem.expiresAt
	}
	if effectiveExp > maxExpMS {
		effectiveExp = maxExpMS
	}
	if nowMS >= effectiveExp {
		delete(s.sessionTouch, hash)
		s.sessMu.Unlock()
		return nil
	}
	newExp = now.Add(sessionTTL).UnixMilli()
	if newExp > maxExpMS {
		newExp = maxExpMS
	}
	lastPersisted := lastSeen
	if hasMem && mem.lastWrite > lastPersisted {
		lastPersisted = mem.lastWrite
	}
	if nowMS-lastPersisted >= sessionTouchPersist.Milliseconds() {
		shouldPersist = true
		mem.lastWrite = nowMS
	} else if !hasMem {
		mem.lastWrite = lastSeen
	}
	mem.expiresAt = newExp
	s.sessionTouch[hash] = mem
	s.sessMu.Unlock()

	if shouldPersist {
		if _, err := s.db.ExecContext(r.Context(),
			`UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?`,
			nowMS, newExp, hash); err != nil {
			s.log.Warn("falha ao atualizar last_seen da sessão", "err", err)
		}
	}

	sess.ExpiresAt = newExp
	return &sess
}

func (s *server) deleteSession(ctx context.Context, w http.ResponseWriter, r *http.Request, hash string) {
	if s.db != nil && hash != "" {
		_, _ = s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, hash)
	}
	s.sessMu.Lock()
	delete(s.sessionTouch, hash)
	s.sessMu.Unlock()
	s.clearNotifyFlash(hash)
	s.clearSessionCookie(w, r)
}

func (s *server) setSessionCookie(w http.ResponseWriter, r *http.Request, rawToken string) {
	// #nosec G124 -- HttpOnly e SameSite fixos; Secure acompanha o TLS da requisição (loopback usa http)
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(r),
		Value:    rawToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isTLS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- HttpOnly e SameSite fixos; Secure acompanha o TLS da requisição (loopback usa http)
	http.SetCookie(w, &http.Cookie{
		Name:     s.cookieName(r),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.isTLS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomToken(numBytes int) (string, error) {
	b := make([]byte, numBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
