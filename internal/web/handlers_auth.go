package web

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/secrets"
)

type authPageData struct {
	pageBase
	Mode                  string
	Message               string
	Next                  string
	PrimaryURL            string
	PrimaryLabel          string
	SetupEnabled          bool
	RecoveryCode          string
	BackupIdentity        string
	BackupRecipient       string
	SigningPublicKey      string
	SigningKeyFingerprint string
	ActionInfo            ActionInfo
	ActionToken           string
}

func (s *server) currentSetupToken() string {
	if s.setupToken == nil {
		return ""
	}
	return strings.TrimSpace(s.setupToken())
}

func (s *server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *server) handleSetupGet(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase:     s.baseData(r, "Configurar", ""),
		Mode:         "setup",
		SetupEnabled: s.currentSetupToken() != "",
	})
}

func (s *server) handleSetupPost(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Cofre indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	expectedToken := s.currentSetupToken()
	if expectedToken == "" {
		s.renderError(w, r, http.StatusForbidden, "Configuração inicial pela interface web desabilitada. Execute carteiro init no terminal.")
		return
	}

	ip := clientIP(r)
	if !s.reserveLoginAttempt(r.Context(), ip) {
		w.Header().Set("Retry-After", "60")
		s.renderError(w, r, http.StatusTooManyRequests, "Muitas tentativas de acesso. Aguarde um minuto e tente novamente.")
		return
	}

	gotToken := strings.TrimSpace(r.PostFormValue("setup_token"))
	if gotToken == "" || subtle.ConstantTimeCompare([]byte(gotToken), []byte(expectedToken)) != 1 {
		s.renderError(w, r, http.StatusForbidden, "Token de configuração inválido ou ausente.")
		return
	}

	s.setupMu.Lock()
	defer s.setupMu.Unlock()

	if s.vault.Initialized() {
		if s.vault.Locked() {
			http.Redirect(w, r, "/desbloquear", http.StatusSeeOther)
		} else {
			http.Redirect(w, r, "/entrar", http.StatusSeeOther)
		}
		return
	}

	pass := r.PostFormValue("passphrase")
	confirm := r.PostFormValue("confirm")
	if pass == "" {
		data := authPageData{
			pageBase:     s.baseData(r, "Configurar", ""),
			Mode:         "setup",
			SetupEnabled: true,
		}
		data.Error = "Informe uma senha mestra."
		s.render(w, r, http.StatusBadRequest, "auth.html", data)
		return
	}
	if r.PostForm.Has("confirm") && pass != confirm {
		data := authPageData{
			pageBase:     s.baseData(r, "Configurar", ""),
			Mode:         "setup",
			SetupEnabled: true,
		}
		data.Error = "As senhas informadas não conferem."
		s.render(w, r, http.StatusBadRequest, "auth.html", data)
		return
	}

	passBytes := []byte(pass)
	var recoveryCode string
	err := s.runKDF(r.Context(), func() error {
		var initErr error
		recoveryCode, initErr = s.vault.Init(passBytes)
		return initErr
	})
	clear(passBytes)
	if errors.Is(err, errKDFBusy) {
		w.Header().Set("Retry-After", "10")
		s.renderError(w, r, http.StatusTooManyRequests, "Muitas autenticações em andamento. Tente novamente em instantes.")
		return
	}
	if err != nil {
		s.log.Warn("falha ao inicializar cofre", "err", err)
		data := authPageData{
			pageBase:     s.baseData(r, "Configurar", ""),
			Mode:         "setup",
			SetupEnabled: true,
		}
		data.Error = "Não foi possível inicializar o cofre."
		s.render(w, r, http.StatusBadRequest, "auth.html", data)
		return
	}

	s.clearLoginAttempts(r.Context(), ip)

	recipient, identity, err := secrets.GenerateBackupKey()
	if err != nil {
		s.log.Error("falha ao gerar chave de backup", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao gerar chave de backup.")
		return
	}
	if s.db != nil {
		if err := s.db.Settings().Set(r.Context(), SettingBackupRecipient, recipient); err != nil {
			s.log.Error("falha ao gravar destinatário de backup", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao salvar configuração de backup.")
			return
		}
	}

	signPub, err := s.vault.SigningPublicKey()
	if err != nil {
		s.log.Error("falha ao ler chave pública de assinatura", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao obter chave pública de assinatura.")
		return
	}

	sess, err := s.createSession(r.Context(), w, r)
	if err != nil {
		s.log.Error("falha ao criar sessão após configuração", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao iniciar sessão.")
		return
	}

	data := authPageData{
		pageBase: pageBase{
			Title:         "Cofre criado",
			Authenticated: true,
			CSRFToken:     sess.CSRFToken,
		},
		Mode:                  "setup_done",
		RecoveryCode:          recoveryCode,
		BackupIdentity:        identity,
		BackupRecipient:       recipient,
		SigningPublicKey:      backup.EncodeSigningPublicKey(signPub),
		SigningKeyFingerprint: backup.SigningKeyFingerprint(signPub),
	}
	s.render(w, r, http.StatusOK, "auth.html", data)
}

func (s *server) handleUnlockGet(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase: s.baseData(r, "Desbloquear", ""),
		Mode:     "unlock",
		Next:     safeAuthNext(r.URL.Query().Get("next")),
	})
}

func (s *server) handleUnlockPost(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Cofre indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	next := safeAuthNext(r.PostFormValue("next"))
	if next == "" {
		next = safeAuthNext(r.URL.Query().Get("next"))
	}

	ip := clientIP(r)
	passBytes := []byte(r.PostFormValue("passphrase"))
	err := s.runKDF(r.Context(), func() error {
		return s.vault.Unlock(passBytes)
	})
	clear(passBytes)
	if errors.Is(err, errKDFBusy) {
		w.Header().Set("Retry-After", "10")
		s.renderError(w, r, http.StatusTooManyRequests, "Muitas autenticações em andamento. Tente novamente em instantes.")
		return
	}
	if err != nil {
		data := authPageData{
			pageBase: s.baseData(r, "Desbloquear", ""),
			Mode:     "unlock",
			Next:     next,
		}
		data.Error = "Senha incorreta."
		s.render(w, r, http.StatusUnauthorized, "auth.html", data)
		return
	}

	s.clearLoginAttempts(r.Context(), ip)
	if _, err := s.createSession(r.Context(), w, r); err != nil {
		s.log.Error("falha ao criar sessão no desbloqueio", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao iniciar sessão.")
		return
	}
	dest := "/"
	if next != "" {
		dest = next
	}
	// #nosec G710 -- dest passou por safeAuthNext: só caminho local
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *server) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase: s.baseData(r, "Entrar", ""),
		Mode:     "login",
		Next:     safeAuthNext(r.URL.Query().Get("next")),
	})
}

func (s *server) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Cofre indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	next := safeAuthNext(r.PostFormValue("next"))
	if next == "" {
		next = safeAuthNext(r.URL.Query().Get("next"))
	}

	ip := clientIP(r)
	passBytes := []byte(r.PostFormValue("passphrase"))
	err := s.runKDF(r.Context(), func() error {
		return s.vault.CheckPassphrase(passBytes)
	})
	clear(passBytes)
	if errors.Is(err, errKDFBusy) {
		w.Header().Set("Retry-After", "10")
		s.renderError(w, r, http.StatusTooManyRequests, "Muitas autenticações em andamento. Tente novamente em instantes.")
		return
	}
	if err != nil {
		data := authPageData{
			pageBase: s.baseData(r, "Entrar", ""),
			Mode:     "login",
			Next:     next,
		}
		data.Error = "Senha incorreta."
		s.render(w, r, http.StatusUnauthorized, "auth.html", data)
		return
	}

	s.clearLoginAttempts(r.Context(), ip)
	if _, err := s.createSession(r.Context(), w, r); err != nil {
		s.log.Error("falha ao criar sessão no login", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao iniciar sessão.")
		return
	}
	dest := "/"
	if next != "" {
		dest = next
	}
	// #nosec G710 -- dest passou por safeAuthNext: só caminho local
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *server) handleLogoutPost(w http.ResponseWriter, r *http.Request) {
	sess := sessionFromContext(r.Context())
	if sess != nil {
		s.deleteSession(r.Context(), w, r, sess.TokenHash)
	} else {
		s.clearSessionCookie(w, r)
	}
	http.Redirect(w, r, "/entrar", http.StatusSeeOther)
}

func (s *server) handleICS(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		http.NotFound(w, r)
		return
	}
	token := r.URL.Query().Get("t")
	if token == "" {
		http.NotFound(w, r)
		return
	}
	stored, ok, err := s.db.Settings().Get(r.Context(), SettingICSToken)
	if err != nil || !ok || stored == "" || subtle.ConstantTimeCompare([]byte(token), []byte(stored)) != 1 {
		http.NotFound(w, r)
		return
	}
	if s.icsFeed == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Feed de agenda indisponível.")
		return
	}
	data := s.icsFeed(s.now())
	if data == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Feed de agenda indisponível.")
		return
	}
	w.Header().Set("Content-Type", "text/calendar; charset=utf-8")
	w.Header().Set("Content-Disposition", `inline; filename="carteiro.ics"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *server) handleActionGet(w http.ResponseWriter, r *http.Request) {
	if s.notify == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Ações de notificação indisponíveis.")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	if !validActionToken(token) {
		s.renderError(w, r, http.StatusNotFound, "Link de ação inválido.")
		return
	}
	info, err := s.notify.PeekAction(r.Context(), token)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, notify.ErrTokenUsed) || errors.Is(err, notify.ErrTokenExpired) {
			s.renderError(w, r, http.StatusNotFound, "Ação não encontrada, expirada ou já utilizada.")
			return
		}
		s.renderError(w, r, http.StatusBadRequest, "Link de ação inválido ou expirado.")
		return
	}
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase:    s.baseData(r, "Confirmar ação", ""),
		Mode:        "action_confirm",
		ActionInfo:  info,
		ActionToken: token,
	})
}

func (s *server) handleActionPost(w http.ResponseWriter, r *http.Request) {
	if s.notify == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Ações de notificação indisponíveis.")
		return
	}
	token := strings.TrimSpace(r.PathValue("token"))
	if !validActionToken(token) {
		s.renderError(w, r, http.StatusNotFound, "Link de ação inválido.")
		return
	}
	if err := s.notify.ApplyAction(r.Context(), token); err != nil {
		if errors.Is(err, core.ErrNotFound) || errors.Is(err, notify.ErrTokenUsed) || errors.Is(err, notify.ErrTokenExpired) {
			s.renderError(w, r, http.StatusNotFound, "Ação não encontrada ou já utilizada.")
			return
		}
		s.renderError(w, r, http.StatusBadRequest, "Não foi possível aplicar a ação.")
		return
	}
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase: s.baseData(r, "Ação concluída", ""),
		Mode:     "action_done",
	})
}

func validActionToken(tok string) bool {
	if tok == "" || len(tok) > 512 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '"' || c == '<' || c == '>' {
			return false
		}
	}
	return true
}
