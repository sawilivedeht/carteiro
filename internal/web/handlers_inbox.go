package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/store"
)

const emailBodyHead = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">` +
	`<meta name="viewport" content="width=device-width, initial-scale=1">` +
	`<style>` +
	`:root{color-scheme:light dark}` +
	`html,body{margin:0;padding:0;max-width:100%}` +
	`body{font-family:system-ui,-apple-system,sans-serif;line-height:1.5;padding:1rem;color:#161b22;background:#fff;overflow-wrap:anywhere;word-break:break-word}` +
	`img{max-width:100%!important;height:auto!important}` +
	`table{max-width:100%!important;width:auto!important;border-collapse:collapse}` +
	`th,td{max-width:100%!important;width:auto!important;overflow-wrap:anywhere}` +
	`pre{white-space:pre-wrap;overflow-wrap:anywhere;font-family:inherit;margin:0}` +
	`a{color:#1f6feb;overflow-wrap:anywhere}` +
	`@media (prefers-color-scheme:dark){body{color:#e6edf3;background:#0d1117}a{color:#58a6ff}}` +
	`</style></head><body>`

type inboxRow struct {
	store.InboxItem
	AccountLabel string
	URL          string // endereço do e-mail, com a lista filtrada de onde veio
	ReadNextURL  string // volta para a mesma lista na posição #m{id}
}

type inboxPageData struct {
	pageBase
	Query          string
	Accounts       []core.Account
	Categories     []core.Category
	FilterAccount  core.AccountID
	FilterCategory string
	FilterPriority string
	FilterUnread   bool
	FilterDeadline bool
	HasFilters     bool
	Items          []inboxRow
	HasCursor      bool
	FirstPageURL   string
	NextPageURL    string
}

func (s *server) handleInbox(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		s.renderError(w, r, http.StatusNotFound, "Página não encontrada.")
		return
	}
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}

	ctx := r.Context()
	q := r.URL.Query()
	query := store.InboxQuery{
		Limit: store.DefaultPageSize,
	}

	data := inboxPageData{
		pageBase:   s.baseData(r, "Caixa", "inbox"),
		Categories: s.loadTaxonomy(ctx),
	}

	if rawAcct := strings.TrimSpace(q.Get("conta")); rawAcct != "" {
		id, err := parsePositiveID(rawAcct)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Identificador de conta inválido.")
			return
		}
		aid := core.AccountID(id)
		query.AccountIDs = []core.AccountID{aid}
		data.FilterAccount = aid
		data.HasFilters = true
	}

	if cat := strings.TrimSpace(q.Get("pasta")); cat != "" {
		query.Category = cat
		data.FilterCategory = cat
		data.HasFilters = true
	}

	if prioStr := strings.TrimSpace(q.Get("prioridade")); prioStr != "" {
		p, err := core.ParsePriority(prioStr)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Prioridade inválida.")
			return
		}
		query.MinPriority = &p
		data.FilterPriority = p.String()
		data.HasFilters = true
	}

	if q.Get("nao_lidos") == "1" {
		query.UnreadOnly = true
		data.FilterUnread = true
		data.HasFilters = true
	}

	if q.Get("com_prazo") == "1" {
		query.WithDeadline = true
		data.FilterDeadline = true
		data.HasFilters = true
	}

	if text := strings.TrimSpace(q.Get("q")); text != "" {
		query.Text = text
		data.Query = text
		data.HasFilters = true
	}

	if cursor := strings.TrimSpace(q.Get("cursor")); cursor != "" {
		query.Cursor = cursor
		data.HasCursor = true
	}

	accts, err := s.db.Accounts().List(ctx)
	if err != nil {
		s.log.Error("falha ao listar contas na caixa", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar a caixa.")
		return
	}
	data.Accounts = accts
	acctLabels := make(map[core.AccountID]string, len(accts))
	for _, a := range accts {
		if a.DisplayName != "" {
			acctLabels[a.ID] = a.DisplayName
		} else {
			acctLabels[a.ID] = a.Address
		}
	}

	page, err := s.db.Messages().Inbox(ctx, query)
	if err != nil {
		if errors.Is(err, core.ErrInvalid) {
			s.renderError(w, r, http.StatusBadRequest, "Cursor de paginação inválido.")
			return
		}
		s.log.Error("falha ao consultar caixa unificada", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar mensagens.")
		return
	}

	rows := make([]inboxRow, len(page.Items))
	for i, it := range page.Items {
		rows[i] = inboxRow{
			InboxItem:    it,
			AccountLabel: acctLabels[it.AccountID],
		}
	}

	baseParams := url.Values{}
	if data.FilterAccount != 0 {
		baseParams.Set("conta", strconv.FormatInt(int64(data.FilterAccount), 10))
	}
	if data.FilterCategory != "" {
		baseParams.Set("pasta", data.FilterCategory)
	}
	if data.FilterPriority != "" {
		baseParams.Set("prioridade", data.FilterPriority)
	}
	if data.FilterUnread {
		baseParams.Set("nao_lidos", "1")
	}
	if data.FilterDeadline {
		baseParams.Set("com_prazo", "1")
	}
	if data.Query != "" {
		baseParams.Set("q", data.Query)
	}
	if encoded := baseParams.Encode(); encoded != "" {
		data.FirstPageURL = "/?" + encoded
	} else {
		data.FirstPageURL = "/"
	}
	if page.NextCursor != "" {
		nextParams := cloneValues(baseParams)
		nextParams.Set("cursor", page.NextCursor)
		data.NextPageURL = "/?" + nextParams.Encode()
	}

	// Cada e-mail leva o endereço desta lista (filtros e página), para as ações
	// dentro dele não desfazerem o filtro.
	self := data.FirstPageURL
	if query.Cursor != "" {
		selfParams := cloneValues(baseParams)
		selfParams.Set("cursor", query.Cursor)
		self = "/?" + selfParams.Encode()
	}
	for i := range rows {
		rows[i].URL = messageURL(rows[i].ID, returnTo(self), "")
		rows[i].ReadNextURL = fmt.Sprintf("%s#m%d", self, rows[i].ID)
	}
	data.Items = rows

	s.render(w, r, http.StatusOK, "inbox.html", data)
}

type attachmentView struct {
	PartPath  string
	SafeName  string
	MIME      string
	Size      int64
	Dangerous bool
}

type deadlineView struct {
	core.Deadline
	Closed bool
}

type messagePageData struct {
	pageBase
	ReturnTo     string // lista de onde o dono veio ("" = caixa sem filtro)
	BackURL      string
	BackLabel    string
	PrevURL      string
	NextURL      string
	SelfURL      string
	Message      core.Message
	AccountLabel string
	Category     string
	Priority     core.Priority
	PriorityStr  string
	ClassSource  core.Source
	ClassReason  string
	Summary      string
	Categories   []core.Category
	Deadlines    []deadlineView
	Extracts     []core.Extract
	Attachments  []attachmentView
}

func (s *server) handleMessage(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	msgID := core.MessageID(id)
	ctx := r.Context()

	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	}
	if err != nil {
		s.log.Error("falha ao ler mensagem", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar mensagem.")
		return
	}

	data := messagePageData{
		pageBase:    s.baseData(r, "Mensagem", "inbox"),
		Message:     msg,
		Category:    "outros",
		Priority:    core.PriorityNormal,
		PriorityStr: core.PriorityNormal.String(),
		Categories:  s.loadTaxonomy(ctx),
	}
	data.ReturnTo = returnTo(r.URL.Query().Get("de"))
	data.SelfURL = messageURL(msgID, data.ReturnTo, "")
	data.BackURL, data.BackLabel = "/", "Caixa"
	if data.ReturnTo != "" {
		data.BackURL = data.ReturnTo
	}
	if strings.HasPrefix(data.ReturnTo, "/prazos") {
		data.BackLabel = "Prazos"
	} else {
		data.BackURL += fmt.Sprintf("#m%d", msgID)
		data.NavInboxURL = data.ReturnTo
		prevID, nextID := s.findAdjacentMessages(ctx, msg, data.ReturnTo)
		if prevID > 0 {
			data.PrevURL = messageURL(prevID, data.ReturnTo, "")
		}
		if nextID > 0 {
			data.NextURL = messageURL(nextID, data.ReturnTo, "")
		}
	}

	if acct, err := s.db.Accounts().Get(ctx, msg.AccountID); err == nil {
		if acct.DisplayName != "" {
			data.AccountLabel = acct.DisplayName
		} else {
			data.AccountLabel = acct.Address
		}
	}
	if cls, err := s.db.Classifications().Get(ctx, msgID); err == nil {
		data.Category = cls.Category
		data.Priority = cls.Priority
		data.PriorityStr = cls.Priority.String()
		data.ClassSource = cls.Source
		data.ClassReason = cls.Reason
		data.Categories = ensureCategoryOption(data.Categories, cls.Category)
	}
	if sum, err := s.db.Summaries().Get(ctx, msgID); err == nil {
		data.Summary = sum.Text
	}
	if dls, err := s.db.Deadlines().ListForMessage(ctx, msgID); err == nil {
		views := make([]deadlineView, len(dls))
		for i, dl := range dls {
			views[i] = deadlineView{
				Deadline: dl,
				Closed:   dl.Status == core.DeadlineDone || dl.Status == core.DeadlineDismissed,
			}
		}
		data.Deadlines = views
	}
	if exs, err := s.db.Extracts().List(ctx, msgID); err == nil {
		data.Extracts = exs
	}
	if atts, err := s.db.Attachments().List(ctx, msgID); err == nil {
		var usedCIDs map[string]bool
		hasInlineCandidate := false
		for _, a := range atts {
			if a.Inline && a.ContentID != "" {
				hasInlineCandidate = true
				break
			}
		}
		if hasInlineCandidate && s.blobs != nil && msg.BlobSHA256 != "" {
			if rc, openErr := s.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256); openErr == nil {
				parsed, inlineImgs, parseErr := mimex.ParseWithInlineImages(ctx, rc, mimex.DefaultLimits())
				_ = rc.Close()
				if parseErr == nil && parsed != nil && parsed.HTML != "" {
					sanitized := mimex.SanitizeHTML(parsed.HTML)
					_, usedCIDs = mimex.ResolveInlineImages(sanitized, inlineImgs)
				}
			}
		}
		views := make([]attachmentView, 0, len(atts))
		for _, a := range atts {
			if a.Inline && a.ContentID != "" && usedCIDs[mimex.NormalizeCID(a.ContentID)] {
				continue
			}
			safe := mimex.SanitizeFilename(a.Filename)
			views = append(views, attachmentView{
				PartPath:  a.PartPath,
				SafeName:  safe,
				MIME:      a.MIME,
				Size:      a.Size,
				Dangerous: isDangerousAttachment(safe),
			})
		}
		data.Attachments = views
	}

	switch r.URL.Query().Get("aviso") {
	case "classificado":
		data.Notice = "Classificação atualizada."
	case "regra":
		data.Notice = "Classificação atualizada e regra criada."
	case "regra_atualizada":
		data.Notice = "Classificação atualizada e regra atualizada."
	case "reanalisar":
		data.Notice = "Nova análise da IA enfileirada."
	}

	s.render(w, r, http.StatusOK, "message.html", data)
}

func (s *server) handleMessageBody(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	msgID := core.MessageID(id)
	ctx := r.Context()

	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	}
	if err != nil {
		s.log.Error("falha ao ler mensagem para corpo", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar corpo.")
		return
	}

	var sanitizedHTML string
	var plainText string

	if s.blobs != nil && msg.BlobSHA256 != "" {
		rc, err := s.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256)
		if errors.Is(err, core.ErrLocked) {
			s.renderError(w, r, http.StatusServiceUnavailable, "Cofre bloqueado.")
			return
		}
		if err == nil {
			parsed, inlineImgs, parseErr := mimex.ParseWithInlineImages(ctx, rc, mimex.DefaultLimits())
			_ = rc.Close()
			if parseErr == nil && parsed != nil {
				if parsed.HTML != "" {
					sanitizedHTML, _ = mimex.ResolveInlineImages(mimex.SanitizeHTML(parsed.HTML), inlineImgs)
				} else if parsed.Text != "" {
					plainText = parsed.Text
				}
			}
		}
	}

	if sanitizedHTML == "" && plainText == "" {
		if mt, err := s.db.Texts().Get(ctx, msgID); err == nil && mt.Body != "" {
			plainText = mt.Body
		} else if msg.Snippet != "" {
			plainText = msg.Snippet
		} else {
			plainText = "Corpo da mensagem indisponível."
		}
	}

	h := w.Header()
	h.Set("Content-Security-Policy", cspEmailBody)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/html; charset=utf-8")

	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, emailBodyHead)
	if sanitizedHTML != "" {
		_, _ = io.WriteString(w, sanitizedHTML)
	} else {
		_, _ = io.WriteString(w, "<pre>")
		_, _ = io.WriteString(w, html.EscapeString(plainText))
		_, _ = io.WriteString(w, "</pre>")
	}
	_, _ = io.WriteString(w, `</body></html>`)
}

var errAttachmentSent = errors.New("anexo enviado")

func (s *server) handleAttachment(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || s.blobs == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Armazenamento de anexos indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	part := r.PathValue("part")
	if !validPartPath(part) {
		s.renderError(w, r, http.StatusBadRequest, "Parte de anexo inválida.")
		return
	}

	msgID := core.MessageID(id)
	ctx := r.Context()
	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	}
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao localizar anexo.")
		return
	}
	if msg.BlobSHA256 == "" {
		s.renderError(w, r, http.StatusNotFound, "Anexo não encontrado.")
		return
	}

	rc, err := s.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256)
	if errors.Is(err, core.ErrLocked) {
		s.renderError(w, r, http.StatusServiceUnavailable, "Cofre bloqueado.")
		return
	}
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Anexo não encontrado.")
		return
	}
	if err != nil {
		s.log.Error("falha ao abrir blob para anexo", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao ler anexo.")
		return
	}
	defer rc.Close()

	found := false
	extErr := mimex.ExtractAttachmentsContext(ctx, rc, mimex.DefaultLimits(), func(att mimex.Attachment, body io.Reader) error {
		if att.PartPath != part {
			return nil
		}
		found = true
		safeName := mimex.SanitizeFilename(att.Filename)
		h := w.Header()
		h.Set("Content-Type", "application/octet-stream")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+rfc5987Encode(safeName))
		h.Set("Content-Security-Policy", cspAttachment)
		h.Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if _, err := io.Copy(w, body); err != nil {
			return err
		}
		return errAttachmentSent
	})

	if errors.Is(extErr, errAttachmentSent) {
		return
	}
	if !found {
		s.renderError(w, r, http.StatusNotFound, "Anexo não encontrado.")
		return
	}
	if extErr != nil {
		s.log.Warn("falha durante envio de anexo", "message_id", msgID, "err", extErr)
	}
}

func (s *server) handleClassifyPost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	ctx := r.Context()
	msgID := core.MessageID(id)
	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	}
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao localizar mensagem.")
		return
	}

	category := strings.TrimSpace(r.PostFormValue("category"))
	prio, err := core.ParsePriority(r.PostFormValue("priority"))
	if category == "" || len(category) > 64 || err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Pasta ou prioridade inválida.")
		return
	}

	_, err = s.db.Classifications().Put(ctx, core.Classification{
		MessageID:  msgID,
		Category:   category,
		Priority:   prio,
		Source:     core.SourceUser,
		Confidence: 1.0,
		Reason:     "corrigido pelo usuário",
		UpdatedAt:  s.now(),
	})
	if err != nil {
		s.log.Error("falha ao salvar classificação", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao salvar classificação.")
		return
	}

	notice := "classificado"
	if r.PostFormValue("create_rule") == "1" {
		if sender := strings.ToLower(strings.TrimSpace(msg.From.Email)); sender != "" {
			pCopy := prio
			var existing *core.Rule
			if rules, listErr := s.db.Rules().List(ctx, 0, false); listErr == nil {
				for i := range rules {
					rl := rules[i]
					if rl.Field != core.RuleFrom || rl.Op != core.RuleEquals {
						continue
					}
					if rl.AccountID != 0 && rl.AccountID != msg.AccountID {
						continue
					}
					if strings.ToLower(strings.TrimSpace(rl.Value)) != sender {
						continue
					}
					existing = &rules[i]
					break
				}
			}
			if existing != nil {
				updated := *existing
				updated.Name = "Mover remetente para " + category
				updated.Enabled = true
				updated.Value = sender
				updated.Category = category
				updated.Priority = &pCopy
				if ruleErr := s.db.Rules().Update(ctx, updated); ruleErr != nil {
					s.log.Warn("falha ao atualizar regra na correção", "message_id", msgID, "rule_id", existing.ID, "err", ruleErr)
				} else {
					notice = "regra_atualizada"
				}
			} else {
				_, ruleErr := s.db.Rules().Create(ctx, core.Rule{
					Name:      "Mover remetente para " + category,
					Enabled:   true,
					Field:     core.RuleFrom,
					Op:        core.RuleEquals,
					Value:     sender,
					Category:  category,
					Priority:  &pCopy,
					CreatedAt: s.now(),
				})
				if ruleErr != nil {
					s.log.Warn("falha ao criar regra na correção", "message_id", msgID, "err", ruleErr)
				} else {
					notice = "regra"
				}
			}
		}
	}

	http.Redirect(w, r, messageURL(msgID, returnTo(r.PostFormValue("de")), notice), http.StatusSeeOther)
}

func (s *server) handleReanalyzePost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil || s.sched == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Serviço de análise indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	ctx := r.Context()
	msgID := core.MessageID(id)
	prev, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	} else if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao localizar mensagem.")
		return
	}

	if err := s.db.Messages().SetAIStatus(ctx, msgID, core.AIPending); err != nil {
		s.log.Error("falha ao marcar mensagem para reanálise", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao solicitar nova análise.")
		return
	}
	now := s.now()
	uniqueKey := fmt.Sprintf("ai.reanalyze:%d:%d", msgID, now.Unix()/60)
	payload := ai.AnalyzePayload{
		MessageID: msgID,
		Force:     true,
	}
	if err := s.sched.Enqueue(ctx, ai.JobKind, payload, now, uniqueKey); err != nil {
		// Sem job na fila, "na fila" seria mentira: volta ao estado anterior.
		_ = s.db.Messages().SetAIStatus(ctx, msgID, prev.AIStatus)
		s.log.Error("falha ao enfileirar reanálise de IA", "message_id", msgID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao enfileirar análise da IA.")
		return
	}

	http.Redirect(w, r, messageURL(msgID, returnTo(r.PostFormValue("de")), "reanalisar"), http.StatusSeeOther)
}

func (s *server) handleReadTogglePost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de mensagem inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	ctx := r.Context()
	msgID := core.MessageID(id)
	msg, err := s.db.Messages().Get(ctx, msgID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Mensagem não encontrada.")
		return
	}
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao atualizar mensagem.")
		return
	}

	wantSeen := r.PostFormValue("seen") == "1"
	var flags []string
	for _, f := range msg.Flags {
		if f != `\Seen` {
			flags = append(flags, f)
		}
	}
	if wantSeen {
		flags = append(flags, `\Seen`)
	}
	if err := s.db.Messages().SetFlags(ctx, msgID, flags); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao atualizar estado de leitura.")
		return
	}

	dest := safeNext(r.PostFormValue("next"), messageURL(msgID, returnTo(r.PostFormValue("de")), ""))
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func parsePositiveID(raw string) (int64, error) {
	if raw == "" || len(raw) > 20 {
		return 0, core.ErrInvalid
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, core.ErrInvalid
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, core.ErrInvalid
	}
	return id, nil
}

func validPartPath(p string) bool {
	if p == "" || len(p) > 64 {
		return false
	}
	if p[0] == '.' || p[len(p)-1] == '.' {
		return false
	}
	prevDot := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		prevDot = false
	}
	return true
}

// rfc5987Encode codifica um nome UTF-8 para filename*=UTF-8” conforme RFC 5987.
func rfc5987Encode(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC5987AttrChar(c) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func isRFC5987AttrChar(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '&', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

var dangerousExtensions = map[string]bool{
	".exe": true, ".bat": true, ".cmd": true, ".com": true, ".msi": true,
	".scr": true, ".pif": true, ".apk": true, ".js": true, ".mjs": true,
	".cjs": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true,
	".wsh": true, ".ps1": true, ".sh": true, ".html": true, ".htm": true,
	".xhtml": true, ".svg": true, ".lnk": true, ".iso": true, ".img": true,
	".hta": true, ".jar": true, ".docm": true, ".xlsm": true, ".pptm": true,
	".dotm": true, ".xltm": true, ".potm": true, ".dll": true, ".reg": true,
	".app": true, ".dmg": true, ".deb": true, ".rpm": true,
}

func isDangerousAttachment(filename string) bool {
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	return dangerousExtensions[ext]
}

func ensureCategoryOption(list []core.Category, slug string) []core.Category {
	if slug == "" {
		return list
	}
	for _, c := range list {
		if c.Slug == slug {
			return list
		}
	}
	return append(append([]core.Category(nil), list...), core.Category{Slug: slug, Name: slug})
}

func cloneValues(v url.Values) url.Values {
	out := make(url.Values, len(v))
	for k, vals := range v {
		out[k] = append([]string(nil), vals...)
	}
	return out
}

// returnTo valida o endereço da lista de onde o dono veio: só a caixa ("/") e os
// prazos ("/prazos"), sem avisos nem fragmento. Qualquer outra coisa vira "".
func returnTo(raw string) string {
	if len(raw) > 2048 {
		return ""
	}
	u, err := url.Parse(safeNext(raw, ""))
	if err != nil || (u.Path != "/" && u.Path != "/prazos") {
		return ""
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return ""
	}
	q.Del("aviso")
	q.Del("erro")
	enc := q.Encode()
	switch {
	case enc != "":
		return u.Path + "?" + enc
	case u.Path == "/":
		return "" // a caixa sem filtro já é o padrão
	default:
		return u.Path
	}
}

// messageURL monta o endereço de um e-mail, guardando a lista de origem (já
// validada por returnTo) e, se houver, o aviso a mostrar.
func messageURL(id core.MessageID, from, notice string) string {
	q := url.Values{}
	if from != "" {
		q.Set("de", from)
	}
	if notice != "" {
		q.Set("aviso", notice)
	}
	u := fmt.Sprintf("/mensagem/%d", id)
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return u
}

func safeNext(raw, fallback string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") {
		return fallback
	}
	if strings.ContainsAny(raw, "\\\r\n") {
		return fallback
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "" || u.Host != "" {
		return fallback
	}
	return raw
}

func msgDateMS(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func (s *server) findAdjacentMessages(ctx context.Context, msg core.Message, from string) (prevID, nextID core.MessageID) {
	if s.db == nil || strings.HasPrefix(from, "/prazos") {
		return 0, 0
	}
	var where []string
	var args []any
	if from != "" {
		u, err := url.Parse(from)
		if err != nil {
			return 0, 0
		}
		q := u.Query()
		if rawAcct := strings.TrimSpace(q.Get("conta")); rawAcct != "" {
			if aid, err := parsePositiveID(rawAcct); err == nil {
				where = append(where, "m.account_id = ?")
				args = append(args, aid)
			}
		}
		if cat := strings.TrimSpace(q.Get("pasta")); cat != "" {
			where = append(where, "c.category = ?")
			args = append(args, cat)
		}
		if prioStr := strings.TrimSpace(q.Get("prioridade")); prioStr != "" {
			if p, err := core.ParsePriority(prioStr); err == nil {
				where = append(where, "COALESCE(c.priority, 1) >= ?")
				args = append(args, int(p))
			}
		}
		if q.Get("nao_lidos") == "1" {
			where = append(where, "m.seen = 0")
		}
		if q.Get("com_prazo") == "1" {
			where = append(where, "EXISTS (SELECT 1 FROM deadlines d WHERE d.message_id = m.id AND d.status IN ('open', 'snoozed'))")
		}
		if text := strings.TrimSpace(q.Get("q")); text != "" {
			if fts := store.FTSQuery(text); fts != "" {
				where = append(where, "m.id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
				args = append(args, fts)
			}
		}
	}

	baseQuery := `SELECT m.id FROM messages m LEFT JOIN classifications c ON c.message_id = m.id WHERE `
	prefix := ""
	if len(where) > 0 {
		prefix = strings.Join(where, " AND ") + " AND "
	}
	dateMS := msgDateMS(msg.Date)

	prevArgs := append(append([]any(nil), args...), dateMS, dateMS, int64(msg.ID))
	var pID int64
	if err := s.db.Read.QueryRowContext(ctx,
		baseQuery+prefix+"(m.date > ? OR (m.date = ? AND m.id > ?)) ORDER BY m.date ASC, m.id ASC LIMIT 1",
		prevArgs...).Scan(&pID); err == nil && pID > 0 {
		prevID = core.MessageID(pID)
	}

	nextArgs := append(append([]any(nil), args...), dateMS, dateMS, int64(msg.ID))
	var nID int64
	if err := s.db.Read.QueryRowContext(ctx,
		baseQuery+prefix+"(m.date < ? OR (m.date = ? AND m.id < ?)) ORDER BY m.date DESC, m.id DESC LIMIT 1",
		nextArgs...).Scan(&nID); err == nil && nID > 0 {
		nextID = core.MessageID(nID)
	}
	return prevID, nextID
}

// serviceWorkerScript devolve static/sw.js com o nome do cache derivado do
// conteúdo dos ativos estáticos embutidos.
func serviceWorkerScript() ([]byte, error) {
	raw, err := embeddedFS.ReadFile("static/sw.js")
	if err != nil {
		return nil, err
	}
	version := staticAssetsVersion()
	return bytes.ReplaceAll(raw, []byte("__ASSET_VERSION__"), []byte(version)), nil
}

func staticAssetsVersion() string {
	h := sha256.New()
	for _, name := range []string{
		"static/app.css",
		"static/app.js",
		"static/manifest.webmanifest",
		"static/sw.js",
	} {
		data, err := embeddedFS.ReadFile(name)
		if err != nil {
			continue
		}
		_, _ = h.Write([]byte(name))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(data)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}
