package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/triage"
)

// overdueListWindow: a tela de prazos não mostra o que venceu há mais tempo (o
// histórico baixado traz anos de boletos antigos); os do dono sempre aparecem.
const overdueListWindow = 30 * 24 * time.Hour

// --- Ativos estáticos e PWA ---

func (s *server) handleStaticCSS(w http.ResponseWriter, r *http.Request) {
	s.serveEmbeddedAsset(w, "static/app.css", "text/css; charset=utf-8", "public, max-age=300")
}

func (s *server) handleStaticJS(w http.ResponseWriter, r *http.Request) {
	s.serveEmbeddedAsset(w, "static/app.js", "application/javascript; charset=utf-8", "public, max-age=300")
}

func (s *server) handleManifest(w http.ResponseWriter, r *http.Request) {
	s.serveEmbeddedAsset(w, "static/manifest.webmanifest", "application/manifest+json; charset=utf-8", "public, max-age=300")
}

func (s *server) handleServiceWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Service-Worker-Allowed", "/")
	script, err := serviceWorkerScript()
	if err != nil {
		http.Error(w, "Ativo não encontrado.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(script)
}

func (s *server) handleOffline(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "auth.html", authPageData{
		pageBase: s.baseData(r, "Sem conexão", ""),
		Mode:     "offline",
	})
}

func (s *server) serveEmbeddedAsset(w http.ResponseWriter, name, contentType, cacheControl string) {
	data, err := embeddedFS.ReadFile(name)
	if err != nil {
		http.Error(w, "Ativo não encontrado.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// --- Prazos ---

type deadlineBucket struct {
	Title string
	Items []core.Deadline
}

type deadlinesPageData struct {
	pageBase
	FilterKind string
	SelfURL    string // esta lista com o filtro, para "Ver e-mail" saber voltar
	Buckets    []deadlineBucket
	Dismissed  []core.Deadline
	ICSURL     string
}

// deadlinesURL monta o endereço da tela de prazos mantendo o tipo filtrado.
func deadlinesURL(kind, notice string) string {
	q := url.Values{}
	if core.DeadlineKind(kind).Valid() {
		q.Set("tipo", kind)
	}
	if notice != "" {
		q.Set("aviso", notice)
	}
	if enc := q.Encode(); enc != "" {
		return "/prazos?" + enc
	}
	return "/prazos"
}

func (s *server) handleDeadlinesGet(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	ctx := r.Context()
	filterKind := strings.TrimSpace(r.URL.Query().Get("tipo"))
	if filterKind != "" && !core.DeadlineKind(filterKind).Valid() {
		s.renderError(w, r, http.StatusBadRequest, "Tipo de prazo inválido.")
		return
	}

	active, err := s.queryDeadlines(ctx, `
		SELECT id, message_id, account_id, kind, title, due_at, all_day, source_quote, amount_cents,
		       status, snooze_until, source, confidence
		FROM deadlines
		WHERE (status = 'snoozed' OR (status = 'open' AND (due_at >= ? OR source = ?)))
		  AND (? = '' OR kind = ?)
		ORDER BY due_at, id
		LIMIT 1000`,
		s.now().Add(-overdueListWindow).UnixMilli(), string(core.SourceUser), filterKind, filterKind)
	if err != nil {
		s.log.Error("falha ao listar prazos ativos", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar prazos.")
		return
	}
	done, err := s.queryDeadlines(ctx, `
		SELECT id, message_id, account_id, kind, title, due_at, all_day, source_quote, amount_cents,
		       status, snooze_until, source, confidence
		FROM deadlines
		WHERE status = 'done' AND (? = '' OR kind = ?)
		ORDER BY updated_at DESC, id DESC
		LIMIT 100`,
		filterKind, filterKind)
	if err != nil {
		s.log.Error("falha ao listar prazos concluídos", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar prazos.")
		return
	}
	dismissed, err := s.queryDeadlines(ctx, `
		SELECT id, message_id, account_id, kind, title, due_at, all_day, source_quote, amount_cents,
		       status, snooze_until, source, confidence
		FROM deadlines
		WHERE status = 'dismissed' AND (? = '' OR kind = ?)
		ORDER BY updated_at DESC, id DESC
		LIMIT 30`,
		filterKind, filterKind)
	if err != nil {
		s.log.Error("falha ao listar prazos descartados", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar prazos.")
		return
	}

	now := s.now().In(s.loc)
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, s.loc)
	tomorrowStart := todayStart.AddDate(0, 0, 1)
	weekEnd := todayStart.AddDate(0, 0, 8)

	var overdue, today, week, later []core.Deadline
	for _, dl := range active {
		dueLocal := dl.DueAt.In(s.loc)
		switch {
		case (!dl.AllDay && dueLocal.Before(now)) || (dl.AllDay && dueLocal.Before(todayStart)):
			overdue = append(overdue, dl)
		case dueLocal.Before(tomorrowStart):
			today = append(today, dl)
		case dueLocal.Before(weekEnd):
			week = append(week, dl)
		default:
			later = append(later, dl)
		}
	}

	data := deadlinesPageData{
		pageBase:   s.baseData(r, "Prazos", "deadlines"),
		FilterKind: filterKind,
		SelfURL:    deadlinesURL(filterKind, ""),
		Buckets: []deadlineBucket{
			{Title: "Atrasados", Items: overdue},
			{Title: "Hoje", Items: today},
			{Title: "Próximos 7 dias", Items: week},
			{Title: "Depois", Items: later},
			{Title: "Concluídos", Items: done},
		},
		Dismissed: dismissed,
	}

	if tok, ok, err := s.db.Settings().Get(ctx, SettingICSToken); err == nil && ok && tok != "" {
		base := ""
		if s.cfg != nil && strings.TrimSpace(s.cfg.Server.PublicURL) != "" {
			base = strings.TrimRight(strings.TrimSpace(s.cfg.Server.PublicURL), "/")
		} else if host := strings.TrimSpace(r.Host); host != "" {
			scheme := "http"
			if s.isTLS(r) {
				scheme = "https"
			}
			base = scheme + "://" + host
		}
		data.ICSURL = base + "/calendario.ics?t=" + tok
	}

	switch r.URL.Query().Get("aviso") {
	case "criado":
		data.Notice = "Prazo criado."
	case "atualizado":
		data.Notice = "Prazo atualizado."
	case "ics":
		data.Notice = "Novo token de assinatura .ics gerado."
	}

	s.render(w, r, http.StatusOK, "deadlines.html", data)
}

func (s *server) handleDeadlinesPost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	title := strings.TrimSpace(r.PostFormValue("title"))
	kind := core.DeadlineKind(strings.TrimSpace(r.PostFormValue("kind")))
	dueRaw := strings.TrimSpace(r.PostFormValue("due_at"))
	allDay := r.PostFormValue("all_day") == "1"

	if title == "" || !kind.Valid() {
		s.renderError(w, r, http.StatusBadRequest, "Título ou tipo de prazo inválido.")
		return
	}
	dueAt, err := parseLocalDueAt(dueRaw, s.loc)
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Data do prazo inválida.")
		return
	}

	var amountCents *int64
	if rawAmt := strings.TrimSpace(r.PostFormValue("amount")); rawAmt != "" {
		c, err := parseBRLToCents(rawAmt)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Valor inválido.")
			return
		}
		amountCents = &c
	}

	_, err = s.db.Deadlines().Create(r.Context(), core.Deadline{
		Kind:        kind,
		Title:       title,
		DueAt:       dueAt,
		AllDay:      allDay,
		AmountCents: amountCents,
		Status:      core.DeadlineOpen,
		Source:      core.SourceUser,
		Confidence:  1.0,
	})
	if err != nil {
		s.log.Error("falha ao criar prazo manual", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao salvar prazo.")
		return
	}
	http.Redirect(w, r, deadlinesURL(strings.TrimSpace(r.PostFormValue("tipo")), "criado"), http.StatusSeeOther)
}

func (s *server) handleDeadlineStatusPost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de prazo inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	var status core.DeadlineStatus
	var snoozeUntil *time.Time
	switch strings.TrimSpace(r.PostFormValue("action")) {
	case "done":
		status = core.DeadlineDone
	case "snooze_3h":
		status = core.DeadlineSnoozed
		t := s.now().Add(3 * time.Hour)
		snoozeUntil = &t
	case "snooze_1d":
		status = core.DeadlineSnoozed
		t := s.now().Add(24 * time.Hour)
		snoozeUntil = &t
	case "dismiss":
		status = core.DeadlineDismissed
	case "open":
		status = core.DeadlineOpen
	default:
		s.renderError(w, r, http.StatusBadRequest, "Ação de prazo inválida.")
		return
	}

	err = s.db.Deadlines().SetStatus(r.Context(), core.DeadlineID(id), status, snoozeUntil)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Prazo não encontrado.")
		return
	}
	if err != nil {
		s.log.Error("falha ao atualizar estado do prazo", "deadline_id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao atualizar prazo.")
		return
	}

	dest := safeNext(r.PostFormValue("next"), deadlinesURL(strings.TrimSpace(r.PostFormValue("tipo")), "atualizado"))
	http.Redirect(w, r, dest, http.StatusSeeOther)
}

func (s *server) handleICSRotatePost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	tok, err := randomToken(32)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao gerar token.")
		return
	}
	if err := s.db.Settings().Set(r.Context(), SettingICSToken, tok); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao salvar token.")
		return
	}
	http.Redirect(w, r, deadlinesURL(strings.TrimSpace(r.PostFormValue("tipo")), "ics"), http.StatusSeeOther)
}

func (s *server) queryDeadlines(ctx context.Context, query string, args ...any) ([]core.Deadline, error) {
	rows, err := s.db.Read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Deadline
	for rows.Next() {
		var d core.Deadline
		var msg, acct, amount, snooze sql.NullInt64
		var kind, status, src string
		var due int64
		var allDay int
		if err := rows.Scan(&d.ID, &msg, &acct, &kind, &d.Title, &due, &allDay, &d.SourceQuote, &amount,
			&status, &snooze, &src, &d.Confidence); err != nil {
			return nil, err
		}
		d.MessageID, d.AccountID = core.MessageID(msg.Int64), core.AccountID(acct.Int64)
		d.Kind, d.Status, d.Source = core.DeadlineKind(kind), core.DeadlineStatus(status), core.Source(src)
		d.DueAt, d.AllDay = time.UnixMilli(due).UTC(), allDay != 0
		if amount.Valid {
			v := amount.Int64
			d.AmountCents = &v
		}
		if snooze.Valid {
			t := time.UnixMilli(snooze.Int64).UTC()
			d.SnoozeUntil = &t
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// --- Pastas e Regras ---

type folderCountView struct {
	Slug   string
	Name   string
	Total  int
	Unread int
}

type foldersPageData struct {
	pageBase
	Folders            []folderCountView
	UnclassifiedTotal  int
	UnclassifiedUnread int
	Rules              []core.Rule
	Accounts           []core.Account
	Categories         []core.Category
}

func (d foldersPageData) CategoryLabel(slug string) string {
	for _, c := range d.Categories {
		if c.Slug == slug && c.Name != "" {
			return c.Name
		}
	}
	for _, c := range triage.DefaultTaxonomy() {
		if c.Slug == slug {
			return c.Name
		}
	}
	return slug
}

func (s *server) loadTaxonomy(ctx context.Context) []core.Category {
	if s.db != nil {
		var custom []core.Category
		if ok, err := s.db.Settings().GetJSON(ctx, SettingTaxonomy, &custom); err == nil && ok && len(custom) > 0 {
			return custom
		}
	}
	return triage.DefaultTaxonomy()
}

func (s *server) handleFoldersGet(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	ctx := r.Context()

	type counts struct{ total, unread int }
	byCat := make(map[string]counts)
	var unclassified counts
	rows, err := s.db.Read.QueryContext(ctx, `
		SELECT COALESCE(c.category, ''), COUNT(*), COALESCE(SUM(CASE WHEN m.seen = 0 THEN 1 ELSE 0 END), 0)
		FROM messages m
		LEFT JOIN classifications c ON c.message_id = m.id
		GROUP BY COALESCE(c.category, '')`)
	if err != nil {
		s.log.Error("falha ao contar mensagens por pasta", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar pastas.")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var cat string
		var tot, unr int
		if err := rows.Scan(&cat, &tot, &unr); err != nil {
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar pastas.")
			return
		}
		if cat == "" {
			unclassified = counts{total: tot, unread: unr}
			continue
		}
		byCat[cat] = counts{total: tot, unread: unr}
	}
	if err := rows.Err(); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar pastas.")
		return
	}

	taxonomy := s.loadTaxonomy(ctx)
	seen := make(map[string]bool, len(taxonomy))
	folders := make([]folderCountView, 0, len(taxonomy))
	for _, c := range taxonomy {
		seen[c.Slug] = true
		ct := byCat[c.Slug]
		folders = append(folders, folderCountView{
			Slug:   c.Slug,
			Name:   c.Name,
			Total:  ct.total,
			Unread: ct.unread,
		})
	}
	var extraSlugs []string
	for slug := range byCat {
		if !seen[slug] {
			extraSlugs = append(extraSlugs, slug)
		}
	}
	sort.Strings(extraSlugs)
	for _, slug := range extraSlugs {
		ct := byCat[slug]
		folders = append(folders, folderCountView{
			Slug:   slug,
			Name:   slug,
			Total:  ct.total,
			Unread: ct.unread,
		})
	}

	rules, err := s.db.Rules().List(ctx, 0, false)
	if err != nil {
		s.log.Error("falha ao listar regras", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar regras.")
		return
	}
	accts, _ := s.db.Accounts().List(ctx)

	data := foldersPageData{
		pageBase:           s.baseData(r, "Pastas e regras", "folders"),
		Folders:            folders,
		UnclassifiedTotal:  unclassified.total,
		UnclassifiedUnread: unclassified.unread,
		Rules:              rules,
		Accounts:           accts,
		Categories:         taxonomy,
	}
	switch r.URL.Query().Get("aviso") {
	case "regra_criada":
		data.Notice = "Regra criada."
	case "regra_apagada":
		data.Notice = "Regra apagada."
	}
	s.render(w, r, http.StatusOK, "folders.html", data)
}

func (s *server) handleRulesRedirect(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/pastas#regras", http.StatusSeeOther)
}

func (s *server) handleRulesPost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	rule := core.Rule{
		Name:      strings.TrimSpace(r.PostFormValue("name")),
		Enabled:   true,
		Field:     core.RuleField(strings.TrimSpace(r.PostFormValue("field"))),
		Op:        core.RuleOp(strings.TrimSpace(r.PostFormValue("op"))),
		Value:     strings.TrimSpace(r.PostFormValue("value")),
		Category:  strings.TrimSpace(r.PostFormValue("category")),
		MarkBulk:  r.PostFormValue("mark_bulk") == "1",
		SkipAI:    r.PostFormValue("skip_ai") == "1",
		CreatedAt: s.now(),
	}
	if rawAcct := strings.TrimSpace(r.PostFormValue("account_id")); rawAcct != "" {
		aid, err := parsePositiveID(rawAcct)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Conta inválida.")
			return
		}
		rule.AccountID = core.AccountID(aid)
	}
	if rawPrio := strings.TrimSpace(r.PostFormValue("priority")); rawPrio != "" {
		p, err := core.ParsePriority(rawPrio)
		if err != nil {
			s.renderError(w, r, http.StatusBadRequest, "Prioridade inválida.")
			return
		}
		rule.Priority = &p
	}

	if _, err := s.db.Rules().Create(r.Context(), rule); err != nil {
		if errors.Is(err, core.ErrInvalid) {
			s.renderError(w, r, http.StatusBadRequest, "Regra inválida. Confira campo, comparação e valor.")
			return
		}
		s.log.Error("falha ao criar regra", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao criar regra.")
		return
	}
	http.Redirect(w, r, "/pastas?aviso=regra_criada#regras", http.StatusSeeOther)
}

func (s *server) handleRuleDeletePost(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Banco de dados indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de regra inválido.")
		return
	}
	err = s.db.Rules().Delete(r.Context(), id)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Regra não encontrada.")
		return
	}
	if err != nil {
		s.log.Error("falha ao apagar regra", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao apagar regra.")
		return
	}
	http.Redirect(w, r, "/pastas?aviso=regra_apagada#regras", http.StatusSeeOther)
}

// --- Backups ---

type backupsPageData struct {
	pageBase
	Every         string
	LocalDir      string
	DriveEnabled  bool
	DriveRoot     string
	Recipient     string
	KeepWeekly    int
	KeepMonthly   int
	Runs          []core.BackupRun
	Verifications []backup.VerificationResult
}

func (s *server) handleBackupsGet(w http.ResponseWriter, r *http.Request) {
	if s.backup == nil && s.sched == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de backup indisponível.")
		return
	}
	ctx := r.Context()
	var runs []core.BackupRun
	var verifications []backup.VerificationResult
	if s.backup != nil {
		var err error
		runs, err = s.backup.ListRuns(ctx, 50)
		if err != nil {
			s.log.Error("falha ao listar execuções de backup", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar histórico de backups.")
			return
		}
		verifications, err = s.backup.ListVerifications(ctx, 20)
		if err != nil {
			s.log.Error("falha ao listar verificações de backup", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar verificações de backup.")
			return
		}
	}

	recipient := s.resolvedBackupRecipient(ctx)
	data := backupsPageData{
		pageBase:      s.baseData(r, "Backups", "backups"),
		Every:         s.cfg.Backup.Every.String(),
		LocalDir:      s.cfg.Backup.LocalDir,
		DriveEnabled:  s.cfg.Backup.DriveEnabled,
		DriveRoot:     s.cfg.Backup.DriveRoot,
		Recipient:     recipient,
		KeepWeekly:    s.cfg.Backup.KeepWeekly,
		KeepMonthly:   s.cfg.Backup.KeepMonthly,
		Runs:          runs,
		Verifications: verifications,
	}
	switch r.URL.Query().Get("aviso") {
	case "enfileirado":
		data.Notice = "Backup enfileirado para execução."
	case "ja_enfileirado":
		data.Notice = "Já existe um backup em andamento ou na fila."
	case "executado":
		data.Notice = "Backup executado."
	case "verificacao":
		data.Notice = "Verificação de integridade enfileirada."
	case "verificacao_ja_enfileirada":
		data.Notice = "Já existe uma verificação de integridade em andamento ou na fila."
	}
	s.render(w, r, http.StatusOK, "backups.html", data)
}

func (s *server) handleBackupRunPost(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.sched != nil {
		enqueued, err := s.enqueueIfNotPending(ctx, backup.JobKind, map[string]any{"manual": true}, 0)
		if err != nil {
			s.log.Error("falha ao enfileirar backup", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao enfileirar backup.")
			return
		}
		if !enqueued {
			http.Redirect(w, r, "/backups?aviso=ja_enfileirado", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/backups?aviso=enfileirado", http.StatusSeeOther)
		return
	}
	if s.backup != nil {
		if _, err := s.backup.Run(ctx); err != nil {
			s.log.Error("falha ao executar backup", "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao executar backup.")
			return
		}
		http.Redirect(w, r, "/backups?aviso=executado", http.StatusSeeOther)
		return
	}
	s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de backup indisponível.")
}

func (s *server) handleBackupVerifyPost(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Agendador indisponível para verificação.")
		return
	}
	enqueued, err := s.enqueueIfNotPending(r.Context(), "backup.verify", map[string]any{"manual": true}, 0)
	if err != nil {
		s.log.Error("falha ao enfileirar verificação de backup", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao enfileirar verificação.")
		return
	}
	if !enqueued {
		http.Redirect(w, r, "/backups?aviso=verificacao_ja_enfileirada", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/backups?aviso=verificacao", http.StatusSeeOther)
}

const manualEnqueueCooldown = 5 * time.Second

// enqueueIfNotPending evita duplo envio de jobs longos (backup.run,
// backup.verify, mailsync.sync) enquanto já houver um job igual em estado
// queued/running, sem usar unique_key permanente que bloquearia execuções futuras.
func (s *server) enqueueIfNotPending(ctx context.Context, kind string, payload any, acctID core.AccountID) (bool, error) {
	if s.sched == nil {
		return false, core.ErrInvalid
	}
	dedupKey := kind
	if acctID > 0 {
		dedupKey = fmt.Sprintf("%s:%d", kind, acctID)
	}

	s.enqueueMu.Lock()
	defer s.enqueueMu.Unlock()

	pending, hasTable := s.hasPendingJob(ctx, kind, acctID)
	if pending {
		return false, nil
	}
	now := s.now()
	if !hasTable {
		if last, ok := s.recentEnqueues[dedupKey]; ok && now.Sub(last) < manualEnqueueCooldown {
			return false, nil
		}
	}
	if err := s.sched.Enqueue(ctx, kind, payload, now, ""); err != nil {
		return false, err
	}
	if !hasTable {
		s.recentEnqueues[dedupKey] = now
	}
	return true, nil
}

func (s *server) hasPendingJob(ctx context.Context, kind string, acctID core.AccountID) (pending, hasTable bool) {
	if s.db == nil {
		return false, false
	}
	if acctID > 0 {
		rows, err := s.db.Read.QueryContext(ctx,
			`SELECT payload FROM jobs WHERE kind = ? AND state IN ('queued', 'running')`,
			kind)
		if err != nil {
			return false, false
		}
		defer rows.Close()
		for rows.Next() {
			var raw string
			if err := rows.Scan(&raw); err != nil {
				continue
			}
			var p struct {
				AccountID core.AccountID `json:"account_id"`
			}
			if json.Unmarshal([]byte(raw), &p) == nil && p.AccountID == acctID {
				return true, true
			}
		}
		return false, true
	}
	var one int
	err := s.db.Read.QueryRowContext(ctx,
		`SELECT 1 FROM jobs WHERE kind = ? AND state IN ('queued', 'running') LIMIT 1`,
		kind).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, true
	}
	if err != nil {
		return false, false
	}
	return true, true
}

// --- Contas ---

type accountsPageData struct {
	pageBase
	Accounts    []core.Account
	Presets     []accounts.Preset // apenas provedores com senha de app (para o formulário)
	HelpPresets []accounts.Preset // todos os provedores (incluindo Outlook via CLI)
	DefaultHost string
	DefaultPort int
}

func orderedPresets() []accounts.Preset {
	all := accounts.Presets()
	order := []core.Provider{
		core.ProviderGmail,
		core.ProviderOutlook,
		core.ProviderYahoo,
		core.ProviderICloud,
		core.ProviderIMAP,
	}
	out := make([]accounts.Preset, 0, len(order))
	for _, p := range order {
		if pr, ok := all[p]; ok {
			out = append(out, pr)
		}
	}
	return out
}

func presetSupportsAppPassword(pr accounts.Preset) bool {
	for _, k := range pr.AuthKinds {
		if k == core.AuthAppPassword {
			return true
		}
	}
	return false
}

func providerSupportsAppPassword(p core.Provider) bool {
	pr, ok := accounts.Presets()[p]
	return ok && presetSupportsAppPassword(pr)
}

func appPasswordPresets(all []accounts.Preset) []accounts.Preset {
	out := make([]accounts.Preset, 0, len(all))
	for _, pr := range all {
		if presetSupportsAppPassword(pr) {
			out = append(out, pr)
		}
	}
	return out
}

func (s *server) handleAccountsGet(w http.ResponseWriter, r *http.Request) {
	data, ok := s.loadAccountsPageData(w, r)
	if !ok {
		return
	}
	switch r.URL.Query().Get("aviso") {
	case "adicionada":
		data.Notice = "Conta adicionada com sucesso."
	case "removida":
		data.Notice = "Conta removida."
	case "senha":
		data.Notice = "Senha de app atualizada. A sincronização foi retomada."
	case "opcoes":
		data.Notice = "Opções da conta atualizadas."
	case "sync":
		data.Notice = "Sincronização enfileirada para teste."
	case "sync_em_andamento":
		data.Notice = "Já existe uma sincronização na fila ou em andamento para esta conta."
	}
	switch r.URL.Query().Get("erro") {
	case "auth_failed":
		data.Error = "Sincronização pausada por falha de autenticação IMAP. Atualize a senha de app da conta abaixo para retomar."
	case "reauth":
		data.Error = "Sincronização pausada porque a autorização OAuth expirou. Reautorize a conta pelo terminal."
	}
	s.render(w, r, http.StatusOK, "accounts.html", data)
}

func (s *server) loadAccountsPageData(w http.ResponseWriter, r *http.Request) (accountsPageData, bool) {
	ctx := r.Context()
	var list []core.Account
	var err error
	switch {
	case s.accounts != nil:
		list, err = s.accounts.List(ctx)
	case s.db != nil:
		list, err = s.db.Accounts().List(ctx)
	default:
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de contas indisponível.")
		return accountsPageData{}, false
	}
	if err != nil {
		s.log.Error("falha ao listar contas", "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao carregar contas.")
		return accountsPageData{}, false
	}
	helpPresets := orderedPresets()
	formPresets := appPasswordPresets(helpPresets)
	var defHost string
	var defPort int
	if len(formPresets) > 0 {
		defHost = formPresets[0].IMAPHost
		defPort = formPresets[0].IMAPPort
	}
	return accountsPageData{
		pageBase:    s.baseData(r, "Contas", "accounts"),
		Accounts:    list,
		Presets:     formPresets,
		HelpPresets: helpPresets,
		DefaultHost: defHost,
		DefaultPort: defPort,
	}, true
}

func (s *server) handleAccountsPost(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de contas indisponível.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}

	provider := core.Provider(strings.TrimSpace(r.PostFormValue("provider")))
	if !providerSupportsAppPassword(provider) {
		data, ok := s.loadAccountsPageData(w, r)
		if !ok {
			return
		}
		data.Error = "Este provedor não aceita senha de app pela interface web. Confira os comandos do terminal na seção Ajuda por provedor."
		s.render(w, r, http.StatusBadRequest, "accounts.html", data)
		return
	}

	port := 0
	if rawPort := strings.TrimSpace(r.PostFormValue("imap_port")); rawPort != "" {
		n, err := strconv.Atoi(rawPort)
		if err != nil || n < 1 || n > 65535 {
			data, ok := s.loadAccountsPageData(w, r)
			if !ok {
				return
			}
			data.Error = "Porta IMAP inválida."
			s.render(w, r, http.StatusBadRequest, "accounts.html", data)
			return
		}
		port = n
	}

	passBytes := []byte(r.PostFormValue("password"))
	spec := accounts.Spec{
		Address:      strings.TrimSpace(r.PostFormValue("address")),
		DisplayName:  strings.TrimSpace(r.PostFormValue("display_name")),
		Provider:     provider,
		IMAPHost:     strings.TrimSpace(r.PostFormValue("imap_host")),
		IMAPPort:     port,
		AuthKind:     core.AuthAppPassword,
		Password:     passBytes,
		AllowCloudAI: r.PostFormValue("allow_cloud_ai") == "1",
	}

	acct, err := s.accounts.Add(r.Context(), spec)
	clear(passBytes)
	if err != nil {
		status := http.StatusBadRequest
		msg := "Não foi possível adicionar a conta. Verifique os dados informados."
		switch {
		case errors.Is(err, core.ErrConflict):
			status = http.StatusConflict
			msg = "Esta conta já está cadastrada."
		case errors.Is(err, core.ErrLocked):
			status = http.StatusServiceUnavailable
			msg = "Cofre bloqueado."
		}
		data, ok := s.loadAccountsPageData(w, r)
		if !ok {
			return
		}
		data.Error = msg
		s.render(w, r, status, "accounts.html", data)
		return
	}

	if s.sched != nil {
		_, _ = s.enqueueIfNotPending(r.Context(), "mailsync.sync", map[string]any{"account_id": acct.ID}, acct.ID)
	}
	http.Redirect(w, r, "/contas?aviso=adicionada", http.StatusSeeOther)
}

func (s *server) handleAccountPasswordPost(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de contas indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de conta inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	acctID := core.AccountID(id)
	acct, err := s.accounts.Get(r.Context(), acctID)
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Conta não encontrada.")
		return
	}
	if err != nil {
		s.log.Error("falha ao localizar conta para troca de senha", "account_id", acctID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao localizar conta.")
		return
	}
	if acct.AuthKind != core.AuthAppPassword {
		s.renderError(w, r, http.StatusBadRequest, "Esta conta usa OAuth e não aceita senha de app. Reautorize pelo terminal.")
		return
	}
	passBytes := []byte(r.PostFormValue("password"))
	if len(passBytes) == 0 {
		s.renderError(w, r, http.StatusBadRequest, "Informe a nova senha de app.")
		return
	}
	err = s.accounts.UpdatePassword(r.Context(), acctID, passBytes)
	clear(passBytes)
	if err != nil {
		switch {
		case errors.Is(err, core.ErrNotFound):
			s.renderError(w, r, http.StatusNotFound, "Conta não encontrada.")
		case errors.Is(err, core.ErrLocked):
			s.renderError(w, r, http.StatusServiceUnavailable, "Cofre bloqueado.")
		case errors.Is(err, core.ErrInvalid):
			s.renderError(w, r, http.StatusBadRequest, "Não foi possível atualizar a senha de app.")
		default:
			s.log.Error("falha ao atualizar senha de app", "account_id", acctID, "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao atualizar senha de app.")
		}
		return
	}
	if s.sched != nil && acct.Enabled {
		_, _ = s.enqueueIfNotPending(r.Context(), "mailsync.sync", map[string]any{"account_id": acctID}, acctID)
	}
	http.Redirect(w, r, "/contas?aviso=senha", http.StatusSeeOther)
}

func (s *server) handleAccountOptionsPost(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de contas indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de conta inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	acctID := core.AccountID(id)
	displayName := strings.TrimSpace(r.PostFormValue("display_name"))
	allowCloudAI := r.PostFormValue("allow_cloud_ai") == "1"
	enabled := r.PostFormValue("enabled") == "1"

	err = s.accounts.UpdateOptions(r.Context(), acctID, displayName, allowCloudAI, enabled)
	if err != nil {
		switch {
		case errors.Is(err, core.ErrNotFound):
			s.renderError(w, r, http.StatusNotFound, "Conta não encontrada.")
		case errors.Is(err, core.ErrLocked):
			s.renderError(w, r, http.StatusServiceUnavailable, "Cofre bloqueado.")
		case errors.Is(err, core.ErrInvalid):
			s.renderError(w, r, http.StatusBadRequest, "Opções da conta inválidas.")
		default:
			s.log.Error("falha ao atualizar opções da conta", "account_id", acctID, "err", err)
			s.renderError(w, r, http.StatusInternalServerError, "Erro ao atualizar opções da conta.")
		}
		return
	}
	http.Redirect(w, r, "/contas?aviso=opcoes", http.StatusSeeOther)
}

func (s *server) handleAccountRemovePost(w http.ResponseWriter, r *http.Request) {
	if s.accounts == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de contas indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de conta inválido.")
		return
	}
	if !s.parseForm(w, r) {
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirmar")) != "1" {
		s.renderError(w, r, http.StatusBadRequest, "Confirme a remoção da conta marcando a caixa de confirmação.")
		return
	}
	err = s.accounts.Remove(r.Context(), core.AccountID(id))
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Conta não encontrada.")
		return
	}
	if errors.Is(err, core.ErrLocked) {
		s.renderError(w, r, http.StatusServiceUnavailable, "Cofre bloqueado.")
		return
	}
	if err != nil {
		s.log.Error("falha ao remover conta", "account_id", id, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao remover conta.")
		return
	}
	http.Redirect(w, r, "/contas?aviso=removida", http.StatusSeeOther)
}

func (s *server) handleAccountTestPost(w http.ResponseWriter, r *http.Request) {
	if s.sched == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Agendador indisponível.")
		return
	}
	id, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusBadRequest, "Identificador de conta inválido.")
		return
	}
	acctID := core.AccountID(id)
	var acct core.Account
	if s.accounts != nil {
		acct, err = s.accounts.Get(r.Context(), acctID)
	} else if s.db != nil {
		acct, err = s.db.Accounts().Get(r.Context(), acctID)
	}
	if errors.Is(err, core.ErrNotFound) {
		s.renderError(w, r, http.StatusNotFound, "Conta não encontrada.")
		return
	}
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao localizar conta.")
		return
	}
	if accounts.AuthBlocked(acct.Status) {
		if acct.Status == accounts.StatusAuthFailed {
			http.Redirect(w, r, "/contas?erro=auth_failed", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/contas?erro=reauth", http.StatusSeeOther)
		return
	}

	enqueued, err := s.enqueueIfNotPending(r.Context(), "mailsync.sync", map[string]any{"account_id": acctID}, acctID)
	if err != nil {
		s.log.Error("falha ao enfileirar sincronização de teste", "account_id", acctID, "err", err)
		s.renderError(w, r, http.StatusInternalServerError, "Erro ao enfileirar sincronização.")
		return
	}
	if !enqueued {
		http.Redirect(w, r, "/contas?aviso=sync_em_andamento", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/contas?aviso=sync", http.StatusSeeOther)
}

// --- Configurações ---

type notifyChannelView struct {
	Channel string
	OK      bool
	Message string
}

type notifyTestFlash struct {
	results []ChannelResult
	errMsg  string
}

type settingsPageData struct {
	pageBase
	Version             string
	Listen              string
	AllowedHosts        string
	PublicURL           string
	TLSEnabled          bool
	LogLevel            string
	Timezone            string
	VIPCount            int
	OllamaURL           string
	OllamaModel         string
	AITimeout           string
	CloudEnabled        bool
	OpenAIConfigured    bool
	OpenAIModel         string
	AnthropicConfigured bool
	AnthropicModel      string
	NtfyConfigured      bool
	NtfyURL             string
	TelegramConfigured  bool
	DesktopNotify       bool
	TermuxNotify        bool
	QuietStart          string
	QuietEnd            string
	DigestAt            string
	MaxPerHour          int
	Discreet            bool
	BackupEvery         string
	BackupLocalDir      string
	BackupDrive         bool
	BackupDriveRoot     string
	BackupRecipient     string
	BackupKeepWeekly    int
	BackupKeepMonthly   int
	NotifyResults       []notifyChannelView
}

func (s *server) setNotifyFlash(tokenHash string, f notifyTestFlash) {
	if tokenHash == "" {
		return
	}
	s.flashMu.Lock()
	s.notifyFlash[tokenHash] = f
	s.flashMu.Unlock()
}

func (s *server) popNotifyFlash(tokenHash string) (notifyTestFlash, bool) {
	if tokenHash == "" {
		return notifyTestFlash{}, false
	}
	s.flashMu.Lock()
	f, ok := s.notifyFlash[tokenHash]
	if ok {
		delete(s.notifyFlash, tokenHash)
	}
	s.flashMu.Unlock()
	return f, ok
}

func (s *server) clearNotifyFlash(tokenHash string) {
	if tokenHash == "" {
		return
	}
	s.flashMu.Lock()
	delete(s.notifyFlash, tokenHash)
	s.flashMu.Unlock()
}

// notifyErrorLabel traduz o código seguro de entrega (notify.ErrorCategory)
// para português sem nunca ecoar detalhes brutos ou sensíveis na página.
func notifyErrorLabel(code string) string {
	code = strings.TrimSpace(code)
	switch code {
	case "http:404":
		return "token inválido ou incompleto"
	case "http:401":
		return "token revogado"
	case "http:400":
		return "chat_id errado ou falta o /start"
	case "http:403":
		return "acesso negado pelo serviço"
	case "http:429":
		return "limite de envios atingido"
	case "exec:not_found":
		return "programa de notificação não instalado"
	case "exec:permission":
		return "sem permissão para executar o programa de notificação"
	case "exec:enoexec", "exec:start":
		return "falha ao iniciar o programa de notificação"
	case "network:timeout":
		return "sem resposta"
	case "network:transport":
		return "erro de rede"
	case "context:canceled":
		return "envio cancelado"
	case "config:invalid":
		return "configuração do canal inválida"
	}
	if strings.HasPrefix(code, "http:5") {
		return "serviço temporariamente indisponível"
	}
	if strings.HasPrefix(code, "http:") {
		return "erro HTTP do serviço"
	}
	if strings.HasPrefix(code, "exec:") {
		return "falha ao executar o programa de notificação"
	}
	return "falha no envio"
}

func (s *server) handleSettingsGet(w http.ResponseWriter, r *http.Request) {
	c := s.cfg
	data := settingsPageData{
		pageBase:            s.baseData(r, "Configurações", "settings"),
		Version:             s.version,
		Listen:              strings.Join(c.Server.Listen, ", "),
		AllowedHosts:        strings.Join(c.Server.AllowedHosts, ", "),
		PublicURL:           c.Server.PublicURL,
		TLSEnabled:          c.Server.TLSCert != "",
		LogLevel:            c.Log.Level,
		Timezone:            c.Triage.Timezone,
		VIPCount:            len(c.Triage.VIPs),
		OllamaURL:           c.AI.OllamaURL,
		OllamaModel:         c.AI.OllamaModel,
		AITimeout:           c.AI.Timeout.String(),
		CloudEnabled:        c.AI.CloudEnabled,
		OpenAIConfigured:    c.AI.OpenAI.APIKeyRef != "",
		OpenAIModel:         c.AI.OpenAI.Model,
		AnthropicConfigured: c.AI.Anthropic.APIKeyRef != "",
		AnthropicModel:      c.AI.Anthropic.Model,
		NtfyConfigured:      c.Notify.NtfyTopic != "",
		NtfyURL:             c.Notify.NtfyURL,
		TelegramConfigured:  c.Notify.TelegramTokenRef != "" && c.Notify.TelegramChatID != "",
		DesktopNotify:       c.Notify.Desktop,
		TermuxNotify:        c.Notify.Termux,
		QuietStart:          c.Notify.QuietStart.String(),
		QuietEnd:            c.Notify.QuietEnd.String(),
		DigestAt:            c.Notify.DigestAt.String(),
		MaxPerHour:          c.Notify.MaxPerHour,
		Discreet:            c.Notify.Discreet,
		BackupEvery:         c.Backup.Every.String(),
		BackupLocalDir:      c.Backup.LocalDir,
		BackupDrive:         c.Backup.DriveEnabled,
		BackupDriveRoot:     c.Backup.DriveRoot,
		BackupRecipient:     s.resolvedBackupRecipient(r.Context()),
		BackupKeepWeekly:    c.Backup.KeepWeekly,
		BackupKeepMonthly:   c.Backup.KeepMonthly,
	}
	if sess := sessionFromContext(r.Context()); sess != nil {
		if flash, ok := s.popNotifyFlash(sess.TokenHash); ok {
			if flash.errMsg != "" {
				data.Error = flash.errMsg
			}
			if len(flash.results) > 0 {
				views := make([]notifyChannelView, 0, len(flash.results))
				okCount := 0
				for _, res := range flash.results {
					v := notifyChannelView{
						Channel: res.Channel,
						OK:      res.OK,
					}
					if res.OK {
						okCount++
						v.Message = "enviada"
					} else {
						v.Message = notifyErrorLabel(res.Detail)
					}
					views = append(views, v)
				}
				data.NotifyResults = views
				if data.Error == "" {
					switch {
					case okCount == len(views):
						data.Notice = "Notificação de teste enviada."
					case okCount > 0:
						data.Error = "Parte dos canais falhou no teste de notificação. Veja o resultado por canal abaixo."
					default:
						data.Error = "Não foi possível enviar a notificação de teste. Veja o resultado por canal abaixo."
					}
				}
			}
		}
	}
	s.render(w, r, http.StatusOK, "settings.html", data)
}

func (s *server) handleNotifyTestPost(w http.ResponseWriter, r *http.Request) {
	if s.notify == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Módulo de notificações indisponível.")
		return
	}
	results, err := s.notify.SendTest(r.Context())
	flash := notifyTestFlash{results: results}
	if err != nil {
		s.log.Warn("notificação de teste falhou", "err", err)
		if len(results) == 0 {
			flash.errMsg = "Nenhum canal de notificação configurado."
		} else {
			flash.errMsg = "Não foi possível enviar a notificação de teste."
		}
	} else {
		for _, res := range results {
			if !res.OK {
				s.log.Warn("notificação de teste falhou no canal", "target", res.Channel, "detail", res.Detail)
			}
		}
	}
	if sess := sessionFromContext(r.Context()); sess != nil {
		s.setNotifyFlash(sess.TokenHash, flash)
	}
	http.Redirect(w, r, "/configuracoes", http.StatusSeeOther)
}

func (s *server) resolvedBackupRecipient(ctx context.Context) string {
	if s.cfg != nil && s.cfg.Backup.Recipient != "" {
		return s.cfg.Backup.Recipient
	}
	if s.db != nil {
		if rec, found, err := s.db.Settings().Get(ctx, SettingBackupRecipient); err == nil && found {
			return rec
		}
	}
	return ""
}

func parseLocalDueAt(raw string, loc *time.Location) (time.Time, error) {
	if raw == "" {
		return time.Time{}, core.ErrInvalid
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", raw, loc); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02", raw, loc); err == nil {
		return t, nil
	}
	return time.Time{}, core.ErrInvalid
}

func parseBRLToCents(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "R$")
	s = strings.TrimSpace(s)
	if strings.Contains(s, ",") {
		s = strings.ReplaceAll(s, ".", "")
		s = strings.Replace(s, ",", ".", 1)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e9 {
		return 0, core.ErrInvalid
	}
	return int64(math.Round(f * 100)), nil
}
