package ai

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/emersion/go-message"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/triage"
)

// AnalyzePayload é o payload JSON do job "ai.analyze".
type AnalyzePayload struct {
	MessageID core.MessageID `json:"message_id"`
	// Force refaz a análise a pedido do dono: ignora MaxAge, SkipAI por massa e
	// o resultado anterior.
	Force bool `json:"force,omitempty"`
}

type blobOpener interface {
	Open(ctx context.Context, acct core.AccountID, sha string) (io.ReadCloser, error)
}

// Analyzer executa o job ai.analyze.
type Analyzer struct {
	db     *store.DB
	blobs  blobOpener
	router Router
	opt    Options
	log    *slog.Logger
}

// NewAnalyzer cria o Analyzer com cache de saúde e padrões configurados.
func NewAnalyzer(db *store.DB, blobs *blob.Store, p Router, opt Options) *Analyzer {
	if p.cache == nil {
		p.cache = newHealthCache()
	}
	if p.Clock == nil {
		if opt.Clock != nil {
			p.Clock = opt.Clock
		} else {
			p.Clock = scheduler.RealClock{}
		}
	}
	if p.HealthTTL <= 0 {
		p.HealthTTL = DefaultHealthTTL
	}
	logger := opt.Logger
	if logger == nil {
		logger = slog.Default()
	}
	var bo blobOpener
	if blobs != nil {
		bo = blobs
	}
	return &Analyzer{
		db:     db,
		blobs:  bo,
		router: p,
		opt:    opt,
		log:    logger,
	}
}

func (a *Analyzer) promptVersion() string {
	if a.opt.PromptVersion != "" {
		return a.opt.PromptVersion
	}
	return PromptVersion
}

func (a *Analyzer) taxonomy() []core.Category {
	return resolveTaxonomy(a.opt.Taxonomy)
}

func (a *Analyzer) location() *time.Location {
	return resolveLocation(a.opt.Location)
}

func (a *Analyzer) clock() scheduler.Clock {
	if a.opt.Clock != nil {
		return a.opt.Clock
	}
	return scheduler.RealClock{}
}

// Handle analisa a mensagem do payload {"message_id": N}.
func (a *Analyzer) Handle(ctx context.Context, job scheduler.Job) error {
	var payload AnalyzePayload
	if err := job.Decode(&payload); err != nil {
		return fmt.Errorf("%w: decodificar payload ai.analyze: %v", core.ErrInvalid, err)
	}
	if payload.MessageID <= 0 {
		return fmt.Errorf("%w: message_id inválido", core.ErrInvalid)
	}

	msg, err := a.db.Messages().Get(ctx, payload.MessageID)
	if errors.Is(err, core.ErrNotFound) {
		return nil // mensagem removida antes da execução
	}
	if err != nil {
		return err
	}

	// Force (refazer a análise a pedido do dono) ignora a idade, o corte por
	// e-mail em massa e o resultado anterior; as regras de segurança e o
	// pós-processamento continuam valendo.
	force := payload.Force

	// E-mail antigo: a classificação por regras já foi gravada na ingestão. O
	// corte também aqui esvazia filas criadas antes de existir o limite.
	if !force && a.opt.MaxAge > 0 && msg.AIStatus != core.AIDone && !msg.Date.IsZero() &&
		msg.Date.Before(a.clock().Now().Add(-a.opt.MaxAge)) {
		return a.db.Messages().SetAIStatus(ctx, msg.ID, core.AISkipped)
	}

	acct, err := a.db.Accounts().Get(ctx, msg.AccountID)
	if errors.Is(err, core.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}

	pver := a.promptVersion()
	if !force && msg.AIStatus == core.AIDone {
		if done, err := a.alreadyProcessed(ctx, msg.ID, pver); err == nil && done {
			return nil
		}
	}

	rules, err := a.db.Rules().List(ctx, msg.AccountID, true)
	if err != nil {
		return err
	}
	needHeaders := hasListIDRule(rules) || msg.IsBulk
	cleanBody, headers, err := a.loadMessageBody(ctx, msg, needHeaders)
	if err != nil {
		return err
	}
	atts, err := a.db.Attachments().List(ctx, msg.ID)
	if err != nil {
		return err
	}
	attNames := make([]string, 0, len(atts))
	for _, att := range atts {
		if att.Filename != "" {
			attNames = append(attNames, att.Filename)
		}
	}

	loc := a.location()
	now := a.clock().Now()
	taxonomy := a.taxonomy()
	tr := triage.Analyze(triage.Input{
		Msg:             msg,
		Text:            cleanBody,
		Headers:         headers,
		AttachmentNames: attNames,
		Now:             now,
		Loc:             loc,
		Taxonomy:        taxonomy,
		Rules:           rules,
		VIPs:            a.opt.VIPs,
	})
	// Precedência determinística (alinhada ao PostProcess):
	// regra do dono > segurança crítica > teto de bulk > LLM.
	// Garante que alertas críticos (mesmo os fora do dicionário base do triage
	// ou marcados como bulk real) mantenham seguranca/urgente quando não há
	// regra explícita do dono, e não sejam ignorados se só tinham Auto-Submitted.
	if isCriticalSecurityText(msg.Subject, cleanBody, tr) {
		if tr.CategorySource.Rank() <= core.SourceLLM.Rank() {
			tr.Category = "seguranca"
			if !tr.CategorySource.Valid() {
				tr.CategorySource = core.SourceHeuristic
			}
		}
		if tr.PrioritySource.Rank() <= core.SourceLLM.Rank() && tr.Priority < core.PriorityUrgente {
			tr.Priority = core.PriorityUrgente
		}
		if tr.IsBulk && isAutoOnlyHeaders(headers) && !hasAnyRuleFlag(rules, true, false) {
			tr.IsBulk = false
			if !hasAnyRuleFlag(rules, false, true) {
				tr.SkipAI = false
			}
		}
	}
	isVIP := matchVIPAddr(msg.From.Email, a.opt.VIPs)

	// Rascunho ou e-mail enviado pelo próprio dono: classificação normal, mas
	// nenhum prazo e nenhuma IA (o prazo seria do dono para os outros).
	if IsOwnOrDraft(msg, acct.Address) {
		tr.Deadlines = nil
		if err := a.persistHeuristic(ctx, msg, tr, core.AISkipped); err != nil {
			return err
		}
		a.log.Debug("ai: rascunho ou e-mail do próprio dono; sem prazo nem IA", "message_id", msg.ID)
		return nil
	}

	// Bulk e SkipAI nunca chamam o LLM (AIStatus = skipped), salvo Force.
	// Usa tr.IsBulk (que já considera msg.IsBulk e isenta alertas Auto-Submitted).
	if !force && (tr.IsBulk || tr.SkipAI) {
		if err := a.persistHeuristic(ctx, msg, tr, core.AISkipped); err != nil {
			return err
		}
		a.log.Debug("ai: mensagem ignorada por bulk ou regra", "message_id", msg.ID, "status", core.AISkipped)
		return nil
	}

	domain := emailDomain(msg.From.Email)
	cacheKey := CacheKeyForDate(cleanBody, msg.Subject, domain, taxonomy, pver, msg.Date, loc)
	taxHash := TaxonomyHash(taxonomy)

	// Consulta o cache antes de chamar qualquer provedor (Force refaz de verdade).
	if cached, hit, err := cacheGet(ctx, a.db, cacheKey); !force && err == nil && hit {
		if out, valErr := ParseAndValidate(cached.ResponseJSON, taxonomy); valErr == nil {
			merged := PostProcess(PostProcessInput{
				Msg:       msg,
				Body:      cleanBody,
				Triage:    tr,
				Output:    out,
				IsVIP:     isVIP,
				EmailDate: msg.Date,
				Location:  loc,
			})
			if err := a.persistLLM(ctx, msg, tr, merged, cached.Model, pver, now); err != nil {
				return err
			}
			a.log.Info("ai: análise concluída pelo cache",
				"message_id", msg.ID,
				"model", cached.Model,
				"count", len(merged.Deadlines),
			)
			return nil
		}
	}

	prov, err := a.router.Pick(ctx, acct, false)
	if err != nil {
		// Sem provedor disponível (Ollama desligado, por exemplo): mantém pending
		// e adia o job sem gastar tentativa; o limite é a idade do e-mail.
		a.log.Info("ai: nenhum provedor disponível; mantendo pendente", "message_id", msg.ID, "status", core.AIPending)
		if errors.Is(err, ErrNoProvider) {
			return a.deferOrGiveUp(ctx, msg, force, err)
		}
		return err
	}
	if prov == nil {
		return a.persistHeuristic(ctx, msg, tr, core.AISkipped)
	}

	subjectForLLM := msg.Subject
	bodyForLLM := cleanBody
	redactedBody := ""
	if !prov.Local() {
		subjectForLLM = Redact(subjectForLLM)
		bodyForLLM = Redact(bodyForLLM)
		redactedBody = bodyForLLM
	}

	schemaBytes, err := BuildSchema(taxonomy)
	if err != nil {
		return err
	}
	systemPrompt := BuildSystemPrompt(taxonomy)
	userPrompt, _, err := BuildUserPrompt(PromptInput{
		SenderDomain: domain,
		Subject:      subjectForLLM,
		Body:         bodyForLLM,
		EmailDate:    msg.Date,
		Location:     loc,
		MaxTextBytes: a.opt.MaxTextBytes,
	})
	if err != nil {
		return err
	}

	out, resp, fallback, err := a.invokeWithRetry(ctx, prov, Request{
		System: systemPrompt,
		User:   userPrompt,
		Schema: schemaBytes,
	}, taxonomy)
	if err != nil {
		// Erro transitório (429, 5xx, rede/timeout): mantém pending e tenta de novo.
		a.log.Warn("ai: falha transitória no provedor",
			"message_id", msg.ID,
			"provider", prov.Name(),
			"err", err,
		)
		if prov.Local() {
			// Falha de rede, 5xx ou tempo esgotado no modelo local: ele pode
			// voltar; adia sem gastar tentativa. Nuvem mantém o limite de tentativas.
			return a.deferOrGiveUp(ctx, msg, force, err)
		}
		return err
	}
	if fallback {
		// Recusa, max_tokens, JSON inválido após 1 retry ou 4xx não retentável: cai na heurística.
		if err := a.persistHeuristic(ctx, msg, tr, core.AIFailed); err != nil {
			return err
		}
		a.log.Warn("ai: resposta inválida; usando heurística",
			"message_id", msg.ID,
			"provider", prov.Name(),
			"status", core.AIFailed,
		)
		return nil
	}

	merged := PostProcess(PostProcessInput{
		Msg:          msg,
		Body:         cleanBody,
		RedactedBody: redactedBody,
		Triage:       tr,
		Output:       out,
		IsVIP:        isVIP,
		EmailDate:    msg.Date,
		Location:     loc,
	})

	wireJSON, wireErr := out.toWireJSON()
	err = a.db.Tx(ctx, func(tx *store.Tx) error {
		if err := a.persistLLMTx(ctx, tx, msg, tr, merged, resp.Model, pver, now); err != nil {
			return err
		}
		if wireErr == nil {
			_ = cachePut(ctx, tx, cacheKey, pver, taxHash, resp.Model, wireJSON, now)
		}
		return nil
	})
	if err != nil {
		return err
	}

	a.log.Info("ai: análise concluída",
		"message_id", msg.ID,
		"provider", prov.Name(),
		"model", resp.Model,
		"dur_ms", resp.Duration.Milliseconds(),
		"count", len(merged.Deadlines),
	)
	return nil
}

// invokeWithRetry chama prov.Generate e faz no máximo 1 retry quando o JSON não
// passa na validação. Devolve fallback=true quando deve cair na heurística, ou
// err != nil quando o erro é transitório e o scheduler deve retentar.
func (a *Analyzer) invokeWithRetry(
	ctx context.Context,
	prov Provider,
	req Request,
	taxonomy []core.Category,
) (LLMOutput, Response, bool, error) {
	callCtx, cancel := withOptionalTimeout(ctx, a.opt.Timeout)
	defer cancel()

	curReq := req
	for attempt := 0; attempt < 2; attempt++ {
		resp, err := prov.Generate(callCtx, curReq)
		if err != nil {
			if errors.Is(err, ErrInvalidResponse) {
				return LLMOutput{}, resp, true, nil
			}
			if IsRetryable(err) {
				return LLMOutput{}, resp, false, err
			}
			// 4xx não retentável (exceto 429): não repete, cai na heurística.
			return LLMOutput{}, resp, true, nil
		}
		out, valErr := ParseAndValidate(resp.Text, taxonomy)
		if valErr == nil {
			return out, resp, false, nil
		}
		if attempt == 0 {
			curReq.User = AppendValidationFeedback(req.User, valErr)
		}
	}
	return LLMOutput{}, Response{}, true, nil
}

func (a *Analyzer) alreadyProcessed(ctx context.Context, msgID core.MessageID, pver string) (bool, error) {
	c, err := a.db.Classifications().Get(ctx, msgID)
	if err == nil {
		if c.Source == core.SourceUser || c.PromptVersion == pver {
			return true, nil
		}
	}
	s, err := a.db.Summaries().Get(ctx, msgID)
	if err == nil {
		if s.Source == core.SourceUser || s.PromptVersion == pver {
			return true, nil
		}
	}
	return false, nil
}

const (
	maxHeaderReadBytes   = 256 << 10
	maxStoredHeaderBytes = 1024
)

type storedHeaders struct {
	ListID          string
	ListUnsubscribe string
	Precedence      string
	AutoSubmitted   string
}

func (h storedHeaders) toMailHeader() mail.Header {
	out := make(mail.Header, 4)
	if h.ListID != "" {
		out["List-Id"] = []string{h.ListID}
	}
	if h.ListUnsubscribe != "" {
		out["List-Unsubscribe"] = []string{h.ListUnsubscribe}
	}
	if h.Precedence != "" {
		out["Precedence"] = []string{h.Precedence}
	}
	if h.AutoSubmitted != "" {
		out["Auto-Submitted"] = []string{h.AutoSubmitted}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hasListIDRule(rules []core.Rule) bool {
	for _, r := range rules {
		if r.Enabled && r.Field == core.RuleListID && strings.TrimSpace(r.Value) != "" {
			return true
		}
	}
	return false
}

func hasAnyRuleFlag(rules []core.Rule, checkMarkBulk, checkSkipAI bool) bool {
	for _, r := range rules {
		if !r.Enabled || strings.TrimSpace(r.Value) == "" {
			continue
		}
		if checkMarkBulk && r.MarkBulk {
			return true
		}
		if checkSkipAI && r.SkipAI {
			return true
		}
	}
	return false
}

func isAutoOnlyHeaders(h mail.Header) bool {
	if len(h) == 0 {
		return false
	}
	if h.Get("List-Id") != "" || h.Get("List-Unsubscribe") != "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "list", "junk", "auto_reply":
		return false
	}
	auto := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted")))
	return auto != "" && auto != "no"
}

func (a *Analyzer) loadMessageBody(ctx context.Context, msg core.Message, needHeaders bool) (string, mail.Header, error) {
	mt, err := a.db.Texts().Get(ctx, msg.ID)
	if err == nil {
		var hdr mail.Header
		if needHeaders {
			hdr, err = a.loadMessageHeaders(ctx, msg)
			if err != nil {
				return "", nil, err
			}
		}
		return mimex.CleanText(mt.Body), hdr, nil
	}
	if !errors.Is(err, core.ErrNotFound) {
		return "", nil, err
	}
	// Fallback para o blob apenas se o texto limpo ainda não estiver no store.
	// Anexos nunca são lidos nem enviados. Falha fechado se houver blob e a
	// abertura ou interpretação falhar, para retentativa sem perder regras/bulk.
	if a.blobs != nil && msg.BlobSHA256 != "" {
		rc, openErr := a.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256)
		if openErr != nil {
			return "", nil, fmt.Errorf("ai: abrir blob para corpo: %w", openErr)
		}
		defer rc.Close()
		parsed, parseErr := mimex.ParseContext(ctx, rc, mimex.DefaultLimits())
		if parseErr != nil {
			return "", nil, fmt.Errorf("ai: interpretar blob: %w", parseErr)
		}
		sh := extractTriageHeadersFromMail(parsed.Header)
		if err := a.storeCachedHeaders(ctx, msg.ID, msg.BlobSHA256, sh); err != nil && ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		return parsed.Text, sh.toMailHeader(), nil
	}
	return mimex.CleanText(msg.Snippet), nil, nil
}

// loadMessageHeaders lê os cabeçalhos de triagem (List-Id, List-Unsubscribe,
// Precedence, Auto-Submitted) do cache em ai_message_headers ou, na primeira
// vez, apenas do início do blob (até maxHeaderReadBytes) usando go-message
// (consistente com mimex). Falha fechado em erros de abertura/leitura/parse.
func (a *Analyzer) loadMessageHeaders(ctx context.Context, msg core.Message) (mail.Header, error) {
	if a.blobs == nil || msg.BlobSHA256 == "" {
		return nil, nil
	}
	if cached, hit, err := a.loadCachedHeaders(ctx, msg.ID, msg.BlobSHA256); err == nil && hit {
		return cached.toMailHeader(), nil
	} else if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	rc, err := a.blobs.Open(ctx, msg.AccountID, msg.BlobSHA256)
	if err != nil {
		return nil, fmt.Errorf("ai: abrir blob para cabeçalhos: %w", err)
	}
	defer rc.Close()

	ent, err := message.ReadWithOptions(io.LimitReader(rc, maxHeaderReadBytes+1), &message.ReadOptions{
		MaxHeaderBytes: int64(maxHeaderReadBytes),
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if ent == nil || (!message.IsUnknownCharset(err) && !message.IsUnknownEncoding(err)) {
			return nil, fmt.Errorf("ai: ler cabeçalhos do blob: %w", err)
		}
	}
	if ent == nil {
		return nil, errors.New("ai: cabeçalhos MIME vazios ou inválidos")
	}

	sh := extractTriageHeadersFromMessage(ent.Header)
	if err := a.storeCachedHeaders(ctx, msg.ID, msg.BlobSHA256, sh); err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return sh.toMailHeader(), nil
}

func (a *Analyzer) loadCachedHeaders(ctx context.Context, msgID core.MessageID, blobSHA string) (storedHeaders, bool, error) {
	var h storedHeaders
	var cachedSHA string
	err := a.db.Read.QueryRowContext(ctx,
		`SELECT blob_sha256, list_id, list_unsubscribe, precedence, auto_submitted
		 FROM ai_message_headers WHERE message_id = ?`, int64(msgID)).
		Scan(&cachedSHA, &h.ListID, &h.ListUnsubscribe, &h.Precedence, &h.AutoSubmitted)
	if errors.Is(err, sql.ErrNoRows) {
		return storedHeaders{}, false, nil
	}
	if err != nil {
		return storedHeaders{}, false, err
	}
	if cachedSHA != blobSHA {
		return storedHeaders{}, false, nil
	}
	return h, true, nil
}

func (a *Analyzer) storeCachedHeaders(ctx context.Context, msgID core.MessageID, blobSHA string, h storedHeaders) error {
	_, err := a.db.ExecContext(ctx,
		`INSERT INTO ai_message_headers (message_id, blob_sha256, list_id, list_unsubscribe, precedence, auto_submitted, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT (message_id) DO UPDATE SET
		     blob_sha256 = excluded.blob_sha256,
		     list_id = excluded.list_id,
		     list_unsubscribe = excluded.list_unsubscribe,
		     precedence = excluded.precedence,
		     auto_submitted = excluded.auto_submitted,
		     updated_at = excluded.updated_at`,
		int64(msgID), blobSHA, h.ListID, h.ListUnsubscribe, h.Precedence, h.AutoSubmitted, a.clock().Now().UnixMilli())
	return err
}

func extractTriageHeadersFromMessage(hdr message.Header) storedHeaders {
	vals := make(map[string][]string, 4)
	fields := hdr.Fields()
	for fields.Next() {
		ck := textproto.CanonicalMIMEHeaderKey(fields.Key())
		switch ck {
		case "List-Id", "List-Unsubscribe", "Precedence", "Auto-Submitted":
			vals[ck] = append(vals[ck], fields.Value())
		}
	}
	return buildStoredHeaders(vals)
}

func extractTriageHeadersFromMail(hdr mail.Header) storedHeaders {
	vals := make(map[string][]string, 4)
	for k, list := range hdr {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		switch ck {
		case "List-Id", "List-Unsubscribe", "Precedence", "Auto-Submitted":
			vals[ck] = append(vals[ck], list...)
		}
	}
	return buildStoredHeaders(vals)
}

func buildStoredHeaders(values map[string][]string) storedHeaders {
	var h storedHeaders
	var listIDs []string
	seenListID := make(map[string]struct{})
	for _, raw := range values["List-Id"] {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if _, dup := seenListID[v]; dup {
			continue
		}
		seenListID[v] = struct{}{}
		listIDs = append(listIDs, v)
	}
	if len(listIDs) > 0 {
		h.ListID = capHeaderValue(strings.Join(listIDs, ", "))
	}
	for _, raw := range values["List-Unsubscribe"] {
		if v := strings.TrimSpace(raw); v != "" {
			h.ListUnsubscribe = capHeaderValue(v)
			break
		}
	}
	for _, raw := range values["Precedence"] {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if h.Precedence == "" {
			h.Precedence = capHeaderValue(v)
		}
		switch strings.ToLower(v) {
		case "bulk", "list", "junk", "auto_reply":
			h.Precedence = capHeaderValue(v)
		}
	}
	for _, raw := range values["Auto-Submitted"] {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if h.AutoSubmitted == "" {
			h.AutoSubmitted = capHeaderValue(v)
		}
		if !strings.EqualFold(v, "no") {
			h.AutoSubmitted = capHeaderValue(v)
			break
		}
	}
	return h
}

func capHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) <= maxStoredHeaderBytes {
		return v
	}
	return truncateUTF8Bytes(v, maxStoredHeaderBytes)
}

func (a *Analyzer) persistHeuristic(ctx context.Context, msg core.Message, tr triage.Result, status string) error {
	now := a.clock().Now()
	return a.db.Tx(ctx, func(tx *store.Tx) error {
		cat := tr.Category
		if cat == "" {
			cat = "outros"
		}
		src := core.SourceHeuristic
		if tr.CategorySource == core.SourceRule || tr.PrioritySource == core.SourceRule {
			src = core.SourceRule
		}
		if _, err := tx.Classifications().Put(ctx, core.Classification{
			MessageID:  msg.ID,
			Category:   cat,
			Priority:   tr.Priority,
			Source:     src,
			Confidence: tr.Confidence,
			Reason:     strings.Join(tr.Reasons, "; "),
			UpdatedAt:  now,
		}); err != nil {
			return err
		}
		if strings.TrimSpace(tr.Summary) != "" {
			if _, err := tx.Summaries().Put(ctx, core.Summary{
				MessageID: msg.ID,
				Text:      truncateRunes(strings.TrimSpace(tr.Summary), MaxSummaryRunes),
				Source:    core.SourceHeuristic,
			}); err != nil {
				return err
			}
		}
		for _, dl := range tr.Deadlines {
			dl.MessageID = msg.ID
			dl.AccountID = msg.AccountID
			if !dl.Source.Valid() {
				dl.Source = core.SourceHeuristic
			}
			if _, _, err := tx.Deadlines().Upsert(ctx, dl); err != nil {
				return err
			}
		}
		return tx.Messages().SetAIStatus(ctx, msg.ID, status)
	})
}

func (a *Analyzer) persistLLM(
	ctx context.Context,
	msg core.Message,
	tr triage.Result,
	merged MergedResult,
	model string,
	pver string,
	now time.Time,
) error {
	return a.db.Tx(ctx, func(tx *store.Tx) error {
		return a.persistLLMTx(ctx, tx, msg, tr, merged, model, pver, now)
	})
}

func (a *Analyzer) persistLLMTx(
	ctx context.Context,
	tx *store.Tx,
	msg core.Message,
	tr triage.Result,
	merged MergedResult,
	model string,
	pver string,
	now time.Time,
) error {
	clsSource := core.SourceLLM
	if merged.CategorySource == core.SourceRule && merged.PrioritySource == core.SourceRule {
		clsSource = core.SourceRule
	}
	if _, err := tx.Classifications().Put(ctx, core.Classification{
		MessageID:     msg.ID,
		Category:      merged.Category,
		Priority:      merged.Priority,
		Source:        clsSource,
		Confidence:    merged.Confidence,
		Reason:        merged.Reason,
		Model:         model,
		PromptVersion: pver,
		UpdatedAt:     now,
	}); err != nil {
		return err
	}
	if strings.TrimSpace(merged.Summary) != "" {
		if _, err := tx.Summaries().Put(ctx, core.Summary{
			MessageID:     msg.ID,
			Text:          merged.Summary,
			Source:        core.SourceLLM,
			Model:         model,
			PromptVersion: pver,
		}); err != nil {
			return err
		}
	}
	// Preserva prazos heurísticos explícitos antes de aplicar os do LLM (rank maior vence no Upsert).
	for _, dl := range tr.Deadlines {
		dl.MessageID = msg.ID
		dl.AccountID = msg.AccountID
		if !dl.Source.Valid() {
			dl.Source = core.SourceHeuristic
		}
		if _, _, err := tx.Deadlines().Upsert(ctx, dl); err != nil {
			return err
		}
	}
	for _, dl := range merged.Deadlines {
		dl.MessageID = msg.ID
		dl.AccountID = msg.AccountID
		dl.Source = core.SourceLLM
		if _, _, err := tx.Deadlines().Upsert(ctx, dl); err != nil {
			return err
		}
	}
	// Resposta válida do LLM: o prazo da regra que ele não confirmou era falso
	// positivo e sai da lista (dismissed; fica no histórico da mensagem).
	if err := dismissUnconfirmedHeuristic(ctx, tx, msg.ID, merged.Deadlines, a.location()); err != nil {
		return err
	}
	return tx.Messages().SetAIStatus(ctx, msg.ID, core.AIDone)
}

const (
	// aiDeferDelay é o intervalo entre novas tentativas quando não há provedor
	// (ou o modelo local caiu): o job volta à fila sem gastar tentativa.
	aiDeferDelay = 5 * time.Minute

	// aiDeferHorizon é a idade máxima de um e-mail adiado quando MaxAge não está
	// configurado: sem teto, um modelo mal configurado reenfileiraria para sempre.
	aiDeferHorizon = 30 * 24 * time.Hour
)

// deferOrGiveUp adia o job (scheduler.Defer, sem gastar tentativa) enquanto o
// e-mail estiver dentro da idade-limite (MaxAge; sem MaxAge, 30 dias). Passada
// a idade, a mensagem vira skipped. Com Force (ou sem data) devolve o erro
// comum, que respeita o limite de tentativas.
func (a *Analyzer) deferOrGiveUp(ctx context.Context, msg core.Message, force bool, cause error) error {
	if force || msg.Date.IsZero() {
		return cause
	}
	horizon := a.opt.MaxAge
	if horizon <= 0 {
		horizon = aiDeferHorizon
	}
	if msg.Date.Before(a.clock().Now().Add(-horizon)) {
		a.log.Info("ai: e-mail velho demais para esperar o modelo; pulando",
			"message_id", msg.ID, "status", core.AISkipped)
		return a.db.Messages().SetAIStatus(ctx, msg.ID, core.AISkipped)
	}
	return scheduler.Defer(aiDeferDelay, cause)
}

// IsOwnOrDraft informa se a mensagem é um rascunho (\Draft) ou foi enviada pelo
// próprio dono (remetente igual ao endereço da conta). Esses e-mails recebem a
// classificação normal, mas não geram prazo nem análise por IA.
func IsOwnOrDraft(msg core.Message, accountAddress string) bool {
	for _, f := range msg.Flags {
		if strings.EqualFold(f, `\Draft`) {
			return true
		}
	}
	own := strings.TrimSpace(accountAddress)
	from := strings.TrimSpace(msg.From.Email)
	return own != "" && from != "" && strings.EqualFold(own, from)
}

// dismissUnconfirmedHeuristic descarta (status dismissed) os prazos de origem
// heurística, ainda abertos, que o LLM não confirmou. Conta como confirmação o
// mesmo dia, ou o mesmo tipo com até 1 dia de diferença; no mesmo dia com tipo
// diferente fica só o prazo do LLM (o heurístico é descartado). Nunca toca em
// prazos do dono, de regra, adiados ou concluídos. Se a mensagem tem boleto ou
// PIX extraído, nada é descartado.
func dismissUnconfirmedHeuristic(ctx context.Context, tx *store.Tx, msgID core.MessageID, llm []core.Deadline, loc *time.Location) error {
	var payExtracts int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM extracts WHERE message_id = ? AND kind IN (?, ?)`,
		int64(msgID), core.ExtractBoleto, core.ExtractPix).Scan(&payExtracts); err != nil {
		return err
	}
	if payExtracts > 0 {
		return nil
	}

	rows, err := tx.QueryContext(ctx,
		`SELECT id, kind, due_at FROM deadlines
		 WHERE message_id = ? AND source = ? AND status = ?`,
		int64(msgID), string(core.SourceHeuristic), string(core.DeadlineOpen))
	if err != nil {
		return err
	}
	type heur struct {
		id   int64
		kind core.DeadlineKind
		due  time.Time
	}
	var list []heur
	for rows.Next() {
		var h heur
		var kind string
		var due int64
		if err := rows.Scan(&h.id, &kind, &due); err != nil {
			_ = rows.Close()
			return err
		}
		h.kind, h.due = core.DeadlineKind(kind), time.UnixMilli(due)
		list = append(list, h)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, h := range list {
		// Confirmado: o LLM tem o mesmo tipo no mesmo dia ou com até 1 dia de
		// diferença. Mesmo dia com tipo diferente não confirma: fica só o do LLM.
		keep := false
		for _, d := range llm {
			gap := dayNumber(h.due, loc) - dayNumber(d.DueAt, loc)
			if d.Kind == h.kind && gap >= -1 && gap <= 1 {
				keep = true
				break
			}
		}
		if keep {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE deadlines SET status = ?, snooze_until = NULL, updated_at = ?
			 WHERE id = ? AND source = ? AND status = ?`,
			string(core.DeadlineDismissed), time.Now().UnixMilli(), h.id,
			string(core.SourceHeuristic), string(core.DeadlineOpen)); err != nil {
			return err
		}
	}
	return nil
}

// dayNumber é o número do dia civil de t no fuso loc (para diferenças em dias).
func dayNumber(t time.Time, loc *time.Location) int64 {
	y, m, d := t.In(loc).Date()
	return time.Date(y, m, d, 0, 0, 0, 0, time.UTC).Unix() / 86400
}

func matchVIPAddr(email string, vips []string) bool {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || len(vips) == 0 {
		return false
	}
	dom := emailDomain(email)
	for _, raw := range vips {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "@") {
			want := v[1:]
			if want != "" && (dom == want || strings.HasSuffix(dom, "."+want)) {
				return true
			}
			continue
		}
		if strings.Contains(v, "@") {
			if email == v {
				return true
			}
			continue
		}
		if dom == v || strings.HasSuffix(dom, "."+v) {
			return true
		}
	}
	return false
}
