// Package triage implementa a camada determinística de triagem do Carteiro.
//
// Todas as funções são puras e sem I/O: rodam de forma síncrona num celular fraco mesmo
// sem LLM, decidindo pasta, prioridade, detecção de bulk, prazos explícitos e
// relativos em pt-BR/en, extrações (boleto, PIX, rastreio) e resumo extrativo,
// além de ancorar os prazos propostos pelo LLM no texto literal.
package triage

import (
	"net/mail"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Category é uma pasta da taxonomia.
type Category = core.Category

// Input é tudo de que Analyze precisa (sem I/O).
type Input struct {
	Msg             core.Message
	Text            string // texto limpo (mimex.CleanText)
	Headers         mail.Header
	AttachmentNames []string
	Now             time.Time
	Loc             *time.Location
	Taxonomy        []Category
	Rules           []core.Rule
	VIPs            []string   // endereços ou "@dominio"
	AllDayTime      *TimeOfDay // horário padrão para datas AllDay (nil = 09:00)
}

// Result é a decisão determinística.
type Result struct {
	Category       string
	CategorySource core.Source
	Priority       core.Priority
	PrioritySource core.Source
	Confidence     float64
	IsBulk         bool
	SkipAI         bool
	Deadlines      []core.Deadline
	Extracts       []core.Extract
	Summary        string   // resumo extrativo
	Reasons        []string // explicações curtas (para a UI, nunca para logs)
}

// DateMatch é uma data encontrada no texto.
type DateMatch struct {
	Start, End int // posição do trecho em bytes
	Quote      string
	Time       time.Time
	AllDay     bool
	Relative   bool
}

// DefaultTaxonomy devolve as pastas padrão (§8 do plano).
func DefaultTaxonomy() []Category {
	return []Category{
		{Slug: "trabalho", Name: "Trabalho"},
		{Slug: "financas", Name: "Finanças"},
		{Slug: "compras", Name: "Compras"},
		{Slug: "pessoal", Name: "Pessoal"},
		{Slug: "saude_governo", Name: "Saúde e governo"},
		{Slug: "viagens", Name: "Viagens"},
		{Slug: "seguranca", Name: "Segurança"},
		{Slug: "newsletters", Name: "Newsletters"},
		{Slug: "outros", Name: "Outros"},
	}
}

// Migrations existe por uniformidade; triage não tem tabelas.
func Migrations() []store.Migration { return nil }

var (
	reOTPCode = regexp.MustCompile(`\b(?:\d{4,8}|\d{3}[\s\-]\d{3})\b`)
	reBRLAmt  = regexp.MustCompile(`(?i)r\$\s*(\d{1,3}(?:\.\d{3})*|\d+),(\d{2})`)
)

// otpStrongPhrases identificam códigos de verificação de uso único (OTP).
var otpStrongPhrases = []string{
	"código de verificação", "codigo de verificacao",
	"código de acesso", "codigo de acesso",
	"código de segurança", "codigo de seguranca",
	"código de confirmação", "codigo de confirmacao",
	"código único", "codigo unico",
	"código temporário", "codigo temporario",
	"token de acesso", "token de segurança", "token de seguranca",
	"senha temporária", "senha temporaria",
	"seu código é", "seu codigo e",
	"use o código", "use o codigo",
	"verification code", "security code", "one-time password", "one-time code",
	"login code", "sign-in code", "signin code", "authentication code",
	"passcode", "your code is", "2fa code",
}

// criticalSecurityPhrases elevam um alerta de segurança (não-OTP) a urgente.
var criticalSecurityPhrases = []string{
	"acesso suspeito", "atividade suspeita", "login suspeito",
	"tentativa de acesso", "tentativa de login",
	"login não reconhecido", "login nao reconhecido",
	"acesso não reconhecido", "acesso nao reconhecido",
	"suspicious login", "suspicious activity",
	"unauthorized access", "alerta de fraude", "suspeita de fraude",
	"conta bloqueada", "conta comprometida", "account compromised",
	"unrecognized device", "dispositivo desconhecido",
}

// Limites do texto analisado pela camada determinística. Prazos, códigos e
// palavras-chave ficam quase sempre no começo (e às vezes no rodapé); o LLM
// também só vê início + fim. Sem o teto, um e-mail de 30 KiB custava ~130 ms
// de CPU num celular de 32 bits.
const (
	analyzeHeadBytes = 8 << 10
	analyzeTailBytes = 2 << 10
)

// boundText devolve o texto inteiro se for curto, senão os primeiros
// analyzeHeadBytes + os últimos analyzeTailBytes, cortados em fronteira de rune.
func boundText(s string) string {
	if len(s) <= analyzeHeadBytes+analyzeTailBytes {
		return s
	}
	head := analyzeHeadBytes
	for head > 0 && !utf8.RuneStart(s[head]) {
		head--
	}
	tail := len(s) - analyzeTailBytes
	for tail < len(s) && !utf8.RuneStart(s[tail]) {
		tail++
	}
	return s[:head] + "\n…\n" + s[tail:]
}

// Analyze classifica a mensagem de forma 100% determinística e sem I/O.
// Textos longos são analisados só no início e no fim (boundText).
func Analyze(in Input) Result {
	in.Text = boundText(in.Text)
	loc := resolveLocation(in.Loc)
	emailRef := in.Msg.Date
	if emailRef.IsZero() {
		emailRef = in.Now
	}
	if !emailRef.IsZero() {
		emailRef = emailRef.In(loc)
	}
	now := in.Now
	if now.IsZero() {
		now = emailRef
	}
	if !now.IsZero() {
		now = now.In(loc)
	}

	subjectLower := strings.ToLower(in.Msg.Subject)
	bodyLower := strings.ToLower(in.Text)
	fromEmail := strings.ToLower(strings.TrimSpace(in.Msg.From.Email))
	fromDomain := emailDomain(fromEmail)

	// 1. Extrações estruturadas (boleto, PIX, rastreio).
	extracts := extractAll(in.Msg.ID, in.Msg.Subject+"\n"+in.Text)
	hasBoletoOrPix := false
	hasRastreio := false
	for _, ex := range extracts {
		switch ex.Kind {
		case core.ExtractBoleto, core.ExtractPix:
			hasBoletoOrPix = true
		case core.ExtractRastreio:
			hasRastreio = true
		}
	}

	// 2. Detecção de bulk, VIP, OTP e alerta crítico de segurança.
	bulkInfo := detectBulk(in.Msg, in.Headers)
	isVIP := matchVIP(fromEmail, fromDomain, in.VIPs)
	isOTP := detectOTP(subjectLower, bodyLower, in.Msg.Subject, in.Text)
	criticalSecInSubject := !isOTP && hasAnySubstring(subjectLower, criticalSecurityPhrases)
	hasCriticalSec := !isOTP && (criticalSecInSubject || hasAnySubstring(bodyLower, criticalSecurityPhrases))

	// 3. Regras do dono (precedência sobre heurísticas).
	ruleRes := applyRules(in, fromEmail, fromDomain)

	isBulk := bulkInfo.isBulk || ruleRes.markBulk
	isAutoOnly := isBulk && !ruleRes.markBulk && !bulkInfo.hasListHeader && !bulkInfo.hasPrecedence
	// Segurança crítica automática (com Auto-Submitted, sem cabeçalhos de lista/
	// precedence, ou explícita no assunto sem Precedence: bulk) vence o teto de
	// bulk; marketing com Precedence: bulk e injeção só no corpo segue limitado.
	criticalSecOverridesBulk := hasCriticalSec && !ruleRes.markBulk &&
		!bulkInfo.hasPrecedence && (bulkInfo.autoSubmitted || !bulkInfo.hasListHeader || criticalSecInSubject)
	// OTP e alertas de segurança automatizados sem cabeçalhos de lista/marketing
	// não devem ser rebaixados como bulk.
	if isOTP && isAutoOnly {
		isBulk = false
	}

	// 4. Classificação de pasta (regras > OTP > segurança crítica > heurística por dicionários/sinais).
	taxonomy := in.Taxonomy
	if len(taxonomy) == 0 {
		taxonomy = DefaultTaxonomy()
	}

	var reasons []string
	var category string
	var categorySource core.Source
	var confidence float64
	addedCriticalSecReason := false

	if ruleRes.category != "" {
		category = ruleRes.category
		categorySource = core.SourceRule
		confidence = 1.0
		reasons = append(reasons, ruleRes.reasons...)
		if isAutoOnly && category == "seguranca" {
			isBulk = false
		}
	} else if isOTP {
		category = fitTaxonomy("seguranca", taxonomy)
		categorySource = core.SourceHeuristic
		confidence = 0.98
		reasons = append(reasons, "código de verificação (OTP)")
	} else if hasCriticalSec && (!isBulk || isAutoOnly || criticalSecOverridesBulk) {
		// Alertas críticos de segurança (ex.: acesso suspeito, fraude bancária)
		// têm precedência sobre domínios de bancos em financas e sobre o viés de bulk.
		category = fitTaxonomy("seguranca", taxonomy)
		categorySource = core.SourceHeuristic
		confidence = 0.95
		reasons = append(reasons, "alerta crítico de segurança")
		addedCriticalSecReason = true
		if isAutoOnly {
			isBulk = false
		}
	} else {
		var cat, reason string
		var conf float64
		if isAutoOnly {
			// Avalia primeiro sem viés de bulk para não rebaixar alertas de
			// segurança enviados com Auto-Submitted: auto-generated.
			catNoBulk, confNoBulk, reasonNoBulk := classifyHeuristic(fromDomain, subjectLower, bodyLower, false, hasBoletoOrPix, hasRastreio, taxonomy)
			if catNoBulk == "seguranca" {
				isBulk = false
				cat, conf, reason = catNoBulk, confNoBulk, reasonNoBulk
			} else {
				cat, conf, reason = classifyHeuristic(fromDomain, subjectLower, bodyLower, isBulk, hasBoletoOrPix, hasRastreio, taxonomy)
			}
		} else {
			cat, conf, reason = classifyHeuristic(fromDomain, subjectLower, bodyLower, isBulk, hasBoletoOrPix, hasRastreio, taxonomy)
		}
		category = cat
		categorySource = core.SourceHeuristic
		confidence = conf
		if reason != "" {
			reasons = append(reasons, reason)
		}
	}

	// 5. Prazos determinísticos (OTP nunca gera prazo; usa o isBulk já resolvido).
	var deadlines []core.Deadline
	if !isOTP {
		dateOpt := DateOptions{
			AllDayTime: in.AllDayTime,
			PreferMDY:  isEnglishText(maskURLsAndEmails(in.Msg.Subject + " " + in.Text)),
		}
		deadlines = extractDeadlines(in, emailRef, loc, dateOpt, isBulk)
	}

	// 6. Prioridade e guardrails.
	priority := core.PriorityNormal
	prioritySource := core.SourceHeuristic

	if isBulk {
		priority = core.PriorityBaixa
		reasons = append(reasons, "envio em massa (bulk)")
	}

	// Sinais heurísticos de prioridade por prazo (pagamento ou reunião).
	if !isOTP && !now.IsZero() {
		endOf7Days := time.Date(now.Year(), now.Month(), now.Day(), 23, 59, 59, 0, loc).AddDate(0, 0, 7)
		for _, dl := range deadlines {
			if dl.Kind != core.DeadlinePagamento && dl.Kind != core.DeadlineReuniao {
				continue
			}
			delta := dl.DueAt.Sub(now)
			if delta <= 48*time.Hour && delta >= -30*24*time.Hour {
				if priority < core.PriorityUrgente {
					priority = core.PriorityUrgente
					reasons = append(reasons, "prazo de "+string(dl.Kind)+" em até 48h")
				}
			} else if delta > 48*time.Hour && (delta <= 7*24*time.Hour || (dl.AllDay && !dl.DueAt.After(endOf7Days))) {
				if priority < core.PriorityAlta {
					priority = core.PriorityAlta
					reasons = append(reasons, "prazo de "+string(dl.Kind)+" em até 7 dias")
				}
			}
		}
	}

	// OTP: sempre segurança + alta (nunca gera prazo).
	if isOTP {
		priority = core.PriorityAlta
	} else if category == "seguranca" {
		if priority < core.PriorityAlta {
			priority = core.PriorityAlta
			if !addedCriticalSecReason {
				reasons = append(reasons, "alerta de segurança")
			}
		}
		if hasCriticalSec {
			priority = core.PriorityUrgente
			if !addedCriticalSecReason {
				reasons = append(reasons, "alerta crítico de segurança")
			}
		}
	}

	// Guardrail: VIP tem piso alta.
	if isVIP {
		if priority < core.PriorityAlta {
			priority = core.PriorityAlta
		}
		reasons = append(reasons, "remetente VIP")
	}

	// Guardrail: bulk tem teto normal (salvo VIP, segurança crítica elegível ou regra explícita do dono).
	if isBulk && !isVIP && !criticalSecOverridesBulk {
		if priority > core.PriorityNormal {
			priority = core.PriorityNormal
			reasons = append(reasons, "teto normal para bulk")
		}
	}

	// Regra explícita do dono vence heurísticas e guardrails de prioridade.
	if ruleRes.priority != nil && ruleRes.priority.Valid() {
		priority = *ruleRes.priority
		prioritySource = core.SourceRule
		if ruleRes.category == "" {
			reasons = append(reasons, ruleRes.reasons...)
		}
	} else if isVIP && prioritySource == core.SourceHeuristic {
		// VIP é configuração explícita do dono, mantém piso alta mesmo sobre bulk.
		if priority < core.PriorityAlta {
			priority = core.PriorityAlta
		}
	}

	// 7. SkipAI: bulk e regras que mandam pular a IA.
	skipAI := isBulk || ruleRes.skipAI

	// 8. Resumo extrativo (≤ 240 caracteres).
	summary := extractiveSummary(in.Msg.Subject, in.Text)

	return Result{
		Category:       category,
		CategorySource: categorySource,
		Priority:       priority,
		PrioritySource: prioritySource,
		Confidence:     confidence,
		IsBulk:         isBulk,
		SkipAI:         skipAI,
		Deadlines:      deadlines,
		Extracts:       extracts,
		Summary:        summary,
		Reasons:        reasons,
	}
}

type bulkSignals struct {
	isBulk        bool
	hasListHeader bool
	hasPrecedence bool
	autoSubmitted bool
}

func detectBulk(msg core.Message, hdr mail.Header) bulkSignals {
	var b bulkSignals
	if headerGet(hdr, "List-Unsubscribe") != "" || headerGet(hdr, "List-Id") != "" {
		b.isBulk = true
		b.hasListHeader = true
	}
	if prec := strings.ToLower(strings.TrimSpace(headerGet(hdr, "Precedence"))); prec != "" {
		if prec == "bulk" || prec == "list" || prec == "junk" || prec == "auto_reply" {
			b.isBulk = true
			b.hasPrecedence = true
		}
	}
	if auto := strings.ToLower(strings.TrimSpace(headerGet(hdr, "Auto-Submitted"))); auto != "" && auto != "no" {
		b.isBulk = true
		b.autoSubmitted = true
	}
	if msg.IsBulk {
		b.isBulk = true
	}
	return b
}

// headerGet lê um cabeçalho aceitando tanto chaves canônicas quanto não
// canônicas (comum em testes que montam mail.Header manualmente).
func headerGet(h mail.Header, name string) string {
	if len(h) == 0 {
		return ""
	}
	if v := h.Get(name); v != "" {
		return v
	}
	for k, vals := range h {
		if strings.EqualFold(k, name) && len(vals) > 0 && vals[0] != "" {
			return vals[0]
		}
	}
	return ""
}

func matchVIP(fromEmail, fromDomain string, vips []string) bool {
	if fromEmail == "" || len(vips) == 0 {
		return false
	}
	for _, raw := range vips {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" {
			continue
		}
		if strings.HasPrefix(v, "@") {
			dom := v[1:]
			if dom != "" && (fromDomain == dom || strings.HasSuffix(fromDomain, "."+dom)) {
				return true
			}
			continue
		}
		if strings.Contains(v, "@") {
			if fromEmail == v {
				return true
			}
			continue
		}
		if fromDomain == v || strings.HasSuffix(fromDomain, "."+v) {
			return true
		}
	}
	return false
}

func detectOTP(subjectLower, bodyLower, subjectRaw, bodyRaw string) bool {
	hasPhrase := hasAnySubstring(subjectLower, otpStrongPhrases) || hasAnySubstring(bodyLower, otpStrongPhrases)
	if !hasPhrase {
		// Verifica menções explícitas de "otp" ou "2fa" com fronteira de palavra.
		if !containsWord(subjectLower, "otp") && !containsWord(bodyLower, "otp") &&
			!containsWord(subjectLower, "2fa") && !containsWord(bodyLower, "2fa") {
			return false
		}
	}
	if reOTPCode.MatchString(subjectRaw) || reOTPCode.MatchString(bodyRaw) {
		return true
	}
	// Assunto explicitamente de código de verificação mesmo que o código esteja em formato alternativo.
	return hasAnySubstring(subjectLower, []string{
		"código de verificação", "codigo de verificacao",
		"verification code", "one-time password", "one-time code",
		"código de acesso", "codigo de acesso", "login code",
	})
}

type ruleOutcome struct {
	category string
	priority *core.Priority
	markBulk bool
	skipAI   bool
	reasons  []string
}

func applyRules(in Input, fromEmail, fromDomain string) ruleOutcome {
	if len(in.Rules) == 0 {
		return ruleOutcome{}
	}
	active := make([]core.Rule, 0, len(in.Rules))
	for _, r := range in.Rules {
		if !r.Enabled || strings.TrimSpace(r.Value) == "" {
			continue
		}
		if r.AccountID != 0 && r.AccountID != in.Msg.AccountID {
			continue
		}
		active = append(active, r)
	}
	if len(active) == 0 {
		return ruleOutcome{}
	}
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].Position != active[j].Position {
			return active[i].Position < active[j].Position
		}
		return active[i].ID < active[j].ID
	})

	listID := headerGet(in.Headers, "List-Id")
	var out ruleOutcome
	for _, r := range active {
		if !ruleMatches(r, in, fromEmail, fromDomain, listID) {
			continue
		}
		applied := false
		if out.category == "" && r.Category != "" {
			out.category = r.Category
			applied = true
		}
		if out.priority == nil && r.Priority != nil && r.Priority.Valid() {
			p := *r.Priority
			out.priority = &p
			applied = true
		}
		if r.MarkBulk {
			out.markBulk = true
			applied = true
		}
		if r.SkipAI {
			out.skipAI = true
			applied = true
		}
		if applied {
			if r.Name != "" {
				out.reasons = append(out.reasons, "regra: "+r.Name)
			} else {
				out.reasons = append(out.reasons, "regra do usuário")
			}
		}
	}
	return out
}

func ruleMatches(r core.Rule, in Input, fromEmail, fromDomain, listID string) bool {
	val := strings.ToLower(strings.TrimSpace(r.Value))
	switch r.Field {
	case core.RuleFrom:
		if matchOp(fromEmail, r.Op, val) {
			return true
		}
		if r.Op == core.RuleContains && in.Msg.From.Name != "" {
			return matchOp(strings.ToLower(in.Msg.From.Name), r.Op, val)
		}
		return false
	case core.RuleFromDomain:
		val = strings.TrimPrefix(val, "@")
		if r.Op == core.RuleEquals {
			return fromDomain == val || strings.HasSuffix(fromDomain, "."+val)
		}
		return matchOp(fromDomain, r.Op, val)
	case core.RuleTo:
		for _, a := range in.Msg.To {
			if matchOp(strings.ToLower(strings.TrimSpace(a.Email)), r.Op, val) {
				return true
			}
		}
		for _, a := range in.Msg.Cc {
			if matchOp(strings.ToLower(strings.TrimSpace(a.Email)), r.Op, val) {
				return true
			}
		}
		return false
	case core.RuleSubject:
		return matchOp(strings.ToLower(in.Msg.Subject), r.Op, val)
	case core.RuleListID:
		return matchOp(strings.ToLower(listID), r.Op, val)
	case core.RuleBody:
		return matchOp(strings.ToLower(in.Text), r.Op, val)
	default:
		return false
	}
}

func matchOp(haystack string, op core.RuleOp, needle string) bool {
	if needle == "" {
		return false
	}
	switch op {
	case core.RuleEquals:
		return haystack == needle
	case core.RuleContains:
		return strings.Contains(haystack, needle)
	case core.RulePrefix:
		return strings.HasPrefix(haystack, needle)
	case core.RuleSuffix:
		return strings.HasSuffix(haystack, needle)
	default:
		return false
	}
}

func classifyHeuristic(fromDomain, subjectLower, bodyLower string, isBulk, hasBoletoOrPix, hasRastreio bool, taxonomy []Category) (string, float64, string) {
	allowed := make(map[string]struct{}, len(taxonomy))
	for _, c := range taxonomy {
		allowed[c.Slug] = struct{}{}
	}

	bestSlug := ""
	bestScore := 0.0
	bestReason := ""

	for _, spec := range defaultCategorySpecs {
		if _, ok := allowed[spec.Slug]; !ok {
			continue
		}
		score := 0.0
		reason := ""

		// Domínio do remetente.
		for _, dom := range spec.Domains {
			if domainMatches(fromDomain, dom) {
				score += spec.DomainWeight
				reason = "domínio de " + spec.Slug
				break
			}
		}

		// Palavras-chave no assunto (peso 1.5x) e corpo (peso 1.0x), limitando o acúmulo.
		kwHits := 0
		for _, kw := range spec.Keywords {
			if strings.Contains(subjectLower, kw) {
				score += spec.KeyWeight * 1.5
				kwHits++
				if reason == "" {
					reason = "assunto compatível com " + spec.Slug
				}
			} else if strings.Contains(bodyLower, kw) {
				score += spec.KeyWeight
				kwHits++
				if reason == "" {
					reason = "conteúdo compatível com " + spec.Slug
				}
			}
			if kwHits >= 3 {
				break
			}
		}

		// Sinais estruturados de alta precisão.
		if spec.Slug == "financas" && hasBoletoOrPix {
			score += 5.0
			if reason == "" {
				reason = "boleto ou PIX detectado"
			}
		}
		if spec.Slug == "compras" && hasRastreio {
			score += 5.0
			if reason == "" {
				reason = "código de rastreio detectado"
			}
		}
		if spec.Slug == "newsletters" && isBulk {
			score += 3.0
			if reason == "" {
				reason = "cabeçalhos de envio em massa"
			}
		}

		if score > bestScore {
			bestScore = score
			bestSlug = spec.Slug
			bestReason = reason
		}
	}

	// Taxonomia personalizada: se nenhuma pasta padrão casou forte, verifica termos
	// nas pastas extras definidas pelo dono.
	if bestScore < 2.0 {
		for _, c := range taxonomy {
			if isDefaultSlug(c.Slug) {
				continue
			}
			tokens := taxonomyTokens(c)
			hits := 0
			for _, tok := range tokens {
				if strings.Contains(subjectLower, tok) || strings.Contains(bodyLower, tok) {
					hits++
				}
			}
			if score := float64(hits) * 1.8; score > bestScore {
				bestScore = score
				bestSlug = c.Slug
				bestReason = "palavras-chave da pasta " + c.Slug
			}
		}
	}

	if bestSlug == "" || bestScore < 1.5 {
		if isBulk {
			if _, ok := allowed["newsletters"]; ok {
				return "newsletters", 0.75, "cabeçalhos de envio em massa"
			}
		}
		return fitTaxonomy("outros", taxonomy), 0.30, ""
	}

	conf := 0.55 + bestScore*0.06
	if conf > 0.95 {
		conf = 0.95
	}
	return bestSlug, conf, bestReason
}

func isDefaultSlug(slug string) bool {
	switch slug {
	case "trabalho", "financas", "compras", "pessoal",
		"saude_governo", "viagens", "seguranca", "newsletters", "outros":
		return true
	}
	return false
}

func taxonomyTokens(c Category) []string {
	raw := strings.ToLower(c.Slug + " " + c.Name + " " + c.Description)
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	var out []string
	for _, f := range fields {
		if utf8.RuneCountInString(f) >= 4 {
			out = append(out, f)
		}
	}
	return out
}

func fitTaxonomy(slug string, taxonomy []Category) string {
	for _, c := range taxonomy {
		if c.Slug == slug {
			return slug
		}
	}
	for _, c := range taxonomy {
		if c.Slug == "outros" {
			return "outros"
		}
	}
	if len(taxonomy) > 0 {
		return taxonomy[len(taxonomy)-1].Slug
	}
	return "outros"
}

func extractDeadlines(in Input, ref time.Time, loc *time.Location, opt DateOptions, isBulk bool) []core.Deadline {
	if ref.IsZero() {
		return nil
	}
	maxFuture := ref.AddDate(2, 0, 0)
	minOverdue := ref.AddDate(-2, 0, 0)
	emailDay := time.Date(ref.Year(), ref.Month(), ref.Day(), 0, 0, 0, 0, loc)
	minNormalDay := emailDay.AddDate(0, 0, -1)

	subjectMasked := maskURLsAndEmails(in.Msg.Subject)
	subjectLower := strings.ToLower(subjectMasked)
	subjectIsCompleted := isCompletedSubject(subjectLower)

	hasICS := false
	hasBoletoAtt := false
	for _, name := range in.AttachmentNames {
		ln := strings.ToLower(name)
		if strings.HasSuffix(ln, ".ics") {
			hasICS = true
		}
		if strings.Contains(ln, "boleto") || strings.Contains(ln, "fatura") {
			hasBoletoAtt = true
		}
	}

	type sourceBlock struct {
		text      string
		isSubject bool
	}
	blocks := []sourceBlock{
		{text: in.Msg.Subject, isSubject: true},
		{text: in.Text, isSubject: false},
	}

	var out []core.Deadline
	dedupIdx := make(map[string]int)

	for _, blk := range blocks {
		if blk.text == "" {
			continue
		}
		scanText := blk.text
		if !blk.isSubject {
			scanText = maskQuotedLines(scanText)
		}
		scanText = maskURLsAndEmails(scanText)
		matches := ExtractDatesWithOptions(scanText, ref, loc, opt)
		if len(matches) == 0 {
			continue
		}
		scanLower := lowerSameLen(scanText)
		periodSpans := findPeriodSpans(scanText, scanLower)

		for i, m := range matches {
			m.Quote = blk.text[m.Start:m.End]
			matches[i].Quote = m.Quote

			// Filtro de plausibilidade futura.
			if m.Time.After(maxFuture) {
				continue
			}

			// Datas dentro de períodos ("período/ciclo/referente a DD/MM a DD/MM").
			if inAnySpan(m.Start, m.End, periodSpans) {
				continue
			}

			lo, hi := clauseBounds(scanText, m.Start, m.End)
			clauseLower := scanLower[lo:hi]
			beforeLo := lo
			if i > 0 && matches[i-1].End > beforeLo && matches[i-1].End <= m.Start {
				beforeLo = matches[i-1].End
			}
			beforeLower := scanLower[beforeLo:m.Start]

			// Passado e concluído (recibo, entrega feita, data de emissão/compra/nascimento).
			if isPastOrCompletedBefore(beforeLower) || isSettledClause(clauseLower) {
				continue
			}
			if !blk.isSubject && subjectIsCompleted && !hasFutureOverrideCue(clauseLower) {
				continue
			}

			// Promoções, cupons, horário comercial e rodapés.
			if isPromoOrBusinessHours(clauseLower, scanLower, m.Start, m) {
				continue
			}

			// "Hoje", "amanhã", "fim de semana" e dia da semana exigem verbo de obrigação ou evento.
			if isLooseRelative(m) && !hasObligationOrEventInClause(clauseLower) {
				continue
			}

			// Prazo anterior ao e-mail (mais de 1 dia): só mantém se venceu e segue em aberto.
			dueLocal := m.Time.In(loc)
			dueDay := time.Date(dueLocal.Year(), dueLocal.Month(), dueLocal.Day(), 0, 0, 0, 0, loc)
			if dueDay.Before(minNormalDay) {
				if dueLocal.Before(minOverdue) || !hasOverdueOpenCue(clauseLower) {
					continue
				}
			}

			win := contextWindow(scanText, m.Start, m.End, 120)
			winLower := strings.ToLower(win)
			inFooter := !blk.isSubject && isFooterPosition(scanLower, m.Start)
			kind := inferDeadlineKind(winLower, subjectLower, hasICS, hasBoletoAtt, inFooter, subjectIsCompleted)

			// Em massa (IsBulk), nunca cria outro nem resposta.
			if isBulk && (kind == core.DeadlineOutro || kind == core.DeadlineResposta) {
				continue
			}

			// "outro" só com frase de obrigação e vencimento depois do dia do e-mail
			// (no mesmo dia, apenas com hora futura explícita).
			if kind == core.DeadlineOutro {
				if !hasOutroObligation(clauseLower) {
					continue
				}
				if dueDay.Before(emailDay) {
					continue
				}
				if dueDay.Equal(emailDay) && (m.AllDay || !dueLocal.After(ref)) {
					continue
				}
			}

			quote := buildSourceQuote(blk.text, matches, i)
			title := deadlineTitle(kind, in.Msg.Subject)
			var amount *int64
			if kind == core.DeadlinePagamento || kind == core.DeadlineRenovacao {
				amount = extractAmountCents(win)
				if amount == nil {
					amount = extractAmountCents(in.Msg.Subject)
				}
			}

			conf := 0.85
			if m.Relative {
				conf = 0.75
			}
			if kind == core.DeadlineOutro {
				conf -= 0.15
			}

			dl := core.Deadline{
				MessageID:   in.Msg.ID,
				AccountID:   in.Msg.AccountID,
				Kind:        kind,
				Title:       title,
				DueAt:       dueLocal,
				AllDay:      m.AllDay,
				SourceQuote: quote,
				AmountCents: amount,
				Status:      core.DeadlineOpen,
				Source:      core.SourceHeuristic,
				Confidence:  conf,
			}

			key := string(dl.Kind) + "|" + dl.DueAt.In(loc).Format("2006-01-02")
			if prev, exists := dedupIdx[key]; exists {
				// Prefere o prazo com hora explícita ou maior confiança.
				if (out[prev].AllDay && !dl.AllDay) || (out[prev].AllDay == dl.AllDay && dl.Confidence > out[prev].Confidence) {
					out[prev] = dl
				}
				continue
			}
			if len(out) >= 5 {
				continue
			}
			dedupIdx[key] = len(out)
			out = append(out, dl)
		}
	}
	return out
}

type kindRule struct {
	kind  core.DeadlineKind
	words []string
}

var deadlineKindRules = []kindRule{
	{
		kind: core.DeadlinePagamento,
		words: []string{
			"vencimento", "vencimentos", "vence", "vencem", "venceu", "vencerá", "vencera",
			"vencido", "vencida", "vencidos", "vencidas",
			"fatura", "faturas", "boleto", "boletos",
			"pagar", "pague", "pagamento", "pagamentos",
			"cobrança", "cobranca", "cobranças", "cobrancas",
			"parcela", "parcelas", "mensalidade", "mensalidades",
			"invoice", "invoices", "payment", "pay by", "due date", "due by",
		},
	},
	{
		kind: core.DeadlineEntrega,
		words: []string{
			"entrega", "entregas", "chega", "chegará", "chegara", "chegam", "chegada",
			"previsão de entrega", "previsao de entrega", "entrega prevista",
			"rastreio", "rastreamento", "encomenda", "encomendas", "pacote", "pacotes",
			"delivery", "arrives", "arriving", "shipment",
		},
	},
	{
		kind: core.DeadlineReuniao,
		words: []string{
			"reunião", "reuniao", "reuniões", "reunioes",
			"call", "meeting", "meetings", "consulta", "consultas",
			"encontro", "encontros", "entrevista", "entrevistas",
			"agendamento", "agendamentos", "agendada", "agendado", "agendadas", "agendados",
			"webinar", "alinhamento", "appointment", "appointments",
		},
	},
	{
		kind: core.DeadlineResposta,
		words: []string{
			"prazo para resposta", "responder", "responda", "resposta", "respostas",
			"retorno", "retornar", "retorne",
			"confirme", "confirmar",
			"sua confirmação", "sua confirmacao",
			"aguardo confirmação", "aguardo confirmacao",
			"confirmação de presença", "confirmacao de presenca",
			"rsvp", "reply", "respond", "confirm by",
		},
	},
	{
		kind: core.DeadlineRenovacao,
		words: []string{
			"renovação", "renovacao", "renovar", "renove", "renova", "renovada", "renovado",
			"expira", "expiram", "expirará", "expirara", "expiração", "expiracao",
			"assinatura", "assinaturas",
			"renewal", "renew", "expires", "expiration", "subscription",
		},
	},
}

func inferDeadlineKind(localLower, subjectLower string, hasICS, hasBoletoAtt, inFooter, subjectIsCompleted bool) core.DeadlineKind {
	cleanLocal := sanitizeForKindMatch(localLower)
	cleanSubject := sanitizeForKindMatch(subjectLower)

	// Primeiro procura nas palavras próximas da data (contexto local), com fronteira de palavra.
	bestKind := core.DeadlineOutro
	bestHits := 0
	for _, kr := range deadlineKindRules {
		hits := 0
		for _, w := range kr.words {
			if inFooter && kr.kind == core.DeadlineRenovacao && (w == "assinatura" || w == "assinaturas" || w == "subscription") {
				continue
			}
			if isWordBoundaryMatch(cleanLocal, w) {
				hits++
			}
		}
		if hits > bestHits {
			bestHits = hits
			bestKind = kr.kind
		}
	}
	if bestKind != core.DeadlineOutro {
		return bestKind
	}
	// Em seguida, usa o assunto como contexto secundário.
	for _, kr := range deadlineKindRules {
		if subjectIsCompleted && (kr.kind == core.DeadlinePagamento || kr.kind == core.DeadlineEntrega) {
			continue
		}
		for _, w := range kr.words {
			if inFooter && kr.kind == core.DeadlineRenovacao && (w == "assinatura" || w == "assinaturas" || w == "subscription") {
				continue
			}
			if isWordBoundaryMatch(cleanSubject, w) {
				return kr.kind
			}
		}
	}
	if hasICS {
		return core.DeadlineReuniao
	}
	if hasBoletoAtt && !subjectIsCompleted {
		return core.DeadlinePagamento
	}
	return core.DeadlineOutro
}

func deadlineTitle(kind core.DeadlineKind, subject string) string {
	sub := collapseSpaces(subject)
	if sub != "" {
		return truncateRunes(sub, 80)
	}
	switch kind {
	case core.DeadlinePagamento:
		return "Pagamento"
	case core.DeadlineEntrega:
		return "Entrega"
	case core.DeadlineReuniao:
		return "Reunião"
	case core.DeadlineResposta:
		return "Resposta"
	case core.DeadlineRenovacao:
		return "Renovação"
	default:
		return "Prazo"
	}
}

// buildSourceQuote extrai um trecho literal da mesma linha ao redor da data
// (sem invadir outras datas no mesmo texto), para servir de âncora e exibição.
func buildSourceQuote(text string, matches []DateMatch, idx int) string {
	m := matches[idx]
	lo := m.Start - 40
	if lo < 0 {
		lo = 0
	}
	if idx > 0 && matches[idx-1].End > lo {
		lo = matches[idx-1].End
	}
	hi := m.End + 30
	if hi > len(text) {
		hi = len(text)
	}
	if idx+1 < len(matches) && matches[idx+1].Start < hi {
		hi = matches[idx+1].Start
	}
	// Não atravessa quebras de linha.
	if nl := strings.LastIndexByte(text[lo:m.Start], '\n'); nl >= 0 {
		lo = lo + nl + 1
	}
	if nl := strings.IndexByte(text[m.End:hi], '\n'); nl >= 0 {
		hi = m.End + nl
	}
	// Ajusta para fronteiras de runa/palavra.
	for lo < m.Start && !utf8.RuneStart(text[lo]) {
		lo++
	}
	if lo > 0 && lo < m.Start {
		if sp := strings.IndexByte(text[lo:m.Start], ' '); sp >= 0 {
			lo = lo + sp + 1
		}
	}
	for hi > m.End && hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi--
	}
	if hi < len(text) && hi > m.End {
		if sp := strings.LastIndexByte(text[m.End:hi], ' '); sp >= 0 {
			hi = m.End + sp
		}
	}
	q := strings.TrimSpace(text[lo:hi])
	if q == "" {
		return m.Quote
	}
	return q
}

func contextWindow(text string, start, end, radius int) string {
	lo := start - radius
	if lo < 0 {
		lo = 0
	}
	for lo < start && !utf8.RuneStart(text[lo]) {
		lo++
	}
	hi := end + radius
	if hi > len(text) {
		hi = len(text)
	}
	for hi > end && hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi++
	}
	return text[lo:hi]
}

func extractAmountCents(s string) *int64 {
	m := reBRLAmt.FindStringSubmatch(s)
	if len(m) != 3 {
		return nil
	}
	intPart := strings.ReplaceAll(m[1], ".", "")
	reais, err1 := strconv.ParseInt(intPart, 10, 64)
	cents, err2 := strconv.ParseInt(m[2], 10, 64)
	if err1 != nil || err2 != nil || reais < 0 || reais > 1_000_000_000 {
		return nil
	}
	total := reais*100 + cents
	return &total
}

func hasAnySubstring(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func containsWord(s, word string) bool {
	offset := 0
	for offset < len(s) {
		idx := strings.Index(s[offset:], word)
		if idx < 0 {
			return false
		}
		start := offset + idx
		end := start + len(word)
		if isAlphaNumBoundary(s, start, end) {
			return true
		}
		offset = start + len(word)
	}
	return false
}
