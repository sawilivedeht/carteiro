package ai

import (
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/triage"
)

var (
	reSummaryURL = regexp.MustCompile(`(?i)(?:` +
		`[a-z][a-z0-9+.\-]{1,15}://[^\s<>()\[\]"']+` +
		`|(?:javascript|vbscript|data):[^\s<>"']+` +
		`|(?:mailto|tel|sms|smsto):[^\s<>()\[\]"']+` +
		`|//(?:[^\s<>()\[\]"'/@?#]+@)?[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+(?::\d{1,5})?(?:[/\?#][^\s<>()\[\]"']*)?` +
		`|www\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+(?::\d{1,5})?(?:[/\?#][^\s<>()\[\]"']*)?` +
		`|[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)*\.(?:xn--[a-z0-9\-]{2,59}|[a-z]{2,24})(?::\d{1,5})?(?:[/\?#][^\s<>()\[\]"']*)?` +
		`)`)
	reMultiSpace     = regexp.MustCompile(`[ \t]{2,}`)
	reSpaceBeforePnc = regexp.MustCompile(`\s+([.,;:!?])`)

	reAmountPrefix = regexp.MustCompile(`(?i)(?:r\$|brl)\s*(\d{1,3}(?:\.\d{3})+|\d{1,3}(?:,\d{3})+|\d+)(?:([.,])(\d{1,2}))?`)
	reAmountSuffix = regexp.MustCompile(`(?i)(\d{1,3}(?:\.\d{3})+|\d{1,3}(?:,\d{3})+|\d+)(?:([.,])(\d{1,2}))?\s+rea(?:is|l)\b`)
	reAmountDecBR  = regexp.MustCompile(`(\d{1,3}(?:\.\d{3})+|\d+),(\d{2})`)
	reAmountDecUS  = regexp.MustCompile(`(\d{1,3}(?:,\d{3})+|\d+)\.(\d{2})`)

	reNegatedPayment = regexp.MustCompile(`(?i)\b(?:nenhum[a]?|sem|n[ãa]o\s+h[áa]|isento\s+de|dispensad[oa]\s+de)\s+(?:cobran[çc]a|pagamento|taxa|custo|valor|multa|fatura|boleto)`)
	reCurrencySignal = regexp.MustCompile(`(?i)(?:r\$|brl|usd|eur)\s*\d|\b\d+(?:[.,]\d{1,2})?\s+rea(?:is|l)\b`)

	// Extensões comuns de arquivos que não devem disparar falso positivo como
	// domínio nu quando não há esquema, porta nem caminho "/".
	nonDomainFileExts = map[string]struct{}{
		"pdf": {}, "doc": {}, "docx": {}, "xls": {}, "xlsx": {}, "ppt": {}, "pptx": {},
		"csv": {}, "txt": {}, "rtf": {}, "odt": {}, "ods": {}, "odp": {},
		"jpg": {}, "jpeg": {}, "png": {}, "gif": {}, "bmp": {}, "webp": {}, "svg": {}, "ico": {}, "heic": {},
		"mp3": {}, "mp4": {}, "wav": {}, "avi": {}, "mkv": {}, "mov": {},
		"zip": {}, "rar": {}, "7z": {}, "tar": {}, "gz": {}, "bz2": {}, "xz": {}, "tgz": {}, "zst": {},
		"eml": {}, "msg": {}, "ics": {}, "vcf": {}, "xml": {}, "json": {}, "yaml": {}, "yml": {}, "toml": {},
		"ini": {}, "cfg": {}, "conf": {}, "log": {}, "sql": {}, "db": {}, "sqlite": {},
		"exe": {}, "dll": {}, "msi": {}, "apk": {}, "dmg": {}, "pkg": {}, "deb": {}, "rpm": {}, "iso": {}, "bin": {},
		"html": {}, "htm": {}, "css": {}, "js": {}, "ts": {}, "jsx": {}, "tsx": {},
		"go": {}, "py": {}, "rb": {}, "java": {}, "kt": {}, "swift": {}, "rs": {}, "php": {}, "cpp": {}, "hpp": {},
		"sh": {}, "bat": {}, "ps1": {}, "md": {}, "tex": {},
		"key": {}, "pem": {}, "crt": {}, "cer": {}, "pfx": {}, "p12": {}, "age": {}, "sig": {}, "asc": {},
		"bak": {}, "tmp": {}, "part": {}, "ofx": {}, "ofc": {}, "rem": {}, "ret": {}, "cnab": {},
	}

	knownCommonTLDs = map[string]struct{}{
		"com": {}, "net": {}, "org": {}, "gov": {}, "edu": {}, "io": {}, "co": {},
		"app": {}, "dev": {}, "br": {}, "example": {}, "xyz": {}, "info": {}, "biz": {},
		"me": {}, "tv": {}, "cc": {}, "gg": {}, "ai": {}, "site": {}, "online": {},
		"store": {}, "shop": {}, "link": {}, "click": {}, "top": {}, "vip": {}, "pro": {},
		"cloud": {}, "bank": {}, "finance": {}, "digital": {}, "tk": {},
		"uk": {}, "us": {}, "de": {}, "fr": {}, "es": {}, "pt": {}, "ar": {}, "mx": {}, "eu": {}, "ca": {}, "au": {},
	}

	nonMoneyUnitWords = map[string]struct{}{
		"kg": {}, "g": {}, "mg": {}, "ml": {}, "l": {}, "km": {}, "m": {}, "cm": {}, "mm": {},
		"gb": {}, "mb": {}, "kb": {}, "tb": {}, "hz": {}, "mhz": {}, "ghz": {},
		"px": {}, "pt": {}, "em": {}, "rem": {}, "ms": {}, "min": {}, "seg": {}, "h": {}, "hr": {}, "hrs": {},
		"porcento": {},
	}

	paymentKeywords = []string{
		"boleto", "fatura", "vencimento", "vence", "pagar", "pagamento",
		"mensalidade", "parcela", "aluguel", "condomínio", "condominio",
		"anuidade", "pix", "darf", "iptu", "ipva", "multa", "taxa",
		"cobrança", "cobranca", "débito", "debito",
		"conta de luz", "conta de água", "conta de agua", "energia elétrica", "energia eletrica",
		"invoice", "payment", "billing", "bill due", "pay by", "amount due", "tuition", "fee",
	}

	paymentExactWordKeywords = map[string]struct{}{
		"pix": {}, "fee": {}, "darf": {}, "iptu": {}, "ipva": {}, "taxa": {},
	}

	// Sinais textuais de alerta crítico de segurança (piso urgente).
	criticalSecuritySignals = []string{
		"acesso suspeito",
		"atividade suspeita",
		"login suspeito",
		"tentativa de acesso",
		"tentativa de login",
		"login não reconhecido",
		"login nao reconhecido",
		"acesso não reconhecido",
		"acesso nao reconhecido",
		"suspicious login",
		"suspicious activity",
		"unauthorized access",
		"unrecognized login",
		"unrecognized sign-in",
		"unrecognized device",
		"dispositivo desconhecido",
		"alerta de fraude",
		"suspeita de fraude",
		"fraude",
		"conta bloqueada",
		"conta comprometida",
		"account compromised",
	}
)

type urlRefKind int

const (
	urlRefWeb urlRefKind = iota
	urlRefOtherScheme
	urlRefContact
	urlRefAlwaysStrip
)

type urlRef struct {
	kind urlRefKind
	key  string
}

type allowedSourceURLs struct {
	webHosts     map[string]struct{}
	otherSchemes map[string]struct{}
	contacts     map[string]struct{}
}

func extractAllowedSourceURLs(sourceText string) allowedSourceURLs {
	out := allowedSourceURLs{
		webHosts:     make(map[string]struct{}),
		otherSchemes: make(map[string]struct{}),
		contacts:     make(map[string]struct{}),
	}
	if sourceText == "" {
		return out
	}
	locs := reSummaryURL.FindAllStringIndex(sourceText, -1)
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start < last {
			continue
		}
		raw := sourceText[start:end]
		if !hasURLBoundary(sourceText, start, end, raw) {
			continue
		}
		trimmed, _ := splitTrailingURLTail(raw)
		if isLikelyFilenameOrProse(trimmed) {
			continue
		}
		ref, ok := parseURLRef(trimmed)
		if !ok {
			continue
		}
		last = end
		switch ref.kind {
		case urlRefWeb:
			out.webHosts[ref.key] = struct{}{}
		case urlRefOtherScheme:
			out.otherSchemes[ref.key] = struct{}{}
		case urlRefContact:
			out.contacts[ref.key] = struct{}{}
		}
	}
	return out
}

func (a allowedSourceURLs) allows(ref urlRef) bool {
	switch ref.kind {
	case urlRefWeb:
		_, ok := a.webHosts[ref.key]
		return ok
	case urlRefOtherScheme:
		_, ok := a.otherSchemes[ref.key]
		return ok
	case urlRefContact:
		_, ok := a.contacts[ref.key]
		return ok
	case urlRefAlwaysStrip:
		return false
	default:
		return false
	}
}

// StripForeignURLs remove do resumo qualquer URL, domínio nu, esquema relativo
// (//host), esquema de contato (mailto:, tel:, sms:) ou esquema perigoso que não
// tenha correspondência de host inteiro normalizado (ou URI de contato exata) no
// texto original do e-mail (assunto ou corpo), protegendo contra links inventados
// ou injetados pelo modelo.
func StripForeignURLs(summary, sourceText string) (string, int) {
	if summary == "" {
		return "", 0
	}
	locs := reSummaryURL.FindAllStringIndex(summary, -1)
	if len(locs) == 0 {
		return truncateRunes(summary, MaxSummaryRunes), 0
	}
	allowed := extractAllowedSourceURLs(sourceText)
	removed := 0
	var b strings.Builder
	b.Grow(len(summary))
	last := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if start < last {
			continue
		}
		raw := summary[start:end]
		if !hasURLBoundary(summary, start, end, raw) {
			continue
		}
		trimmed, tail := splitTrailingURLTail(raw)
		if isLikelyFilenameOrProse(trimmed) {
			continue
		}
		ref, ok := parseURLRef(trimmed)
		if !ok || allowed.allows(ref) {
			continue
		}
		b.WriteString(summary[last:start])
		b.WriteString(tail)
		last = end
		removed++
	}
	if removed == 0 {
		return truncateRunes(summary, MaxSummaryRunes), 0
	}
	b.WriteString(summary[last:])
	cleaned := b.String()
	cleaned = reMultiSpace.ReplaceAllString(cleaned, " ")
	cleaned = reSpaceBeforePnc.ReplaceAllString(cleaned, "$1")
	cleaned = strings.TrimSpace(cleaned)
	return truncateRunes(cleaned, MaxSummaryRunes), removed
}

func splitTrailingURLTail(raw string) (string, string) {
	s := raw
	var tailRev []byte
	for len(s) > 0 {
		trimmed, p := splitTrailingPunct(s)
		if len(p) > 0 {
			for i := len(p) - 1; i >= 0; i-- {
				tailRev = append(tailRev, p[i])
			}
			s = trimmed
			continue
		}
		if s[len(s)-1] == ')' && strings.Count(s, ")") > strings.Count(s, "(") {
			tailRev = append(tailRev, ')')
			s = s[:len(s)-1]
			continue
		}
		break
	}
	if len(tailRev) == 0 {
		return s, ""
	}
	tail := make([]byte, len(tailRev))
	for i := range tailRev {
		tail[i] = tailRev[len(tailRev)-1-i]
	}
	return s, string(tail)
}

func hasURLBoundary(s string, start, end int, raw string) bool {
	low := strings.ToLower(raw)
	switch {
	case strings.Contains(low, "://"):
		return start == 0 || !isASCIIAlnum(s[start-1])
	case strings.HasPrefix(low, "mailto:"),
		strings.HasPrefix(low, "tel:"),
		strings.HasPrefix(low, "sms:"),
		strings.HasPrefix(low, "smsto:"),
		strings.HasPrefix(low, "javascript:"),
		strings.HasPrefix(low, "vbscript:"),
		strings.HasPrefix(low, "data:"):
		return start == 0 || !isASCIIAlnum(s[start-1])
	case strings.HasPrefix(low, "//"):
		if start > 0 {
			prev := s[start-1]
			if isASCIIAlnum(prev) || prev == ':' || prev == '/' {
				return false
			}
		}
		return true
	case strings.HasPrefix(low, "www."):
		if start > 0 {
			prev := s[start-1]
			if isASCIIAlnum(prev) || prev == '.' || prev == '@' {
				return false
			}
		}
		return true
	default:
		// Domínio nu (algo.tld/caminho ou algo.tld). Aceita fronteiras ":", "-" e "_".
		if start > 0 {
			prev := s[start-1]
			if isASCIIAlnum(prev) || prev == '@' || prev == '.' || prev == '/' {
				return false
			}
		}
		if !strings.ContainsAny(raw, "/?#") && end < len(s) {
			next := s[end]
			if isASCIIAlnum(next) || next == '-' || next == '_' || next == '@' {
				return false
			}
			if next == '.' && end+1 < len(s) && isASCIIAlnum(s[end+1]) {
				return false
			}
		}
		return true
	}
}

func isLikelyFilenameOrProse(trimmed string) bool {
	if trimmed == "" {
		return true
	}
	low := strings.ToLower(trimmed)
	if strings.Contains(low, "://") ||
		strings.HasPrefix(low, "//") ||
		strings.HasPrefix(low, "www.") ||
		strings.HasPrefix(low, "mailto:") ||
		strings.HasPrefix(low, "tel:") ||
		strings.HasPrefix(low, "sms:") ||
		strings.HasPrefix(low, "smsto:") ||
		strings.HasPrefix(low, "javascript:") ||
		strings.HasPrefix(low, "vbscript:") ||
		strings.HasPrefix(low, "data:") {
		return false
	}
	// Se houver caminho, query, fragmento ou porta explícita, trata como URL.
	if strings.ContainsAny(trimmed, "/?#:") {
		return false
	}
	dot := strings.LastIndexByte(trimmed, '.')
	if dot <= 0 || dot >= len(trimmed)-1 {
		return true
	}
	tldRaw := trimmed[dot+1:]
	tldLow := strings.ToLower(tldRaw)
	if strings.HasPrefix(tldLow, "xn--") {
		return false
	}
	if _, isExt := nonDomainFileExts[tldLow]; isExt {
		return true
	}
	// Evita falso positivo em prosa sem espaço após ponto (ex.: "Fim.Veja", "Sr.Silva").
	if isTitleCaseASCII(tldRaw) {
		if _, known := knownCommonTLDs[tldLow]; !known {
			return true
		}
	}
	return false
}

func isTitleCaseASCII(s string) bool {
	if len(s) < 2 {
		return false
	}
	if s[0] < 'A' || s[0] > 'Z' {
		return false
	}
	hasLower := false
	for i := 1; i < len(s); i++ {
		if s[i] >= 'a' && s[i] <= 'z' {
			hasLower = true
		}
	}
	return hasLower
}

func parseURLRef(trimmed string) (urlRef, bool) {
	low := strings.ToLower(strings.TrimSpace(trimmed))
	if low == "" {
		return urlRef{}, false
	}
	if idx := strings.Index(low, "://"); idx > 0 {
		scheme := low[:idx]
		rest := low[idx+3:]
		auth := rest
		if sep := strings.IndexAny(rest, "/?#"); sep >= 0 {
			auth = rest[:sep]
		}
		host := normalizeHost(auth)
		if host == "" {
			return urlRef{kind: urlRefAlwaysStrip}, true
		}
		switch scheme {
		case "http", "https", "ftp":
			return urlRef{kind: urlRefWeb, key: host}, true
		default:
			return urlRef{kind: urlRefOtherScheme, key: scheme + "://" + host}, true
		}
	}
	if strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "vbscript:") || strings.HasPrefix(low, "data:") {
		return urlRef{kind: urlRefAlwaysStrip}, true
	}
	if strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "tel:") || strings.HasPrefix(low, "sms:") || strings.HasPrefix(low, "smsto:") {
		return urlRef{kind: urlRefContact, key: low}, true
	}
	if strings.HasPrefix(low, "//") {
		rest := low[2:]
		auth := rest
		if sep := strings.IndexAny(rest, "/?#"); sep >= 0 {
			auth = rest[:sep]
		}
		host := normalizeHost(auth)
		if host == "" {
			return urlRef{kind: urlRefAlwaysStrip}, true
		}
		return urlRef{kind: urlRefWeb, key: host}, true
	}
	auth := low
	if sep := strings.IndexAny(low, "/?#"); sep >= 0 {
		auth = low[:sep]
	}
	host := normalizeHost(auth)
	if host == "" {
		return urlRef{}, false
	}
	return urlRef{kind: urlRefWeb, key: host}, true
}

func normalizeHost(authority string) string {
	h := strings.ToLower(strings.TrimSpace(authority))
	if at := strings.LastIndexByte(h, '@'); at >= 0 {
		h = h[at+1:]
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end >= 0 {
			h = h[1:end]
		}
	} else if colon := strings.LastIndexByte(h, ':'); colon >= 0 {
		port := h[colon+1:]
		if port != "" && isAllASCIIDigits(port) {
			h = h[:colon]
		}
	}
	h = strings.TrimRight(h, ".")
	h = strings.TrimPrefix(h, "www.")
	return h
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

// PostProcessInput reúne os dados necessários para validar, ancorar e fundir a
// saída do LLM com a triagem determinística.
type PostProcessInput struct {
	Msg          core.Message
	Body         string
	RedactedBody string
	Triage       triage.Result
	Output       LLMOutput
	IsVIP        bool
	EmailDate    time.Time
	Location     *time.Location
}

// MergedResult é o resultado final após pós-processamento e guardrails.
type MergedResult struct {
	Category          string
	CategorySource    core.Source
	Priority          core.Priority
	PrioritySource    core.Source
	Confidence        float64
	Reason            string
	Summary           string
	NeedsReply        bool
	Language          string
	Deadlines         []core.Deadline
	RejectedDeadlines int
	RemovedURLs       int
}

// PostProcess aplica a camada de defesa sobre a saída validada do LLM:
//   - remove URLs do resumo que não aparecem no e-mail;
//   - ancora cada prazo com triage.AnchorDeadline (descarta e conta rejeitados);
//   - funde com triage.Result respeitando precedência (regras do dono vencem) e
//     guardrails (bulk tem teto normal; segurança e VIP têm piso alta).
func PostProcess(in PostProcessInput) MergedResult {
	loc := resolveLocation(in.Location)
	sourceText := in.Msg.Subject + "\n" + in.Body

	summary, removedURLs := StripForeignURLs(in.Output.Summary, sourceText)
	if summary == "" {
		summary = truncateRunes(strings.TrimSpace(in.Triage.Summary), MaxSummaryRunes)
	}

	emailDate := in.EmailDate
	if emailDate.IsZero() {
		emailDate = in.Msg.Date
	}

	// Ancora cada prazo do LLM no texto original do e-mail.
	redactedAnchor := ""
	if in.RedactedBody != "" {
		redactedAnchor = Redact(in.Msg.Subject) + "\n" + in.RedactedBody
	}
	var anchored []core.Deadline
	seen := make(map[string]struct{}, len(in.Output.Deadlines))
	rejected := 0
	for _, ld := range in.Output.Deadlines {
		if len(anchored) >= MaxDeadlinesPerEmail {
			rejected++
			continue
		}
		cand := core.Deadline{
			MessageID:   in.Msg.ID,
			AccountID:   in.Msg.AccountID,
			Kind:        ld.Kind,
			Title:       ld.Title,
			DueAt:       ld.DueAt,
			AllDay:      ld.AllDay,
			SourceQuote: ld.SourceQuote,
			AmountCents: ld.AmountCents,
			Status:      core.DeadlineOpen,
			Source:      core.SourceLLM,
			Confidence:  ld.Confidence,
		}
		okDL, ok := triage.AnchorDeadline(sourceText, cand, emailDate, loc)
		if !ok && redactedAnchor != "" {
			okDL, ok = triage.AnchorDeadline(redactedAnchor, cand, emailDate, loc)
		}
		if !ok {
			rejected++
			continue
		}
		if okDL.AmountCents != nil && !amountAppearsInText(*okDL.AmountCents, sourceText) {
			okDL.AmountCents = nil
		}
		// Prazo de pagamento exige sinal financeiro/cobrança no texto (evita
		// fabricação de prazo "pagamento" em menções incidentais a "hoje").
		if okDL.Kind == core.DeadlinePagamento && !hasPaymentSignal(sourceText) {
			rejected++
			continue
		}
		okDL.Source = core.SourceLLM
		dedupeKey := string(okDL.Kind) + "|" + store.DueDay(okDL.DueAt, loc)
		if _, dup := seen[dedupeKey]; dup {
			continue
		}
		seen[dedupeKey] = struct{}{}
		anchored = append(anchored, okDL)
	}

	isCritical := isCriticalSecurity(in)
	isSecurity := isCritical || in.Triage.Category == "seguranca"

	// Fusão de pasta: regra do dono > segurança > LLM.
	// Alertas de segurança (inclusive os detectados por sinais críticos ou em
	// e-mail bulk) nunca podem ser movidos para outra pasta pelo LLM.
	category := in.Output.Folder
	catSource := core.SourceLLM
	if in.Triage.CategorySource.Rank() > core.SourceLLM.Rank() && in.Triage.Category != "" {
		category = in.Triage.Category
		catSource = in.Triage.CategorySource
	} else if isSecurity {
		category = "seguranca"
		if in.Triage.CategorySource.Valid() {
			catSource = in.Triage.CategorySource
		} else {
			catSource = core.SourceHeuristic
		}
	}

	// Fusão de prioridade com precedência explícita:
	//   regra do dono > segurança crítica > teto de bulk > LLM
	// (VIP é configuração do dono com piso alta; alertas de segurança nunca
	// são rebaixados pelo LLM.)
	priority := in.Output.Priority
	prioSource := core.SourceLLM
	reason := in.Output.PriorityReason
	if in.Triage.PrioritySource.Rank() > core.SourceLLM.Rank() {
		priority = in.Triage.Priority
		prioSource = in.Triage.PrioritySource
		if len(in.Triage.Reasons) > 0 {
			reason = strings.Join(in.Triage.Reasons, "; ")
		}
	} else {
		// Usa in.Triage.IsBulk quando a triagem foi executada (evita reinjetar
		// in.Msg.IsBulk obsoleto de alertas Auto-Submitted).
		isBulk := in.Triage.IsBulk
		if !in.Triage.CategorySource.Valid() && !in.Triage.PrioritySource.Valid() {
			isBulk = isBulk || in.Msg.IsBulk
		}
		// 3. Teto de bulk sobre o LLM (salvo VIP).
		if isBulk && !in.IsVIP && priority > core.PriorityNormal {
			priority = core.PriorityNormal
		}
		// VIP tem piso alta.
		if in.IsVIP && priority < core.PriorityAlta {
			priority = core.PriorityAlta
		}
		// 2. Segurança crítica vence inclusive o teto de bulk (piso urgente).
		// Segurança não-crítica nunca é rebaixada pelo LLM.
		if isCritical {
			if priority < core.PriorityUrgente {
				priority = core.PriorityUrgente
			}
		} else if in.Triage.Category == "seguranca" {
			floor := in.Triage.Priority
			if !isBulk && floor < core.PriorityAlta {
				floor = core.PriorityAlta
			}
			if priority < floor {
				priority = floor
			}
		} else if category == "seguranca" && !isBulk {
			if priority < core.PriorityAlta {
				priority = core.PriorityAlta
			}
		}
	}

	conf := 0.85
	if catSource == core.SourceRule && prioSource == core.SourceRule {
		conf = 1.0
	}

	return MergedResult{
		Category:          category,
		CategorySource:    catSource,
		Priority:          priority,
		PrioritySource:    prioSource,
		Confidence:        conf,
		Reason:            reason,
		Summary:           summary,
		NeedsReply:        in.Output.NeedsReply,
		Language:          in.Output.Language,
		Deadlines:         anchored,
		RejectedDeadlines: rejected,
		RemovedURLs:       removedURLs,
	}
}

func isCriticalSecurity(in PostProcessInput) bool {
	return isCriticalSecurityText(in.Msg.Subject, in.Body, in.Triage)
}

func isCriticalSecurityText(subject, body string, tr triage.Result) bool {
	for _, r := range tr.Reasons {
		if r == "alerta crítico de segurança" {
			return true
		}
		if r == "código de verificação (OTP)" {
			return false
		}
	}
	if tr.Category == "seguranca" && tr.Priority >= core.PriorityUrgente {
		return true
	}
	subjLower := strings.ToLower(subject)
	bodyLower := strings.ToLower(body)
	for _, sig := range criticalSecuritySignals {
		if strings.Contains(subjLower, sig) || strings.Contains(bodyLower, sig) {
			return true
		}
	}
	return false
}

// amountAppearsInText verifica se o valor monetário (em centavos) aparece de
// forma explícita no texto do e-mail (R$/BRL, "reais" ou decimal com 2 casas).
func amountAppearsInText(wantCents int64, text string) bool {
	if wantCents < 0 || text == "" {
		return false
	}
	if matchAmountRegex(text, reAmountPrefix, 1, 2, 3, false, true, false, wantCents) {
		return true
	}
	if matchAmountRegex(text, reAmountSuffix, 1, 2, 3, true, false, false, wantCents) {
		return true
	}
	if matchAmountRegex(text, reAmountDecBR, 1, 0, 2, true, true, true, wantCents) {
		return true
	}
	if matchAmountRegex(text, reAmountDecUS, 1, 0, 2, true, true, true, wantCents) {
		return true
	}
	return false
}

func matchAmountRegex(
	text string,
	re *regexp.Regexp,
	intGrp, sepGrp, decGrp int,
	checkStart, checkEnd, bareDecimal bool,
	wantCents int64,
) bool {
	all := re.FindAllStringSubmatchIndex(text, -1)
	for _, idx := range all {
		start, end := idx[0], idx[1]
		if checkStart && start > 0 {
			prev := text[start-1]
			if isDigit(prev) || prev == '/' || prev == '%' || prev == '_' {
				continue
			}
			r, _ := utf8.DecodeLastRuneInString(text[:start])
			if unicode.IsLetter(r) {
				continue
			}
			if (prev == '.' || prev == ',') && start >= 2 && isDigit(text[start-2]) {
				continue
			}
		}
		if checkEnd && end < len(text) {
			next := text[end]
			if isDigit(next) || next == '/' || next == '%' || next == '_' {
				continue
			}
			r, _ := utf8.DecodeRuneInString(text[end:])
			if unicode.IsLetter(r) {
				continue
			}
			if (next == '.' || next == ',') && end+1 < len(text) && isDigit(text[end+1]) {
				continue
			}
			if bareDecimal && hasTrailingNonMoneyUnit(text[end:]) {
				continue
			}
		}
		intPart := submatchText(text, idx, intGrp)
		sep := ""
		if sepGrp > 0 {
			sep = submatchText(text, idx, sepGrp)
		}
		decPart := submatchText(text, idx, decGrp)
		if cents, ok := parseAmountCents(intPart, sep, decPart); ok && cents == wantCents {
			return true
		}
	}
	return false
}

func hasTrailingNonMoneyUnit(after string) bool {
	i := 0
	for i < len(after) && (after[i] == ' ' || after[i] == '\t') {
		i++
	}
	if i >= len(after) {
		return false
	}
	rest := after[i:]
	if rest[0] == '%' {
		return true
	}
	if strings.HasPrefix(strings.ToLower(rest), "por cento") {
		return true
	}
	end := 0
	for end < len(rest) && isASCIILetter(rest[end]) {
		end++
	}
	if end == 0 {
		return false
	}
	if end < len(rest) && isDigit(rest[end]) {
		return false
	}
	_, isUnit := nonMoneyUnitWords[strings.ToLower(rest[:end])]
	return isUnit
}

func hasPaymentSignal(text string) bool {
	if text == "" {
		return false
	}
	cleaned := reNegatedPayment.ReplaceAllString(text, " ")
	if reCurrencySignal.MatchString(cleaned) {
		return true
	}
	low := strings.ToLower(cleaned)
	for _, kw := range paymentKeywords {
		_, exact := paymentExactWordKeywords[kw]
		if containsKeywordBoundary(low, kw, exact) {
			return true
		}
	}
	return false
}

func containsKeywordBoundary(s, kw string, requireRightBoundary bool) bool {
	off := 0
	for {
		idx := strings.Index(s[off:], kw)
		if idx < 0 {
			return false
		}
		pos := off + idx
		leftOK := true
		if pos > 0 {
			r, _ := utf8.DecodeLastRuneInString(s[:pos])
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				leftOK = false
			}
		}
		rightOK := true
		if requireRightBoundary {
			end := pos + len(kw)
			if end < len(s) {
				r, _ := utf8.DecodeRuneInString(s[end:])
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					rightOK = false
				}
			}
		}
		if leftOK && rightOK {
			return true
		}
		off = pos + len(kw)
	}
}

func submatchText(s string, idx []int, group int) string {
	pos := group * 2
	if pos+1 >= len(idx) || idx[pos] < 0 {
		return ""
	}
	return s[idx[pos]:idx[pos+1]]
}

func parseAmountCents(intPart, sep, decPart string) (int64, bool) {
	if intPart == "" {
		return 0, false
	}
	if sep == "." && strings.ContainsRune(intPart, '.') {
		return 0, false
	}
	if sep == "," && strings.ContainsRune(intPart, ',') {
		return 0, false
	}
	cleanInt := strings.NewReplacer(".", "", ",", "").Replace(intPart)
	reais, err := strconv.ParseInt(cleanInt, 10, 64)
	if err != nil || reais < 0 || reais > 1_000_000_000 {
		return 0, false
	}
	var frac int64
	switch len(decPart) {
	case 0:
		frac = 0
	case 1:
		if !isDigit(decPart[0]) {
			return 0, false
		}
		frac = int64(decPart[0]-'0') * 10
	case 2:
		if !isDigit(decPart[0]) || !isDigit(decPart[1]) {
			return 0, false
		}
		frac = int64(decPart[0]-'0')*10 + int64(decPart[1]-'0')
	default:
		return 0, false
	}
	return reais*100 + frac, true
}
