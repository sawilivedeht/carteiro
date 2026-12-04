package ai

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/triage"
)

const (
	otpMaxWindowRunes    = 120
	otpMaxWindowNewlines = 2
)

// Expressões regulares lineares (RE2, stdlib) para redação antes do envio a
// provedores não locais (!Provider.Local()).
var (
	reRedactURL = regexp.MustCompile(`(?i)(?:` +
		`(?:https?|ftp)://[^\s<>"'\)\]]+` +
		`|//(?:[^\s<>"'\)\]/?#]+@)?[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+(?::\d{1,5})?(?:[/\?#][^\s<>"'\)\]]*)?` +
		`|www\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+(?::\d{1,5})?(?:[/\?#][^\s<>"'\)\]]*)?` +
		`)`)

	reRedactBoletoArrec = regexp.MustCompile(`8\d{10}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d`)
	reRedactBoletoBank  = regexp.MustCompile(`\d{5}\.?\d{5}[ \t.\-]{0,3}\d{5}\.?\d{6}[ \t.\-]{0,3}\d{5}\.?\d{6}[ \t.\-]{0,3}\d[ \t.\-]{0,3}\d{14}`)

	reRedactEmail = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)

	reRedactCNPJ = regexp.MustCompile(`\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14}`)
	reRedactCard = regexp.MustCompile(`\d(?:[ \-]?\d){12,18}`)
	reRedactCPF  = regexp.MustCompile(`\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11}`)

	// Rótulos e candidatos de OTP (4 a 8 dígitos, XXX-XXX ou prefixados como G-482910 / WA-482910).
	reOTPLabel        = regexp.MustCompile(`(?i)(?:c[óo]digo|code|otp|token|pin|passcode|senha[ \t]+tempor[áa]ria|temporary[ \t]+password)`)
	reOTPCandidate    = regexp.MustCompile(`(?:[A-Za-z]{1,3}-)?(?:\d{3}[ \-]\d{3}|\d{4,8})`)
	reRedactOTPPrefix = regexp.MustCompile(`(?i)(?:G|WA)-\d{6}`)

	// Telefones (internacionais, com DDD entre parênteses, 0800/0300 e DDD BR com/sem 0 inicial).
	reRedactPhoneIntl      = regexp.MustCompile(`\+\d{1,3}[ \-]?(?:\(\d{1,4}\)[ \-]?|\d{2}[ \-]?)\d{4,5}[ \-]?\d{4}`)
	reRedactPhoneParen     = regexp.MustCompile(`\(\d{2,3}\)[ \-]?\d{4,5}[ \-]?\d{4}`)
	reRedactPhone0800      = regexp.MustCompile(`(?:0?800|0?300)[ \-]?\d{3}[ \-]?\d{4}`)
	reRedactPhoneBRFmt     = regexp.MustCompile(`0?[1-9][1-9](?:[ \-](?:9\d{4}|[2-9]\d{3})[ \-]?\d{4}|(?:9\d{4}|[2-9]\d{3})[ \-]\d{4})`)
	reRedactPhoneBRZeroRaw = regexp.MustCompile(`0[1-9][1-9](?:9\d{8}|[2-5]\d{7})`)
	reRedactPhoneBRMobRaw  = regexp.MustCompile(`[1-9][1-9]9\d{8}`)
	reRedactPhoneBRLandRaw = regexp.MustCompile(`[1-9][1-9][2-5]\d{7}`)

	sensitivePathKeywords = map[string]struct{}{
		"reset": {}, "token": {}, "magic": {}, "verify": {}, "confirm": {},
		"auth": {}, "login": {}, "signin": {}, "session": {}, "activate": {},
		"unsubscribe": {}, "oauth": {}, "callback": {}, "sso": {}, "invite": {},
		"recover": {}, "password": {}, "senha": {}, "acesso": {}, "ativar": {},
	}

	phoneContextKeywords = []string{
		"telefone", "tel", "fone", "celular", "cel", "whatsapp", "zap",
		"fixo", "ligue", "ligar", "contato", "ramal", "phone", "call",
		"fale", "número", "numero", "sac", "atendimento", "central", "ddd",
	}

	nonPhoneIDPrefixes = []string{
		"pedido", "protocolo", "ordem", "nota", "fatura", "rastreio",
		"contrato", "processo", "chamado", "ticket", "codigo", "código",
		"inscricao", "inscrição", "matricula", "matrícula", "id",
	}
)

// Redact remove ou mascara dados sensíveis antes de enviar texto a um provedor
// de LLM em nuvem (!Provider.Local()):
//   - userinfo, query strings, fragmentos e caminhos com tokens em URLs (http/ftp, //host, www.);
//   - linha digitável de boleto (validada por módulo 10/11);
//   - endereços de e-mail (viram "[e-mail]");
//   - CNPJ e CPF (com dígitos verificadores);
//   - números de cartão de crédito (Luhn);
//   - códigos OTP (4 a 8 dígitos, prefixados como G-XXXXXX/WA-XXXXXX ou multilinha);
//   - telefones (incluindo BR com DDD com ou sem 0 inicial).
func Redact(s string) string {
	if s == "" {
		return ""
	}
	s = redactURLs(s)
	s = redactBoletos(s)
	s = reRedactEmail.ReplaceAllString(s, "[e-mail]")
	s = redactCNPJ(s)
	s = redactCards(s)
	s = redactCPF(s)
	s = redactOTP(s)
	s = redactPhones(s)
	return s
}

func redactURLs(s string) string {
	return replaceMatches(s, reRedactURL, func(full string, start, end int) (string, bool) {
		raw := full[start:end]
		low := strings.ToLower(raw)
		switch {
		case strings.HasPrefix(low, "//"):
			if start > 0 {
				prev := full[start-1]
				if isASCIIAlnum(prev) || prev == ':' || prev == '/' {
					return "", false
				}
			}
		case strings.HasPrefix(low, "www."):
			if start > 0 {
				prev := full[start-1]
				if isASCIIAlnum(prev) || prev == '.' || prev == '@' || prev == '/' {
					return "", false
				}
			}
		}

		trimmed, tail := splitTrailingPunct(raw)
		var prefix, rest string
		if sep := strings.Index(trimmed, "://"); sep >= 0 {
			prefix = trimmed[:sep+3]
			rest = trimmed[sep+3:]
		} else if strings.HasPrefix(trimmed, "//") {
			prefix = "//"
			rest = trimmed[2:]
		} else {
			prefix = ""
			rest = trimmed
		}

		authEnd := strings.IndexAny(rest, "/?#")
		var authority, remainder string
		if authEnd < 0 {
			authority = rest
		} else {
			authority = rest[:authEnd]
			remainder = rest[authEnd:]
		}

		host := authority
		hadUserinfo := false
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			host = authority[at+1:]
			hadUserinfo = true
		}
		if host == "" {
			return prefix + "[redigido]" + tail, true
		}

		path := remainder
		hasFragment := false
		if fIdx := strings.IndexByte(path, '#'); fIdx >= 0 {
			hasFragment = true
			path = path[:fIdx]
		}
		hasQuery := false
		if qIdx := strings.IndexByte(path, '?'); qIdx >= 0 {
			hasQuery = true
			path = path[:qIdx]
		}

		if hasSensitivePath(path) {
			return prefix + host + "/[redigido]" + tail, true
		}
		if !hadUserinfo && !hasQuery && !hasFragment {
			return "", false
		}
		out := prefix + host + path
		if hasQuery {
			out += "?[redigido]"
		}
		return out + tail, true
	})
}

func hasSensitivePath(path string) bool {
	if path == "" || path == "/" {
		return false
	}
	segs := strings.Split(path, "/")
	seenSensitiveKeyword := false
	tokenLikeCount := 0
	for _, seg := range segs {
		if seg == "" {
			continue
		}
		alnum, digits, upper, lower, hexOnly := classifyPathSegment(seg)
		if alnum >= 16 {
			return true
		}
		if alnum >= 8 {
			if upper >= 1 && digits >= 1 {
				return true
			}
			if upper >= 2 && lower >= 2 {
				return true
			}
			if hexOnly && digits >= 1 && (lower >= 1 || upper >= 1) {
				return true
			}
			if digits >= 2 && (lower+upper) >= 2 {
				return true
			}
			if digits >= 8 && lower == 0 && upper == 0 {
				return true
			}
		}
		isTokenLike := alnum >= 6 && ((digits >= 1 && (lower+upper) >= 1) || (upper >= 2 && lower >= 2) || (digits >= 6 && lower == 0 && upper == 0))
		if seenSensitiveKeyword && (isTokenLike || alnum >= 10) {
			return true
		}
		if isTokenLike {
			tokenLikeCount++
			if tokenLikeCount >= 2 {
				return true
			}
		}
		if _, kw := sensitivePathKeywords[strings.ToLower(seg)]; kw {
			seenSensitiveKeyword = true
		}
	}
	return false
}

func classifyPathSegment(seg string) (alnum, digits, upper, lower int, hexOnly bool) {
	hexOnly = true
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case c >= '0' && c <= '9':
			alnum++
			digits++
		case c >= 'A' && c <= 'Z':
			alnum++
			upper++
			if c > 'F' {
				hexOnly = false
			}
		case c >= 'a' && c <= 'z':
			alnum++
			lower++
			if c > 'f' {
				hexOnly = false
			}
		case c == '-' || c == '_':
			// separadores comuns em tokens/UUIDs
		default:
			hexOnly = false
		}
	}
	if alnum == 0 {
		hexOnly = false
	}
	return alnum, digits, upper, lower, hexOnly
}

func splitTrailingPunct(s string) (string, string) {
	end := len(s)
	for end > 0 {
		switch s[end-1] {
		case '.', ',', ';', ':', '!', '?':
			end--
		default:
			return s[:end], s[end:]
		}
	}
	return s[:end], s[end:]
}

func redactBoletos(s string) string {
	replace := func(text string, re *regexp.Regexp) string {
		return replaceMatches(text, re, func(full string, start, end int) (string, bool) {
			if !hasDigitBoundary(full, start, end) {
				return "", false
			}
			if _, ok := triage.ValidateBoleto(full[start:end]); !ok {
				return "", false
			}
			return "[boleto]", true
		})
	}
	s = replace(s, reRedactBoletoArrec)
	s = replace(s, reRedactBoletoBank)
	return s
}

func redactCNPJ(s string) string {
	return replaceMatches(s, reRedactCNPJ, func(full string, start, end int) (string, bool) {
		if !hasDigitBoundary(full, start, end) {
			return "", false
		}
		if !triage.ValidateCNPJ(full[start:end]) {
			return "", false
		}
		return "[CNPJ]", true
	})
}

func redactCards(s string) string {
	return replaceMatches(s, reRedactCard, func(full string, start, end int) (string, bool) {
		if !hasDigitBoundary(full, start, end) {
			return "", false
		}
		seg := full[start:end]
		digits := onlyASCIIDigits(seg)
		if len(digits) < 13 || len(digits) > 19 {
			return "", false
		}
		if !luhnValid(digits) {
			return "", false
		}
		return "[cartão]", true
	})
}

func redactCPF(s string) string {
	return replaceMatches(s, reRedactCPF, func(full string, start, end int) (string, bool) {
		if !hasDigitBoundary(full, start, end) {
			return "", false
		}
		if !triage.ValidateCPF(full[start:end]) {
			return "", false
		}
		return "[CPF]", true
	})
}

func redactOTP(s string) string {
	rawLabels := reOTPLabel.FindAllStringIndex(s, -1)
	var labels [][2]int
	for _, loc := range rawLabels {
		if loc[0] > 0 && isASCIILetter(s[loc[0]-1]) {
			continue
		}
		labels = append(labels, [2]int{loc[0], loc[1]})
	}

	var spans [][2]int
	if len(labels) > 0 {
		for i, lbl := range labels {
			fwdLimit := len(s)
			if i+1 < len(labels) {
				fwdLimit = labels[i+1][0]
			}
			fwdEnd := otpForwardWindowEnd(s, lbl[1], fwdLimit)
			if span, ok := findFirstValidOTPCandidate(s, lbl[1], fwdEnd); ok {
				spans = append(spans, span)
				continue
			}

			bwdLimit := 0
			if i > 0 {
				bwdLimit = labels[i-1][1]
			}
			bwdStart := otpBackwardWindowStart(s, lbl[0], bwdLimit)
			if span, ok := findLastValidOTPCandidate(s, bwdStart, lbl[0]); ok {
				spans = append(spans, span)
			}
		}
	}

	if len(spans) > 0 {
		s = applyRedactionSpans(s, spans, "[OTP]")
	}
	s = replaceMatches(s, reRedactOTPPrefix, func(full string, start, end int) (string, bool) {
		if !isSafeOTPBoundary(full, start, end) {
			return "", false
		}
		return "[OTP]", true
	})
	return s
}

func otpForwardWindowEnd(s string, from, limit int) int {
	if limit > len(s) {
		limit = len(s)
	}
	pos := from
	runes := 0
	newlines := 0
	for pos < limit && runes < otpMaxWindowRunes {
		r, sz := utf8.DecodeRuneInString(s[pos:limit])
		if r == '\n' {
			newlines++
			if newlines > otpMaxWindowNewlines {
				break
			}
		}
		pos += sz
		runes++
	}
	return pos
}

func otpBackwardWindowStart(s string, to, limit int) int {
	if limit < 0 {
		limit = 0
	}
	pos := to
	runes := 0
	newlines := 0
	for pos > limit && runes < otpMaxWindowRunes {
		r, sz := utf8.DecodeLastRuneInString(s[limit:pos])
		if r == '\n' {
			newlines++
			if newlines > otpMaxWindowNewlines {
				break
			}
		}
		// Não cruza fim de frase anterior ao procurar OTP antes do rótulo.
		if (r == '.' || r == '!' || r == '?') && pos < to && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\n' || s[pos] == '\r') {
			break
		}
		pos -= sz
		runes++
	}
	return pos
}

func findFirstValidOTPCandidate(s string, start, end int) ([2]int, bool) {
	if start >= end {
		return [2]int{}, false
	}
	locs := reOTPCandidate.FindAllStringIndex(s[start:end], -1)
	for _, loc := range locs {
		absStart, absEnd := start+loc[0], start+loc[1]
		if isSafeOTPBoundary(s, absStart, absEnd) {
			return [2]int{absStart, absEnd}, true
		}
	}
	return [2]int{}, false
}

func findLastValidOTPCandidate(s string, start, end int) ([2]int, bool) {
	if start >= end {
		return [2]int{}, false
	}
	locs := reOTPCandidate.FindAllStringIndex(s[start:end], -1)
	for i := len(locs) - 1; i >= 0; i-- {
		absStart, absEnd := start+locs[i][0], start+locs[i][1]
		if isSafeOTPBoundary(s, absStart, absEnd) {
			return [2]int{absStart, absEnd}, true
		}
	}
	return [2]int{}, false
}

func applyRedactionSpans(s string, spans [][2]int, repl string) string {
	sort.Slice(spans, func(i, j int) bool {
		if spans[i][0] != spans[j][0] {
			return spans[i][0] < spans[j][0]
		}
		return spans[i][1] < spans[j][1]
	})
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, sp := range spans {
		if sp[0] < last {
			continue
		}
		b.WriteString(s[last:sp[0]])
		b.WriteString(repl)
		last = sp[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isSafeOTPBoundary(s string, start, end int) bool {
	if start > 0 {
		prev := s[start-1]
		if isDigit(prev) || isASCIILetter(prev) || prev == '/' || prev == '-' {
			return false
		}
		if prev == ':' && start >= 2 && isDigit(s[start-2]) {
			return false
		}
		if (prev == ',' || prev == '.') && start >= 2 && isDigit(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		next := s[end]
		if isDigit(next) || isASCIILetter(next) || next == '/' || next == '-' {
			return false
		}
		if next == ':' && end+1 < len(s) && isDigit(s[end+1]) {
			return false
		}
		if (next == ',' || next == '.') && end+1 < len(s) && isDigit(s[end+1]) {
			return false
		}
	}
	return true
}

func redactPhones(s string) string {
	for _, re := range []*regexp.Regexp{
		reRedactPhoneIntl,
		reRedactPhoneParen,
		reRedactPhone0800,
		reRedactPhoneBRFmt,
		reRedactPhoneBRZeroRaw,
	} {
		s = replaceMatches(s, re, func(full string, start, end int) (string, bool) {
			if !hasPhoneBoundary(full, start, end) {
				return "", false
			}
			return "[telefone]", true
		})
	}
	// Celular BR sem separadores (11 dígitos): bloqueia apenas quando precedido
	// imediatamente por rótulo de protocolo/pedido/código não-telefônico.
	s = replaceMatches(s, reRedactPhoneBRMobRaw, func(full string, start, end int) (string, bool) {
		if !hasPhoneBoundary(full, start, end) {
			return "", false
		}
		if hasImmediateNonPhonePrefix(full, start) {
			return "", false
		}
		return "[telefone]", true
	})
	// Fixo BR de 10 dígitos sem separadores: exige contexto telefônico na linha
	// para não corromper identificadores numéricos (ex.: "Pedido 1234567890").
	s = replaceMatches(s, reRedactPhoneBRLandRaw, func(full string, start, end int) (string, bool) {
		if !hasPhoneBoundary(full, start, end) {
			return "", false
		}
		if !hasPhoneContext(full, start) {
			return "", false
		}
		return "[telefone]", true
	})
	return s
}

func hasPhoneContext(s string, start int) bool {
	winStart := start - 48
	if winStart < 0 {
		winStart = 0
	}
	for winStart < start && !utf8.RuneStart(s[winStart]) {
		winStart++
	}
	seg := s[winStart:start]
	if nl := strings.LastIndexByte(seg, '\n'); nl >= 0 {
		seg = seg[nl+1:]
	}
	low := strings.ToLower(seg)
	for _, kw := range phoneContextKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func hasImmediateNonPhonePrefix(s string, start int) bool {
	pos := start
	for pos > 0 {
		// Ignora "º" / "°" UTF-8 (2 bytes) antes do número.
		if pos >= 2 && s[pos-2] == 0xc2 && (s[pos-1] == 0xba || s[pos-1] == 0xb0) {
			pos -= 2
			continue
		}
		c := s[pos-1]
		if c == ' ' || c == '\t' || c == ':' || c == '#' || c == '-' || c == '.' {
			pos--
			continue
		}
		break
	}
	if pos == 0 {
		return false
	}
	wordEnd := pos
	for pos > 0 {
		r, sz := utf8.DecodeLastRuneInString(s[:pos])
		if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ':' || r == ',' || r == ';' || r == '(' || r == '[' || r == '/' || r == '.' {
			break
		}
		pos -= sz
	}
	word := strings.ToLower(strings.TrimSpace(s[pos:wordEnd]))
	if word == "n" || word == "no" || word == "nr" || word == "num" {
		// Verifica a palavra anterior (ex.: "Pedido nº 11900000000").
		return hasImmediateNonPhonePrefix(s, pos)
	}
	for _, pref := range nonPhoneIDPrefixes {
		if word == pref {
			return true
		}
	}
	return false
}

func hasDigitBoundary(s string, start, end int) bool {
	if start > 0 && isDigit(s[start-1]) {
		return false
	}
	if end < len(s) && isDigit(s[end]) {
		return false
	}
	return true
}

func hasPhoneBoundary(s string, start, end int) bool {
	if start > 0 {
		prev := s[start-1]
		if isDigit(prev) || prev == '/' || prev == ':' {
			return false
		}
		if (prev == '.' || prev == '-') && start >= 2 && isDigit(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		next := s[end]
		if isDigit(next) || next == '/' || next == ':' {
			return false
		}
		if (next == '.' || next == '-') && end+1 < len(s) && isDigit(s[end+1]) {
			return false
		}
	}
	return true
}

// luhnValid verifica o algoritmo de Luhn em uma sequência de dígitos ASCII.
func luhnValid(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	allSame := true
	for i := 1; i < len(digits); i++ {
		if digits[i] != digits[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

func replaceMatches(s string, re *regexp.Regexp, fn func(full string, start, end int) (string, bool)) string {
	locs := re.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	for _, loc := range locs {
		if loc[0] < last {
			continue
		}
		rep, ok := fn(s, loc[0], loc[1])
		if !ok {
			continue
		}
		b.WriteString(s[last:loc[0]])
		b.WriteString(rep)
		last = loc[1]
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func onlyASCIIDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isASCIILetter(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isDigit(c) || isASCIILetter(c)
}
