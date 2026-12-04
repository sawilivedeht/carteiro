package triage

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxSummaryRunes = 240

// greetingPrefixes são aberturas comuns que não agregam informação ao resumo.
var greetingPrefixes = []string{
	"olá", "ola", "oi", "bom dia", "boa tarde", "boa noite",
	"prezado", "prezada", "prezados", "prezadas",
	"caro", "cara", "caros", "caras",
	"estimado", "estimada",
	"dear", "hello", "hi", "hey", "good morning", "good afternoon", "good evening",
}

// boilerplateSubstrings identifica linhas de aviso automático/rodapé.
var boilerplateSubstrings = []string{
	"não conseguir visualizar", "nao conseguir visualizar",
	"ver no navegador", "view in browser",
	"e-mail automático", "email automatico", "mensagem automática", "mensagem automatica",
	"não responda", "nao responda", "do not reply", "no-reply",
	"cancelar inscrição", "cancelar inscricao", "descadastrar", "unsubscribe",
	"política de privacidade", "politica de privacidade",
	"enviado do meu", "sent from my",
}

// extractiveSummary produz um resumo extrativo de até 240 caracteres (runas) a
// partir das primeiras frases significativas do texto limpo.
func extractiveSummary(subject, text string) string {
	sentences := extractMeaningfulSentences(text)
	if len(sentences) == 0 {
		return truncateRunes(collapseSpaces(subject), maxSummaryRunes)
	}

	var b strings.Builder
	total := 0
	for i, s := range sentences {
		n := utf8.RuneCountInString(s)
		if i == 0 {
			if n > maxSummaryRunes {
				return truncateRunes(s, maxSummaryRunes)
			}
			b.WriteString(s)
			total = n
			continue
		}
		// Tenta acrescentar a segunda frase se couber dentro do limite.
		if total+1+n <= maxSummaryRunes {
			b.WriteByte(' ')
			b.WriteString(s)
			total += 1 + n
			if i >= 1 {
				break
			}
		} else {
			break
		}
	}
	return b.String()
}

func extractMeaningfulSentences(text string) []string {
	lines := strings.Split(text, "\n")
	var out []string
	for _, raw := range lines {
		line := collapseSpaces(raw)
		if line == "" || isSeparatorLine(line) || isPureURL(line) || isBoilerplateLine(line) {
			continue
		}
		if isPureGreeting(line) {
			continue
		}
		for _, sent := range splitSentences(line) {
			sent = strings.TrimSpace(sent)
			if utf8.RuneCountInString(sent) < 4 || isPureGreeting(sent) || isPureURL(sent) || isBoilerplateLine(sent) {
				continue
			}
			out = append(out, sent)
			if len(out) >= 3 {
				return out
			}
		}
	}
	return out
}

func splitSentences(line string) []string {
	var parts []string
	start := 0
	n := len(line)
	for i := 0; i < n; {
		r, size := utf8.DecodeRuneInString(line[i:])
		if r == '!' || r == '?' || r == '.' {
			nextIdx := i + size
			// Evita quebrar em abreviações/decimais/domínios: exige espaço seguido de
			// letra maiúscula ou fim da linha (ou ! / ? seguido de espaço).
			if nextIdx == n {
				parts = append(parts, line[start:nextIdx])
				start = nextIdx
				i = nextIdx
				continue
			}
			if line[nextIdx] == ' ' {
				afterSpace := nextIdx + 1
				if afterSpace < n {
					nextR, _ := utf8.DecodeRuneInString(line[afterSpace:])
					if r != '.' || unicode.IsUpper(nextR) || unicode.IsDigit(nextR) {
						// Não quebra logo após "Sr.", "Sra.", "Dr.", "Dra.", "n.", "R$"
						if r != '.' || !endsWithAbbrev(line[start:nextIdx]) {
							parts = append(parts, line[start:nextIdx])
							start = afterSpace
							i = afterSpace
							continue
						}
					}
				}
			}
		}
		i += size
	}
	if start < n {
		parts = append(parts, line[start:])
	}
	return parts
}

func endsWithAbbrev(s string) bool {
	lower := strings.ToLower(s)
	for _, ab := range []string{"sr.", "sra.", "dr.", "dra.", "prof.", "av.", "etc.", "n.", "no.", "art."} {
		if strings.HasSuffix(lower, ab) {
			pos := len(lower) - len(ab)
			if pos == 0 || lower[pos-1] == ' ' {
				return true
			}
		}
	}
	return false
}

func isSeparatorLine(s string) bool {
	hasAlphaNum := false
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			hasAlphaNum = true
			break
		}
	}
	return !hasAlphaNum
}

func isPureURL(s string) bool {
	lower := strings.ToLower(s)
	return (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "www.")) &&
		!strings.ContainsRune(s, ' ')
}

func isBoilerplateLine(s string) bool {
	lower := strings.ToLower(s)
	for _, b := range boilerplateSubstrings {
		if strings.Contains(lower, b) {
			return true
		}
	}
	return false
}

func isPureGreeting(s string) bool {
	// Saudações puras costumam ser curtas ("Olá, João!", "Prezado cliente,").
	if utf8.RuneCountInString(s) > 48 {
		return false
	}
	lower := strings.ToLower(strings.TrimRight(strings.TrimSpace(s), ",!.:;"))
	for _, g := range greetingPrefixes {
		if lower == g {
			return true
		}
		if strings.HasPrefix(lower, g+" ") || strings.HasPrefix(lower, g+",") {
			// Se sobram no máximo 3 palavras (ex.: "olá joão silva"), trata como saudação.
			rest := strings.TrimSpace(strings.TrimPrefix(lower, g))
			rest = strings.TrimLeft(rest, ", ")
			if len(strings.Fields(rest)) <= 3 {
				return true
			}
		}
	}
	return false
}

// collapseSpaces substitui sequências de espaços/quebras por um único espaço ASCII.
func collapseSpaces(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inSpace := true
	for _, r := range s {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		b.WriteRune(r)
		inSpace = false
	}
	res := b.String()
	return strings.TrimSuffix(res, " ")
}

// truncateRunes limita s a no máximo maxRunes runas, cortando em fronteira de
// palavra com "…" quando necessário.
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	if maxRunes == 1 {
		return "…"
	}
	limit := maxRunes - 1
	lastSpace := -1
	count := 0
	cutByte := len(s)
	for i, r := range s {
		if count == limit {
			cutByte = i
			break
		}
		if r == ' ' {
			lastSpace = i
		}
		count++
	}
	if lastSpace > cutByte/2 {
		cutByte = lastSpace
	}
	return strings.TrimRight(s[:cutByte], " ,;:-") + "…"
}
