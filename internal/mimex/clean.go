package mimex

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	maxFilenameBytes = 255
	fallbackFilename = "anexo"
)

var (
	// Cabeçalhos de citação (RE2, tempo linear).
	ptQuoteStartRe = regexp.MustCompile(`(?i)^em\s+.+escreveu:\s*$`)
	enQuoteStartRe = regexp.MustCompile(`(?i)^on\s+.+wrote:\s*$`)
	origMsgSepRe   = regexp.MustCompile(`(?i)^-{2,}\s*(mensagem original|original message|forwarded message|mensagem encaminhada)\s*-{2,}$`)
	outlookRuleRe  = regexp.MustCompile(`^_{10,}$`)

	ptFromLineRe = regexp.MustCompile(`(?i)^de:\s+\S`)
	ptSentLineRe = regexp.MustCompile(`(?i)^(enviado|enviada|enviado em|enviada em|data):\s+\S`)
	enFromLineRe = regexp.MustCompile(`(?i)^from:\s+\S`)
	enSentLineRe = regexp.MustCompile(`(?i)^(sent|date):\s+\S`)

	mobileSigPrefixes = []string{
		"enviado do meu ",
		"enviado pelo meu ",
		"enviada do meu ",
		"enviado via ",
		"sent from my ",
		"sent from mail for ",
		"sent from outlook",
		"sent from yahoo mail",
		"get outlook for ",
		"obter o outlook para ",
	}

	windowsReserved = map[string]bool{
		"CON": true, "PRN": true, "AUX": true, "NUL": true,
		"COM0": true, "COM1": true, "COM2": true, "COM3": true, "COM4": true,
		"COM5": true, "COM6": true, "COM7": true, "COM8": true, "COM9": true,
		"LPT0": true, "LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true,
		"LPT5": true, "LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
	}
)

// CleanText limpa o texto de um e-mail:
//   - remove zero-width, bidi (U+202A–U+202E, U+2066–U+2069) e caracteres de controle;
//   - remove citações ("Em … escreveu:", "On … wrote:", "De: … Enviado:", linhas ">");
//   - remove assinaturas ("-- ", "Enviado do meu …");
//   - colapsa espaços excessivos.
func CleanText(text string) string {
	if text == "" {
		return ""
	}
	text = strings.ToValidUTF8(text, "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	text = stripInvisibleAndControl(text, true)

	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))

	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		trimmed := strings.TrimSpace(raw)

		// Delimitador padrão RFC 3676 ("-- ") ou sua variante sem espaço final ("--").
		if raw == "-- " || trimmed == "--" || (strings.HasPrefix(raw, "-- ") && trimmed == "--") {
			break
		}

		// Assinaturas de clientes móveis ("Enviado do meu ...").
		if isMobileSignature(trimmed) {
			break
		}

		// Separadores de encaminhamento / resposta.
		if origMsgSepRe.MatchString(trimmed) {
			break
		}
		if outlookRuleRe.MatchString(trimmed) && looksLikeQuoteHeader(lines, i+1) {
			break
		}

		// Blocos "De: ... / Enviado: ..." ou "From: ... / Sent: ..." (mesma linha ou linhas vizinhas).
		if isReplyHeaderBlock(lines, i) {
			break
		}

		// "Em ... escreveu:" / "On ... wrote:" em uma linha ou quebrado em duas linhas.
		if ptQuoteStartRe.MatchString(trimmed) || enQuoteStartRe.MatchString(trimmed) {
			break
		}
		if i+1 < len(lines) {
			joined := trimmed + " " + strings.TrimSpace(lines[i+1])
			if ptQuoteStartRe.MatchString(joined) || enQuoteStartRe.MatchString(joined) {
				break
			}
		}

		// Linhas citadas iniciadas por ">".
		if strings.HasPrefix(trimmed, ">") {
			continue
		}

		kept = append(kept, raw)
	}

	return normalizeTextWhitespace(strings.Join(kept, "\n"))
}

func isMobileSignature(trimmed string) bool {
	if trimmed == "" {
		return false
	}
	low := strings.ToLower(trimmed)
	for _, pref := range mobileSigPrefixes {
		if strings.HasPrefix(low, pref) {
			return true
		}
	}
	return false
}

func looksLikeQuoteHeader(lines []string, start int) bool {
	for i := start; i < len(lines) && i < start+3; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		return ptFromLineRe.MatchString(t) || enFromLineRe.MatchString(t)
	}
	return false
}

func isReplyHeaderBlock(lines []string, idx int) bool {
	t := strings.TrimSpace(lines[idx])
	low := strings.ToLower(t)

	// Caso em uma única linha: "De: Fulano Enviado: segunda-feira..."
	if ptFromLineRe.MatchString(t) && (strings.Contains(low, "enviado:") || strings.Contains(low, "enviada:") || strings.Contains(low, "enviado em:")) {
		return true
	}
	if enFromLineRe.MatchString(t) && strings.Contains(low, "sent:") {
		return true
	}

	// Caso em múltiplas linhas: "De: ..." seguido de "Enviado:"/"Data:" nas próximas 3 linhas.
	if ptFromLineRe.MatchString(t) {
		for j := idx + 1; j < len(lines) && j <= idx+4; j++ {
			if ptSentLineRe.MatchString(strings.TrimSpace(lines[j])) {
				return true
			}
		}
	}
	if enFromLineRe.MatchString(t) {
		for j := idx + 1; j < len(lines) && j <= idx+4; j++ {
			if enSentLineRe.MatchString(strings.TrimSpace(lines[j])) {
				return true
			}
		}
	}
	return false
}

// SanitizeFilename devolve um nome de arquivo seguro para exibição e gravação
// dentro de uma raiz controlada (§2.5 da especificação de segurança):
//   - normaliza em NFC;
//   - remove '/', '\', ':', NUL, caracteres de controle, bidi, zero-width e
//     '.'/espaço no fim (e no início);
//   - bloqueia ".." e nomes reservados do Windows (CON, NUL, COM1, ...);
//   - limita a 255 bytes sem cortar sequências UTF-8;
//   - nome vazio vira "anexo".
func SanitizeFilename(name string) string {
	if name == "" {
		return fallbackFilename
	}
	// Garante UTF-8 válido antes de normalizar em NFC.
	s := strings.ToValidUTF8(name, "")
	s = norm.NFC.String(s)

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '/' || r == '\\' || r == ':' || r == 0 || isForbiddenInvisibleOrControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	// Reaplica NFC caso a remoção de caracteres invisíveis tenha aproximado base + combinante.
	s = norm.NFC.String(b.String())

	// Remove qualquer sequência ".." de forma iterativa.
	for strings.Contains(s, "..") {
		s = strings.ReplaceAll(s, "..", ".")
	}

	// Remove pontos e espaços no início e no fim.
	s = strings.Trim(s, ". \t")
	if s == "" {
		return fallbackFilename
	}

	// Bloqueia nomes reservados do Windows (inclusive com extensão, ex.: CON.txt).
	s = neutralizeWindowsReserved(s)

	// Limita a 255 bytes sem cortar UTF-8 no meio, preservando extensão curta se houver.
	if len(s) > maxFilenameBytes {
		s = truncateFilenameBytes(s, maxFilenameBytes)
		s = strings.TrimRight(s, ". \t")
		for strings.Contains(s, "..") {
			s = strings.ReplaceAll(s, "..", ".")
		}
		s = strings.Trim(s, ". \t")
		if s == "" {
			return fallbackFilename
		}
		s = neutralizeWindowsReserved(s)
		if len(s) > maxFilenameBytes {
			s = truncateUTF8(s, maxFilenameBytes)
			s = strings.TrimRight(s, ". \t")
		}
	}

	if s == "" || s == "." || s == ".." {
		return fallbackFilename
	}
	s = norm.NFC.String(s)
	if len(s) > maxFilenameBytes {
		s = truncateUTF8(s, maxFilenameBytes)
		s = strings.TrimRight(s, ". \t")
		if s == "" || s == "." || s == ".." {
			return fallbackFilename
		}
	}
	return s
}

func neutralizeWindowsReserved(s string) string {
	stem := s
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		stem = s[:dot]
	}
	stemTrimmed := strings.TrimRight(stem, " ")
	if windowsReserved[strings.ToUpper(stemTrimmed)] {
		return "_" + s
	}
	return s
}

func truncateFilenameBytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Tenta preservar a extensão (se curta, até 32 bytes).
	if dot := strings.LastIndexByte(s, '.'); dot > 0 && len(s)-dot <= 32 {
		ext := s[dot:]
		maxStem := maxBytes - len(ext)
		if maxStem > 0 {
			stem := strings.TrimRight(truncateUTF8(s[:dot], maxStem), ". \t")
			if stem != "" {
				return stem + ext
			}
		}
	}
	return truncateUTF8(s, maxBytes)
}

func stripInvisibleAndControl(s string, keepNewline bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if keepNewline && (r == '\n' || r == '\t') {
			b.WriteRune(r)
			continue
		}
		if isForbiddenInvisibleOrControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isForbiddenInvisibleOrControl(r rune) bool {
	// Controles C0 (exceto tratados pelo chamador), DEL e C1.
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return true
	}
	// Bidi overrides/isolates/marks (inclui U+202A–U+202E e U+2066–U+2069).
	if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x061c || r == 0x200e || r == 0x200f {
		return true
	}
	// Zero-width e caracteres invisíveis de formatação.
	switch r {
	case 0x00ad, // soft hyphen
		0x034f, // combining grapheme joiner
		0x180e, // mongolian vowel separator
		0x200b, // zero width space
		0x200c, // zero width non-joiner
		0x200d, // zero width joiner
		0x2060, // word joiner
		0xfeff: // BOM / zero width no-break space
		return true
	}
	return !utf8.ValidRune(r)
}
