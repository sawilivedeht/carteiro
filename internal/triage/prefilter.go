package triage

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pré-filtro da extração de datas.
//
// Rodar ~15 regexes (?i) com submatches sobre o texto inteiro custava ~12 ms
// por e-mail de 4 KiB no notebook (e ~10x isso num celular fraco). Toda data reconhecida
// contém uma âncora: uma sequência de dígitos ou uma palavra-chave (dia da
// semana, "amanhã", "fim do mês"...). Então cada regex roda só em janelas ao
// redor das âncoras que ela exige, com margem maior que o maior trecho que o
// padrão consegue casar antes/depois da âncora. Janelas que se tocam são
// fundidas, e os índices são devolvidos no texto original.
//
// TestPrefilterEquivalence garante que o resultado é igual ao da varredura
// completa (datesFullScan) em toda a tabela de casos e em textos aleatórios.

// datesFullScan desliga o pré-filtro (usado pelos testes de equivalência).
var datesFullScan = false

const (
	windowBefore = 64 // bytes antes da âncora (ex.: "até a próxima ", "nos próximos ")
	windowAfter  = 48 // bytes depois (ex.: " de setembro de 2026", "-feira que vem")
)

var (
	kwWeekdayPT = []string{"segunda", "terça", "terca", "quarta", "quinta", "sexta", "sábado", "sabado", "domingo"}
	kwWeekdayEN = []string{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
		"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
	kwRelNamed = []string{"amanh", "tomorrow", "hoje", "today", "fim", "final", "end", "weekend"}
	kwMonthPT  = []string{"jan", "fev", "mar", "abr", "mai", "jun", "jul", "ago", "set", "out", "nov", "dez"}
	kwMonthEN  = []string{"jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"}
	kwBizDays  = []string{"útil", "úteis", "util", "uteis", "business", "working"}
	kwHours    = []string{"h"} // "horas", "hrs", "h", "hours": todas contêm "h"
	kwMinutes  = []string{"min"}
	kwDays     = []string{"dia", "day"}
	kwWeeks    = []string{"semana", "week"}
	kwDia      = []string{"dia"}
)

// dateScanner guarda o texto, uma versão minúscula com o mesmo tamanho em
// bytes (para os índices baterem) e as janelas por tipo de âncora.
type dateScanner struct {
	text  string
	low   string
	digit [][2]int
	kw    map[*regexp.Regexp][][2]int
}

func newDateScanner(text string) *dateScanner {
	s := &dateScanner{text: text, low: lowerSameLen(text), kw: map[*regexp.Regexp][][2]int{}}
	s.digit = mergeWindows(text, digitRuns(text))
	// Padrões só de palavras.
	s.kw[reWeekdayPT] = mergeWindows(text, keywordHits(s.low, kwWeekdayPT))
	s.kw[reWeekdayEN] = mergeWindows(text, keywordHits(s.low, kwWeekdayEN))
	s.kw[reRelNamed] = mergeWindows(text, keywordHits(s.low, kwRelNamed))
	// Padrões com dígito: âncora na parte mais rara que o padrão exige.
	if len(s.digit) == 0 {
		return s // nenhum padrão numérico pode casar
	}
	numSep := numericSeparatorHits(text)
	s.kw[reDateISO] = mergeWindows(text, isoHits(text))
	s.kw[reDateFullNum] = mergeWindows(text, numSep)
	s.kw[reDateShortSlash] = mergeWindows(text, numSep)
	s.kw[reDateMonthPT] = mergeWindows(text, keywordHits(s.low, kwMonthPT))
	en := mergeWindows(text, keywordHits(s.low, kwMonthEN))
	s.kw[reDateMonthENFirst] = en
	s.kw[reDateMonthENSecond] = en
	s.kw[reRelBizDays] = mergeWindows(text, keywordHits(s.low, kwBizDays))
	s.kw[reRelHours] = mergeWindows(text, keywordHits(s.low, kwHours))
	s.kw[reRelMinutes] = mergeWindows(text, keywordHits(s.low, kwMinutes))
	s.kw[reRelDays] = mergeWindows(text, keywordHits(s.low, kwDays))
	s.kw[reRelWeeks] = mergeWindows(text, keywordHits(s.low, kwWeeks))
	s.kw[reDiaOnly] = mergeWindows(text, keywordHits(s.low, kwDia))
	return s
}

// numericSeparatorHits acha "dígito, separador (/ . -), dígito".
func numericSeparatorHits(text string) [][2]int {
	var hits [][2]int
	for i := 1; i+1 < len(text); i++ {
		c := text[i]
		if (c == '/' || c == '.' || c == '-') && isDigit(text[i-1]) && isDigit(text[i+1]) {
			hits = append(hits, [2]int{i - 1, i + 2})
		}
	}
	return hits
}

// isoHits acha "dddd-" (início de data ISO).
func isoHits(text string) [][2]int {
	var hits [][2]int
	for i := 0; i+4 < len(text); i++ {
		if text[i+4] == '-' && isDigit(text[i]) && isDigit(text[i+1]) && isDigit(text[i+2]) && isDigit(text[i+3]) {
			hits = append(hits, [2]int{i, i + 5})
		}
	}
	return hits
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// find é o substituto de re.FindAllStringSubmatchIndex(text, -1).
func (s *dateScanner) find(re *regexp.Regexp) [][]int {
	if datesFullScan {
		return re.FindAllStringSubmatchIndex(s.text, -1)
	}
	wins, ok := s.kw[re]
	if !ok {
		// Padrão sem âncora específica: todos os padrões de data restantes
		// contêm pelo menos um dígito.
		wins = s.digit
	}
	if len(wins) == 0 {
		return nil
	}
	if len(wins) == 1 && wins[0][0] == 0 && wins[0][1] == len(s.text) {
		return re.FindAllStringSubmatchIndex(s.text, -1)
	}
	var out [][]int
	for _, w := range wins {
		for _, m := range re.FindAllStringSubmatchIndex(s.text[w[0]:w[1]], -1) {
			// Um casamento ancorado no início da janela (padrões com "^") só
			// vale se a janela começa no início real do texto.
			for i := range m {
				if m[i] >= 0 {
					m[i] += w[0]
				}
			}
			out = append(out, m)
		}
	}
	return out
}

// digitRuns devolve os intervalos [início, fim) de cada sequência de dígitos ASCII.
func digitRuns(text string) [][2]int {
	var runs [][2]int
	for i := 0; i < len(text); {
		if text[i] >= '0' && text[i] <= '9' {
			j := i
			for j < len(text) && text[j] >= '0' && text[j] <= '9' {
				j++
			}
			runs = append(runs, [2]int{i, j})
			i = j
			continue
		}
		i++
	}
	return runs
}

// keywordHits devolve os intervalos de cada ocorrência de cada palavra-chave em low.
func keywordHits(low string, kws []string) [][2]int {
	var hits [][2]int
	for _, kw := range kws {
		for off := 0; ; {
			i := strings.Index(low[off:], kw)
			if i < 0 {
				break
			}
			start := off + i
			hits = append(hits, [2]int{start, start + len(kw)})
			off = start + len(kw)
		}
	}
	return hits
}

// mergeWindows expande cada âncora com as margens, alinha às fronteiras de
// rune e funde janelas sobrepostas ou adjacentes.
func mergeWindows(text string, anchors [][2]int) [][2]int {
	if len(anchors) == 0 {
		return nil
	}
	// Ordena por início (inserção simples: a lista costuma ser curta e quase ordenada).
	for i := 1; i < len(anchors); i++ {
		for j := i; j > 0 && anchors[j][0] < anchors[j-1][0]; j-- {
			anchors[j], anchors[j-1] = anchors[j-1], anchors[j]
		}
	}
	var out [][2]int
	for _, a := range anchors {
		if a[0] > len(text) {
			a[0] = len(text)
		}
		if a[1] > len(text) {
			a[1] = len(text)
		}
		start := a[0] - windowBefore
		if start < 0 {
			start = 0
		}
		if start >= len(text) {
			start = len(text) - 1
		}
		for start > 0 && !utf8.RuneStart(text[start]) {
			start--
		}
		// Recua até um separador (espaço/pontuação) para não partir palavras:
		// padrões como "(?:^|[^\p{L}\p{N}])" dependem do caractere anterior.
		for start > 0 {
			r, size := utf8.DecodeLastRuneInString(text[:start])
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				break
			}
			start -= size // tamanho real (byte inválido = 1, não RuneLen(U+FFFD) = 3)
		}
		// Inclui o próprio separador: o padrão consome esse caractere na
		// varredura completa, então a janela precisa começar nele.
		if start > 0 {
			_, size := utf8.DecodeLastRuneInString(text[:start])
			start -= size
		}
		end := a[1] + windowAfter
		if end > len(text) {
			end = len(text)
		}
		for end < len(text) && !utf8.RuneStart(text[end]) {
			end++
		}
		// Avança até o fim da palavra para não truncar sufixos ("-feira", "dias").
		for end < len(text) {
			r, size := utf8.DecodeRuneInString(text[end:])
			if !unicode.IsLetter(r) && !unicode.IsNumber(r) {
				break
			}
			end += size
		}
		if n := len(out); n > 0 && start <= out[n-1][1] {
			if end > out[n-1][1] {
				out[n-1][1] = end
			}
			continue
		}
		out = append(out, [2]int{start, end})
	}
	return out
}

// lowerSameLen minusculiza rune a rune, mantendo o tamanho em bytes (runes
// cuja minúscula tem outro tamanho ficam como estão), para os índices
// continuarem válidos no texto original.
func lowerSameLen(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			// Byte inválido: copia como está (WriteRune gravaria U+FFFD com
			// 3 bytes e desalinharia os índices em relação ao texto original).
			b.WriteByte(s[i])
			i++
			continue
		}
		l := unicode.ToLower(r)
		if utf8.RuneLen(l) != size {
			l = r
		}
		b.WriteRune(l)
		i += size
	}
	return b.String()
}
