package triage

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/carteiro-app/carteiro/internal/core"
)

// TimeOfDay representa um horário (hora e minuto) no dia local.
type TimeOfDay struct {
	Hour   int
	Minute int
}

// DefaultAllDayTime é o horário de referência padrão (09:00) usado para datas
// sem hora explícita (AllDay=true).
var DefaultAllDayTime = TimeOfDay{Hour: 9, Minute: 0}

// DateOptions configura o comportamento opcional de ExtractDatesWithOptions.
type DateOptions struct {
	// AllDayTime define a hora de referência para datas sem hora explícita.
	// Quando nil, usa DefaultAllDayTime (09:00).
	AllDayTime *TimeOfDay
	// PreferMDY força a interpretação MM/DD/AAAA em datas numéricas com barra.
	// Quando false, MM/DD/AAAA só é usado se o texto parecer estar em inglês.
	PreferMDY bool
}

var (
	spLocOnce sync.Once
	spLoc     *time.Location
)

func defaultLocation() *time.Location {
	spLocOnce.Do(func() {
		loc, err := time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			loc = time.FixedZone("America/Sao_Paulo", -3*3600)
		}
		spLoc = loc
	})
	return spLoc
}

func resolveLocation(loc *time.Location) *time.Location {
	if loc != nil {
		return loc
	}
	return defaultLocation()
}

func resolveAllDayTime(opt DateOptions) TimeOfDay {
	if opt.AllDayTime == nil {
		return DefaultAllDayTime
	}
	h, m := opt.AllDayTime.Hour, opt.AllDayTime.Minute
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return DefaultAllDayTime
	}
	return TimeOfDay{Hour: h, Minute: m}
}

// Expressões regulares lineares (RE2, stdlib) compiladas uma única vez.
// Importante: nunca usar \b junto a letras acentuadas (RE2 trata acentos como
// não-palavra); fronteiras Unicode são verificadas por isAlphaNumBoundary.
var (
	// ISO: 2026-12-10, 2026-12-10T14:30(:00)?(Z|[+-]HH:MM)?
	reDateISO = regexp.MustCompile(`(\d{4})-(\d{2})-(\d{2})(?:[Tt ](\d{2}):(\d{2})(?::(\d{2}))?(?:([Zz])|([+-]\d{2}):?(\d{2}))?)?`)

	// Numérica completa: 10/12/2026, 10/12/26, 10.12.2026, 10-12-2026
	reDateFullNum = regexp.MustCompile(`(\d{1,2})([/.\-])(\d{1,2})([/.\-])(\d{2,4})`)

	// Numérica curta: 10/12
	reDateShortSlash = regexp.MustCompile(`(\d{1,2})/(\d{1,2})`)

	// PT-BR mês por extenso ou abreviado: "10 de dezembro de 2026", "10 de dezembro", "1º de dez", "1o de dez", "10 dez 2026"
	reDateMonthPT = regexp.MustCompile(`(?i)(\d{1,2})[º°o]?\s+(?:de\s+)?(janeiro|fevereiro|mar[çc]o|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro|jan|fev|mar|abr|mai|jun|jul|ago|set|out|nov|dez)\.?(?:\s+(?:de\s+)?(\d{4}))?`)

	// EN mês por extenso ou abreviado (mês primeiro): "Dec 10", "December 10, 2026", "Dec. 10th, 2026"
	reDateMonthENFirst = regexp.MustCompile(`(?i)(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:\s*,?\s*(\d{4}))?`)

	// EN dia primeiro: "10 December 2026", "10th Dec 2026"
	reDateMonthENSecond = regexp.MustCompile(`(?i)(\d{1,2})(?:st|nd|rd|th)?\s+(january|february|march|april|may|june|july|august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sept|sep|oct|nov|dec)\.?\s*,?\s*(\d{4})`)

	// Relativas de duração:
	// "em 3 dias úteis", "em 1 dia útil", "in 3 business days"
	reRelBizDays = regexp.MustCompile(`(?i)(?:(?:em|dentro\s+de|daqui\s+a|nos?\s+pr[óo]ximos?)\s+(\d{1,3})\s+dias?\s+[úu]t(?:il|eis)|(?:in|within)\s+(\d{1,3})\s+(?:business|working)\s+days?)`)
	// "em 48 horas", "em 24h", "in 48 hours"
	reRelHours = regexp.MustCompile(`(?i)(?:(?:em|dentro\s+de|daqui\s+a|nas?\s+pr[óo]ximas?)\s+(\d{1,4})\s*(?:horas?|hrs?|h)|(?:in|within)\s+(\d{1,4})\s*(?:hours?|hrs?))`)
	// "em 30 minutos", "in 30 minutes"
	reRelMinutes = regexp.MustCompile(`(?i)(?:(?:em|dentro\s+de|daqui\s+a)\s+(\d{1,5})\s*(?:minutos?|mins?)|(?:in|within)\s+(\d{1,5})\s*(?:minutes?|mins?))`)
	// "em 3 dias", "daqui a 2 dias", "in 2 days"
	reRelDays = regexp.MustCompile(`(?i)(?:(?:em|dentro\s+de|daqui\s+a|nos?\s+pr[óo]ximos?)\s+(\d{1,3})\s+dias?|(?:in|within)\s+(\d{1,3})\s+days?)`)
	// "em 2 semanas", "in 2 weeks"
	reRelWeeks = regexp.MustCompile(`(?i)(?:(?:em|dentro\s+de|daqui\s+a)\s+(\d{1,3})\s+semanas?|(?:in|within)\s+(\d{1,3})\s+weeks?)`)

	// Relativas fixas: "depois de amanhã", "amanhã", "hoje", "até o fim do mês", "fim de semana", EN equivalentes.
	// A âncora inicial (?:^|[^\p{L}\p{N}]) impede que prefixos opcionais ("no", "este", "até o")
	// comecem no meio da palavra anterior (ex.: "Retorno fim do mês", "Teste fim de semana").
	reRelNamed = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(depois\s+de\s+amanh[ãa]|day\s+after\s+tomorrow|amanh[ãa]|tomorrow|hoje|today|(?:at[ée]\s+o\s+|no\s+)?(?:fim|final)\s+do\s+m[êe]s|(?:by\s+the\s+|at\s+the\s+)?end\s+of\s+(?:the\s+)?month|(?:n?[ao]\s+pr[óo]ximo\s+|neste\s+|no\s+|este\s+|pr[óo]ximo\s+)?(?:fim|final)\s+de\s+semana(?:\s+que\s+vem)?|(?:this\s+|next\s+)?weekend)`)

	// Dias da semana em pt-BR:
	// - Com prefixo temporal (até, na/no, nesta/neste, próxima/próximo, para, em, esta/este)
	// - Ou com sufixo "que vem"
	// - Ou com "-feira" explícito
	// - Ou sábado/domingo
	// A âncora inicial (?:^|[^\p{L}\p{N}]) evita que prefixos opcionais ("no", "a próxima", "em")
	// sejam consumidos do fim da palavra anterior (ex.: "Retorno quarta que vem", "Consulta próxima quarta").
	reWeekdayPT = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])((?:((?:at[ée]|para|pra)(?:\s+[ao])?\s+pr[óo]xim[ao]|at[ée](?:\s+[ao])?|n?[ao]\s+pr[óo]xim[ao]|pr[óo]xim[ao]|nest[ae]|dest[ae]|ess[ae]|est[ae]|n[ao]|para(?:\s+[ao])?|pra(?:\s+[ao])?|em)\s+)?(segunda(?:-feira)?|ter[çc]a(?:-feira)?|quarta(?:-feira)?|quinta(?:-feira)?|sexta(?:-feira)?|s[áa]bado|domingo)(?:\s+(que\s+vem))?)`)

	// Dias da semana em inglês: "by Friday", "next Tuesday", "on Monday", "this Thursday"
	reWeekdayEN = regexp.MustCompile(`(?i)(by|until|before|next|this|on)\s+(monday|tuesday|wednesday|thursday|friday|saturday|sunday|mon|tue|tues|wed|thu|thur|thurs|fri|sat|sun)`)

	// "dia 10", "dia 1º", "dia 1o", "dia 1°"
	reDiaOnly = regexp.MustCompile(`(?i)dia\s+(\d{1,2})[º°o]?`)

	// Hora ligada imediatamente após uma data: ", às 14h30", " às 9h", " 14:30", " at 2pm", " das 14h"
	reTimeAfter = regexp.MustCompile(`(?i)^(?:\s*,?\s*(?:[àa]s|as|das|at|a|[-–—]|T))?\s*(?:(\d{1,2})(?::(\d{2}))?\s*([ap]m)|(\d{1,2})h(?:(\d{2})(?:min|m)?|(?:s|rs))?|(\d{1,2}):(\d{2})(?::\d{2})?(?:\s*([ap]m|hrs?|hs?))?)`)

	// Hora ligada imediatamente antes de uma data: "às 14h de amanhã", "às 9h do dia 10"
	reTimeBefore = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])((?:(?:[àa]s|as|at)\s+)?(?:(\d{1,2})(?::(\d{2}))?\s*([ap]m)|(\d{1,2})h(?:(\d{2})(?:min|m)?|(?:s|rs))?|(\d{1,2}):(\d{2})(?:\s*([ap]m|hrs?|hs?))?)\s+(?:d[eo]\s+|em\s+|on\s+)?)$`)

	// Palavras para detectar idioma do texto (desambiguação 12/10/2026 em inglês).
	reWordToken = regexp.MustCompile(`[a-zA-ZÀ-ÿ]+`)

	// URLs (https?://, www., mailto:) e endereços de e-mail para mascaramento antes da extração.
	reMaskURLEmail = regexp.MustCompile(`(?i)(?:https?://[^\s<>()\[\]"']+|mailto:[^\s<>()\[\]"']+|www\.[a-z0-9][^\s<>()\[\]"']*|[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})`)
)

const urlMaskByte = '\x1f'

// mightHaveURLOrEmail faz uma varredura rápida O(n) sem alocações para evitar
// rodar a regex em textos sem URL nem endereço de e-mail.
func mightHaveURLOrEmail(s string) bool {
	n := len(s)
	for i := 0; i < n; i++ {
		switch s[i] {
		case '@':
			return true
		case ':':
			if i+2 < n && s[i+1] == '/' && s[i+2] == '/' {
				return true
			}
		case 'w', 'W':
			if i+3 < n && (s[i+1] == 'w' || s[i+1] == 'W') && (s[i+2] == 'w' || s[i+2] == 'W') && s[i+3] == '.' {
				return true
			}
		case 'm', 'M':
			if i+6 < n && strings.EqualFold(s[i:i+7], "mailto:") {
				return true
			}
		}
	}
	return false
}

// maskURLsAndEmails substitui URLs (https?://, www., mailto:) e endereços de
// e-mail por bytes de máscara ('\x1f') preservando o comprimento em bytes, para
// não deslocar índices nem trechos citados.
func maskURLsAndEmails(text string) string {
	if text == "" || !mightHaveURLOrEmail(text) {
		return text
	}
	locs := reMaskURLEmail.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return text
	}
	var buf []byte
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		low := strings.ToLower(text[start:end])
		if strings.HasPrefix(low, "www.") {
			if start > 0 {
				prev := text[start-1]
				if isASCIIAlnum(prev) || prev == '.' || prev == '@' || prev == '-' {
					continue
				}
			}
		} else if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "mailto:") {
			if start > 0 && isASCIIAlnum(text[start-1]) {
				continue
			}
		}
		// Preserva pontuação final de frase logo após a URL ou endereço.
		for end > start {
			switch text[end-1] {
			case '.', ',', ';', ':', '!', '?':
				end--
				continue
			}
			break
		}
		if end <= start {
			continue
		}
		if buf == nil {
			buf = []byte(text)
		}
		for i := start; i < end; i++ {
			buf[i] = urlMaskByte
		}
	}
	if buf == nil {
		return text
	}
	return string(buf)
}

func isASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

type dateCandidate struct {
	match    DateMatch
	priority int // maior = mais específico
}

// ExtractDates encontra datas absolutas e relativas em pt-BR (e inglês) no
// texto, usando ref como data de referência e loc como fuso (padrão:
// America/Sao_Paulo). Todas as expressões são lineares (regexp da stdlib).
func ExtractDates(text string, ref time.Time, loc *time.Location) []DateMatch {
	return ExtractDatesWithOptions(text, ref, loc, DateOptions{})
}

// ExtractDatesWithOptions é como ExtractDates, mas permite configurar o horário
// padrão de datas AllDay e a preferência MM/DD.
func ExtractDatesWithOptions(rawText string, ref time.Time, loc *time.Location, opt DateOptions) []DateMatch {
	if rawText == "" {
		return nil
	}
	text := maskURLsAndEmails(rawText)
	loc = resolveLocation(loc)
	ref = ref.In(loc)
	allDay := resolveAllDayTime(opt)
	preferMDY := opt.PreferMDY || isEnglishText(text)
	sc := newDateScanner(text)

	var cands []dateCandidate

	// 1. ISO (prioridade 10)
	for _, idx := range sc.find(reDateISO) {
		s, e := idx[0], idx[1]
		if !isNumDateBoundary(text, s, e) {
			continue
		}
		year, _ := strconv.Atoi(text[idx[2]:idx[3]])
		month, _ := strconv.Atoi(text[idx[4]:idx[5]])
		day, _ := strconv.Atoi(text[idx[6]:idx[7]])
		if !validYMD(year, month, day) {
			continue
		}
		var t time.Time
		isAllDay := true
		if idx[8] >= 0 {
			hour, _ := strconv.Atoi(text[idx[8]:idx[9]])
			min, _ := strconv.Atoi(text[idx[10]:idx[11]])
			sec := 0
			if idx[12] >= 0 {
				sec, _ = strconv.Atoi(text[idx[12]:idx[13]])
			}
			if hour > 23 || min > 59 || sec > 59 {
				continue
			}
			isAllDay = false
			tLoc := loc
			if idx[14] >= 0 { // Z
				tLoc = time.UTC
			} else if idx[16] >= 0 { // ±HH:MM
				offRaw := text[idx[16]:idx[17]]
				offH, _ := strconv.Atoi(offRaw)
				offM, _ := strconv.Atoi(text[idx[18]:idx[19]])
				sign := 1
				if strings.HasPrefix(offRaw, "-") {
					sign = -1
				}
				if offH < 0 {
					offH = -offH
				}
				if offH > 23 || offM > 59 {
					continue
				}
				tLoc = time.FixedZone("", sign*(offH*3600+offM*60))
			}
			t = time.Date(year, time.Month(month), day, hour, min, sec, 0, tLoc).In(loc)
		} else {
			t = time.Date(year, time.Month(month), day, allDay.Hour, allDay.Minute, 0, 0, loc)
		}
		dm := DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: isAllDay}
		if dm.AllDay {
			dm = attachNearbyTime(text, dm, loc)
		}
		cands = append(cands, dateCandidate{match: dm, priority: 10})
	}

	// 2. Numéricas completas DD/MM/YYYY, DD/MM/YY, DD.MM.YYYY, DD-MM-YYYY (prioridade 9)
	for _, idx := range sc.find(reDateFullNum) {
		s, e := idx[0], idx[1]
		sep1 := text[idx[4]:idx[5]]
		sep2 := text[idx[8]:idx[9]]
		if sep1 != sep2 {
			continue
		}
		if !isNumDateBoundary(text, s, e) {
			continue
		}
		p1, _ := strconv.Atoi(text[idx[2]:idx[3]])
		p2, _ := strconv.Atoi(text[idx[6]:idx[7]])
		yrRaw := text[idx[10]:idx[11]]
		if len(yrRaw) != 2 && len(yrRaw) != 4 {
			continue
		}
		year, _ := strconv.Atoi(yrRaw)
		if len(yrRaw) == 2 {
			year += 2000
		}
		day, month := p1, p2
		if sep1 == "/" && preferMDY {
			if p1 <= 12 && p2 <= 31 {
				month, day = p1, p2
			}
		}
		if !validYMD(year, month, day) {
			continue
		}
		t := time.Date(year, time.Month(month), day, allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 9})
	}

	// 3. PT-BR mês por extenso ou abreviado (prioridade 8)
	for _, idx := range sc.find(reDateMonthPT) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		day, _ := strconv.Atoi(text[idx[2]:idx[3]])
		mName := strings.ToLower(text[idx[4]:idx[5]])
		month, isAbbr := parseMonthPT(mName)
		if month == 0 || day < 1 || day > 31 {
			continue
		}
		hasYear := idx[6] >= 0
		hasDe := strings.Contains(strings.ToLower(text[idx[3]:idx[4]]), "de")
		// Abreviações curtas ("ago", "set", "out", "mar") sem "de" e sem ano são ambíguas.
		if isAbbr && !hasDe && !hasYear {
			continue
		}
		// Não consome ponto final de frase depois de mês por extenso.
		if !isAbbr && !hasYear && e > s && text[e-1] == '.' {
			e--
		}
		var year int
		if hasYear {
			year, _ = strconv.Atoi(text[idx[6]:idx[7]])
			if !validYMD(year, int(month), day) {
				continue
			}
		} else {
			y, ok := resolveYearForMonthDay(ref, month, day, !hasRetrospectivePrefix(text[:s]))
			if !ok {
				continue
			}
			year = y
		}
		t := time.Date(year, month, day, allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 8})
	}

	// 4. EN mês primeiro ("Dec 10", "December 10, 2026") (prioridade 8)
	for _, idx := range sc.find(reDateMonthENFirst) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		mName := strings.ToLower(text[idx[2]:idx[3]])
		month := parseMonthEN(mName)
		day, _ := strconv.Atoi(text[idx[4]:idx[5]])
		if month == 0 || day < 1 || day > 31 {
			continue
		}
		var year int
		if idx[6] >= 0 {
			year, _ = strconv.Atoi(text[idx[6]:idx[7]])
			if !validYMD(year, int(month), day) {
				continue
			}
		} else {
			y, ok := resolveYearForMonthDay(ref, month, day, !hasRetrospectivePrefix(text[:s]))
			if !ok {
				continue
			}
			year = y
		}
		t := time.Date(year, month, day, allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 8})
	}

	// 5. EN dia primeiro com ano ("10 December 2026") (prioridade 8)
	for _, idx := range sc.find(reDateMonthENSecond) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		day, _ := strconv.Atoi(text[idx[2]:idx[3]])
		mName := strings.ToLower(text[idx[4]:idx[5]])
		month := parseMonthEN(mName)
		year, _ := strconv.Atoi(text[idx[6]:idx[7]])
		if month == 0 || !validYMD(year, int(month), day) {
			continue
		}
		t := time.Date(year, month, day, allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 8})
	}

	// 6. Numérica curta DD/MM (prioridade 6)
	for _, idx := range sc.find(reDateShortSlash) {
		s, e := idx[0], idx[1]
		if !isNumDateBoundary(text, s, e) {
			continue
		}
		// Evita falsos positivos comuns como "24/7" ou frações ("parcela 2/6", "página 1/5").
		if text[s:e] == "24/7" || isFractionPrefix(text[:s]) {
			continue
		}
		p1, _ := strconv.Atoi(text[idx[2]:idx[3]])
		p2, _ := strconv.Atoi(text[idx[4]:idx[5]])
		day, month := p1, p2
		if preferMDY && p1 <= 12 && p2 <= 31 {
			month, day = p1, p2
		}
		if month < 1 || month > 12 || day < 1 || day > 31 {
			continue
		}
		year, ok := resolveYearForMonthDay(ref, time.Month(month), day, !hasRetrospectivePrefix(text[:s]))
		if !ok {
			continue
		}
		t := time.Date(year, time.Month(month), day, allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 6})
	}

	// 7. Relativas de duração: dias úteis (prioridade 7)
	for _, idx := range sc.find(reRelBizDays) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		nStr := firstNonEmptyGroup(text, idx, 2, 4)
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 365 {
			continue
		}
		target := addBusinessDaysBR(ref, n)
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 7})
	}

	// 8. Relativas de duração: horas (prioridade 7)
	for _, idx := range sc.find(reRelHours) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		nStr := firstNonEmptyGroup(text, idx, 2, 4)
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 8760 {
			continue
		}
		t := ref.Add(time.Duration(n) * time.Hour).In(loc)
		cands = append(cands, dateCandidate{
			match:    DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: false, Relative: true},
			priority: 7,
		})
	}

	// 9. Relativas de duração: minutos (prioridade 7)
	for _, idx := range sc.find(reRelMinutes) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		nStr := firstNonEmptyGroup(text, idx, 2, 4)
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 525600 {
			continue
		}
		t := ref.Add(time.Duration(n) * time.Minute).In(loc)
		cands = append(cands, dateCandidate{
			match:    DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: false, Relative: true},
			priority: 7,
		})
	}

	// 10. Relativas de duração: dias corridos (prioridade 6)
	for _, idx := range sc.find(reRelDays) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		nStr := firstNonEmptyGroup(text, idx, 2, 4)
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 730 {
			continue
		}
		target := ref.AddDate(0, 0, n)
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 6})
	}

	// 11. Relativas de duração: semanas (prioridade 6)
	for _, idx := range sc.find(reRelWeeks) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		nStr := firstNonEmptyGroup(text, idx, 2, 4)
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 104 {
			continue
		}
		target := ref.AddDate(0, 0, n*7)
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 6})
	}

	// 12. Relativas nomeadas (hoje, amanhã, depois de amanhã, fim do mês, fim de semana) (prioridade 6)
	for _, idx := range sc.find(reRelNamed) {
		s, e := idx[2], idx[3]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		phrase := strings.ToLower(collapseSpaces(text[s:e]))
		var target time.Time
		switch {
		case strings.HasPrefix(phrase, "depois de amanh"), phrase == "day after tomorrow":
			target = ref.AddDate(0, 0, 2)
		case strings.HasPrefix(phrase, "amanh"), phrase == "tomorrow":
			target = ref.AddDate(0, 0, 1)
		case phrase == "hoje", phrase == "today":
			target = ref
		case strings.Contains(phrase, "mês") || strings.Contains(phrase, "mes") || strings.Contains(phrase, "month"):
			// Último dia do mês corrente de ref.
			target = time.Date(ref.Year(), ref.Month()+1, 0, 0, 0, 0, 0, loc)
		case strings.Contains(phrase, "semana") || strings.Contains(phrase, "weekend"):
			// Próximo sábado (ou hoje se já for sábado ou domingo, salvo "próximo"/"que vem"/"next").
			strictFuture := strings.Contains(phrase, "próxim") || strings.Contains(phrase, "proxim") ||
				strings.Contains(phrase, "que vem") || strings.Contains(phrase, "next")
			switch ref.Weekday() {
			case time.Saturday:
				if strictFuture {
					target = ref.AddDate(0, 0, 7)
				} else {
					target = ref
				}
			case time.Sunday:
				if strictFuture {
					target = ref.AddDate(0, 0, 6)
				} else {
					target = ref
				}
			default:
				diff := int(time.Saturday) - int(ref.Weekday())
				target = ref.AddDate(0, 0, diff)
			}
		default:
			continue
		}
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 6})
	}

	// 13. Dias da semana PT-BR (prioridade 5)
	for _, idx := range sc.find(reWeekdayPT) {
		s, e := idx[2], idx[3]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		prefix := ""
		if idx[4] >= 0 {
			prefix = strings.ToLower(collapseSpaces(text[idx[4]:idx[5]]))
		}
		wdRaw := strings.ToLower(text[idx[6]:idx[7]])
		hasQueVem := idx[8] >= 0
		hasFeira := strings.HasSuffix(wdRaw, "-feira")

		wd, ok := parseWeekdayPT(wdRaw)
		if !ok {
			continue
		}
		// Evita falsos positivos como "segunda via", "quarta parcela", "quinta etapa":
		// exige -feira, prefixo temporal, "que vem", sábado/domingo ou hora logo depois,
		// e descarta ordinais seguidos de substantivos comuns ("segunda via", "na segunda parcela").
		isSatSun := wd == time.Saturday || wd == time.Sunday
		if !hasFeira && !hasQueVem && !isSatSun && isOrdinalFollowup(text[e:]) {
			continue
		}
		hasTime := hasNearbyTimeAfter(text, e)
		if !hasFeira && prefix == "" && !hasQueVem && !isSatSun && !hasTime {
			continue
		}
		strictFuture := hasQueVem || strings.Contains(prefix, "próxim") || strings.Contains(prefix, "proxim")
		target := nextWeekday(ref, wd, strictFuture)
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 5})
	}

	// 14. Dias da semana EN (prioridade 5)
	for _, idx := range sc.find(reWeekdayEN) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		prefix := strings.ToLower(text[idx[2]:idx[3]])
		wdRaw := strings.ToLower(text[idx[4]:idx[5]])
		wd, ok := parseWeekdayEN(wdRaw)
		if !ok {
			continue
		}
		strictFuture := prefix == "next"
		target := nextWeekday(ref, wd, strictFuture)
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 5})
	}

	// 15. "dia D" (o próximo dia D a partir da referência) (prioridade 4)
	for _, idx := range sc.find(reDiaOnly) {
		s, e := idx[0], idx[1]
		if !isAlphaNumBoundary(text, s, e) {
			continue
		}
		// Se logo depois vier separador de data numérica (ex.: "dia 10/12",
		// "dia 10.12.2026", "dia 10-12-2026"), deixa o padrão mais específico ganhar
		// sem bloquear pontuação de fim de frase (ex.: "dia 10.").
		if e < len(text) && (text[e] == '/' || ((text[e] == '.' || text[e] == '-') && e+1 < len(text) && isASCIIDigit(text[e+1]))) {
			continue
		}
		day, _ := strconv.Atoi(text[idx[2]:idx[3]])
		if day < 1 || day > 31 {
			continue
		}
		target, ok := nextDayOfMonth(ref, day)
		if !ok {
			continue
		}
		t := time.Date(target.Year(), target.Month(), target.Day(), allDay.Hour, allDay.Minute, 0, 0, loc)
		dm := attachNearbyTime(text, DateMatch{Start: s, End: e, Quote: text[s:e], Time: t, AllDay: true, Relative: true}, loc)
		cands = append(cands, dateCandidate{match: dm, priority: 4})
	}

	res := resolveOverlaps(cands)
	for i := range res {
		res[i].Quote = rawText[res[i].Start:res[i].End]
	}
	return res
}

// AnchorDeadline valida um prazo vindo do LLM contra o texto do e-mail:
//  1. d.SourceQuote existe no texto após NFC, minúsculas e espaços colapsados;
//  2. ExtractDates na citação produz uma data no mesmo dia de calendário (em loc)
//     que d.DueAt, e dentro de ±1h quando a citação contém hora;
//  3. a data é plausível (≤ 2 anos à frente e ≥ 30 dias antes do e-mail, salvo
//     quando a citação contiver "vencid").
//
// Devolve o prazo normalizado com a data reextraída e true se aceito.
func AnchorDeadline(text string, d core.Deadline, emailDate time.Time, loc *time.Location) (core.Deadline, bool) {
	loc = resolveLocation(loc)
	if emailDate.IsZero() || d.DueAt.IsZero() {
		return d, false
	}
	normQuote := normalizeForAnchor(d.SourceQuote)
	if normQuote == "" {
		return d, false
	}
	normText := normalizeForAnchor(text)
	if !strings.Contains(normText, normQuote) {
		return d, false
	}

	nfcQuote := strings.TrimSpace(norm.NFC.String(d.SourceQuote))
	matches := ExtractDatesWithOptions(nfcQuote, emailDate, loc, DateOptions{
		PreferMDY: isEnglishText(text),
	})
	if len(matches) == 0 {
		return d, false
	}

	dueLocal := d.DueAt.In(loc)
	refLocal := emailDate.In(loc)
	maxFuture := refLocal.AddDate(2, 0, 0)
	minPast := refLocal.AddDate(0, 0, -30)
	allowOverdue := strings.Contains(normQuote, "vencid")

	var chosen *DateMatch
	for i := range matches {
		m := &matches[i]
		ml := m.Time.In(loc)
		if ml.Year() != dueLocal.Year() || ml.Month() != dueLocal.Month() || ml.Day() != dueLocal.Day() {
			continue
		}
		if !m.AllDay {
			diff := ml.Sub(dueLocal)
			if diff < 0 {
				diff = -diff
			}
			if diff > time.Hour {
				continue
			}
		}
		if ml.After(maxFuture) {
			continue
		}
		if ml.Before(minPast) && !allowOverdue {
			continue
		}
		if chosen == nil || (chosen.AllDay && !m.AllDay) {
			chosen = m
		}
	}
	if chosen == nil {
		return d, false
	}

	out := d
	out.DueAt = chosen.Time.In(loc)
	out.AllDay = chosen.AllDay
	out.SourceQuote = nfcQuote
	if out.Status == "" {
		out.Status = core.DeadlineOpen
	}
	if !out.Kind.Valid() {
		out.Kind = core.DeadlineOutro
	}
	return out, true
}

// normalizeForAnchor aplica NFC, minúsculas e colapso de espaços.
func normalizeForAnchor(s string) string {
	if s == "" {
		return ""
	}
	return collapseSpaces(strings.ToLower(norm.NFC.String(s)))
}

// attachNearbyTime procura uma hora logo após (ou imediatamente antes de) um
// DateMatch AllDay e, se encontrar, ajusta Time, AllDay=false, Start/End e Quote.
func attachNearbyTime(text string, dm DateMatch, loc *time.Location) DateMatch {
	if !dm.AllDay {
		return dm
	}
	// Tenta logo depois da data: ex. "amanhã às 14h", "10/12 14:30", "Dec 10 at 2pm".
	if endPos, h, m, ok := matchTimeAfter(text, dm.End); ok {
		dm.End = endPos
		dm.Quote = text[dm.Start:dm.End]
		dm.Time = time.Date(dm.Time.Year(), dm.Time.Month(), dm.Time.Day(), h, m, 0, 0, loc)
		dm.AllDay = false
		return dm
	}
	// Tenta imediatamente antes da data: ex. "às 14h de amanhã", "às 9h do dia 10".
	if dm.Start > 0 {
		winStart := dm.Start - 40
		if winStart < 0 {
			winStart = 0
		}
		if winStart > 0 {
			// Avança até início de runa UTF-8 válida e pula eventual palavra cortada no início da janela.
			for winStart < dm.Start && !utf8.RuneStart(text[winStart]) {
				winStart++
			}
			for winStart < dm.Start {
				r, size := utf8.DecodeRuneInString(text[winStart:dm.Start])
				if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
					break
				}
				winStart += size
			}
		}
		head := text[winStart:dm.Start]
		if idx := reTimeBefore.FindStringSubmatchIndex(head); idx != nil {
			absStart := winStart + idx[2]
			if isStartBoundary(text, absStart) {
				if h, m, ok := parseTimeGroups(head, idx, 4); ok {
					dm.Start = absStart
					dm.Quote = text[dm.Start:dm.End]
					dm.Time = time.Date(dm.Time.Year(), dm.Time.Month(), dm.Time.Day(), h, m, 0, 0, loc)
					dm.AllDay = false
					return dm
				}
			}
		}
	}
	return dm
}

func matchTimeAfter(text string, pos int) (endPos, hour, min int, ok bool) {
	if pos >= len(text) {
		return 0, 0, 0, false
	}
	tail := text[pos:]
	// Exige separador antes da hora (não pode colar direto em letra/dígito, salvo 'T'/'t').
	firstR, _ := utf8.DecodeRuneInString(tail)
	if (unicode.IsLetter(firstR) || unicode.IsDigit(firstR)) && firstR != 'T' && firstR != 't' {
		return 0, 0, 0, false
	}
	idx := reTimeAfter.FindStringSubmatchIndex(tail)
	if idx == nil {
		return 0, 0, 0, false
	}
	endPos = pos + idx[1]
	if !isEndBoundary(text, endPos) {
		return 0, 0, 0, false
	}
	hour, min, ok = parseTimeGroups(tail, idx, 2)
	if !ok {
		return 0, 0, 0, false
	}
	return endPos, hour, min, true
}

func hasNearbyTimeAfter(text string, pos int) bool {
	_, _, _, ok := matchTimeAfter(text, pos)
	return ok
}

func isStartBoundary(s string, start int) bool {
	if start <= 0 {
		return true
	}
	r, _ := utf8.DecodeLastRuneInString(s[:start])
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

func isEndBoundary(s string, end int) bool {
	if end >= len(s) {
		return true
	}
	r, _ := utf8.DecodeRuneInString(s[end:])
	return !unicode.IsLetter(r) && !unicode.IsDigit(r)
}

var ordinalFollowups = map[string]struct{}{
	"via": {}, "parcela": {}, "opção": {}, "opcao": {}, "parte": {},
	"etapa": {}, "tentativa": {}, "chance": {}, "vez": {}, "fase": {},
	"dose": {}, "linha": {}, "página": {}, "pagina": {}, "ordem": {},
	"instância": {}, "instancia": {}, "chamada": {}, "metade": {},
	"fatura": {}, "conta": {}, "nota": {}, "opinião": {}, "opiniao": {},
}

func isOrdinalFollowup(tail string) bool {
	trimmed := strings.TrimLeft(tail, " \t")
	if len(trimmed) == len(tail) || trimmed == "" {
		return false
	}
	tok := reWordToken.FindString(trimmed)
	if tok == "" {
		return false
	}
	_, ok := ordinalFollowups[strings.ToLower(tok)]
	return ok
}

var fractionPrefixes = map[string]struct{}{
	"parcela": {}, "parcelas": {}, "parc": {},
	"etapa": {}, "etapas": {}, "passo": {},
	"página": {}, "pagina": {}, "pg": {}, "pág": {}, "pag": {},
	"item": {}, "parte": {}, "módulo": {}, "modulo": {},
	"episódio": {}, "episodio": {}, "capítulo": {}, "capitulo": {},
	"questão": {}, "questao": {}, "nota": {}, "installment": {}, "page": {}, "step": {},
}

func isFractionPrefix(before string) bool {
	trimmed := strings.TrimRight(before, " \t.:#")
	if trimmed == "" {
		return false
	}
	// Extrai a última palavra antes da fração.
	end := len(trimmed)
	start := end
	for start > 0 {
		r, size := utf8.DecodeLastRuneInString(trimmed[:start])
		if !unicode.IsLetter(r) {
			break
		}
		start -= size
	}
	if start == end {
		return false
	}
	_, ok := fractionPrefixes[strings.ToLower(trimmed[start:end])]
	return ok
}

// parseTimeGroups extrai hora e minuto dos 8 grupos de captura de reTimeAfter / reTimeBefore.
func parseTimeGroups(s string, idx []int, base int) (int, int, bool) {
	// Grupo A (AM/PM): base, base+2, base+4
	if idx[base] >= 0 {
		h, _ := strconv.Atoi(s[idx[base]:idx[base+1]])
		m := 0
		if idx[base+2] >= 0 {
			m, _ = strconv.Atoi(s[idx[base+2]:idx[base+3]])
		}
		ampm := strings.ToLower(s[idx[base+4]:idx[base+5]])
		if h < 1 || h > 12 || m < 0 || m > 59 {
			return 0, 0, false
		}
		if ampm == "am" {
			if h == 12 {
				h = 0
			}
		} else {
			if h < 12 {
				h += 12
			}
		}
		return h, m, true
	}
	// Grupo B (14h / 14h30): base+6, base+8
	if idx[base+6] >= 0 {
		h, _ := strconv.Atoi(s[idx[base+6]:idx[base+7]])
		m := 0
		if idx[base+8] >= 0 {
			m, _ = strconv.Atoi(s[idx[base+8]:idx[base+9]])
		}
		if h < 0 || h > 23 || m < 0 || m > 59 {
			return 0, 0, false
		}
		return h, m, true
	}
	// Grupo C (14:30 / 2:30 pm): base+10, base+12, base+14
	if idx[base+10] >= 0 {
		h, _ := strconv.Atoi(s[idx[base+10]:idx[base+11]])
		m, _ := strconv.Atoi(s[idx[base+12]:idx[base+13]])
		if m < 0 || m > 59 {
			return 0, 0, false
		}
		if idx[base+14] >= 0 {
			suf := strings.ToLower(s[idx[base+14]:idx[base+15]])
			if suf == "am" || suf == "pm" {
				if h < 1 || h > 12 {
					return 0, 0, false
				}
				if suf == "am" && h == 12 {
					h = 0
				} else if suf == "pm" && h < 12 {
					h += 12
				}
				return h, m, true
			}
		}
		if h < 0 || h > 23 {
			return 0, 0, false
		}
		return h, m, true
	}
	return 0, 0, false
}

// resolveOverlaps escolhe os candidatos não sobrepostos preferindo maior
// prioridade e maior extensão, e devolve o resultado ordenado por Start.
func resolveOverlaps(cands []dateCandidate) []DateMatch {
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].priority != cands[j].priority {
			return cands[i].priority > cands[j].priority
		}
		li := cands[i].match.End - cands[i].match.Start
		lj := cands[j].match.End - cands[j].match.Start
		if li != lj {
			return li > lj
		}
		return cands[i].match.Start < cands[j].match.Start
	})

	var accepted []DateMatch
	for _, c := range cands {
		overlaps := false
		for _, a := range accepted {
			if c.match.Start < a.End && a.Start < c.match.End {
				overlaps = true
				break
			}
		}
		if !overlaps {
			accepted = append(accepted, c.match)
		}
	}
	sort.Slice(accepted, func(i, j int) bool {
		return accepted[i].Start < accepted[j].Start
	})
	return accepted
}

func validYMD(year, month, day int) bool {
	if year < 1900 || year > 2100 || month < 1 || month > 12 || day < 1 {
		return false
	}
	return day <= daysInMonth(year, time.Month(month))
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// resolveYearForMonthDay resolve o ano de uma data sem ano (ex.: "10/12", "05/01").
// Se allowWrap for true e a data no ano de ref ficou mais de 30 dias no passado,
// avança para ref.Year()+1. Com prefixo retrospectivo (allowWrap=false), mantém
// o ano corrente quando a data já passou.
func resolveYearForMonthDay(ref time.Time, month time.Month, day int, allowWrap bool) (int, bool) {
	y := ref.Year()
	if day <= daysInMonth(y, month) {
		cand := time.Date(y, month, day, 0, 0, 0, 0, ref.Location())
		refDay := time.Date(ref.Year(), ref.Month(), ref.Day(), 0, 0, 0, 0, ref.Location())
		if !allowWrap || !cand.Before(refDay.AddDate(0, 0, -30)) {
			return y, true
		}
		if day <= daysInMonth(y+1, month) {
			return y + 1, true
		}
		return y, true
	}
	// Ex.: 29/02 em ano não bissexto — tenta o próximo ano se válido.
	if allowWrap && day <= daysInMonth(y+1, month) {
		return y + 1, true
	}
	return 0, false
}

var forwardBeforeEmWords = map[string]struct{}{
	"vence": {}, "vencem": {}, "vencerá": {}, "vencera": {}, "vencimento": {},
	"pagar": {}, "pague": {},
	"entrega": {}, "prevista": {}, "previsto": {}, "chega": {}, "chegará": {}, "chegara": {},
	"reunião": {}, "reuniao": {}, "consulta": {}, "encontro": {}, "entrevista": {},
	"agendada": {}, "agendado": {}, "agendamento": {}, "marcada": {}, "marcado": {},
	"expira": {}, "expiram": {}, "expirará": {}, "expirara": {},
	"renova": {}, "renovada": {}, "renovado": {}, "renovar": {}, "renove": {}, "renovação": {}, "renovacao": {},
	"reajuste": {}, "começa": {}, "comeca": {}, "começará": {}, "comecara": {},
	"inicia": {}, "iniciará": {}, "iniciara": {}, "ocorre": {}, "ocorrerá": {}, "ocorrera": {},
	"será": {}, "sera": {}, "abre": {}, "abrirá": {}, "abrira": {},
	"encerra": {}, "encerram": {}, "termina": {}, "terminam": {},
	"prazo": {}, "limite": {}, "entrada": {}, "embarque": {}, "voo": {}, "viagem": {},
	"evento": {}, "prova": {}, "aula": {}, "compensação": {}, "compensacao": {},
	"disponível": {}, "disponivel": {}, "válido": {}, "valido": {}, "válida": {}, "valida": {},
}

// hasRetrospectivePrefix informa se o trecho imediatamente anterior a uma data
// sem ano traz um prefixo retrospectivo ("em", "desde", "referente a"), caso
// em que uma data já passada não deve avançar para o ano seguinte.
func hasRetrospectivePrefix(before string) bool {
	if before == "" {
		return false
	}
	tail := before
	if len(tail) > 64 {
		tail = tail[len(tail)-64:]
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
	}
	if idx := strings.LastIndexAny(tail, "\n\r;!?"); idx >= 0 {
		tail = tail[idx+1:]
	}
	low := strings.ToLower(strings.TrimRight(tail, " \t:-–—"))
	if low == "" {
		return false
	}
	if hasWordSuffix(low, "desde") || hasWordSuffix(low, "desde o dia") || hasWordSuffix(low, "desde dia") || hasWordSuffix(low, "since") {
		return true
	}
	if hasWordSuffix(low, "referente a") || hasWordSuffix(low, "referente ao") || hasWordSuffix(low, "referente ao dia") ||
		hasWordSuffix(low, "ref.") || hasWordSuffix(low, "ref") {
		return true
	}
	var rest string
	switch {
	case hasWordSuffix(low, "no dia"):
		rest = low[:len(low)-len("no dia")]
	case hasWordSuffix(low, "em dia"):
		rest = low[:len(low)-len("em dia")]
	case hasWordSuffix(low, "em"):
		rest = low[:len(low)-len("em")]
	default:
		return false
	}
	prev := lastWord(rest)
	if prev == "" {
		return true
	}
	_, isForward := forwardBeforeEmWords[prev]
	return !isForward
}

func hasWordSuffix(s, suffix string) bool {
	if !strings.HasSuffix(s, suffix) {
		return false
	}
	return isStartBoundary(s, len(s)-len(suffix))
}

func lastWord(s string) string {
	s = strings.TrimRight(s, " \t,:;-–—")
	if s == "" {
		return ""
	}
	end := len(s)
	start := end
	for start > 0 {
		r, size := utf8.DecodeLastRuneInString(s[:start])
		if !unicode.IsLetter(r) {
			break
		}
		start -= size
	}
	return s[start:end]
}

// nextDayOfMonth encontra o próximo dia D >= data de ref. Em meses curtos
// (ex.: "dia 31" em novembro), avança até o próximo mês que possua o dia D.
func nextDayOfMonth(ref time.Time, day int) (time.Time, bool) {
	if day < 1 || day > 31 {
		return time.Time{}, false
	}
	y, m := ref.Year(), ref.Month()
	if day < ref.Day() {
		m++
		if m > time.December {
			m = time.January
			y++
		}
	}
	for range 12 {
		if day <= daysInMonth(y, m) {
			return time.Date(y, m, day, 0, 0, 0, 0, ref.Location()), true
		}
		m++
		if m > time.December {
			m = time.January
			y++
		}
	}
	return time.Time{}, false
}

// nextWeekday devolve a próxima ocorrência de target a partir de ref.
// Quando strictFuture é true ("próxima quarta", "quarta que vem", "next Wednesday"),
// se ref já cair no mesmo dia da semana, avança 7 dias.
func nextWeekday(ref time.Time, target time.Weekday, strictFuture bool) time.Time {
	diff := (int(target) - int(ref.Weekday()) + 7) % 7
	if diff == 0 && strictFuture {
		diff = 7
	}
	return ref.AddDate(0, 0, diff)
}

// addBusinessDaysBR soma n dias úteis a ref, pulando sábados, domingos, os
// feriados nacionais fixos do Brasil e a Sexta-feira Santa.
func addBusinessDaysBR(ref time.Time, n int) time.Time {
	cur := ref
	added := 0
	for added < n {
		cur = cur.AddDate(0, 0, 1)
		if isBusinessDayBR(cur) {
			added++
		}
	}
	return cur
}

func isBusinessDayBR(t time.Time) bool {
	wd := t.Weekday()
	if wd == time.Saturday || wd == time.Sunday {
		return false
	}
	return !isBrazilianNationalHoliday(t.Year(), t.Month(), t.Day())
}

// isBrazilianNationalHoliday verifica os feriados nacionais fixos do Brasil
// (incluindo 20/11, Lei 14.759/2023) e a Sexta-feira Santa (Páscoa - 2 dias).
func isBrazilianNationalHoliday(year int, month time.Month, day int) bool {
	switch {
	case month == time.January && day == 1: // Confraternização Universal
		return true
	case month == time.April && day == 21: // Tiradentes
		return true
	case month == time.May && day == 1: // Dia do Trabalho
		return true
	case month == time.September && day == 7: // Independência do Brasil
		return true
	case month == time.October && day == 12: // Nossa Senhora Aparecida
		return true
	case month == time.November && day == 2: // Finados
		return true
	case month == time.November && day == 15: // Proclamação da República
		return true
	case month == time.November && day == 20: // Dia Nacional de Zumbi e da Consciência Negra
		return true
	case month == time.December && day == 25: // Natal
		return true
	}
	em, ed := easterSunday(year)
	goodFriday := time.Date(year, em, ed, 0, 0, 0, 0, time.UTC).AddDate(0, 0, -2)
	return month == goodFriday.Month() && day == goodFriday.Day()
}

// easterSunday calcula o domingo de Páscoa gregoriano (algoritmo de Meeus/Jones/Butcher).
func easterSunday(year int) (time.Month, int) {
	a := year % 19
	b := year / 100
	c := year % 100
	d := b / 4
	e := b % 4
	f := (b + 8) / 25
	g := (b - f + 1) / 3
	h := (19*a + b - d - g + 15) % 30
	i := c / 4
	k := c % 4
	l := (32 + 2*e + 2*i - h - k) % 7
	m := (a + 11*h + 22*l) / 451
	month := (h + l - 7*m + 114) / 31
	day := ((h + l - 7*m + 114) % 31) + 1
	return time.Month(month), day
}

func parseMonthPT(s string) (time.Month, bool) {
	switch s {
	case "janeiro":
		return time.January, false
	case "jan":
		return time.January, true
	case "fevereiro":
		return time.February, false
	case "fev":
		return time.February, true
	case "março", "marco":
		return time.March, false
	case "mar":
		return time.March, true
	case "abril":
		return time.April, false
	case "abr":
		return time.April, true
	case "maio":
		return time.May, false
	case "mai":
		return time.May, true
	case "junho":
		return time.June, false
	case "jun":
		return time.June, true
	case "julho":
		return time.July, false
	case "jul":
		return time.July, true
	case "agosto":
		return time.August, false
	case "ago":
		return time.August, true
	case "setembro":
		return time.September, false
	case "set":
		return time.September, true
	case "outubro":
		return time.October, false
	case "out":
		return time.October, true
	case "novembro":
		return time.November, false
	case "nov":
		return time.November, true
	case "dezembro":
		return time.December, false
	case "dez":
		return time.December, true
	}
	return 0, false
}

func parseMonthEN(s string) time.Month {
	switch s {
	case "january", "jan":
		return time.January
	case "february", "feb":
		return time.February
	case "march", "mar":
		return time.March
	case "april", "apr":
		return time.April
	case "may":
		return time.May
	case "june", "jun":
		return time.June
	case "july", "jul":
		return time.July
	case "august", "aug":
		return time.August
	case "september", "sept", "sep":
		return time.September
	case "october", "oct":
		return time.October
	case "november", "nov":
		return time.November
	case "december", "dec":
		return time.December
	}
	return 0
}

func parseWeekdayPT(s string) (time.Weekday, bool) {
	s = strings.TrimSuffix(s, "-feira")
	switch s {
	case "domingo":
		return time.Sunday, true
	case "segunda":
		return time.Monday, true
	case "terça", "terca":
		return time.Tuesday, true
	case "quarta":
		return time.Wednesday, true
	case "quinta":
		return time.Thursday, true
	case "sexta":
		return time.Friday, true
	case "sábado", "sabado":
		return time.Saturday, true
	}
	return 0, false
}

func parseWeekdayEN(s string) (time.Weekday, bool) {
	switch s {
	case "sunday", "sun":
		return time.Sunday, true
	case "monday", "mon":
		return time.Monday, true
	case "tuesday", "tue", "tues":
		return time.Tuesday, true
	case "wednesday", "wed":
		return time.Wednesday, true
	case "thursday", "thu", "thur", "thurs":
		return time.Thursday, true
	case "friday", "fri":
		return time.Friday, true
	case "saturday", "sat":
		return time.Saturday, true
	}
	return 0, false
}

func firstNonEmptyGroup(text string, idx []int, offsets ...int) string {
	for _, o := range offsets {
		if o+1 < len(idx) && idx[o] >= 0 {
			return text[idx[o]:idx[o+1]]
		}
	}
	return ""
}

// isAlphaNumBoundary garante que [start:end] não começa nem termina no meio de
// uma palavra ou número Unicode.
func isAlphaNumBoundary(s string, start, end int) bool {
	if start > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	if end < len(s) {
		r, _ := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// isNumDateBoundary evita casar datas numéricas dentro de números maiores,
// URLs de versão ou IPs (ex.: "10.12.2026.1", "v1.2.3").
func isNumDateBoundary(s string, start, end int) bool {
	if !isAlphaNumBoundary(s, start, end) {
		return false
	}
	if start > 0 {
		prev := s[start-1]
		if prev == '/' || prev == '.' {
			return false
		}
		if prev == '-' && start >= 2 && isASCIIDigit(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		next := s[end]
		if next == '/' {
			return false
		}
		if (next == '.' || next == '-') && end+1 < len(s) && isASCIIDigit(s[end+1]) {
			return false
		}
	}
	return true
}

var (
	ptMarkers = map[string]struct{}{
		"vencimento": {}, "vence": {}, "fatura": {}, "boleto": {}, "pagamento": {},
		"pagar": {}, "amanhã": {}, "amanha": {}, "hoje": {}, "próxima": {}, "proxima": {},
		"próximo": {}, "proximo": {}, "reunião": {}, "reuniao": {}, "entrega": {},
		"prezado": {}, "prezada": {}, "olá": {}, "ola": {}, "obrigado": {}, "obrigada": {},
		"atenciosamente": {}, "seu": {}, "sua": {}, "para": {}, "não": {}, "nao": {},
		"você": {}, "voce": {}, "até": {}, "ate": {}, "dias": {}, "úteis": {}, "uteis": {},
		"confirme": {}, "segue": {}, "anexo": {}, "conta": {}, "pedido": {}, "prazo": {},
		"janeiro": {}, "fevereiro": {}, "março": {}, "marco": {}, "abril": {}, "maio": {},
		"junho": {}, "julho": {}, "agosto": {}, "setembro": {}, "outubro": {}, "novembro": {},
		"dezembro": {}, "segunda": {}, "terça": {}, "terca": {}, "quarta": {}, "quinta": {},
		"sexta": {}, "sábado": {}, "sabado": {}, "domingo": {},
	}
	enMarkers = map[string]struct{}{
		"the": {}, "your": {}, "you": {}, "please": {}, "due": {}, "invoice": {},
		"payment": {}, "meeting": {}, "tomorrow": {}, "today": {}, "friday": {},
		"monday": {}, "tuesday": {}, "wednesday": {}, "thursday": {}, "saturday": {},
		"sunday": {}, "dear": {}, "regards": {}, "sincerely": {}, "thanks": {},
		"thank": {}, "delivery": {}, "order": {}, "shipment": {}, "expires": {},
		"renewal": {}, "reminder": {}, "confirm": {}, "reply": {}, "before": {},
		"until": {}, "next": {}, "this": {}, "with": {}, "from": {}, "have": {},
		"will": {}, "january": {}, "february": {}, "march": {}, "april": {},
		"june": {}, "july": {}, "august": {}, "september": {}, "october": {},
		"november": {}, "december": {}, "business": {}, "working": {}, "weekend": {},
	}
)

// isEnglishText estima se o texto está majoritariamente em inglês (usado para
// aceitar MM/DD/AAAA apenas em textos em inglês).
func isEnglishText(text string) bool {
	if text == "" {
		return false
	}
	// Limita a inspeção aos primeiros 2 KiB para manter custo O(1) em textos longos.
	sample := text
	if len(sample) > 2048 {
		sample = sample[:2048]
	}
	ptScore, enScore := 0, 0
	for _, r := range sample {
		switch r {
		case 'ã', 'Ã', 'õ', 'Õ', 'ç', 'Ç', 'ê', 'Ê', 'ô', 'Ô', 'â', 'Â':
			ptScore += 2
		}
	}
	for _, tok := range reWordToken.FindAllString(sample, 128) {
		w := strings.ToLower(tok)
		if _, ok := ptMarkers[w]; ok {
			ptScore++
		}
		if _, ok := enMarkers[w]; ok {
			enScore++
		}
	}
	if enScore == 0 {
		return false
	}
	if ptScore == 0 {
		return enScore >= 1
	}
	return enScore >= 2 && enScore > ptScore
}
