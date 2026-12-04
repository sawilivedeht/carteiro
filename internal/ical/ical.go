// Package ical gera feeds VCALENDAR (RFC 5545) dos prazos abertos do Carteiro.
package ical

import (
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

const (
	maxLineOctets = 75
	crlf          = "\r\n"
)

// Options configura a geração do feed .ics.
type Options struct {
	Discreet     bool
	Location     *time.Location
	AccountNames map[core.AccountID]string
	CalName      string
}

// DefaultOptions devolve as opções padrão do feed .ics (modo discreto ativo).
func DefaultOptions() Options {
	return Options{
		Discreet: true,
		Location: defaultLocation(),
		CalName:  "Carteiro — Prazos",
	}
}

func defaultLocation() *time.Location {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		return time.UTC
	}
	return loc
}

// Feed gera o .ics em RFC 5545 para os prazos abertos usando DefaultOptions.
func Feed(deadlines []core.Deadline, now time.Time) []byte {
	return FeedWithOptions(deadlines, now, DefaultOptions())
}

// FeedWithOptions gera o .ics em RFC 5545 com opções explícitas (discreto ou
// completo, fuso para eventos AllDay e nomes de conta).
func FeedWithOptions(deadlines []core.Deadline, now time.Time, opt Options) []byte {
	loc := opt.Location
	if loc == nil {
		loc = defaultLocation()
	}
	calName := strings.TrimSpace(opt.CalName)
	if calName == "" {
		calName = "Carteiro — Prazos"
	}
	dtStamp := now.UTC().Format("20060102T150405Z")

	var b strings.Builder
	writeLine := func(line string) {
		b.WriteString(FoldLine(line))
		b.WriteString(crlf)
	}

	writeLine("BEGIN:VCALENDAR")
	writeLine("VERSION:2.0")
	writeLine("PRODID:-//Carteiro//Prazos//PT")
	writeLine("CALSCALE:GREGORIAN")
	writeLine("METHOD:PUBLISH")
	writeLine("X-WR-CALNAME:" + EscapeText(calName))
	if tzName := strings.TrimSpace(loc.String()); tzName != "" {
		writeLine("X-WR-TIMEZONE:" + EscapeText(tzName))
	}

	for _, dl := range deadlines {
		if dl.Status == core.DeadlineDone || dl.Status == core.DeadlineDismissed {
			continue
		}
		if dl.Kind == core.DeadlineOutro && dl.Source == core.SourceHeuristic {
			continue
		}
		if dl.DueAt.IsZero() {
			continue
		}

		summary := formatSummary(dl, opt)
		escapedSummary := EscapeText(summary)

		writeLine("BEGIN:VEVENT")
		writeLine(fmt.Sprintf("UID:deadline-%d@carteiro", int64(dl.ID)))
		writeLine("DTSTAMP:" + dtStamp)
		if dl.AllDay {
			d := dl.DueAt.In(loc)
			writeLine("DTSTART;VALUE=DATE:" + d.Format("20060102"))
			writeLine("DTEND;VALUE=DATE:" + d.AddDate(0, 0, 1).Format("20060102"))
		} else {
			writeLine("DTSTART:" + dl.DueAt.UTC().Format("20060102T150405Z"))
			writeLine("DURATION:PT30M")
		}
		writeLine("SUMMARY:" + escapedSummary)
		if !opt.Discreet && strings.TrimSpace(dl.SourceQuote) != "" {
			writeLine("DESCRIPTION:" + EscapeText(dl.SourceQuote))
		}
		writeLine("CATEGORIES:" + EscapeText(kindLabel(dl.Kind)))

		writeLine("BEGIN:VALARM")
		writeLine("ACTION:DISPLAY")
		writeLine("TRIGGER:-P1D")
		writeLine("DESCRIPTION:" + EscapeText("Lembrete (1 dia): "+summary))
		writeLine("END:VALARM")

		writeLine("BEGIN:VALARM")
		writeLine("ACTION:DISPLAY")
		writeLine("TRIGGER:-PT3H")
		writeLine("DESCRIPTION:" + EscapeText("Lembrete (3 horas): "+summary))
		writeLine("END:VALARM")

		writeLine("END:VEVENT")
	}

	writeLine("END:VCALENDAR")
	return []byte(b.String())
}

// EscapeText escapa texto segundo RFC 5545 §3.3.11 (\ ; , \n).
func EscapeText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case ';':
			b.WriteString(`\;`)
		case ',':
			b.WriteString(`\,`)
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
			}
			b.WriteString(`\n`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// FoldLine dobra uma linha em 75 octetos segundo RFC 5545 §3.1 usando CRLF +
// espaço, sem nunca partir uma sequência UTF-8 multi-byte.
func FoldLine(line string) string {
	if len(line) <= maxLineOctets {
		return line
	}
	var b strings.Builder
	b.Grow(len(line) + (len(line)/74)*3)
	cur := 0
	for len(line) > 0 {
		r, size := utf8.DecodeRuneInString(line)
		if cur > 0 && cur+size > maxLineOctets {
			b.WriteString(crlf)
			b.WriteByte(' ')
			cur = 1
		}
		if r == utf8.RuneError && size == 1 {
			b.WriteByte(line[0])
		} else {
			b.WriteString(line[:size])
		}
		cur += size
		line = line[size:]
	}
	return b.String()
}

func formatSummary(dl core.Deadline, opt Options) string {
	if opt.Discreet {
		s := kindLabel(dl.Kind)
		if acct := strings.TrimSpace(opt.AccountNames[dl.AccountID]); acct != "" {
			s += " · " + acct
		}
		return s
	}
	s := strings.TrimSpace(dl.Title)
	if s == "" {
		s = kindLabel(dl.Kind)
	}
	if dl.AmountCents != nil {
		s += " (" + formatBRL(*dl.AmountCents) + ")"
	}
	return s
}

func kindLabel(k core.DeadlineKind) string {
	switch k {
	case core.DeadlinePagamento:
		return "Pagamento"
	case core.DeadlineRenovacao:
		return "Renovação"
	case core.DeadlineReuniao:
		return "Reunião"
	case core.DeadlineEntrega:
		return "Entrega"
	case core.DeadlineResposta:
		return "Resposta"
	default:
		return "Prazo"
	}
}

func formatBRL(cents int64) string {
	neg := cents < 0
	if neg {
		cents = -cents
	}
	reais := cents / 100
	centavos := cents % 100

	raw := fmt.Sprintf("%d", reais)
	var grouped strings.Builder
	rem := len(raw) % 3
	if rem > 0 {
		grouped.WriteString(raw[:rem])
	}
	for i := rem; i < len(raw); i += 3 {
		if grouped.Len() > 0 {
			grouped.WriteByte('.')
		}
		grouped.WriteString(raw[i : i+3])
	}
	if neg {
		return fmt.Sprintf("-R$ %s,%02d", grouped.String(), centavos)
	}
	return fmt.Sprintf("R$ %s,%02d", grouped.String(), centavos)
}

// Migrations existe por uniformidade; ical não tem tabelas.
func Migrations() []store.Migration { return nil }
