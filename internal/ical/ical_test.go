package ical

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/core"
)

func mustSaoPaulo(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatalf("carregar America/Sao_Paulo: %v", err)
	}
	return loc
}

func loadGoldenCRLF(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("ler golden %s: %v", name, err)
	}
	norm := strings.ReplaceAll(string(raw), "\r\n", "\n")
	return strings.ReplaceAll(norm, "\n", "\r\n")
}

func assertStrictCRLF(t *testing.T, data []byte) {
	t.Helper()
	if !bytes.HasSuffix(data, []byte("\r\n")) {
		t.Fatalf("saída .ics deve terminar com CRLF")
	}
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' && (i == 0 || data[i-1] != '\r') {
			t.Fatalf("LF solto na posição %d", i)
		}
		if data[i] == '\r' && (i+1 >= len(data) || data[i+1] != '\n') {
			t.Fatalf("CR solto na posição %d", i)
		}
	}
}

func TestFeedGolden(t *testing.T) {
	loc := mustSaoPaulo(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	amt := int64(124050)

	deadlines := []core.Deadline{
		{
			ID:          10,
			AccountID:   1,
			Kind:        core.DeadlinePagamento,
			Title:       "Fatura Nubank",
			DueAt:       time.Date(2026, 12, 10, 9, 0, 0, 0, loc),
			AllDay:      true,
			SourceQuote: "vence 10/12; pagar, ok\nlinha 2\\fim",
			AmountCents: &amt,
			Status:      core.DeadlineOpen,
		},
		{
			ID:        20,
			AccountID: 2,
			Kind:      core.DeadlineReuniao,
			Title:     "Reunião semanal",
			DueAt:     time.Date(2026, 12, 12, 14, 30, 0, 0, loc), // 17:30Z
			AllDay:    false,
			Status:    core.DeadlineOpen,
		},
		{
			ID:     30,
			Kind:   core.DeadlinePagamento,
			Title:  "Ja pago (deve ser ignorado)",
			DueAt:  time.Date(2026, 12, 15, 9, 0, 0, 0, loc),
			Status: core.DeadlineDone,
		},
		{
			ID:     40,
			Kind:   core.DeadlineOutro,
			Title:  "Descartado (deve ser ignorado)",
			DueAt:  time.Date(2026, 12, 16, 9, 0, 0, 0, loc),
			Status: core.DeadlineDismissed,
		},
	}

	t.Run("modo discreto padrao (golden)", func(t *testing.T) {
		got := Feed(deadlines, now)
		assertStrictCRLF(t, got)
		want := loadGoldenCRLF(t, "feed_discreet.golden.ics")
		if string(got) != want {
			t.Fatalf("Feed discreto divergiu do golden.\n--- GOT ---\n%s\n--- WANT ---\n%s", string(got), want)
		}
	})

	t.Run("modo completo (golden)", func(t *testing.T) {
		opt := DefaultOptions()
		opt.Discreet = false
		opt.Location = loc
		got := FeedWithOptions(deadlines, now, opt)
		assertStrictCRLF(t, got)
		want := loadGoldenCRLF(t, "feed_full.golden.ics")
		if string(got) != want {
			t.Fatalf("Feed completo divergiu do golden.\n--- GOT ---\n%s\n--- WANT ---\n%s", string(got), want)
		}
	})
}

func TestEscapeText(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: `simples`, want: `simples`},
		{in: `a\b;c,d`, want: `a\\b\;c\,d`},
		{in: "linha1\nlinha2\r\nlinha3\rlinha4", want: `linha1\nlinha2\nlinha3\nlinha4`},
		{in: "Reunião; 10,50\\obs\nfim", want: `Reunião\; 10\,50\\obs\nfim`},
	}
	for _, tc := range tests {
		if got := EscapeText(tc.in); got != tc.want {
			t.Errorf("EscapeText(%q) = %q, esperava %q", tc.in, got, tc.want)
		}
	}
}

func TestFoldLineUTF8And75Octets(t *testing.T) {
	cases := []struct {
		name string
		line string
	}{
		{
			name: "ascii longo",
			line: "SUMMARY:" + strings.Repeat("A", 200),
		},
		{
			name: "acentos pt-BR na fronteira dos 75 octetos",
			line: "SUMMARY:" + strings.Repeat("a", 66) + "ção" + strings.Repeat("é", 40),
		},
		{
			name: "emojis 4 bytes na fronteira dos 75 octetos",
			line: "SUMMARY:" + strings.Repeat("x", 65) + "🔥📅✅" + strings.Repeat("🚀", 30),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			folded := FoldLine(tc.line)
			parts := strings.Split(folded, "\r\n")
			if len(parts) < 2 {
				t.Fatalf("esperava dobra em múltiplas linhas, veio %d linha", len(parts))
			}
			for i, p := range parts {
				if len(p) > 75 {
					t.Errorf("linha %d tem %d octetos (> 75): %q", i, len(p), p)
				}
				if !utf8.ValidString(p) {
					t.Errorf("linha %d quebrou sequência UTF-8: %q", i, p)
				}
				if i > 0 && !strings.HasPrefix(p, " ") {
					t.Errorf("linha de continuação %d deve começar com espaço: %q", i, p)
				}
			}
			// Desdobrar deve restaurar exatamente a linha original.
			unfolded := strings.ReplaceAll(folded, "\r\n ", "")
			if unfolded != tc.line {
				t.Errorf("desdobramento divergiu:\n got: %q\nwant: %q", unfolded, tc.line)
			}
		})
	}
}

func TestFeedLongSummaryFoldsCleanly(t *testing.T) {
	loc := mustSaoPaulo(t)
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	dl := core.Deadline{
		ID:     77,
		Kind:   core.DeadlinePagamento,
		Title:  "Fatura muito longa com acentuação: renovação anual de domínio, certificado; cobrança automática 📅🔥",
		DueAt:  time.Date(2026, 12, 20, 12, 0, 0, 0, loc),
		Status: core.DeadlineOpen,
	}
	opt := DefaultOptions()
	opt.Discreet = false
	opt.Location = loc
	got := FeedWithOptions([]core.Deadline{dl}, now, opt)
	assertStrictCRLF(t, got)

	lines := strings.Split(strings.TrimSuffix(string(got), "\r\n"), "\r\n")
	for i, line := range lines {
		if len(line) > 75 {
			t.Errorf("linha %d excede 75 octetos (%d): %q", i+1, len(line), line)
		}
		if !utf8.ValidString(line) {
			t.Errorf("linha %d com UTF-8 inválido: %q", i+1, line)
		}
	}
}
