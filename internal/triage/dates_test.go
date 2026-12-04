package triage

import (
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

func mustSP(t testing.TB) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatalf("carregar America/Sao_Paulo: %v", err)
	}
	return loc
}

func TestExtractDates_Table(t *testing.T) {
	loc := mustSP(t)
	// Data de referência fixa: quarta-feira, 25/11/2026 10:00 -03:00.
	ref := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)
	if ref.Weekday() != time.Wednesday {
		t.Fatalf("esperava quarta-feira, obtive %v", ref.Weekday())
	}

	at := func(y int, m time.Month, d, h, min int) time.Time {
		return time.Date(y, m, d, h, min, 0, 0, loc)
	}

	tests := []struct {
		name     string
		text     string
		ref      time.Time // se zero, usa ref padrão
		wantNone bool
		wantTime time.Time
		allDay   bool
		relative bool
	}{
		// --- Absolutos numéricos pt-BR ---
		{name: "dd/mm/yyyy", text: "Vence em 10/12/2026.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "dd/mm/yy", text: "Prazo: 10/12/26", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "dd/mm mesmo ano", text: "Pagar em 10/12.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "vencimento dd/mm", text: "vencimento: 10/12", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "dd/mm virada de ano", text: "Fatura vence em 05/01.", wantTime: at(2027, 1, 5, 9, 0), allDay: true},
		{name: "dd/mm passado recente", text: "Fatura vencida em 20/11.", wantTime: at(2026, 11, 20, 9, 0), allDay: true},
		{name: "dd.mm.yyyy", text: "Data limite 10.12.2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "dd-mm-yyyy", text: "Agendado para 10-12-2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "iso yyyy-mm-dd", text: "Data: 2026-12-10", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "iso com hora local", text: "Início 2026-12-10T14:30:00-03:00", wantTime: at(2026, 12, 10, 14, 30), allDay: false},
		{name: "iso com hora UTC", text: "Início 2026-12-10T17:30:00Z", wantTime: at(2026, 12, 10, 14, 30), allDay: false},
		{name: "iso com espaco e hora", text: "Reunião 2026-12-10 15:45", wantTime: at(2026, 12, 10, 15, 45), allDay: false},
		{name: "ano bissexto 29/02/2028", text: "Contrato expira em 29/02/2028", wantTime: at(2028, 2, 29, 9, 0), allDay: true},
		{name: "pt-br 12/10/2026 e DD/MM", text: "Sua fatura vence em 12/10/2026", wantTime: at(2026, 10, 12, 9, 0), allDay: true},
		{name: "numerico puro 12/10/2026 padrao DD/MM", text: "12/10/2026", wantTime: at(2026, 10, 12, 9, 0), allDay: true},

		// --- Absolutos por extenso pt-BR ---
		{name: "extenso pt com ano", text: "Vence em 10 de dezembro de 2026.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "extenso pt sem ano", text: "Vence em 10 de dezembro.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "extenso pt 1o", text: "Pagar até 1º de dezembro.", wantTime: at(2026, 12, 1, 9, 0), allDay: true},
		{name: "extenso pt marco com cedilha", text: "Prazo: 15 de março de 2027", wantTime: at(2027, 3, 15, 9, 0), allDay: true},
		{name: "extenso pt marco sem cedilha", text: "Prazo: 15 de marco de 2027", wantTime: at(2027, 3, 15, 9, 0), allDay: true},
		{name: "extenso pt virada de ano", text: "Reajuste em 15 de janeiro.", wantTime: at(2027, 1, 15, 9, 0), allDay: true},
		{name: "abrev pt com de e ano", text: "Vence em 10 de dez de 2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "abrev pt com de sem ano", text: "Vence em 10 de dez", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "abrev pt com ponto e ano", text: "Entrega em 10 de dez. de 2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "abrev pt sem de com ano", text: "Data: 10 dez 2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},

		// --- "dia D", virada de mês/ano e "dia 31" em mês curto ---
		{name: "dia 10 proximo mes", text: "A fatura vence dia 10.", wantTime: at(2026, 12, 10, 9, 0), allDay: true, relative: true},
		{name: "dia 25 hoje", text: "Vencimento dia 25.", wantTime: at(2026, 11, 25, 9, 0), allDay: true, relative: true},
		{name: "dia 30 fim de novembro", text: "Pagar até dia 30.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "dia 31 em mes curto novembro", text: "Vence dia 31.", wantTime: at(2026, 12, 31, 9, 0), allDay: true, relative: true},
		{name: "dia 31 em fevereiro", text: "Vence dia 31.", ref: at(2026, 2, 10, 10, 0), wantTime: at(2026, 3, 31, 9, 0), allDay: true, relative: true},
		{name: "dia 29 em fevereiro nao bissexto", text: "Entrega dia 29.", ref: at(2026, 2, 10, 10, 0), wantTime: at(2026, 3, 29, 9, 0), allDay: true, relative: true},
		{name: "dia 10 virada de ano em dezembro", text: "Boleto vence dia 10.", ref: at(2026, 12, 25, 10, 0), wantTime: at(2027, 1, 10, 9, 0), allDay: true, relative: true},
		{name: "dia 1o virada de mes", text: "Aluguel dia 1º.", wantTime: at(2026, 12, 1, 9, 0), allDay: true, relative: true},
		{name: "dia 1o ascii virada de mes", text: "Aluguel dia 1o.", wantTime: at(2026, 12, 1, 9, 0), allDay: true, relative: true},
		{name: "dia 1 grau virada de mes", text: "Aluguel dia 1°.", wantTime: at(2026, 12, 1, 9, 0), allDay: true, relative: true},
		{name: "dia 10 ponto seguido de frase", text: "Vence dia 10. Obrigado.", wantTime: at(2026, 12, 10, 9, 0), allDay: true, relative: true},

		// --- Inglês ---
		{name: "en Dec 10", text: "Due Dec 10.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "en December 10, 2026", text: "Invoice due December 10, 2026.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "en Dec 10th 2026", text: "Meeting on Dec. 10th, 2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "en 10 December 2026", text: "Delivery on 10 December 2026", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "en Jan 5 virada de ano", text: "Renewal on Jan 5.", wantTime: at(2027, 1, 5, 9, 0), allDay: true},
		{name: "en MM/DD/YYYY", text: "Your invoice is due on 12/10/2026. Please pay on time.", wantTime: at(2026, 12, 10, 9, 0), allDay: true},
		{name: "en DD/MM inequivoco", text: "Your package arrives on 25/12/2026.", wantTime: at(2026, 12, 25, 9, 0), allDay: true},
		{name: "en tomorrow", text: "Please reply tomorrow.", wantTime: at(2026, 11, 26, 9, 0), allDay: true, relative: true},
		{name: "en today", text: "Due today.", wantTime: at(2026, 11, 25, 9, 0), allDay: true, relative: true},
		{name: "en day after tomorrow", text: "Meeting day after tomorrow.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "en by Friday", text: "Send the report by Friday.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "en next Tuesday virada mes", text: "Call scheduled for next Tuesday.", wantTime: at(2026, 12, 1, 9, 0), allDay: true, relative: true},
		{name: "en next Wednesday +7d", text: "Let us meet next Wednesday.", wantTime: at(2026, 12, 2, 9, 0), allDay: true, relative: true},
		{name: "en in 2 days", text: "Your subscription expires in 2 days.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "en in 48 hours", text: "Link expires in 48 hours.", wantTime: at(2026, 11, 27, 10, 0), allDay: false, relative: true},
		{name: "en in 3 business days", text: "Refund arrives in 3 business days.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "en end of the month", text: "Submit expenses by the end of the month.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "en this weekend", text: "Maintenance this weekend.", wantTime: at(2026, 11, 28, 9, 0), allDay: true, relative: true},

		// --- Relativos pt-BR ---
		{name: "hoje", text: "Pagar hoje sem multa.", wantTime: at(2026, 11, 25, 9, 0), allDay: true, relative: true},
		{name: "amanha com til", text: "A fatura vence amanhã.", wantTime: at(2026, 11, 26, 9, 0), allDay: true, relative: true},
		{name: "amanha sem til", text: "A fatura vence amanha.", wantTime: at(2026, 11, 26, 9, 0), allDay: true, relative: true},
		{name: "depois de amanha", text: "Entrega depois de amanhã.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "ate sexta", text: "Confirme até sexta.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "ate sexta-feira", text: "Enviar documentos até sexta-feira.", wantTime: at(2026, 11, 27, 9, 0), allDay: true, relative: true},
		{name: "ate quarta mesmo dia", text: "Responder até quarta.", wantTime: at(2026, 11, 25, 9, 0), allDay: true, relative: true},
		{name: "na proxima terca virada de mes", text: "Reunião na próxima terça.", wantTime: at(2026, 12, 1, 9, 0), allDay: true, relative: true},
		{name: "na proxima quarta +7d", text: "Consulta na próxima quarta.", wantTime: at(2026, 12, 2, 9, 0), allDay: true, relative: true},
		{name: "proxima quarta apos palavra terminada em a", text: "Consulta próxima quarta.", wantTime: at(2026, 12, 2, 9, 0), allDay: true, relative: true},
		{name: "proximo sabado apos palavra terminada em no", text: "Retorno próximo sábado.", wantTime: at(2026, 11, 28, 9, 0), allDay: true, relative: true},
		{name: "segunda que vem", text: "Nos falamos segunda que vem.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "quarta que vem +7d", text: "Retorno quarta que vem.", wantTime: at(2026, 12, 2, 9, 0), allDay: true, relative: true},
		{name: "em 48 horas", text: "Seu boleto vence em 48 horas.", wantTime: at(2026, 11, 27, 10, 0), allDay: false, relative: true},
		{name: "em 24h", text: "Link válido em 24h.", wantTime: at(2026, 11, 26, 10, 0), allDay: false, relative: true},
		{name: "em 3 dias", text: "Entrega em 3 dias.", wantTime: at(2026, 11, 28, 9, 0), allDay: true, relative: true},
		{name: "em 3 dias uteis pula fim de semana", text: "Compensação em 3 dias úteis.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "em 2 semanas", text: "Retorno em 2 semanas.", wantTime: at(2026, 12, 9, 9, 0), allDay: true, relative: true},
		{name: "ate o fim do mes", text: "Pagar até o fim do mês.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "fim do mes apos palavra terminada em no", text: "Retorno fim do mês.", wantTime: at(2026, 11, 30, 9, 0), allDay: true, relative: true},
		{name: "fim de semana", text: "Entrega no fim de semana.", wantTime: at(2026, 11, 28, 9, 0), allDay: true, relative: true},
		{name: "fim de semana apos palavra terminada em este", text: "Teste fim de semana.", wantTime: at(2026, 11, 28, 9, 0), allDay: true, relative: true},

		// --- Horas ligadas a datas (AllDay=false) ---
		{name: "amanha as 14h", text: "Reunião amanhã às 14h.", wantTime: at(2026, 11, 26, 14, 0), allDay: false, relative: true},
		{name: "amanha as 14h30", text: "Consulta amanhã às 14h30.", wantTime: at(2026, 11, 26, 14, 30), allDay: false, relative: true},
		{name: "data 14:30", text: "Encontro em 10/12 14:30.", wantTime: at(2026, 12, 10, 14, 30), allDay: false},
		{name: "dia 10 as 9h", text: "Entrevista dia 10 às 9h.", wantTime: at(2026, 12, 10, 9, 0), allDay: false, relative: true},
		{name: "en Dec 10 at 2pm", text: "Call Dec 10 at 2pm.", wantTime: at(2026, 12, 10, 14, 0), allDay: false},
		{name: "en tomorrow 2:30pm", text: "Sync tomorrow 2:30pm.", wantTime: at(2026, 11, 26, 14, 30), allDay: false, relative: true},
		{name: "en tomorrow 12pm", text: "Lunch tomorrow at 12pm.", wantTime: at(2026, 11, 26, 12, 0), allDay: false, relative: true},
		{name: "en tomorrow 12am", text: "Cutoff tomorrow at 12am.", wantTime: at(2026, 11, 26, 0, 0), allDay: false, relative: true},
		{name: "hora antes da data", text: "Reunião às 14h de amanhã.", wantTime: at(2026, 11, 26, 14, 0), allDay: false, relative: true},
		{name: "sexta as 18h", text: "Entregar até sexta às 18h.", wantTime: at(2026, 11, 27, 18, 0), allDay: false, relative: true},

		// --- Falsos positivos / datas inválidas que NÃO devem casar ---
		{name: "segunda via nao e data", text: "Solicite a segunda via do boleto.", wantNone: true},
		{name: "na segunda parcela nao e data", text: "Desconto na segunda parcela.", wantNone: true},
		{name: "24/7 nao e data", text: "Suporte disponível 24/7.", wantNone: true},
		{name: "parcela 2/6 nao e data", text: "Compra parcelada, parcela 2/6 confirmada.", wantNone: true},
		{name: "31/11/2026 invalida", text: "Data inválida 31/11/2026.", wantNone: true},
		{name: "dia 31/11/2026 invalida", text: "Vence dia 31/11/2026.", wantNone: true},
		{name: "29/02/2026 nao bissexto", text: "Data inválida 29/02/2026.", wantNone: true},
		{name: "versao e IP", text: "Atualize v1.2.3 no servidor 10.0.0.1.", wantNone: true},
		{name: "sem datas", text: "Obrigado pelo contato, aguardamos novidades.", wantNone: true},
	}

	if len(tests) < 60 {
		t.Fatalf("tabela precisa de pelo menos 60 casos, tem %d", len(tests))
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := tc.ref
			if r.IsZero() {
				r = ref
			}
			got := ExtractDates(tc.text, r, loc)
			if tc.wantNone {
				if len(got) != 0 {
					t.Fatalf("esperava nenhuma data em %q, obtive %+v", tc.text, got)
				}
				return
			}
			if len(got) == 0 {
				t.Fatalf("nenhuma data extraída de %q", tc.text)
			}
			m := got[0]
			if m.Start < 0 || m.End > len(tc.text) || m.Start >= m.End {
				t.Fatalf("posições inválidas [%d:%d] para %q", m.Start, m.End, tc.text)
			}
			if tc.text[m.Start:m.End] != m.Quote {
				t.Fatalf("Quote=%q difere de text[%d:%d]=%q", m.Quote, m.Start, m.End, tc.text[m.Start:m.End])
			}
			if !m.Time.Equal(tc.wantTime) {
				t.Errorf("Time = %s, queria %s (quote=%q)", m.Time.Format(time.RFC3339), tc.wantTime.Format(time.RFC3339), m.Quote)
			}
			if m.AllDay != tc.allDay {
				t.Errorf("AllDay = %v, queria %v (quote=%q)", m.AllDay, tc.allDay, m.Quote)
			}
			if m.Relative != tc.relative {
				t.Errorf("Relative = %v, queria %v (quote=%q)", m.Relative, tc.relative, m.Quote)
			}
		})
	}
}

func TestExtractDates_BusinessDaysHolidays(t *testing.T) {
	loc := mustSP(t)
	at := func(y int, m time.Month, d int) time.Time {
		return time.Date(y, m, d, 10, 0, 0, 0, loc)
	}
	wantAt := func(y int, m time.Month, d int) time.Time {
		return time.Date(y, m, d, 9, 0, 0, 0, loc)
	}

	cases := []struct {
		name string
		ref  time.Time
		text string
		want time.Time
	}{
		{
			name: "Sexta-feira Santa 2026 (03/04)",
			ref:  at(2026, 4, 2), // quinta antes da Sexta-feira Santa
			text: "Prazo em 1 dia útil.",
			want: wantAt(2026, 4, 6), // pula sex 03, sab 04, dom 05
		},
		{
			name: "Tiradentes (21/04)",
			ref:  at(2026, 4, 20), // segunda
			text: "Compensa em 1 dia útil.",
			want: wantAt(2026, 4, 22), // pula terça 21
		},
		{
			name: "Consciência Negra (20/11)",
			ref:  at(2026, 11, 19), // quinta
			text: "Entrega em 1 dia útil.",
			want: wantAt(2026, 11, 23), // pula sex 20, sab 21, dom 22
		},
		{
			name: "Natal (25/12)",
			ref:  at(2026, 12, 23), // quarta
			text: "Entrega em 3 dias úteis.",
			want: wantAt(2026, 12, 29), // qui 24 (1), pula 25/26/27, seg 28 (2), ter 29 (3)
		},
		{
			name: "Ano Novo (01/01/2027)",
			ref:  at(2026, 12, 31), // quinta
			text: "Retorno em 1 dia útil.",
			want: wantAt(2027, 1, 4), // pula sex 01, sab 02, dom 03
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractDates(tc.text, tc.ref, loc)
			if len(got) != 1 {
				t.Fatalf("esperava 1 data, obtive %d (%+v)", len(got), got)
			}
			if !got[0].Time.Equal(tc.want) {
				t.Errorf("got %s, want %s", got[0].Time.Format(time.RFC3339), tc.want.Format(time.RFC3339))
			}
		})
	}
}

func TestExtractDatesWithOptions_CustomAllDayTime(t *testing.T) {
	loc := mustSP(t)
	ref := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)

	got := ExtractDatesWithOptions("Pagar até sexta.", ref, loc, DateOptions{
		AllDayTime: &TimeOfDay{Hour: 18, Minute: 0},
	})
	if len(got) != 1 {
		t.Fatalf("esperava 1 data, obtive %d", len(got))
	}
	want := time.Date(2026, 11, 27, 18, 0, 0, 0, loc)
	if !got[0].Time.Equal(want) || !got[0].AllDay {
		t.Errorf("got=%s allDay=%v, want=%s allDay=true", got[0].Time, got[0].AllDay, want)
	}
}

func TestAnchorDeadline(t *testing.T) {
	loc := mustSP(t)
	emailDate := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)
	at := func(y int, m time.Month, d, h, min int) time.Time {
		return time.Date(y, m, d, h, min, 0, 0, loc)
	}

	t.Run("aceita citacao literal com data normalizada", func(t *testing.T) {
		text := "Olá! Sua fatura vence dia 10/12 no valor de R$ 150,00."
		in := core.Deadline{
			Kind:        core.DeadlinePagamento,
			Title:       "Pagar fatura",
			DueAt:       at(2026, 12, 10, 12, 0), // hora diferente, mas citação é AllDay
			SourceQuote: "vence dia 10/12",
		}
		got, ok := AnchorDeadline(text, in, emailDate, loc)
		if !ok {
			t.Fatal("esperava aceitar prazo ancorado")
		}
		if !got.DueAt.Equal(at(2026, 12, 10, 9, 0)) || !got.AllDay {
			t.Errorf("DueAt=%s AllDay=%v, esperava 2026-12-10 09:00 AllDay=true", got.DueAt, got.AllDay)
		}
	})

	t.Run("aceita NFC vs NFD, maiusculas e espacos colapsados", func(t *testing.T) {
		// "amanhã" em NFD ("amanha\u0303") com múltiplos espaços e quebra de linha.
		text := "REUNIÃO   AMANHA\u0303\n  A\u0300S   14h00"
		in := core.Deadline{
			Kind:        core.DeadlineReuniao,
			Title:       "Reunião",
			DueAt:       at(2026, 11, 26, 14, 30), // diferença de 30min <= 1h
			SourceQuote: "reunião amanhã às 14h00",
		}
		got, ok := AnchorDeadline(text, in, emailDate, loc)
		if !ok {
			t.Fatal("esperava aceitar após NFC + minúsculas + espaços colapsados")
		}
		if !got.DueAt.Equal(at(2026, 11, 26, 14, 0)) || got.AllDay {
			t.Errorf("esperava data reextraída 14:00 AllDay=false, obtive %s AllDay=%v", got.DueAt, got.AllDay)
		}
	})

	t.Run("rejeita citacao com hora fora da tolerancia de 1h", func(t *testing.T) {
		text := "Reunião amanhã às 14h."
		in := core.Deadline{
			Kind:        core.DeadlineReuniao,
			Title:       "Reunião",
			DueAt:       at(2026, 11, 26, 16, 0), // 2h de diferença > 1h
			SourceQuote: "amanhã às 14h",
		}
		if _, ok := AnchorDeadline(text, in, emailDate, loc); ok {
			t.Fatal("esperava rejeitar diferença de 2h")
		}
	})

	t.Run("rejeita citacao inventada pelo LLM (injecao)", func(t *testing.T) {
		text := "Boletim semanal sem nenhum prazo real."
		in := core.Deadline{
			Kind:        core.DeadlinePagamento,
			Title:       "Pagar agora",
			DueAt:       at(2026, 11, 26, 9, 0),
			SourceQuote: "vence amanhã",
		}
		if _, ok := AnchorDeadline(text, in, emailDate, loc); ok {
			t.Fatal("esperava rejeitar citação inventada")
		}
	})

	t.Run("rejeita dia divergente da citacao", func(t *testing.T) {
		text := "Sua fatura vence em 10/12/2026."
		in := core.Deadline{
			Kind:        core.DeadlinePagamento,
			Title:       "Fatura",
			DueAt:       at(2026, 11, 26, 9, 0),
			SourceQuote: "vence em 10/12/2026",
		}
		if _, ok := AnchorDeadline(text, in, emailDate, loc); ok {
			t.Fatal("esperava rejeitar dia divergente")
		}
	})

	t.Run("rejeita data mais de 2 anos a frente", func(t *testing.T) {
		text := "Contrato válido até 10/12/2029."
		in := core.Deadline{
			Kind:        core.DeadlineRenovacao,
			Title:       "Contrato",
			DueAt:       at(2029, 12, 10, 9, 0),
			SourceQuote: "até 10/12/2029",
		}
		if _, ok := AnchorDeadline(text, in, emailDate, loc); ok {
			t.Fatal("esperava rejeitar data > 2 anos à frente")
		}
	})

	t.Run("rejeita data mais de 30 dias no passado sem vencid", func(t *testing.T) {
		text := "Compra realizada em 01/10/2026."
		in := core.Deadline{
			Kind:        core.DeadlineOutro,
			Title:       "Compra",
			DueAt:       at(2026, 10, 1, 9, 0),
			SourceQuote: "realizada em 01/10/2026",
		}
		if _, ok := AnchorDeadline(text, in, emailDate, loc); ok {
			t.Fatal("esperava rejeitar data > 30 dias no passado sem 'vencid'")
		}
	})

	t.Run("aceita data mais de 30 dias no passado quando citacao diz vencid", func(t *testing.T) {
		text := "Aviso: fatura vencida em 01/10/2026 continua em aberto."
		in := core.Deadline{
			Kind:        core.DeadlinePagamento,
			Title:       "Fatura vencida",
			DueAt:       at(2026, 10, 1, 9, 0),
			SourceQuote: "fatura vencida em 01/10/2026",
		}
		got, ok := AnchorDeadline(text, in, emailDate, loc)
		if !ok {
			t.Fatal("esperava aceitar fatura vencida > 30 dias atrás")
		}
		if !got.DueAt.Equal(at(2026, 10, 1, 9, 0)) {
			t.Errorf("DueAt=%s, esperava 2026-10-01", got.DueAt)
		}
	})

	t.Run("aceita data MM/DD/YYYY em e-mail em ingles", func(t *testing.T) {
		text := "Dear customer, your invoice is due on 12/10/2026."
		in := core.Deadline{
			Kind:        core.DeadlinePagamento,
			Title:       "Invoice",
			DueAt:       at(2026, 12, 10, 9, 0),
			SourceQuote: "12/10/2026",
		}
		got, ok := AnchorDeadline(text, in, emailDate, loc)
		if !ok {
			t.Fatal("esperava aceitar data MM/DD/YYYY em texto inglês")
		}
		if !got.DueAt.Equal(at(2026, 12, 10, 9, 0)) {
			t.Errorf("DueAt=%s, esperava 2026-12-10", got.DueAt)
		}
	})
}
