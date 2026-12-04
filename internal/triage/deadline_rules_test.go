package triage

import (
	"net/mail"
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

func TestDeadlineRules_TablePTBR(t *testing.T) {
	now, loc := refNow(t) // quarta-feira, 25/11/2026 10:00 -03:00
	at := func(y int, m time.Month, d, h, min int) time.Time {
		return time.Date(y, m, d, h, min, 0, 0, loc)
	}

	type tc struct {
		name     string
		subject  string
		text     string
		isBulk   bool
		headers  mail.Header
		wantNone bool
		wantKind core.DeadlineKind
		wantDue  time.Time
		allDay   bool
	}

	cases := []tc{
		// --- 58 casos que NÃO devem virar prazo ---
		{name: "url iso", text: "Acesse https://loja.example/campaign-2026-12-01 para ver.", wantNone: true},
		{name: "url query date", text: "Clique aqui (https://site.example/ver?d=10-12-2026)", wantNone: true},
		{name: "url www hoje", text: "Veja em www.loja.example/ofertas-hoje", wantNone: true},
		{name: "url www sexta", text: "Confira www.site.example/promo-sexta-feira", wantNone: true},
		{name: "mailto com dia", text: "Contato: mailto:hoje@sabado.example", wantNone: true},
		{name: "email com data", text: "Enviado por suporte-2026-12-01@empresa.example", wantNone: true},
		{name: "no-reply nao vira resposta", text: "Enviado por no-reply@empresa.example em 10/12.", wantNone: true},
		{name: "do not reply nao vira resposta", text: "Do not reply to this message. Date: 10/12/2026.", wantNone: true},
		{name: "automatically nao casa call", text: "This report was generated automatically on 10/12/2026.", wantNone: true},
		{name: "apagar nao casa pagar", text: "Vamos apagar os arquivos temporários em 10/12.", wantNone: true},
		{name: "vencedor nao casa vence", text: "O vencedor do sorteio será anunciado em 10/12.", wantNone: true},
		{name: "assinatura em rodape nao e renovacao", text: "Atualização de termos.\n\nTodos os direitos reservados. Gerenciar assinatura até 10/12.", wantNone: true},
		{name: "outro sem obrigacao", text: "Evento marcado para 10/12.", wantNone: true},
		{name: "outro mesmo dia sem hora", text: "Prazo para envio do formulário hoje.", wantNone: true},
		{name: "outro mesmo dia hora passada", text: "Prazo para envio do formulário hoje às 08h.", wantNone: true},
		{name: "outro termina sem inscricao ou prazo", text: "A exposição de fotografia termina em 15/12/2026.", wantNone: true},
		{
			name:     "bulk nunca cria outro",
			text:     "Prazo final para envio dos documentos: 10/12/2026.",
			isBulk:   true,
			headers:  mail.Header{"List-Unsubscribe": {"<mailto:sair@lista.example>"}},
			wantNone: true,
		},
		{
			name:     "bulk nunca cria resposta",
			text:     "Por favor, confirme presença até sexta.",
			isBulk:   true,
			headers:  mail.Header{"List-Unsubscribe": {"<mailto:sair@lista.example>"}},
			wantNone: true,
		},
		{name: "pagamento confirmado", text: "Pagamento confirmado em 10/11.", wantNone: true},
		{name: "pagamento aprovado", text: "Pagamento aprovado em 25/11/2026.", wantNone: true},
		{name: "pagamento recebido", text: "Pagamento recebido em 25/11/2026 no valor de R$ 200,00.", wantNone: true},
		{name: "fatura paga", text: "Fatura paga em 24/11/2026.", wantNone: true},
		{name: "comprovante", text: "Comprovante de transferência: 25/11/2026.", wantNone: true},
		{name: "pix enviado", text: "PIX enviado em 25/11/2026 para João.", wantNone: true},
		{name: "pix recebido", text: "PIX recebido em 25/11/2026 no valor de R$ 500,00.", wantNone: true},
		{name: "compra aprovada", text: "Compra aprovada em 25/11/2026 na Loja Exemplo.", wantNone: true},
		{name: "compra realizada", text: "Compra realizada em 24/11/2026 às 19h.", wantNone: true},
		{name: "pedido entregue", text: "Pedido entregue em 24/11/2026.", wantNone: true},
		{name: "objeto entregue", text: "Objeto entregue ao destinatário em 25/11/2026.", wantNone: true},
		{name: "emitido em", text: "Documento emitido em 25/11/2026.", wantNone: true},
		{name: "enviado em", text: "Arquivo enviado em 25/11/2026.", wantNone: true},
		{name: "atualizado em", text: "Relatório atualizado em 25/11/2026.", wantNone: true},
		{name: "criado em", text: "Cadastro criado em 25/11/2026.", wantNone: true},
		{name: "data da compra", text: "Data da compra: 25/11/2026.", wantNone: true},
		{name: "data de emissao", text: "Data de emissão: 25/11/2026.", wantNone: true},
		{name: "data do pedido", text: "Data do pedido: 25/11/2026.", wantNone: true},
		{name: "nascido em", text: "Nascido em 10/12/1990.", wantNone: true},
		{name: "cupom valido ate", text: "Cupom válido até 30/11/2026.", wantNone: true},
		{name: "promocao valida ate", text: "Promoção válida até sexta-feira!", wantNone: true},
		{name: "oferta com desconto ate", text: "Oferta imperdível com 40% de desconto até 10/12.", wantNone: true},
		{name: "aproveite ate", text: "Aproveite até domingo as novidades da loja!", wantNone: true},
		{name: "frete gratis ate", text: "Frete grátis até 30/11 em compras acima de R$ 99.", wantNone: true},
		{name: "horario comercial seg a sex", text: "Atendimento de segunda a sexta, das 8h às 18h.", wantNone: true},
		{name: "horario comercial seg a sab", text: "Funcionamento de segunda a sábado.", wantNone: true},
		{name: "horario de atendimento feira", text: "Horário de atendimento: segunda-feira a sexta-feira, das 9h às 17h.", wantNone: true},
		{name: "rodape das 8h as 18h", text: "Olá.\n\nTodos os direitos reservados. Fale conosco hoje das 8h às 18h.", wantNone: true},
		{name: "hoje solto", text: "Confira as novidades de hoje!", wantNone: true},
		{name: "amanha solto", text: "Amanhã tem novidade na vitrine!", wantNone: true},
		{name: "fim de semana solto", text: "Aproveite o fim de semana para descansar!", wantNone: true},
		{name: "sabado solto", text: "Sábado tem novidade na vitrine!", wantNone: true},
		{name: "periodo fatura", text: "Fatura do período 15/10 a 14/11.", wantNone: true},
		{name: "ciclo faturamento", text: "Ciclo de faturamento 01/11 a 30/11.", wantNone: true},
		{name: "referente a periodo", text: "Referente a 15/10 a 14/11.", wantNone: true},
		{name: "fatura anterior sem atraso", text: "Fatura de 10/11/2026.", wantNone: true},
		{name: "fatura vencida ja paga", text: "A fatura vencida em 10/10/2026 já foi paga.", wantNone: true},
		{name: "linha citada >", text: "Obrigado!\n\n> Sua fatura vence em 10/12/2026.", wantNone: true},
		{
			name:     "citacao gmail 4 linhas",
			text:     "Combinado!\n\nEm seg., 23 de nov. de 2026 às 14:30,\nJoão Silva\n<joao@empresa.example>\nescreveu:\nSua fatura vence em 10/12/2026.",
			wantNone: true,
		},
		{
			name:     "bloco mensagem original",
			text:     "Ciente.\n\n-----Mensagem original-----\nDe: financeiro@empresa.example\nSua fatura vence em 10/12/2026.",
			wantNone: true,
		},

		// --- 25 casos que DEVEM virar prazo (com tipo e data exatos) ---
		{
			name:     "fatura vence data completa",
			text:     "Sua fatura de R$ 1.240,50 vence em 10/12/2026.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 12, 10, 9, 0),
			allDay:   true,
		},
		{
			name:     "boleto vence hoje",
			text:     "Boleto do aluguel vence hoje.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 11, 25, 9, 0),
			allDay:   true,
		},
		{
			name:     "fatura vence amanha",
			text:     "Sua fatura vence amanhã.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 11, 26, 9, 0),
			allDay:   true,
		},
		{
			name:     "frase mista pagamento confirmado e proxima parcela",
			text:     "Pagamento confirmado em 10/11; próxima parcela dia 20.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 12, 20, 9, 0),
			allDay:   true,
		},
		{
			name:     "boleto emitido com vencimento futuro",
			text:     "Boleto emitido em 20/11 com vencimento em 10/12.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 12, 10, 9, 0),
			allDay:   true,
		},
		{
			name:     "periodo ignorado com vencimento real",
			text:     "Período 15/10 a 14/11. Vencimento: 10/12/2026.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 12, 10, 9, 0),
			allDay:   true,
		},
		{
			name:     "fatura venceu em e continua em aberto",
			text:     "Sua fatura venceu em 10/10 e continua em aberto.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 10, 10, 9, 0),
			allDay:   true,
		},
		{
			name:     "mensalidade em atraso desde",
			text:     "Mensalidade em atraso desde 15/10.",
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 10, 15, 9, 0),
			allDay:   true,
		},
		{
			name:     "bulk com fatura mantem pagamento",
			text:     "Sua fatura de R$ 450,00 vence em 05/12/2026.",
			isBulk:   true,
			headers:  mail.Header{"List-Unsubscribe": {"<mailto:sair@banco.example>"}},
			wantKind: core.DeadlinePagamento,
			wantDue:  at(2026, 12, 5, 9, 0),
			allDay:   true,
		},
		{
			name:     "previsao de entrega",
			text:     "Previsão de entrega em 28/11/2026.",
			wantKind: core.DeadlineEntrega,
			wantDue:  at(2026, 11, 28, 9, 0),
			allDay:   true,
		},
		{
			name:     "encomenda chega amanha",
			text:     "Sua encomenda chega amanhã.",
			wantKind: core.DeadlineEntrega,
			wantDue:  at(2026, 11, 26, 9, 0),
			allDay:   true,
		},
		{
			name:     "compra aprovada com entrega prevista",
			text:     "Compra aprovada, entrega prevista para 01/12/2026.",
			wantKind: core.DeadlineEntrega,
			wantDue:  at(2026, 12, 1, 9, 0),
			allDay:   true,
		},
		{
			name:     "reuniao amanha com hora",
			text:     "Reunião de planejamento amanhã às 14h.",
			wantKind: core.DeadlineReuniao,
			wantDue:  at(2026, 11, 26, 14, 0),
			allDay:   false,
		},
		{
			name:     "consulta agendada com hora",
			text:     "Sua consulta está agendada para 02/12/2026 às 10h30.",
			wantKind: core.DeadlineReuniao,
			wantDue:  at(2026, 12, 2, 10, 30),
			allDay:   false,
		},
		{
			name:     "reuniao amanha com faixa horaria fora do rodape",
			text:     "Nossa reunião será amanhã das 14h às 15h.",
			wantKind: core.DeadlineReuniao,
			wantDue:  at(2026, 11, 26, 14, 0),
			allDay:   false,
		},
		{
			name:     "confirmacao de presenca ate sexta",
			text:     "Por favor, confirme presença até sexta.",
			wantKind: core.DeadlineResposta,
			wantDue:  at(2026, 11, 27, 9, 0),
			allDay:   true,
		},
		{
			name:     "resposta ate hoje com hora futura",
			text:     "Preciso da sua resposta até hoje às 18h.",
			wantKind: core.DeadlineResposta,
			wantDue:  at(2026, 11, 25, 18, 0),
			allDay:   false,
		},
		{
			name:     "assinatura renovada",
			text:     "Sua assinatura será renovada em 20/12/2026.",
			wantKind: core.DeadlineRenovacao,
			wantDue:  at(2026, 12, 20, 9, 0),
			allDay:   true,
		},
		{
			name:     "cnh expira",
			text:     "Sua carteira de habilitação expira em 18/12/2026.",
			wantKind: core.DeadlineRenovacao,
			wantDue:  at(2026, 12, 18, 9, 0),
			allDay:   true,
		},
		{
			name:     "outro com prazo final",
			text:     "Prazo final para envio dos documentos: 10/12/2026.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 12, 10, 9, 0),
			allDay:   true,
		},
		{
			name:     "outro ate o dia para",
			text:     "Você tem até o dia 15/12 para enviar o formulário.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 12, 15, 9, 0),
			allDay:   true,
		},
		{
			name:     "outro inscricoes encerram em",
			text:     "As inscrições encerram em 20/12/2026.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 12, 20, 9, 0),
			allDay:   true,
		},
		{
			name:     "outro mesmo dia com hora futura e obrigacao",
			text:     "Favor assinar o contrato até hoje às 17h.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 11, 25, 17, 0),
			allDay:   false,
		},
		{
			name:     "outro ultimo dia",
			text:     "Último dia para matrícula: 05/12/2026.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 12, 5, 9, 0),
			allDay:   true,
		},
		{
			name:     "outro data limite",
			text:     "Data limite para cadastro: 12/12/2026.",
			wantKind: core.DeadlineOutro,
			wantDue:  at(2026, 12, 12, 9, 0),
			allDay:   true,
		},
	}

	negCount, posCount := 0, 0
	for _, c := range cases {
		if c.wantNone {
			negCount++
		} else {
			posCount++
		}
	}
	if negCount < 40 || posCount < 20 {
		t.Fatalf("tabela precisa de >=40 negativos e >=20 positivos, tem %d/%d", negCount, posCount)
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := Analyze(Input{
				Msg: core.Message{
					ID:      1,
					From:    core.Address{Email: "remetente@empresa.example"},
					Subject: c.subject,
					Date:    now,
					IsBulk:  c.isBulk,
				},
				Text:    c.text,
				Headers: c.headers,
				Now:     now,
				Loc:     loc,
			})
			if c.wantNone {
				if len(res.Deadlines) != 0 {
					t.Fatalf("esperava 0 prazos para %q, obtive %+v", c.text, res.Deadlines)
				}
				return
			}
			if len(res.Deadlines) != 1 {
				t.Fatalf("esperava 1 prazo para %q, obtive %d (%+v)", c.text, len(res.Deadlines), res.Deadlines)
			}
			dl := res.Deadlines[0]
			if dl.Kind != c.wantKind {
				t.Errorf("Kind = %q, queria %q (quote=%q)", dl.Kind, c.wantKind, dl.SourceQuote)
			}
			if !dl.DueAt.Equal(c.wantDue) {
				t.Errorf("DueAt = %s, queria %s (quote=%q)", dl.DueAt.Format(time.RFC3339), c.wantDue.Format(time.RFC3339), dl.SourceQuote)
			}
			if dl.AllDay != c.allDay {
				t.Errorf("AllDay = %v, queria %v (quote=%q)", dl.AllDay, c.allDay, dl.SourceQuote)
			}
		})
	}
}

func TestMaskURLsAndEmails_PreservesIndices(t *testing.T) {
	loc := mustSP(t)
	ref := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)

	text := "Veja https://loja.example/campaign-2026-12-01?d=10-12-2026 ou www.loja.example/ofertas-hoje ou mailto:hoje@sabado.example. Fatura vence em 15/12/2026."
	masked := maskURLsAndEmails(text)
	if len(masked) != len(text) {
		t.Fatalf("comprimento mudou: len(masked)=%d, len(text)=%d", len(masked), len(text))
	}

	got := ExtractDates(text, ref, loc)
	if len(got) != 1 {
		t.Fatalf("esperava exatamente 1 data fora das URLs, obtive %d (%+v)", len(got), got)
	}
	m := got[0]
	if m.Quote != "15/12/2026" {
		t.Errorf("Quote = %q, queria %q", m.Quote, "15/12/2026")
	}
	if text[m.Start:m.End] != m.Quote {
		t.Errorf("índices deslocados: text[%d:%d]=%q, Quote=%q", m.Start, m.End, text[m.Start:m.End], m.Quote)
	}
}

func TestResolveYearForMonthDay_RetrospectivePrefix(t *testing.T) {
	loc := mustSP(t)
	ref := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)
	at := func(y int, m time.Month, d int) time.Time {
		return time.Date(y, m, d, 9, 0, 0, 0, loc)
	}

	cases := []struct {
		name string
		text string
		want time.Time
	}{
		{"em passado nao pula ano", "Emitido em 15/10.", at(2026, 10, 15)},
		{"desde passado nao pula ano", "Em atraso desde 10/03.", at(2026, 3, 10)},
		{"referente a passado nao pula ano", "Fatura referente a 15/10.", at(2026, 10, 15)},
		{"venceu em passado nao pula ano", "Fatura venceu em 10/10.", at(2026, 10, 10)},
		{"em inicio de frase passado nao pula ano", "Em 15 de outubro concluímos a obra.", at(2026, 10, 15)},
		{"vence em virada de ano ainda pula", "Fatura vence em 05/01.", at(2027, 1, 5)},
		{"reajuste em virada de ano ainda pula", "Reajuste em 15 de janeiro.", at(2027, 1, 15)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ExtractDates(tc.text, ref, loc)
			if len(got) != 1 {
				t.Fatalf("esperava 1 data em %q, obtive %d (%+v)", tc.text, len(got), got)
			}
			if !got[0].Time.Equal(tc.want) {
				t.Errorf("%q: obtive %s, queria %s", tc.text, got[0].Time.Format("2006-01-02"), tc.want.Format("2006-01-02"))
			}
		})
	}
}

func TestInferDeadlineKind_WordBoundariesAndFooter(t *testing.T) {
	cases := []struct {
		name     string
		local    string
		inFooter bool
		want     core.DeadlineKind
	}{
		{"no-reply nao e resposta", "enviado por no-reply", false, core.DeadlineOutro},
		{"do not reply nao e resposta", "please do not reply", false, core.DeadlineOutro},
		{"automatically nao e reuniao", "sent automatically", false, core.DeadlineOutro},
		{"apagar nao e pagamento", "vamos apagar o arquivo", false, core.DeadlineOutro},
		{"vencedor nao e pagamento", "o vencedor sera anunciado", false, core.DeadlineOutro},
		{"entregue nao e entrega", "pedido entregue ao cliente", false, core.DeadlineOutro},
		{"assinatura no rodape nao e renovacao", "gerenciar assinatura do boletim", true, core.DeadlineOutro},
		{"assinatura isolada no rodape nao e renovacao", "sua assinatura do boletim", true, core.DeadlineOutro},
		{"assinatura no corpo e renovacao", "sua assinatura expira em breve", false, core.DeadlineRenovacao},
		{"reply com fronteira e resposta", "please reply by friday", false, core.DeadlineResposta},
		{"call com fronteira e reuniao", "quick call scheduled", false, core.DeadlineReuniao},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := inferDeadlineKind(tc.local, "", false, false, tc.inFooter, false)
			if got != tc.want {
				t.Errorf("inferDeadlineKind(%q, inFooter=%v) = %q, queria %q", tc.local, tc.inFooter, got, tc.want)
			}
		})
	}
}

func TestExtractDeadlines_ReceiptSubjectDoesNotLeakToBodyDate(t *testing.T) {
	now, loc := refNow(t)
	res := Analyze(Input{
		Msg: core.Message{
			ID:      50,
			From:    core.Address{Email: "avisos@banco.example"},
			Subject: "Comprovante de pagamento",
			Date:    now,
		},
		Text: "Olá!\nRecebemos seu pagamento.\nValor: R$ 150,00\nData: 25/11/2026",
		Now:  now,
		Loc:  loc,
	})
	if len(res.Deadlines) != 0 {
		t.Fatalf("comprovante não deveria gerar prazo, obtive %+v", res.Deadlines)
	}
}

func TestExtractDeadlines_QuotedBlocksKeepOriginalAbove(t *testing.T) {
	now, loc := refNow(t)

	body := "Vou pagar o boleto de R$ 200,00 que vence em 02/12/2026.\n\n" +
		"Em seg., 23 de nov. de 2026\n" +
		"às 14:30,\n" +
		"Maria <maria@empresa.example>\n" +
		"escreveu:\n" +
		"Lembrete: sua fatura anterior vence em 15/12/2026."

	res := Analyze(Input{
		Msg: core.Message{
			ID:      51,
			From:    core.Address{Email: "joao@empresa.example"},
			Subject: "Re: Boletos",
			Date:    now,
		},
		Text: body,
		Now:  now,
		Loc:  loc,
	})
	if len(res.Deadlines) != 1 {
		t.Fatalf("esperava apenas 1 prazo (acima da citação), obtive %d (%+v)", len(res.Deadlines), res.Deadlines)
	}
	want := time.Date(2026, 12, 2, 9, 0, 0, 0, loc)
	if !res.Deadlines[0].DueAt.Equal(want) {
		t.Errorf("DueAt = %s, queria %s", res.Deadlines[0].DueAt.Format(time.RFC3339), want.Format(time.RFC3339))
	}
}

func BenchmarkAnalyze4KiB(b *testing.B) {
	loc := mustSP(b)
	now := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)
	var sb strings.Builder
	sb.WriteString("Olá! Sua fatura do cartão no valor de R$ 1.240,50 vence em 10/12/2026.\n")
	sb.WriteString("Período 15/10 a 14/11. Confira em https://banco.example/fatura-2026-11-25?d=10-12-2026.\n")
	for sb.Len() < 3600 {
		sb.WriteString("Lançamento em loja parceira: compra aprovada em 10/11/2026 no valor de R$ 49,90. ")
	}
	sb.WriteString("\n\nAtendimento de segunda a sexta, das 8h às 18h.\n")
	sb.WriteString("Todos os direitos reservados. Gerenciar assinatura em www.banco.example/ofertas-hoje.\n")
	text := sb.String()

	in := Input{
		Msg: core.Message{
			ID:      99,
			From:    core.Address{Email: "fatura@banco.example"},
			Subject: "Sua fatura mensal fechou",
			Date:    now,
		},
		Text: text,
		Now:  now,
		Loc:  loc,
	}

	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Analyze(in)
	}
}
