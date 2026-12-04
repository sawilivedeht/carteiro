package triage

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"
)

var prefilterPhrases = []string{
	"A fatura vence dia 10.", "Vencimento dia 25.", "Pagar até dia 30.", "Aluguel dia 1º.",
	"Vence em 10/12/2026 às 14h30", "vencimento: 10/12", "Entrega 2026-12-10T14:00:00-03:00",
	"10.12.2026", "5 de dezembro de 2026", "15 de janeiro", "dia 10 de fevereiro",
	"Retorno quarta que vem.", "até sexta-feira", "na próxima terça", "segunda que vem às 9h",
	"até a próxima segunda-feira", "neste sábado", "domingo", "para a próxima quinta",
	"amanhã às 14h", "depois de amanhã", "hoje", "até o fim do mês", "no final do mês",
	"neste fim de semana", "em 48 horas", "em 3 dias", "em 3 dias úteis", "dentro de 2 semanas",
	"daqui a 30 minutos", "nos próximos 5 dias úteis", "nas próximas 24 horas",
	"Please reply by Friday.", "Due Dec 10, 2026", "December 10, 2026", "10th December 2026",
	"next Tuesday", "tomorrow at 2pm", "in 2 days", "within 3 business days", "end of the month",
	"by the end of month", "this weekend", "12/10/2026", "on Monday",
	"Reunião: 03/12 às 15:00 (sala 4)", "prazo para resposta: 05/12/26",
	"Fatura Nubank R$ 1.240,50 vence dia 10/12; boleto em anexo.",
	"código 123456 válido por 10 minutos", "Pedido 4412-99 previsão de entrega quinta",
	"item 3 dias", "sistema 7 dias", "SEXTA-FEIRA", "AMANHÃ", "Até Sexta", "VENCE DIA 10",
	"pagamento até 31/12/2026 23h59", "consulta segunda-feira, 08/12, às 8h30",
}

var fillers = []string{
	"Olá, tudo bem?", "Segue em anexo o documento.", "Atenciosamente, Maria.", "Obrigado!",
	"Qualquer dúvida, estou à disposição.", "O valor total é R$ 349,90.", "Protocolo 2026112512",
	"Item 3 de 7", "Pedido nº 88231", "ção ãõ éê", "\n\n", " — ", "...", "(", ")", "»", "https://exemplo.com/a?b=1",
	"Lorem ipsum dolor sit amet", "cancelamento", "segundo", "quintal", "finalmente", "fimose", "hojeiro",
}

func randomText(r *rand.Rand) string {
	var b strings.Builder
	n := 1 + r.IntN(12)
	for i := 0; i < n; i++ {
		if r.IntN(3) == 0 {
			b.WriteString(prefilterPhrases[r.IntN(len(prefilterPhrases))])
		} else {
			b.WriteString(fillers[r.IntN(len(fillers))])
		}
		switch r.IntN(4) {
		case 0:
			b.WriteString(" ")
		case 1:
			b.WriteString(", ")
		case 2:
			b.WriteString(". ")
		}
	}
	return b.String()
}

func extractBoth(text string, ref time.Time) (windowed, full []DateMatch) {
	loc := ref.Location()
	windowed = ExtractDates(text, ref, loc)
	datesFullScan = true
	defer func() { datesFullScan = false }()
	full = ExtractDates(text, ref, loc)
	return windowed, full
}

// TestPrefilterEquivalence garante que o pré-filtro por janelas devolve
// exatamente o mesmo resultado que a varredura completa.
func TestPrefilterEquivalence(t *testing.T) {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatal(err)
	}
	refs := []time.Time{
		time.Date(2026, 11, 25, 10, 0, 0, 0, loc),
		time.Date(2026, 12, 31, 23, 0, 0, 0, loc),
		time.Date(2027, 2, 27, 8, 0, 0, 0, loc),
	}
	check := func(text string, ref time.Time) {
		t.Helper()
		w, f := extractBoth(text, ref)
		if !reflect.DeepEqual(w, f) {
			t.Fatalf("pré-filtro divergiu\ntexto: %q\njanelado: %+v\ncompleto: %+v", text, w, f)
		}
	}
	for _, ref := range refs {
		for _, p := range prefilterPhrases {
			check(p, ref)
			check(strings.Repeat("Texto de preenchimento sem datas. ", 20)+p+strings.Repeat(" mais texto", 30), ref)
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	for i := 0; i < 3000; i++ {
		check(randomText(r), refs[i%len(refs)])
	}
}

// BenchmarkExtractDates30KiB mede um e-mail do tamanho médio do bench (30 KiB).
func BenchmarkExtractDates30KiB(b *testing.B) {
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	ref := time.Date(2026, 11, 25, 10, 0, 0, 0, loc)
	r := rand.New(rand.NewPCG(3, 4))
	var sb strings.Builder
	for sb.Len() < 30*1024 {
		sb.WriteString(randomText(r))
		sb.WriteString(" ")
	}
	text := sb.String()
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ExtractDates(text, ref, loc)
	}
}
