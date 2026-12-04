package triage

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const periodDatePat = `(?:\d{1,2}[/.\-]\d{1,2}(?:[/.\-]\d{2,4})?|\d{1,2}[º°o]?\s+(?:de\s+)?(?:janeiro|fevereiro|mar[çc]o|abril|maio|junho|julho|agosto|setembro|outubro|novembro|dezembro|jan|fev|mar|abr|mai|jun|jul|ago|set|out|nov|dez)\.?(?:\s+(?:de\s+)?\d{4})?)`

var (
	// Cabeçalhos e separadores de citação (RE2, tempo linear).
	reQuotePTStart     = regexp.MustCompile(`(?i)^em\s+.+escreveu:\s*$`)
	reQuoteENStart     = regexp.MustCompile(`(?i)^on\s+.+wrote:\s*$`)
	reQuoteOrigMsgSep  = regexp.MustCompile(`(?i)^-{2,}\s*(?:mensagem original|original message|forwarded message|mensagem encaminhada)\s*-{2,}$`)
	reQuoteOutlookRule = regexp.MustCompile(`^_{10,}$`)
	reQuotePTFrom      = regexp.MustCompile(`(?i)^de:\s+\S`)
	reQuotePTSent      = regexp.MustCompile(`(?i)^(?:enviado|enviada|enviado em|enviada em|data):\s+\S`)
	reQuoteENFrom      = regexp.MustCompile(`(?i)^from:\s+\S`)
	reQuoteENSent      = regexp.MustCompile(`(?i)^(?:sent|date):\s+\S`)

	// Períodos de fatura/ciclo/referência ("período 15/10 a 14/11", "ciclo de 01/11 a 30/11",
	// "referente a 15/10 a 14/11"). Ambas as datas do intervalo são ignoradas.
	rePeriodRange = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(?:per[íi]odo(?:\s+de\s+(?:faturamento|cobran[çc]a|consumo|leitura|refer[êe]ncia|apura[çc][ãa]o|uso|servi[çc]o|utiliza[çc][ãa]o))?|ciclo(?:\s+de\s+(?:faturamento|cobran[çc]a|consumo))?|referente\s+a(?:o\s+per[íi]odo)?|faturamento|consumo|extrato)\s*[:\-]?\s*(?:de\s+)?` + periodDatePat + `\s*(?:[aà]|at[ée]|[-–—])\s*` + periodDatePat)

	// Faixas de dias úteis / horário comercial ("de segunda a sexta", "segunda a sábado").
	reWeekdayRange = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(?:(?:de\s+)?(?:segunda|ter[çc]a|quarta|quinta|sexta|s[áa]bado)(?:-feira)?\s+(?:[aà]|at[ée]|[-–—])\s+(?:ter[çc]a|quarta|quinta|sexta|s[áa]bado|domingo)(?:-feira)?|(?:de\s+)?(?:seg|ter|qua|qui|sex|s[áa]b)\.?\s+(?:[aà]|at[ée]|[-–—])\s+(?:ter|qua|qui|sex|s[áa]b|dom)\.?|monday\s+(?:to|through|[-–—])\s+(?:friday|saturday|sunday))`)

	// Faixa horária ("das 8h às 18h", "das 08:00 às 18:00").
	reBusinessTimeRange = regexp.MustCompile(`(?i)(?:^|[^\p{L}\p{N}])(?:das?|de)\s+\d{1,2}(?:h\d{0,2}|:\d{2})\s+(?:[àa]s|[aà]|at[ée]|[-–—])\s+\d{1,2}(?:h\d{0,2}|:\d{2})`)
)

type lineSpan struct {
	start int
	end   int
}

// maskQuotedLines mascara linhas citadas (">"), cabeçalhos "Em … escreveu:" /
// "On … wrote:" (inclusive quebrados em 3 ou mais linhas) e blocos
// "-----Mensagem original-----" / "De: … Enviado:", preservando o comprimento
// em bytes e as quebras de linha para não deslocar índices.
func maskQuotedLines(text string) string {
	if text == "" {
		return ""
	}
	var lines []lineSpan
	pos := 0
	for pos <= len(text) {
		nl := strings.IndexByte(text[pos:], '\n')
		if nl < 0 {
			lines = append(lines, lineSpan{start: pos, end: len(text)})
			break
		}
		lines = append(lines, lineSpan{start: pos, end: pos + nl})
		pos += nl + 1
	}

	var buf []byte
	maskRange := func(a, b int) {
		if a >= b {
			return
		}
		if buf == nil {
			buf = []byte(text)
		}
		for k := a; k < b; k++ {
			if buf[k] != '\n' {
				buf[k] = urlMaskByte
			}
		}
	}

	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(text[lines[i].start:lines[i].end])
		if trimmed == "" {
			continue
		}

		// Linhas citadas iniciadas por ">".
		if strings.HasPrefix(trimmed, ">") {
			maskRange(lines[i].start, lines[i].end)
			continue
		}

		// Blocos "-----Mensagem original-----" e variantes.
		if reQuoteOrigMsgSep.MatchString(trimmed) {
			maskRange(lines[i].start, len(text))
			break
		}
		if reQuoteOutlookRule.MatchString(trimmed) && looksLikeReplyFromHeader(text, lines, i+1) {
			maskRange(lines[i].start, len(text))
			break
		}
		if isReplyHeaderBlockLine(text, lines, i) {
			maskRange(lines[i].start, len(text))
			break
		}

		// "Em … escreveu:" / "On … wrote:" em 1 até 6 linhas (Gmail costuma quebrar em 3+).
		if hasQuoteAttributionLead(trimmed) {
			var b strings.Builder
			blankStreak := 0
			matched := false
			for k := i; k < len(lines) && k < i+6; k++ {
				t := strings.TrimSpace(text[lines[k].start:lines[k].end])
				if t == "" {
					blankStreak++
					if blankStreak >= 2 {
						break
					}
					continue
				}
				blankStreak = 0
				if b.Len() > 0 {
					b.WriteByte(' ')
				}
				b.WriteString(t)
				if b.Len() > 420 {
					break
				}
				if endsWithQuoteAttribution(t) {
					joined := b.String()
					if reQuotePTStart.MatchString(joined) || reQuoteENStart.MatchString(joined) {
						matched = true
						break
					}
				}
			}
			if matched {
				maskRange(lines[i].start, len(text))
				break
			}
		}
	}

	if buf == nil {
		return text
	}
	return string(buf)
}

func hasQuoteAttributionLead(trimmed string) bool {
	if len(trimmed) < 3 {
		return false
	}
	c0, c1, c2 := trimmed[0], trimmed[1], trimmed[2]
	if (c0 == 'e' || c0 == 'E') && (c1 == 'm' || c1 == 'M') && (c2 == ' ' || c2 == '\t') {
		return true
	}
	if (c0 == 'o' || c0 == 'O') && (c1 == 'n' || c1 == 'N') && (c2 == ' ' || c2 == '\t') {
		return true
	}
	return false
}

func endsWithQuoteAttribution(trimmed string) bool {
	if len(trimmed) < 6 || trimmed[len(trimmed)-1] != ':' {
		return false
	}
	low := strings.ToLower(trimmed)
	return strings.HasSuffix(low, "escreveu:") || strings.HasSuffix(low, "wrote:")
}

func looksLikeReplyFromHeader(text string, lines []lineSpan, start int) bool {
	for i := start; i < len(lines) && i < start+3; i++ {
		t := strings.TrimSpace(text[lines[i].start:lines[i].end])
		if t == "" {
			continue
		}
		return reQuotePTFrom.MatchString(t) || reQuoteENFrom.MatchString(t)
	}
	return false
}

func isReplyHeaderBlockLine(text string, lines []lineSpan, idx int) bool {
	t := strings.TrimSpace(text[lines[idx].start:lines[idx].end])
	low := strings.ToLower(t)
	if reQuotePTFrom.MatchString(t) && (strings.Contains(low, "enviado:") || strings.Contains(low, "enviada:") || strings.Contains(low, "enviado em:")) {
		return true
	}
	if reQuoteENFrom.MatchString(t) && strings.Contains(low, "sent:") {
		return true
	}
	if reQuotePTFrom.MatchString(t) {
		for j := idx + 1; j < len(lines) && j <= idx+4; j++ {
			if reQuotePTSent.MatchString(strings.TrimSpace(text[lines[j].start:lines[j].end])) {
				return true
			}
		}
	}
	if reQuoteENFrom.MatchString(t) {
		for j := idx + 1; j < len(lines) && j <= idx+4; j++ {
			if reQuoteENSent.MatchString(strings.TrimSpace(text[lines[j].start:lines[j].end])) {
				return true
			}
		}
	}
	return false
}

var periodTriggerHints = []string{
	"período", "periodo", "ciclo", "referente", "faturamento", "consumo", "extrato",
}

// findPeriodSpans localiza intervalos de período ("período/ciclo/referente a DD/MM a DD/MM")
// cujas datas devem ser ignoradas na extração de prazos.
func findPeriodSpans(text, textLower string) [][2]int {
	if !hasAnySubstring(textLower, periodTriggerHints) {
		return nil
	}
	locs := rePeriodRange.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return nil
	}
	out := make([][2]int, 0, len(locs))
	for _, loc := range locs {
		seg := textLower[loc[0]:loc[1]]
		// Não descarta janelas explícitas de inscrição/matrícula.
		if strings.Contains(seg, "inscri") || strings.Contains(seg, "matrícul") || strings.Contains(seg, "matricul") {
			continue
		}
		out = append(out, [2]int{loc[0], loc[1]})
	}
	return out
}

func inAnySpan(start, end int, spans [][2]int) bool {
	for _, sp := range spans {
		if start < sp[1] && sp[0] < end {
			return true
		}
	}
	return false
}

// clauseBounds devolve os limites [lo, hi) em bytes da oração que contém [start, end).
func clauseBounds(text string, start, end int) (int, int) {
	minLo := start - 220
	if minLo < 0 {
		minLo = 0
	}
	lo := minLo
scanLo:
	for i := start - 1; i >= minLo; i-- {
		switch text[i] {
		case '\n', '\r', ';', '!', '?', '|':
			lo = i + 1
			break scanLo
		case '.':
			if isSentenceDot(text, i) {
				lo = i + 1
				break scanLo
			}
		}
	}
	// Também verifica separador bullet UTF-8 "•" (3 bytes: E2 80 A2).
	if bullet := strings.LastIndex(text[lo:start], "•"); bullet >= 0 {
		lo = lo + bullet + len("•")
	}
	for lo < start && !utf8.RuneStart(text[lo]) {
		lo++
	}

	maxHi := end + 180
	if maxHi > len(text) {
		maxHi = len(text)
	}
	hi := maxHi
scanHi:
	for i := end; i < maxHi; i++ {
		switch text[i] {
		case '\n', '\r', ';', '!', '?', '|':
			hi = i
			break scanHi
		case '.':
			if isSentenceDot(text, i) {
				hi = i
				break scanHi
			}
		}
	}
	if bullet := strings.Index(text[end:hi], "•"); bullet >= 0 {
		hi = end + bullet
	}
	for hi > end && hi < len(text) && !utf8.RuneStart(text[hi]) {
		hi--
	}
	return lo, hi
}

func isSentenceDot(text string, dotIdx int) bool {
	if dotIdx < 0 || dotIdx >= len(text) || text[dotIdx] != '.' {
		return false
	}
	// Não quebra decimais/milhares nem datas numéricas (ex.: 1.240,50 ou 10.12.2026).
	if dotIdx > 0 && dotIdx+1 < len(text) && isASCIIDigit(text[dotIdx-1]) && isASCIIDigit(text[dotIdx+1]) {
		return false
	}
	// Exige espaço, quebra de linha ou fim de texto logo após o ponto.
	if dotIdx+1 < len(text) {
		next := text[dotIdx+1]
		if next != ' ' && next != '\t' && next != '\n' && next != '\r' {
			return false
		}
	}
	return !endsWithClauseAbbrev(text[:dotIdx+1])
}

var clauseAbbrevs = []string{
	"sr.", "sra.", "dr.", "dra.", "prof.", "av.", "etc.", "n.", "no.", "art.",
	"seg.", "ter.", "qua.", "qui.", "sex.", "sáb.", "sab.", "dom.",
	"jan.", "fev.", "mar.", "abr.", "mai.", "jun.", "jul.", "ago.", "set.", "out.", "nov.", "dez.",
	"feb.", "aug.", "sep.", "sept.", "oct.", "dec.",
	"ref.", "obs.", "pág.", "pag.", "pg.", "tel.", "cel.", "cód.", "cod.",
}

func endsWithClauseAbbrev(s string) bool {
	tail := s
	if len(tail) > 16 {
		tail = tail[len(tail)-16:]
		for len(tail) > 0 && !utf8.RuneStart(tail[0]) {
			tail = tail[1:]
		}
	}
	low := strings.ToLower(tail)
	for _, ab := range clauseAbbrevs {
		if strings.HasSuffix(low, ab) {
			pos := len(low) - len(ab)
			if isStartBoundary(low, pos) {
				return true
			}
		}
	}
	return false
}

// isWordBoundaryMatch verifica se phrase ocorre em s respeitando fronteiras de
// palavra Unicode e bloqueando prefixos hifenizados (ex.: "no-reply" para "reply").
func isWordBoundaryMatch(s, phrase string) bool {
	return firstWordBoundaryPos(s, phrase) >= 0
}

func firstWordBoundaryPos(s, phrase string) int {
	if phrase == "" || len(phrase) > len(s) {
		return -1
	}
	firstR, _ := utf8.DecodeRuneInString(phrase)
	lastR, _ := utf8.DecodeLastRuneInString(phrase)
	checkLeft := unicode.IsLetter(firstR) || unicode.IsDigit(firstR)
	checkRight := unicode.IsLetter(lastR) || unicode.IsDigit(lastR)
	blockRightHyphen := phrase == "reply" || phrase == "call"

	off := 0
	for off < len(s) {
		idx := strings.Index(s[off:], phrase)
		if idx < 0 {
			return -1
		}
		start := off + idx
		end := start + len(phrase)
		if matchBoundariesOK(s, start, end, checkLeft, checkRight, blockRightHyphen) {
			return start
		}
		off = start + 1
	}
	return -1
}

func lastWordBoundaryPos(s, phrase string) int {
	if phrase == "" || len(phrase) > len(s) {
		return -1
	}
	firstR, _ := utf8.DecodeRuneInString(phrase)
	lastR, _ := utf8.DecodeLastRuneInString(phrase)
	checkLeft := unicode.IsLetter(firstR) || unicode.IsDigit(firstR)
	checkRight := unicode.IsLetter(lastR) || unicode.IsDigit(lastR)
	blockRightHyphen := phrase == "reply" || phrase == "call"

	lastPos := -1
	off := 0
	for off < len(s) {
		idx := strings.Index(s[off:], phrase)
		if idx < 0 {
			break
		}
		start := off + idx
		end := start + len(phrase)
		if matchBoundariesOK(s, start, end, checkLeft, checkRight, blockRightHyphen) {
			lastPos = start
		}
		off = start + 1
	}
	return lastPos
}

func matchBoundariesOK(s string, start, end int, checkLeft, checkRight, blockRightHyphen bool) bool {
	if checkLeft && start > 0 {
		r, _ := utf8.DecodeLastRuneInString(s[:start])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		// Bloqueia "<letra>-palavra" (ex.: "no-reply", "do-not-reply").
		if r == '-' && start >= 2 {
			prevR, _ := utf8.DecodeLastRuneInString(s[:start-1])
			if unicode.IsLetter(prevR) {
				return false
			}
		}
	}
	if checkRight && end < len(s) {
		r, _ := utf8.DecodeRuneInString(s[end:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return false
		}
		// Bloqueia "reply-to" / "call-center".
		if blockRightHyphen && r == '-' && end+1 < len(s) {
			nextR, _ := utf8.DecodeRuneInString(s[end+1:])
			if unicode.IsLetter(nextR) {
				return false
			}
		}
	}
	return true
}

func containsAnyWordPhrase(s string, phrases []string) bool {
	for _, p := range phrases {
		if isWordBoundaryMatch(s, p) {
			return true
		}
	}
	return false
}

// Frases de passado/concluído que, quando aparecem antes da data na mesma oração,
// indicam registro histórico (recibo, entrega feita, data de emissão/nascimento).
var pastCompletedPhrases = []string{
	// Pagamento concluído / recibo
	"pagamento confirmado", "pagamento aprovado", "pagamento recebido",
	"pagamento efetuado", "pagamento realizado", "pagamento concluído", "pagamento concluido",
	"pagamento compensado", "pagamento identificado", "pagamento processado",
	"pagamento liquidado", "pagamento quitado",
	"pagamentos confirmados", "pagamentos aprovados", "pagamentos recebidos",
	"fatura paga", "boleto pago", "conta paga", "parcela paga", "mensalidade paga",
	"cobrança paga", "cobranca paga", "débito efetuado", "debito efetuado",
	"foi pago", "foi paga", "já pago", "ja pago", "já paga", "ja paga",
	"pago em", "paga em", "quitado em", "quitada em",
	"recebemos seu pagamento", "recebemos o pagamento", "confirmamos o pagamento", "confirmamos seu pagamento",
	"comprovante", "comprovantes",
	"pix enviado", "pix recebido", "pix realizado", "pix efetuado", "pix confirmado",
	"transferência enviada", "transferencia enviada", "transferência recebida", "transferencia recebida",
	"transferência realizada", "transferencia realizada", "transferência efetuada", "transferencia efetuada",
	"compra aprovada", "compra realizada", "compra confirmada", "compra efetuada",
	"compra concluída", "compra concluida", "compra faturada", "compra feita",
	// Entrega concluída
	"pedido entregue", "objeto entregue", "encomenda entregue", "pacote entregue",
	"produto entregue", "compra entregue",
	"entrega concluída", "entrega concluida", "entrega realizada", "entrega efetuada",
	"foi entregue", "entregue em", "entregue no", "entregue na", "entregue dia",
	"entregue hoje", "entregue ontem", "entregue:",
	// Metadados de emissão, envio, atualização, criação, nascimento
	"emitido em", "emitida em", "emitido no", "emitida no", "emitido dia", "emitida dia",
	"emissão em", "emissao em", "emissão:", "emissao:",
	"enviado em", "enviada em", "enviado no", "enviada no", "enviado dia", "enviada dia",
	"atualizado em", "atualizada em", "atualizado no", "atualizada no",
	"última atualização", "ultima atualizacao", "atualização em", "atualizacao em",
	"realizado em", "realizada em", "realizado no", "realizada no", "realizado dia", "realizada dia",
	"realizado na", "realizada na",
	"criado em", "criada em", "criado no", "criada no", "criado dia", "criada dia",
	"cadastrado em", "cadastrada em", "registrado em", "registrada em",
	"postado em", "postada em", "despachado em", "despachada em",
	"faturado em", "faturada em", "gerado em", "gerada em", "publicado em", "publicada em",
	"efetuado em", "efetuada em", "concluído em", "concluido em", "concluída em", "concluida em",
	"aprovado em", "aprovada em", "confirmado em", "confirmada em",
	"recebido em", "recebida em", "processado em", "processada em",
	"fechado em", "fechada em", "fechamento em", "fechamento:",
	"assinado em", "assinada em", "acessado em", "acessou",
	"discutidos na", "discutido na", "ata da",
	"data da compra", "data de compra",
	"data da emissão", "data da emissao", "data de emissão", "data de emissao",
	"data de nascimento", "data do nascimento", "nascido em", "nascida em", "nascimento:",
	"data do pedido", "data de pedido",
	"data da transação", "data da transacao", "data do pagamento", "data da operação", "data da operacao",
	"data de criação", "data de criacao", "data de geração", "data de geracao",
	// Inglês
	"payment confirmed", "payment approved", "payment received", "payment completed",
	"paid on", "order delivered", "delivered on", "issued on", "created on", "updated on",
}

// Sinais prospectivos que, quando aparecem depois de um termo de passado na mesma
// oração (mais perto da data), preservam a data (ex.: "Compra aprovada, entrega prevista para 28/11").
var futureOverridePhrases = []string{
	"vencimento", "vence", "vencem", "vencerá", "vencera",
	"pagar até", "pagar ate", "pague até", "pague ate",
	"próxima parcela", "proxima parcela", "próximo vencimento", "proximo vencimento",
	"próxima cobrança", "proxima cobranca",
	"entrega prevista", "previsão de entrega", "previsao de entrega",
	"chega em", "chegará em", "chegara em",
	"prazo", "data limite", "data-limite", "último dia", "ultimo dia",
	"expira", "renovação", "renovacao", "renovar", "renove",
}

var comprovanteRequestVerbs = []string{
	"envie", "enviar", "mande", "mandar", "anexe", "anexar",
	"apresente", "apresentar", "encaminhe", "encaminhar", "submeta", "submeter",
}

func isPastOrCompletedBefore(beforeLower string) bool {
	if beforeLower == "" {
		return false
	}
	bestPastPos := -1
	bestPastPhrase := ""
	for _, p := range pastCompletedPhrases {
		pos := lastWordBoundaryPos(beforeLower, p)
		if pos > bestPastPos {
			bestPastPos = pos
			bestPastPhrase = p
		}
	}
	if bestPastPos < 0 {
		return false
	}
	// Exceção: "Envie o comprovante até sexta" pede envio de comprovante, não é recibo.
	if (bestPastPhrase == "comprovante" || bestPastPhrase == "comprovantes") &&
		containsAnyWordPhrase(beforeLower[:bestPastPos], comprovanteRequestVerbs) &&
		(isWordBoundaryMatch(beforeLower[bestPastPos:], "até") || isWordBoundaryMatch(beforeLower[bestPastPos:], "ate") || isWordBoundaryMatch(beforeLower[bestPastPos:], "antes de")) {
		return false
	}
	// Se houver sinal prospectivo depois do termo de passado (mais perto da data), mantém.
	afterPast := beforeLower[bestPastPos+len(bestPastPhrase):]
	if containsAnyWordPhrase(afterPast, futureOverridePhrases) {
		return false
	}
	return true
}

var completedSubjectPhrases = []string{
	"comprovante", "recibo", "pagamento confirmado", "pagamento aprovado", "pagamento recebido",
	"fatura paga", "boleto pago", "pix enviado", "pix recebido",
	"compra aprovada", "compra realizada", "pedido entregue", "objeto entregue",
	"nota fiscal emitida", "nota fiscal eletrônica emitida", "nota fiscal eletronica emitida",
}

func isCompletedSubject(subjectLower string) bool {
	if subjectLower == "" {
		return false
	}
	return containsAnyWordPhrase(subjectLower, completedSubjectPhrases)
}

func hasFutureOverrideCue(clauseLower string) bool {
	return containsAnyWordPhrase(clauseLower, futureOverridePhrases)
}

var (
	promoAlwaysDiscard = []string{
		"válido até", "valido ate", "válida até", "valida ate",
		"válidos até", "validos ate", "válidas até", "validas ate",
		"valid until", "valid through",
		"aproveite até", "aproveite ate",
		"frete grátis até", "frete gratis ate",
	}

	promoStrongWords = []string{
		"oferta", "ofertas", "promoção", "promocao", "promoções", "promocoes",
		"cupom", "cupons", "black friday", "liquidação", "liquidacao",
		"cashback", "imperdível", "imperdivel", "queima de estoque", "saldão", "saldao",
	}

	billTermsForDiscount = []string{
		"boleto", "fatura", "mensalidade", "aluguel", "condomínio", "condominio",
		"iptu", "ipva", "parcela",
	}

	businessHoursPhrases = []string{
		"horário de atendimento", "horario de atendimento",
		"horário comercial", "horario comercial",
		"horário de funcionamento", "horario de funcionamento",
		"central de atendimento", "atendimento ao cliente",
		"business hours", "office hours",
	}

	supportRangeCues = []string{
		"atendimento", "funcionamento", "expediente", "suporte", "central",
		"sac", "telefone", "whatsapp", "fale conosco", "dúvidas", "duvidas",
	}

	footerCues = []string{
		"cancelar inscrição", "cancelar inscricao", "descadastrar", "unsubscribe",
		"gerenciar preferências", "gerenciar preferencias",
		"gerenciar assinatura", "gerenciar sua assinatura",
		"cancelar assinatura", "cancelar sua assinatura",
		"todos os direitos reservados", "all rights reserved",
		"política de privacidade", "politica de privacidade",
		"termos de uso", "e-mail automático", "email automatico",
		"mensagem automática", "mensagem automatica",
		"não responda este e-mail", "nao responda este email",
		"enviado automaticamente", "cnpj", "ouvidoria",
		"horário de atendimento", "horario de atendimento",
		"central de atendimento", "©",
	}
)

func isPromoOrBusinessHours(clauseLower, textLower string, matchStart int, m DateMatch) bool {
	if containsAnyWordPhrase(clauseLower, promoAlwaysDiscard) {
		return true
	}
	if containsAnyWordPhrase(clauseLower, promoStrongWords) {
		// Só preserva se for uma cobrança explícita (ex.: boleto/fatura com vencimento).
		hasBill := containsAnyWordPhrase(clauseLower, billTermsForDiscount) &&
			(isWordBoundaryMatch(clauseLower, "vence") || isWordBoundaryMatch(clauseLower, "vencimento"))
		if !hasBill {
			return true
		}
	}
	if isWordBoundaryMatch(clauseLower, "desconto") || isWordBoundaryMatch(clauseLower, "descontos") {
		hasBill := containsAnyWordPhrase(clauseLower, billTermsForDiscount) &&
			(isWordBoundaryMatch(clauseLower, "vence") || isWordBoundaryMatch(clauseLower, "vencimento") ||
				isWordBoundaryMatch(clauseLower, "pagar") || isWordBoundaryMatch(clauseLower, "pague") ||
				isWordBoundaryMatch(clauseLower, "pagamento"))
		if !hasBill {
			return true
		}
	}

	// Horário comercial e faixas de dias da semana ("de segunda a sexta", "segunda a sábado").
	if containsAnyWordPhrase(clauseLower, businessHoursPhrases) {
		return true
	}
	if m.Relative && reWeekdayRange.MatchString(clauseLower) {
		return true
	}
	if reBusinessTimeRange.MatchString(clauseLower) {
		if isFooterPosition(textLower, matchStart) || containsAnyWordPhrase(clauseLower, supportRangeCues) {
			return true
		}
	}
	return false
}

func isFooterPosition(textLower string, pos int) bool {
	lo := pos - 220
	if lo < 0 {
		lo = 0
	}
	for lo < pos && !utf8.RuneStart(textLower[lo]) {
		lo++
	}
	hi := pos + 220
	if hi > len(textLower) {
		hi = len(textLower)
	}
	for hi > pos && hi < len(textLower) && !utf8.RuneStart(textLower[hi]) {
		hi--
	}
	win := textLower[lo:hi]
	return hasAnySubstring(win, footerCues)
}

var looseRelativeTokens = []string{
	"hoje", "today",
	"amanhã", "amanha", "tomorrow",
	"fim de semana", "final de semana", "weekend",
	"segunda", "terça", "terca", "quarta", "quinta", "sexta", "sábado", "sabado", "domingo",
	"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
	"mon", "tue", "tues", "wed", "thu", "thur", "thurs", "fri", "sat", "sun",
}

// isLooseRelative identifica "hoje", "amanhã", "fim de semana" e dias da semana
// que exigem verbo de obrigação ou evento na oração para gerar prazo.
func isLooseRelative(m DateMatch) bool {
	if !m.Relative {
		return false
	}
	q := strings.ToLower(m.Quote)
	return containsAnyWordPhrase(q, looseRelativeTokens)
}

var obligationOrEventWords = []string{
	// Obrigação / vencimento / ação
	"vence", "vencem", "venceu", "vencerá", "vencera", "vencimento",
	"pagar", "pague", "pagamento", "quitar", "quite",
	"prazo", "prazos", "data limite", "data-limite", "último dia", "ultimo dia",
	"deve", "devem", "deverá", "devera", "precisa", "precisam", "preciso",
	"favor", "por favor", "obrigatório", "obrigatorio", "necessário", "necessario",
	"responder", "responda", "resposta", "retornar", "retorne", "retorno",
	"confirmar", "confirme", "rsvp",
	"enviar", "envie", "entregar", "assinar", "assine",
	"inscrever", "inscreva", "inscrição", "inscricao", "inscrições", "inscricoes",
	"submeter", "submeta", "encaminhar", "encaminhe", "preencher", "preencha",
	"regularizar", "regularize", "renovar", "renove", "renovação", "renovacao", "renovada", "renovado",
	"expira", "expiram", "expirará", "expirara", "encerra", "encerram", "termina", "terminam",
	"due", "pay", "deadline", "must", "need", "please", "reply", "respond",
	"confirm", "submit", "send", "sign", "register", "renew", "expires",
	// Eventos / entregas / agendamentos
	"reunião", "reuniao", "reuniões", "reunioes", "call", "meeting", "sync",
	"consulta", "consultas", "exame", "exames", "encontro", "entrevista",
	"agendamento", "agendada", "agendado", "marcada", "marcado",
	"webinar", "alinhamento", "audiência", "audiencia", "perícia", "pericia",
	"prova", "aula", "palestra", "assembleia", "assembléia",
	"casamento", "aniversário", "aniversario", "jantar", "almoço", "almoco", "almoçar", "almocar", "churrasco",
	"viagem", "voo", "embarque", "check-in", "checkin", "reserva", "hospedagem",
	"visita", "instalação", "instalacao", "retirada", "coleta",
	"entrega", "chega", "chegará", "chegara", "chegada", "encomenda", "pacote",
	"delivery", "arrives", "arriving", "shipment", "appointment", "flight", "interview",
}

func hasObligationOrEventInClause(clauseLower string) bool {
	return containsAnyWordPhrase(clauseLower, obligationOrEventWords)
}

var (
	outroDirectNouns = []string{
		"prazo", "prazos", "data limite", "data-limite",
		"último dia", "ultimo dia", "deadline", "last day",
	}

	outroAteVerbsOrModals = []string{
		"deve", "devem", "deverá", "devera",
		"precisa", "precisam", "preciso",
		"favor", "por favor", "obrigatório", "obrigatorio", "necessário", "necessario",
		"impreterivelmente",
		"responder", "responda", "enviar", "envie", "entregar", "entregue",
		"assinar", "assine", "inscrever", "inscreva", "inscrição", "inscricao", "inscrições", "inscricoes",
		"submeter", "submeta", "encaminhar", "encaminhe", "preencher", "preencha",
		"regularizar", "regularize", "protocolar", "declarar", "declaração", "declaracao",
		"apresentar", "apresente", "concluir", "conclua", "atualizar", "atualize",
		"validar", "valide", "devolver", "devolva", "retirar", "retire",
		"solicitar", "solicite", "cadastrar", "cadastre", "mandar", "mande",
		"confirmar", "confirme", "efetuar", "efetue", "realizar", "realize",
		"pagar", "pague",
		"must", "need", "needs", "please", "required",
		"submit", "send", "sign", "register", "complete", "deliver", "return", "reply", "respond",
	}

	outroClosingVerbs = []string{
		"encerra", "encerram", "encerra-se", "termina", "terminam", "fecha", "fecham",
		"closes", "ends",
	}

	outroClosingTargets = []string{
		"inscrição", "inscricao", "inscrições", "inscricoes",
		"prazo", "prazos", "matrícula", "matricula", "matrículas", "matriculas",
		"submissão", "submissao", "candidatura", "edital", "cadastro",
		"envio", "votação", "votacao", "avaliação", "avaliacao",
		"registration", "submission", "enrollment", "application",
	}
)

// hasOutroObligation exige frase explícita de obrigação na oração para criar
// prazo do tipo "outro" fora de e-mails em massa.
func hasOutroObligation(clauseLower string) bool {
	if containsAnyWordPhrase(clauseLower, outroDirectNouns) {
		return true
	}
	// "encerra/termina em" ligado a inscrição ou prazo.
	if containsAnyWordPhrase(clauseLower, outroClosingVerbs) && containsAnyWordPhrase(clauseLower, outroClosingTargets) {
		return true
	}
	// "até o dia … para", "deve/precisa/favor … até", "responder/enviar/entregar/assinar/inscrever … até".
	atePos := firstWordBoundaryPos(clauseLower, "até")
	if atePos < 0 {
		atePos = firstWordBoundaryPos(clauseLower, "ate")
	}
	hasCutoff := atePos >= 0 ||
		isWordBoundaryMatch(clauseLower, "antes de") ||
		isWordBoundaryMatch(clauseLower, "no máximo") ||
		isWordBoundaryMatch(clauseLower, "no maximo") ||
		isWordBoundaryMatch(clauseLower, "by") ||
		isWordBoundaryMatch(clauseLower, "before") ||
		isWordBoundaryMatch(clauseLower, "no later than")
	if hasCutoff {
		if atePos >= 0 && isWordBoundaryMatch(clauseLower[atePos:], "para") {
			return true
		}
		if containsAnyWordPhrase(clauseLower, outroAteVerbsOrModals) {
			return true
		}
	}
	return false
}

var (
	overdueOpenPhrases = []string{
		"venceu em", "venceu no", "venceu dia", "venceu:",
		"em atraso", "atrasado", "atrasada", "atrasados", "atrasadas",
		"vencida", "vencido", "vencidas", "vencidos",
		"em aberto desde", "pendente desde", "continua em aberto", "ainda em aberto",
		"não foi paga", "nao foi paga", "não foi pago", "nao foi pago",
		"overdue", "past due", "was due",
	}

	overdueSettledPhrases = []string{
		"foi paga", "foi pago", "já paga", "ja paga", "já pago", "ja pago",
		"quitada", "quitado", "regularizada", "regularizado",
		"pagamento confirmado", "pagamento recebido", "pagamento aprovado",
	}
)

// hasOverdueOpenCue verifica se a oração indica que o prazo anterior ao e-mail
// venceu e continua em aberto ("venceu em", "em atraso desde").
func hasOverdueOpenCue(clauseLower string) bool {
	if !containsAnyWordPhrase(clauseLower, overdueOpenPhrases) {
		return false
	}
	return !isSettledClause(clauseLower)
}

// isSettledClause verifica se a oração indica quitação/pagamento já concluído
// sem um novo vencimento futuro posterior na mesma oração.
func isSettledClause(clauseLower string) bool {
	bestPos := -1
	bestPhrase := ""
	for _, p := range overdueSettledPhrases {
		if pos := lastWordBoundaryPos(clauseLower, p); pos > bestPos {
			bestPos = pos
			bestPhrase = p
		}
	}
	if bestPos < 0 {
		return false
	}
	after := clauseLower[bestPos+len(bestPhrase):]
	return !containsAnyWordPhrase(after, futureOverridePhrases)
}

var kindSanitizePhrases = []string{
	"no-reply", "do-not-reply", "do not reply", "don't reply", "dont reply",
	"não responda", "nao responda", "não responder", "nao responder",
	"cancelar assinatura", "cancelar sua assinatura", "cancelar a assinatura",
	"gerenciar assinatura", "gerenciar sua assinatura", "gerenciar a assinatura",
	"preferências de assinatura", "preferencias de assinatura",
	"assinatura digital", "assinatura eletrônica", "assinatura eletronica",
	"assinatura de e-mail", "assinatura de email",
	"assinatura da newsletter", "assinatura de newsletter",
	"manage subscription", "cancel subscription", "email subscription", "newsletter subscription",
}

func sanitizeForKindMatch(s string) string {
	for _, p := range kindSanitizePhrases {
		if strings.Contains(s, p) {
			s = strings.ReplaceAll(s, p, " ")
		}
	}
	return s
}
