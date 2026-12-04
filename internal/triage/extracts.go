package triage

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/carteiro-app/carteiro/internal/core"
)

var (
	// Linha digitável de boleto bancário (47 dígitos) e arrecadação/convênio (48 dígitos),
	// aceitando agrupamento padrão com pontos/espaços/hífens ou dígitos compactos.
	reBoletoBancario    = regexp.MustCompile(`\d{5}\.?\d{5}[ \t.\-]{0,3}\d{5}\.?\d{6}[ \t.\-]{0,3}\d{5}\.?\d{6}[ \t.\-]{0,3}\d[ \t.\-]{0,3}\d{14}`)
	reBoletoArrecadacao = regexp.MustCompile(`8\d{10}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d[ \t.\-]{0,3}\d{11}[ \t.\-]?\d`)

	// Gatilho de chave PIX no texto (ex.: "chave pix:", "chave do pix (CPF):", "chave pix é").
	rePixCue = regexp.MustCompile(`(?i)chave(?:[\s\-]+(?:do|de))?[\s\-]+pix(?:\s*\([^)]{1,24}\))?(?:\s+(?:aleat[óo]ria|evp|cpf|cnpj|e-?mail|telefone|celular))?(?:\s+[ée])?\s*[:=\-]?\s*([^\r\n]{4,100})`)

	// Formatos individuais de chave PIX.
	rePixEVP   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	rePixEmail = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	rePixCNPJ  = regexp.MustCompile(`^(?:\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}|\d{14})`)
	rePixCPF   = regexp.MustCompile(`^(?:\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})`)
	rePixPhone = regexp.MustCompile(`^(?:\+55\s*(?:\(?\d{2}\)?\s*)?\d{4,5}[\s\-]?\d{4}|\(\d{2}\)\s*\d{4,5}[\s\-]?\d{4}|\d{2}\s+9?\d{4}[\s\-]?\d{4}|55\d{10,11}|\d{2}9\d{8})`)

	// Rastreio dos Correios (padrão UPU S10 terminado em BR).
	reCorreios = regexp.MustCompile(`(?i)[A-Z]{2}\d{9}BR`)
)

// extractAll extrai boletos, chaves/códigos PIX e códigos de rastreio dos
// Correios do texto, sem duplicatas.
func extractAll(msgID core.MessageID, text string) []core.Extract {
	var out []core.Extract
	seen := make(map[string]struct{})
	add := func(kind, value string) {
		key := kind + "\x00" + value
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		out = append(out, core.Extract{
			MessageID: msgID,
			Kind:      kind,
			Value:     value,
		})
	}

	for _, b := range extractBoletos(text) {
		add(core.ExtractBoleto, b)
	}
	for _, p := range extractPixEMV(text) {
		add(core.ExtractPix, p)
	}
	for _, k := range extractPixKeys(text) {
		add(core.ExtractPix, k)
	}
	for _, r := range extractCorreios(text) {
		add(core.ExtractRastreio, r)
	}
	return out
}

// ValidateBoleto valida uma linha digitável de boleto bancário (47 dígitos) ou
// de arrecadação/convênio (48 dígitos) com dígitos verificadores (módulo 10 e
// módulo 11). Devolve os dígitos limpos e true se válido.
func ValidateBoleto(raw string) (string, bool) {
	digits := digitsOnly(raw)
	switch len(digits) {
	case 47:
		if validateBoletoBancario(digits) {
			return digits, true
		}
	case 48:
		if validateBoletoArrecadacao(digits) {
			return digits, true
		}
	}
	return "", false
}

func extractBoletos(text string) []string {
	// Pré-checagem rápida: sem pelo menos 47 dígitos não pode haver boleto.
	if countDigits(text) < 47 {
		return nil
	}
	var out []string
	collect := func(re *regexp.Regexp) {
		for _, loc := range re.FindAllStringIndex(text, -1) {
			// Evita fatiar um número ainda maior (ex.: 49+ dígitos).
			if loc[0] > 0 && isASCIIDigit(text[loc[0]-1]) {
				continue
			}
			if loc[1] < len(text) && isASCIIDigit(text[loc[1]]) {
				continue
			}
			if digits, ok := ValidateBoleto(text[loc[0]:loc[1]]); ok {
				out = append(out, digits)
			}
		}
	}
	collect(reBoletoArrecadacao)
	collect(reBoletoBancario)
	return out
}

// validateBoletoBancario valida linha digitável FEBRABAN de 47 dígitos.
func validateBoletoBancario(d string) bool {
	if len(d) != 47 {
		return false
	}
	// Campos 1, 2 e 3: módulo 10.
	if mod10(d[0:9]) != int(d[9]-'0') {
		return false
	}
	if mod10(d[10:20]) != int(d[20]-'0') {
		return false
	}
	if mod10(d[21:31]) != int(d[31]-'0') {
		return false
	}
	// Código de barras (43 dígitos sem o DV geral em d[32]):
	// d[0:4] + d[33:47] + d[4:9] + d[10:20] + d[21:31]
	var bar [43]byte
	pos := 0
	pos += copy(bar[pos:], d[0:4])
	pos += copy(bar[pos:], d[33:47])
	pos += copy(bar[pos:], d[4:9])
	pos += copy(bar[pos:], d[10:20])
	copy(bar[pos:], d[21:31])

	return mod11Bancario(bar[:]) == int(d[32]-'0')
}

// validateBoletoArrecadacao valida linha digitável FEBRABAN de arrecadação (48 dígitos).
func validateBoletoArrecadacao(d string) bool {
	if len(d) != 48 || d[0] != '8' {
		return false
	}
	var useMod10 bool
	switch d[2] {
	case '6', '7':
		useMod10 = true
	case '8', '9':
		useMod10 = false
	default:
		return false
	}

	check := func(block string, dv byte) bool {
		if useMod10 {
			return mod10(block) == int(dv-'0')
		}
		return mod11Arrecadacao([]byte(block)) == int(dv-'0')
	}

	// 4 blocos de 11 dígitos + 1 DV cada.
	if !check(d[0:11], d[11]) ||
		!check(d[12:23], d[23]) ||
		!check(d[24:35], d[35]) ||
		!check(d[36:47], d[47]) {
		return false
	}

	// Código de barras de 44 dígitos = 4 blocos de 11 sem os DVs; DV geral é bar[3] (= d[3]).
	var bar [43]byte
	pos := 0
	pos += copy(bar[pos:], d[0:3])
	pos += copy(bar[pos:], d[4:11])
	pos += copy(bar[pos:], d[12:23])
	pos += copy(bar[pos:], d[24:35])
	copy(bar[pos:], d[36:47])

	if useMod10 {
		return mod10Bytes(bar[:]) == int(d[3]-'0')
	}
	return mod11Arrecadacao(bar[:]) == int(d[3]-'0')
}

// mod10 calcula o dígito verificador módulo 10 (FEBRABAN).
func mod10(s string) int {
	sum := 0
	weight := 2
	for i := len(s) - 1; i >= 0; i-- {
		p := int(s[i]-'0') * weight
		if p >= 10 {
			p = p/10 + p%10
		}
		sum += p
		if weight == 2 {
			weight = 1
		} else {
			weight = 2
		}
	}
	return (10 - (sum % 10)) % 10
}

func mod10Bytes(b []byte) int {
	sum := 0
	weight := 2
	for i := len(b) - 1; i >= 0; i-- {
		p := int(b[i]-'0') * weight
		if p >= 10 {
			p = p/10 + p%10
		}
		sum += p
		if weight == 2 {
			weight = 1
		} else {
			weight = 2
		}
	}
	return (10 - (sum % 10)) % 10
}

// mod11Bancario calcula o DV geral do boleto bancário (FEBRABAN).
// Pesos de 2 a 9 da direita para a esquerda; restos 0, 1 e 10 viram DV = 1.
func mod11Bancario(b []byte) int {
	sum := 0
	weight := 2
	for i := len(b) - 1; i >= 0; i-- {
		sum += int(b[i]-'0') * weight
		weight++
		if weight > 9 {
			weight = 2
		}
	}
	rem := sum % 11
	dv := 11 - rem
	if dv == 0 || dv == 1 || dv >= 10 {
		return 1
	}
	return dv
}

// mod11Arrecadacao calcula o DV módulo 11 de boleto de arrecadação (FEBRABAN).
// Pesos de 2 a 9 da direita para a esquerda; restos 0 e 1 viram 0, resto 10 vira 1.
func mod11Arrecadacao(b []byte) int {
	sum := 0
	weight := 2
	for i := len(b) - 1; i >= 0; i-- {
		sum += int(b[i]-'0') * weight
		weight++
		if weight > 9 {
			weight = 2
		}
	}
	rem := sum % 11
	switch rem {
	case 0, 1:
		return 0
	case 10:
		return 1
	default:
		return 11 - rem
	}
}

// extractPixEMV localiza códigos PIX copia-e-cola (EMV BR Code começando em
// "000201") com estrutura TLV íntegra e CRC16-CCITT válido na tag 63.
func extractPixEMV(text string) []string {
	var out []string
	offset := 0
	for offset < len(text) {
		idx := strings.Index(text[offset:], "000201")
		if idx < 0 {
			break
		}
		start := offset + idx
		if payload, end, ok := parsePixEMVAt(text, start); ok {
			out = append(out, payload)
			offset = end
		} else {
			offset = start + 6
		}
	}
	return out
}

func parsePixEMVAt(text string, start int) (string, int, bool) {
	const maxEMVLen = 1024
	limit := len(text)
	if limit-start > maxEMVLen {
		limit = start + maxEMVLen
	}
	pos := start
	for pos+4 <= limit {
		t0, t1, l0, l1 := text[pos], text[pos+1], text[pos+2], text[pos+3]
		if !isASCIIDigit(t0) || !isASCIIDigit(t1) || !isASCIIDigit(l0) || !isASCIIDigit(l1) {
			return "", 0, false
		}
		vlen := int(l0-'0')*10 + int(l1-'0')
		valStart := pos + 4
		valEnd := valStart + vlen
		if valEnd > limit {
			return "", 0, false
		}
		// Não permite quebras de linha dentro do payload EMV.
		for k := valStart; k < valEnd; k++ {
			if text[k] == '\r' || text[k] == '\n' {
				return "", 0, false
			}
		}
		if t0 == '6' && t1 == '3' {
			if vlen != 4 {
				return "", 0, false
			}
			crcHex := text[valStart:valEnd]
			got, err := strconv.ParseUint(crcHex, 16, 16)
			if err != nil {
				return "", 0, false
			}
			want := crc16CCITT(text[start:valStart])
			if uint16(got) != want {
				return "", 0, false
			}
			// Payload mínimo real tem pelo menos tag 00 + outra tag + tag 63.
			if valEnd-start < 20 {
				return "", 0, false
			}
			return text[start:valEnd], valEnd, true
		}
		pos = valEnd
	}
	return "", 0, false
}

// crc16CCITT calcula CRC-16/CCITT-FALSE (polinômio 0x1021, inicial 0xFFFF),
// conforme especificação EMVCo / BR Code do Banco Central.
func crc16CCITT(s string) uint16 {
	var crc uint16 = 0xFFFF
	for i := 0; i < len(s); i++ {
		crc ^= uint16(s[i]) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// extractPixKeys extrai chaves PIX (e-mail, telefone, CPF, CNPJ ou EVP) que
// aparecem imediatamente após "chave pix".
func extractPixKeys(text string) []string {
	if !strings.Contains(strings.ToLower(text), "pix") {
		return nil
	}
	matches := rePixCue.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	for _, m := range matches {
		rest := strings.TrimSpace(m[1])
		if key, ok := parsePixKey(rest); ok {
			out = append(out, key)
		}
	}
	return out
}

func parsePixKey(s string) (string, bool) {
	s = strings.TrimLeft(s, " \t:=-•–—")
	if s == "" {
		return "", false
	}
	// 1. EVP (UUID)
	if m := rePixEVP.FindString(s); m != "" && isKeyEnd(s, len(m)) {
		return strings.ToLower(m), true
	}
	// 2. E-mail
	if m := rePixEmail.FindString(s); m != "" {
		m = strings.TrimRight(m, ".,;:)")
		if strings.Contains(m, ".") {
			return strings.ToLower(m), true
		}
	}
	// 3. CNPJ (com validação de dígito verificador)
	if m := rePixCNPJ.FindString(s); m != "" && isKeyEnd(s, len(m)) {
		if ValidateCNPJ(m) {
			return m, true
		}
	}
	// 4. Telefone explicitamente formatado com +55 ou parênteses (antes de CPF para
	// não confundir "+55..." ou "(11)..." com números puros).
	if strings.HasPrefix(s, "+") || strings.HasPrefix(s, "(") {
		if m := rePixPhone.FindString(s); m != "" && isKeyEnd(s, len(m)) {
			return strings.TrimSpace(m), true
		}
	}
	// 5. CPF (com validação de dígito verificador)
	if m := rePixCPF.FindString(s); m != "" && isKeyEnd(s, len(m)) {
		if ValidateCPF(m) {
			return m, true
		}
	}
	// 6. Telefone sem prefixo '+' ou '(' (ex.: "11 90000-0000", "5511900000000", "11900000000")
	if m := rePixPhone.FindString(s); m != "" && isKeyEnd(s, len(m)) {
		d := digitsOnly(m)
		if len(d) >= 10 && len(d) <= 13 {
			return strings.TrimSpace(m), true
		}
	}
	return "", false
}

func isKeyEnd(s string, pos int) bool {
	if pos >= len(s) {
		return true
	}
	c := s[pos]
	return !isASCIIDigit(c) && !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z')
}

// ValidateCPF valida os dígitos verificadores de um CPF (11 dígitos).
func ValidateCPF(raw string) bool {
	d := digitsOnly(raw)
	if len(d) != 11 || allSameByte(d) {
		return false
	}
	sum := 0
	for i := range 9 {
		sum += int(d[i]-'0') * (10 - i)
	}
	r := sum % 11
	dv1 := 0
	if r >= 2 {
		dv1 = 11 - r
	}
	if dv1 != int(d[9]-'0') {
		return false
	}
	sum = 0
	for i := range 10 {
		sum += int(d[i]-'0') * (11 - i)
	}
	r = sum % 11
	dv2 := 0
	if r >= 2 {
		dv2 = 11 - r
	}
	return dv2 == int(d[10]-'0')
}

// ValidateCNPJ valida os dígitos verificadores de um CNPJ (14 dígitos).
func ValidateCNPJ(raw string) bool {
	d := digitsOnly(raw)
	if len(d) != 14 || allSameByte(d) {
		return false
	}
	w1 := [12]int{5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i, w := range w1 {
		sum += int(d[i]-'0') * w
	}
	r := sum % 11
	dv1 := 0
	if r >= 2 {
		dv1 = 11 - r
	}
	if dv1 != int(d[12]-'0') {
		return false
	}
	w2 := [13]int{6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2}
	sum = 0
	for i, w := range w2 {
		sum += int(d[i]-'0') * w
	}
	r = sum % 11
	dv2 := 0
	if r >= 2 {
		dv2 = 11 - r
	}
	return dv2 == int(d[13]-'0')
}

// ValidateCorreios valida o dígito verificador S10 de um código de rastreio dos
// Correios no formato AA123456789BR.
func ValidateCorreios(code string) bool {
	if len(code) != 13 {
		return false
	}
	code = strings.ToUpper(code)
	if code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return false
	}
	if code[11] != 'B' || code[12] != 'R' {
		return false
	}
	weights := [8]int{8, 6, 4, 2, 3, 5, 9, 7}
	sum := 0
	for i, w := range weights {
		c := code[2+i]
		if !isASCIIDigit(c) {
			return false
		}
		sum += int(c-'0') * w
	}
	if !isASCIIDigit(code[10]) {
		return false
	}
	var dv int
	switch r := sum % 11; r {
	case 0:
		dv = 5
	case 1:
		dv = 0
	default:
		dv = 11 - r
	}
	return dv == int(code[10]-'0')
}

func extractCorreios(text string) []string {
	locs := reCorreios.FindAllStringIndex(text, -1)
	if len(locs) == 0 {
		return nil
	}
	var out []string
	for _, loc := range locs {
		if !isAlphaNumBoundary(text, loc[0], loc[1]) {
			continue
		}
		code := strings.ToUpper(text[loc[0]:loc[1]])
		if ValidateCorreios(code) {
			out = append(out, code)
		}
	}
	return out
}

func digitsOnly(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if isASCIIDigit(s[i]) {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func countDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if isASCIIDigit(s[i]) {
			n++
		}
	}
	return n
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

func allSameByte(s string) bool {
	if len(s) == 0 {
		return true
	}
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			return false
		}
	}
	return true
}
