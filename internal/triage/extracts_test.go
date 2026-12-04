package triage

import (
	"fmt"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// makeValidArrecadacao monta uma linha digitável de arrecadação válida (48 dígitos)
// a partir de 43 dígitos de corpo (sem o DV geral em bar[3]).
func makeValidArrecadacao(product byte, segment byte, valorID byte, tail40 string) string {
	if len(tail40) != 40 {
		panic("tail40 precisa ter 40 dígitos")
	}
	useMod10 := valorID == '6' || valorID == '7'
	barNoDV := string([]byte{product, segment, valorID}) + tail40
	var dvGeral int
	if useMod10 {
		dvGeral = mod10(barNoDV)
	} else {
		dvGeral = mod11Arrecadacao([]byte(barNoDV))
	}
	bar := string([]byte{product, segment, valorID, byte('0' + dvGeral)}) + tail40
	var parts [4]string
	for i := range 4 {
		blk := bar[i*11 : (i+1)*11]
		var dv int
		if useMod10 {
			dv = mod10(blk)
		} else {
			dv = mod11Arrecadacao([]byte(blk))
		}
		parts[i] = fmt.Sprintf("%s-%d", blk, dv)
	}
	return strings.Join(parts[:], " ")
}

func makeValidPixEMV(bodyWithoutCRC string) string {
	payload := bodyWithoutCRC + "6304"
	crc := crc16CCITT(payload)
	return fmt.Sprintf("%s%04X", payload, crc)
}

func TestBoletoBancario(t *testing.T) {
	// Vetor verificado à mão: banco 341, moeda 9, DVs mod10 = 8, 8, 6 e DV geral mod11 = 2.
	validFormatted := "34191.09008 00000.000018 00000.000026 2 10000000012345"
	validCompact := "34191090080000000001800000000026210000000012345"

	got, ok := ValidateBoleto(validFormatted)
	if !ok || got != validCompact {
		t.Fatalf("boleto bancário formatado deveria ser válido: ok=%v got=%q", ok, got)
	}
	if got2, ok2 := ValidateBoleto(validCompact); !ok2 || got2 != validCompact {
		t.Fatalf("boleto bancário compacto deveria ser válido: ok=%v got=%q", ok2, got2)
	}

	// Extração com data logo depois na mesma linha (não deve engolir a data).
	text := "Linha digitável: " + validFormatted + " 10/12/2026"
	exs := extractBoletos(text)
	if len(exs) != 1 || exs[0] != validCompact {
		t.Fatalf("extractBoletos(%q) = %v, queria [%s]", text, exs, validCompact)
	}

	// Adulterar cada um dos 4 DVs deve falhar.
	for _, pos := range []int{9, 20, 31, 32} {
		mut := []byte(validCompact)
		if mut[pos] == '9' {
			mut[pos] = '0'
		} else {
			mut[pos]++
		}
		if _, ok := ValidateBoleto(string(mut)); ok {
			t.Errorf("boleto com DV adulterado na posição %d deveria ser rejeitado", pos)
		}
	}

	// Comprimento inválido ou zeros.
	for _, bad := range []string{
		"",
		"12345",
		strings.Repeat("0", 47),
		validCompact + "0",
	} {
		if _, ok := ValidateBoleto(bad); ok {
			t.Errorf("ValidateBoleto(%q) deveria falhar", bad)
		}
	}
}

func TestBoletoArrecadacao(t *testing.T) {
	tail := "0000001234500123456789000123456789012345"
	mod10Formatted := makeValidArrecadacao('8', '3', '6', tail)
	mod11Formatted := makeValidArrecadacao('8', '4', '8', tail)

	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"arrecadacao mod10", mod10Formatted},
		{"arrecadacao mod11", mod11Formatted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			digits, ok := ValidateBoleto(tc.raw)
			if !ok || len(digits) != 48 {
				t.Fatalf("deveria aceitar %q: ok=%v len=%d", tc.raw, ok, len(digits))
			}
			got := extractBoletos("Conta de luz: " + tc.raw + " vence 10/12.")
			if len(got) != 1 || got[0] != digits {
				t.Fatalf("extractBoletos = %v, queria [%s]", got, digits)
			}
			// Adulterar DV geral (pos 3) e DV de cada bloco (11, 23, 35, 47).
			for _, pos := range []int{3, 11, 23, 35, 47} {
				mut := []byte(digits)
				mut[pos] = '0' + (mut[pos]-'0'+1)%10
				if _, ok := ValidateBoleto(string(mut)); ok {
					t.Errorf("adulteração na posição %d deveria falhar", pos)
				}
			}
		})
	}

	// Identificador de valor inválido (d[2] = '5').
	badID := []byte(digitsOnly(mod10Formatted))
	badID[2] = '5'
	if _, ok := ValidateBoleto(string(badID)); ok {
		t.Error("arrecadação com d[2]=5 deveria falhar")
	}
}

func TestPIX(t *testing.T) {
	// Vetor oficial CRC16-CCITT-FALSE ("123456789" -> 0x29B1).
	if got := crc16CCITT("123456789"); got != 0x29B1 {
		t.Fatalf("crc16CCITT(123456789) = 0x%04X, queria 0x29B1", got)
	}

	// EMV BR Code com espaços no nome do recebedor e na cidade.
	emv := makeValidPixEMV("00020126360014br.gov.bcb.pix0114+55119999999995204000053039865802BR5913Fulano de Tal6009Sao Paulo62070503***")
	gotEMV := extractPixEMV("Pague com copia e cola:\n" + emv + "\nObrigado.")
	if len(gotEMV) != 1 || gotEMV[0] != emv {
		t.Fatalf("extractPixEMV = %v, queria [%s]", gotEMV, emv)
	}

	// EMV com CRC adulterado deve ser rejeitado.
	badEMV := emv[:len(emv)-1]
	if emv[len(emv)-1] == '0' {
		badEMV += "1"
	} else {
		badEMV += "0"
	}
	if got := extractPixEMV(badEMV); len(got) != 0 {
		t.Errorf("EMV com CRC inválido deveria ser rejeitado, obtive %v", got)
	}

	// Chaves PIX após "chave pix".
	keyCases := []struct {
		name     string
		text     string
		want     string
		wantNone bool
	}{
		{name: "email", text: "Chave PIX: pagamentos@loja.example.", want: "pagamentos@loja.example"},
		{name: "telefone +55", text: "Chave Pix (telefone): +55 11 90000-0000", want: "+55 11 90000-0000"},
		{name: "telefone ddd", text: "Chave do PIX: (11) 90000-0000", want: "(11) 90000-0000"},
		{name: "CPF valido", text: "Chave PIX CPF: " + testkit.CPFValido(), want: testkit.CPFValido()},
		{name: "CPF invalido", text: "Chave PIX CPF: 123.456.789-00", wantNone: true},
		{name: "CNPJ valido", text: "Chave PIX CNPJ: 11.222.333/0001-81", want: "11.222.333/0001-81"},
		{name: "CNPJ invalido", text: "Chave PIX CNPJ: 11.222.333/0001-99", wantNone: true},
		{name: "EVP UUID", text: "A chave pix aleatória é 123E4567-E89B-12D3-A456-426614174000", want: "123e4567-e89b-12d3-a456-426614174000"},
		{name: "sem gatilho chave pix", text: "Contato: pagamentos@loja.example", wantNone: true},
	}

	for _, tc := range keyCases {
		t.Run(tc.name, func(t *testing.T) {
			got := extractPixKeys(tc.text)
			if tc.wantNone {
				if len(got) != 0 {
					t.Fatalf("esperava nenhuma chave, obtive %v", got)
				}
				return
			}
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("extractPixKeys(%q) = %v, queria [%s]", tc.text, got, tc.want)
			}
		})
	}
}

func TestCorreios(t *testing.T) {
	valid := []string{
		"AA123456785BR", // soma=204, r=6 -> dv=5
		"LB100010005BR", // soma=11, r=0 -> dv=5
		"AA101000000BR", // soma=12, r=1 -> dv=0
	}
	for _, code := range valid {
		if !ValidateCorreios(code) {
			t.Errorf("ValidateCorreios(%q) deveria ser válido", code)
		}
		got := extractCorreios("Seu pedido foi postado: " + strings.ToLower(code) + ".")
		if len(got) != 1 || got[0] != code {
			t.Errorf("extractCorreios(%q) = %v, queria [%s]", code, got, code)
		}
	}

	invalid := []string{
		"AA123456789BR", // DV errado
		"LB100010000BR", // DV errado (r=0 deve ser 5, não 0)
		"AA101000005BR", // DV errado (r=1 deve ser 0, não 5)
		"AA123456785US", // não termina em BR
		"1A123456785BR", // prefixo não alfabético
	}
	for _, code := range invalid {
		if ValidateCorreios(code) {
			t.Errorf("ValidateCorreios(%q) deveria ser inválido", code)
		}
	}

	// Embutido em palavra maior não deve casar.
	if got := extractCorreios("XAA123456785BR"); len(got) != 0 {
		t.Errorf("código sem fronteira de palavra não deveria casar: %v", got)
	}

	// Verifica integração com extractAll (sem duplicatas).
	all := extractAll(42, "Rastreio AA123456785BR e novamente AA123456785BR.")
	if len(all) != 1 || all[0].Kind != core.ExtractRastreio || all[0].Value != "AA123456785BR" || all[0].MessageID != 42 {
		t.Errorf("extractAll inesperado: %+v", all)
	}
}
