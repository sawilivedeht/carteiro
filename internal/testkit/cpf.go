package testkit

// CPFValido devolve um CPF sintético com os dígitos verificadores certos, calculados a partir da base
// 000.000.001. Os testes de extração de chave Pix e de redação precisam de um número que passe na
// validação; calculado aqui, nenhum CPF válido aparece como literal no código.
func CPFValido() string { return cpfComDigitos("000000001", true) }

// CPFValidoSemMascara é o mesmo CPF de CPFValido, só com os 11 dígitos.
func CPFValidoSemMascara() string { return cpfComDigitos("000000001", false) }

func cpfComDigitos(base string, mascara bool) string {
	d := []byte(base)
	for _, n := range []int{9, 10} {
		soma := 0
		for i := 0; i < n; i++ {
			soma += int(d[i]-'0') * (n + 1 - i)
		}
		d = append(d, byte('0'+soma*10%11%10))
	}
	s := string(d)
	if !mascara {
		return s
	}
	return s[0:3] + "." + s[3:6] + "." + s[6:9] + "-" + s[9:11]
}
