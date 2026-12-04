package core

import (
	"fmt"
	"regexp"
	"strings"
)

// usernameRe é o formato do slug de usuário usado como nome de pasta no backup.
var usernameRe = regexp.MustCompile(`^[a-z0-9._-]{1,64}$`)

// ValidUsername informa se s é um slug de usuário válido: ^[a-z0-9._-]{1,64}$.
// Por ser usado como nome de diretório, também recusa slugs que começam com
// ponto (o que exclui "." e "..").
func ValidUsername(s string) bool {
	return usernameRe.MatchString(s) && !strings.HasPrefix(s, ".")
}

// UsernameFromAddress deriva um slug de usuário do endereço de e-mail:
// minúsculas, "@" vira "_" e qualquer caractere fora de [a-z0-9._-] vira "-".
// Ex.: "Fulano.Teste+news@Example.COM" → "fulano.teste-news_example.com".
// O resultado é truncado em 64 caracteres. A unicidade é garantida pelo banco.
func UsernameFromAddress(addr string) (string, error) {
	addr = strings.ToLower(strings.TrimSpace(addr))
	// Aceita "Nome <email>".
	if i := strings.LastIndexByte(addr, '<'); i >= 0 {
		if j := strings.IndexByte(addr[i:], '>'); j > 0 {
			addr = addr[i+1 : i+j]
		}
	}
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", fmt.Errorf("%w: endereço de e-mail sem usuário ou domínio", ErrInvalid)
	}
	var b strings.Builder
	for i, r := range addr {
		switch {
		case i == at:
			b.WriteByte('_')
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.TrimLeft(b.String(), ".")
	if len(s) > 64 {
		s = s[:64]
	}
	if !ValidUsername(s) {
		return "", fmt.Errorf("%w: não foi possível derivar um nome de usuário", ErrInvalid)
	}
	return s, nil
}
