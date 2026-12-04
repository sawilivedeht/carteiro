package web

import (
	"strings"
	"testing"
)

// TestReturnToRejectsForeignTargets: o endereço de volta vem da URL, então só a
// caixa e os prazos são aceitos (nada de redirecionar para fora nem javascript:).
func TestReturnToRejectsForeignTargets(t *testing.T) {
	for _, bad := range []string{"", "/", "//evil.example/", "https://evil.example/", "javascript:alert(1)", `/\evil.example`,
		"/contas", "/a/token", "/mensagem/1", "/prazos/../contas", "/?q=" + strings.Repeat("a", 3000), "/%0d%0aX: y", "/?a;b=%zz", "/\nX"} {
		if got := returnTo(bad); got != "" {
			t.Errorf("returnTo(%q) = %q, quer vazio", bad, got)
		}
	}
	for in, want := range map[string]string{
		"/?pasta=financas":                    "/?pasta=financas",
		"/?nao_lidos=1&aviso=x&erro=y#frag":   "/?nao_lidos=1",
		"/prazos":                             "/prazos",
		"/prazos?aviso=atualizado&tipo=outro": "/prazos?tipo=outro",
		"/?q=%22%3E%3Cscript%3E":              "/?q=%22%3E%3Cscript%3E",
	} {
		if got := returnTo(in); got != want {
			t.Errorf("returnTo(%q) = %q, quer %q", in, got, want)
		}
	}
}
