package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestPriorityRoundTrip(t *testing.T) {
	for _, p := range []Priority{PriorityBaixa, PriorityNormal, PriorityAlta, PriorityUrgente} {
		got, err := ParsePriority(p.String())
		if err != nil || got != p {
			t.Fatalf("ParsePriority(%q) = %v, %v", p.String(), got, err)
		}
	}
	if PriorityUrgente.String() != "urgente" || PriorityBaixa.String() != "baixa" {
		t.Fatal("nomes em pt-BR incorretos")
	}
	if p, err := ParsePriority("  ALTA "); err != nil || p != PriorityAlta {
		t.Fatalf("ParsePriority com espaços e maiúsculas: %v %v", p, err)
	}
	if _, err := ParsePriority("high"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("esperava ErrInvalid, veio %v", err)
	}
	if Priority(9).Valid() || Priority(-1).Valid() {
		t.Fatal("prioridade fora da faixa aceita")
	}
}

func TestPriorityJSON(t *testing.T) {
	b, err := json.Marshal(struct{ P Priority }{PriorityAlta})
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"P":"alta"}` {
		t.Fatalf("json = %s", b)
	}
	var v struct{ P Priority }
	if err := json.Unmarshal([]byte(`{"P":"urgente"}`), &v); err != nil || v.P != PriorityUrgente {
		t.Fatalf("unmarshal: %v %v", v.P, err)
	}
}

func TestSourceRank(t *testing.T) {
	if !(SourceUser.Rank() > SourceRule.Rank() && SourceRule.Rank() > SourceLLM.Rank() &&
		SourceLLM.Rank() > SourceHeuristic.Rank() && SourceHeuristic.Rank() > Source("x").Rank()) {
		t.Fatal("precedência user > rule > llm > heuristic violada")
	}
}

func TestValidUsername(t *testing.T) {
	ok := []string{"joao", "joao.silva_gmail.example", "a-b", "0", "x_y.z-1"}
	bad := []string{"", ".", "..", ".oculto", "Joao", "joão", "a/b", "a b", "a@b",
		strings.Repeat("a", 65)}
	if !ValidUsername(strings.Repeat("a", 64)) {
		t.Error("64 caracteres deveria ser válido")
	}
	for _, s := range ok {
		if !ValidUsername(s) {
			t.Errorf("ValidUsername(%q) = false", s)
		}
	}
	for _, s := range bad {
		if ValidUsername(s) {
			t.Errorf("ValidUsername(%q) = true", s)
		}
	}
}

func TestUsernameFromAddress(t *testing.T) {
	cases := []struct{ in, want string }{
		{"Fulano.Teste+news@Example.COM", "fulano.teste-news_example.com"},
		{"Fulano <fulano@exemplo.com>", "fulano_exemplo.com"},
		{"  maria@empresa.example ", "maria_empresa.example"},
		{".oculto@x.example", "oculto_x.example"},
		{"çã@exemplo.com", "--_exemplo.com"},
		{"a@b", "a_b"},
	}
	for _, c := range cases {
		got, err := UsernameFromAddress(c.in)
		if err != nil || got != c.want {
			t.Errorf("UsernameFromAddress(%q) = %q, %v; quer %q", c.in, got, err, c.want)
		}
	}
	for _, in := range []string{"", "semarroba", "@dominio.com", "usuario@"} {
		if _, err := UsernameFromAddress(in); err == nil {
			t.Errorf("UsernameFromAddress(%q) deveria falhar", in)
		}
	}
	long := strings.Repeat("a", 80) + "@x.example"
	got, err := UsernameFromAddress(long)
	if err != nil || len(got) != 64 || !ValidUsername(got) {
		t.Fatalf("truncamento: %q %v", got, err)
	}
}

func TestEnumsValid(t *testing.T) {
	if !ProviderGmail.Valid() || Provider("hotmail").Valid() {
		t.Error("Provider.Valid")
	}
	if !AuthOAuthMicrosoft.Valid() || AuthKind("basic").Valid() {
		t.Error("AuthKind.Valid")
	}
	if !DeadlineRenovacao.Valid() || DeadlineKind("x").Valid() {
		t.Error("DeadlineKind.Valid")
	}
	if !DeadlineSnoozed.Valid() || DeadlineStatus("closed").Valid() {
		t.Error("DeadlineStatus.Valid")
	}
	m := Message{Flags: []string{`\Answered`, `\Seen`}}
	if !m.Seen() {
		t.Error("Message.Seen")
	}
}
