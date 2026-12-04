package core

import (
	"fmt"
	"strings"
)

// Priority é a prioridade de uma mensagem ou aviso.
type Priority int

const (
	PriorityBaixa   Priority = 0
	PriorityNormal  Priority = 1
	PriorityAlta    Priority = 2
	PriorityUrgente Priority = 3
)

var priorityNames = [...]string{"baixa", "normal", "alta", "urgente"}

// Valid informa se a prioridade está na faixa conhecida.
func (p Priority) Valid() bool { return p >= PriorityBaixa && p <= PriorityUrgente }

// String devolve o nome em pt-BR ("baixa", "normal", "alta", "urgente").
func (p Priority) String() string {
	if !p.Valid() {
		return fmt.Sprintf("Priority(%d)", int(p))
	}
	return priorityNames[p]
}

// ParsePriority converte o nome em pt-BR (sem diferenciar maiúsculas) na prioridade.
func ParsePriority(s string) (Priority, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	for i, n := range priorityNames {
		if n == s {
			return Priority(i), nil
		}
	}
	return PriorityNormal, fmt.Errorf("%w: prioridade %q (use baixa, normal, alta ou urgente)", ErrInvalid, s)
}

// MarshalText implementa encoding.TextMarshaler (JSON e TOML usam o nome).
func (p Priority) MarshalText() ([]byte, error) {
	if !p.Valid() {
		return nil, fmt.Errorf("%w: prioridade %d", ErrInvalid, int(p))
	}
	return []byte(p.String()), nil
}

// UnmarshalText implementa encoding.TextUnmarshaler.
func (p *Priority) UnmarshalText(b []byte) error {
	v, err := ParsePriority(string(b))
	if err != nil {
		return err
	}
	*p = v
	return nil
}
