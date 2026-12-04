package core

import "time"

// RuleField é o campo do e-mail que uma regra do dono examina.
type RuleField string

const (
	RuleFrom       RuleField = "from"        // endereço do remetente
	RuleFromDomain RuleField = "from_domain" // domínio do remetente
	RuleTo         RuleField = "to"          // destinatários (To e Cc)
	RuleSubject    RuleField = "subject"
	RuleListID     RuleField = "list_id"
	RuleBody       RuleField = "body"
)

// Valid informa se o campo é conhecido.
func (f RuleField) Valid() bool {
	switch f {
	case RuleFrom, RuleFromDomain, RuleTo, RuleSubject, RuleListID, RuleBody:
		return true
	}
	return false
}

// RuleOp é a comparação de uma regra (sempre sem diferenciar maiúsculas).
type RuleOp string

const (
	RuleEquals   RuleOp = "equals"
	RuleContains RuleOp = "contains"
	RulePrefix   RuleOp = "prefix"
	RuleSuffix   RuleOp = "suffix"
)

// Valid informa se a operação é conhecida.
func (o RuleOp) Valid() bool {
	switch o {
	case RuleEquals, RuleContains, RulePrefix, RuleSuffix:
		return true
	}
	return false
}

// Rule é uma regra do dono: "se Field Op Value, então aplica as ações".
// AccountID 0 vale para todas as contas. Regras são avaliadas por Position.
type Rule struct {
	ID        int64
	AccountID AccountID
	Name      string
	Enabled   bool
	Position  int
	Field     RuleField
	Op        RuleOp
	Value     string
	// Ações. Campos vazios ou nil não alteram nada.
	Category  string
	Priority  *Priority
	MarkBulk  bool
	SkipAI    bool
	CreatedAt time.Time
}
