// Package core define os tipos de domínio, enums e erros sentinela do Carteiro.
//
// Este pacote não depende de nenhum outro pacote interno: todos os demais apontam
// para ele. Acréscimos são permitidos; renomear ou remover exige combinar com o lead.
package core

import (
	"errors"
	"time"
)

// Identificadores opacos.
type (
	AccountID  int64
	MessageID  int64
	DeadlineID int64
)

// Erros sentinela compartilhados entre os módulos.
var (
	ErrNotImplemented = errors.New("ainda não implementado")
	ErrLocked         = errors.New("cofre bloqueado")
	ErrNotFound       = errors.New("não encontrado")
	ErrReauthRequired = errors.New("conta precisa ser reautorizada")
	ErrInvalid        = errors.New("valor inválido")
	ErrConflict       = errors.New("conflito")
)

// Provider identifica o provedor de e-mail de uma conta.
type Provider string

const (
	ProviderGmail   Provider = "gmail"
	ProviderOutlook Provider = "outlook"
	ProviderYahoo   Provider = "yahoo"
	ProviderICloud  Provider = "icloud"
	ProviderIMAP    Provider = "imap"
)

// Valid informa se o provedor é conhecido.
func (p Provider) Valid() bool {
	switch p {
	case ProviderGmail, ProviderOutlook, ProviderYahoo, ProviderICloud, ProviderIMAP:
		return true
	}
	return false
}

// AuthKind é a forma de autenticação IMAP de uma conta.
type AuthKind string

const (
	AuthAppPassword    AuthKind = "app_password"
	AuthOAuthGoogle    AuthKind = "oauth_google"
	AuthOAuthMicrosoft AuthKind = "oauth_microsoft"
)

// Valid informa se o tipo de autenticação é conhecido.
func (k AuthKind) Valid() bool {
	switch k {
	case AuthAppPassword, AuthOAuthGoogle, AuthOAuthMicrosoft:
		return true
	}
	return false
}

// Estados de uma conta (Account.Status).
const (
	AccountActive   = "active"
	AccountReauth   = "reauth_required"
	AccountError    = "error"
	AccountDisabled = "disabled"
)

// Source indica quem decidiu uma classificação, um resumo ou um prazo.
// Precedência: usuário > regras > LLM > heurística.
type Source string

const (
	SourceUser      Source = "user"
	SourceRule      Source = "rule"
	SourceLLM       Source = "llm"
	SourceHeuristic Source = "heuristic"
)

// Rank devolve o peso da origem na precedência (maior vence). Origem
// desconhecida vale 0.
func (s Source) Rank() int {
	switch s {
	case SourceUser:
		return 4
	case SourceRule:
		return 3
	case SourceLLM:
		return 2
	case SourceHeuristic:
		return 1
	}
	return 0
}

// Valid informa se a origem é conhecida.
func (s Source) Valid() bool { return s.Rank() > 0 }

// DeadlineKind é o tipo de prazo detectado.
type DeadlineKind string

const (
	DeadlinePagamento DeadlineKind = "pagamento"
	DeadlineEntrega   DeadlineKind = "entrega"
	DeadlineReuniao   DeadlineKind = "reuniao"
	DeadlineResposta  DeadlineKind = "resposta"
	DeadlineRenovacao DeadlineKind = "renovacao"
	DeadlineOutro     DeadlineKind = "outro"
)

// Valid informa se o tipo de prazo é conhecido.
func (k DeadlineKind) Valid() bool {
	switch k {
	case DeadlinePagamento, DeadlineEntrega, DeadlineReuniao, DeadlineResposta,
		DeadlineRenovacao, DeadlineOutro:
		return true
	}
	return false
}

// DeadlineStatus é o estado de um prazo.
type DeadlineStatus string

const (
	DeadlineOpen      DeadlineStatus = "open"
	DeadlineDone      DeadlineStatus = "done"
	DeadlineSnoozed   DeadlineStatus = "snoozed"
	DeadlineDismissed DeadlineStatus = "dismissed"
)

// Valid informa se o estado é conhecido.
func (s DeadlineStatus) Valid() bool {
	switch s {
	case DeadlineOpen, DeadlineDone, DeadlineSnoozed, DeadlineDismissed:
		return true
	}
	return false
}

// Estados do processamento por IA de uma mensagem (Message.AIStatus).
const (
	AIPending = "pending"
	AIDone    = "done"
	AIFailed  = "failed"
	AISkipped = "skipped"
)

// Tipos de extração (Extract.Kind).
const (
	ExtractBoleto   = "boleto"
	ExtractPix      = "pix"
	ExtractRastreio = "rastreio"
)

// Address é um endereço de e-mail com nome opcional.
type Address struct {
	Name  string `json:"name,omitempty"`
	Email string `json:"email"`
}

// String formata o endereço como "Nome <email>" ou só "email".
func (a Address) String() string {
	if a.Name == "" {
		return a.Email
	}
	return a.Name + " <" + a.Email + ">"
}

// Account é uma conta de e-mail. Username é o slug usado no backup
// (ver ValidUsername).
type Account struct {
	ID           AccountID
	Address      string
	Username     string
	DisplayName  string
	Provider     Provider
	IMAPHost     string
	IMAPPort     int
	AuthKind     AuthKind
	SecretRef    string
	Status       string
	Enabled      bool
	AllowCloudAI bool
	CreatedAt    time.Time
}

// Folder é uma pasta IMAP de uma conta, com o estado de sincronização.
type Folder struct {
	ID            int64
	AccountID     AccountID
	Name          string
	Delimiter     string
	SpecialUse    string
	UIDValidity   uint32
	UIDNext       uint32
	HighestModSeq uint64
	LastSyncAt    time.Time
}

// Message são os metadados de um e-mail. O conteúdo bruto fica no blob
// identificado por BlobSHA256.
type Message struct {
	ID              MessageID
	AccountID       AccountID
	FolderID        int64
	UID             uint32
	GmailMsgID      uint64
	MessageIDHeader string
	ThreadKey       string
	From            Address
	To              []Address
	Cc              []Address
	Subject         string
	Date            time.Time
	Size            int64
	Flags           []string
	Labels          []string
	HasAttachments  bool
	BlobSHA256      string
	Snippet         string
	IsBulk          bool
	AIStatus        string
}

// Seen informa se a mensagem tem a flag \Seen.
func (m Message) Seen() bool {
	for _, f := range m.Flags {
		if f == `\Seen` {
			return true
		}
	}
	return false
}

// Classification é a pasta (categoria) e a prioridade de uma mensagem.
type Classification struct {
	MessageID     MessageID
	Category      string
	Priority      Priority
	Source        Source
	Confidence    float64
	Reason        string
	Model         string
	PromptVersion string
	UpdatedAt     time.Time
}

// Summary é o resumo de uma mensagem.
type Summary struct {
	MessageID     MessageID
	Text          string
	Source        Source
	Model         string
	PromptVersion string
}

// Deadline é um prazo detectado num e-mail (ou criado à mão, com MessageID 0).
type Deadline struct {
	ID          DeadlineID
	MessageID   MessageID
	AccountID   AccountID
	Kind        DeadlineKind
	Title       string
	DueAt       time.Time
	AllDay      bool
	SourceQuote string
	AmountCents *int64
	Status      DeadlineStatus
	SnoozeUntil *time.Time
	Source      Source
	Confidence  float64
}

// Extract é um dado estruturado extraído do e-mail (boleto, PIX, rastreio).
type Extract struct {
	MessageID MessageID
	Kind      string
	Value     string
}

// Action é um botão de ação num aviso (URL com token assinado).
type Action struct {
	Label string
	URL   string
}

// Notification é um aviso a enviar pelos canais. Key deduplica.
type Notification struct {
	Key        string
	Title      string
	Body       string
	Priority   Priority
	AccountID  AccountID
	DeadlineID DeadlineID
	Actions    []Action
	Discreet   bool
}

// Category é uma pasta da taxonomia (ex.: "financas").
type Category struct {
	Slug        string
	Name        string
	Description string
}

// BackupRun é o resultado de uma execução de backup de uma conta num destino.
type BackupRun struct {
	ID         int64
	Target     string
	Account    string
	Snapshot   string
	Seq        int64
	StartedAt  time.Time
	FinishedAt time.Time
	Objects    int
	Uploaded   int
	Bytes      int64
	Status     string
	Error      string
}

// Estados de BackupRun.Status.
const (
	BackupRunning = "running"
	BackupOK      = "ok"
	BackupFailed  = "failed"
	// BackupInterrupted: parou porque o daemon foi desligado; o próximo envio
	// continua de onde parou. Não é falha e não gera alerta.
	BackupInterrupted = "interrupted"
)
