package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"
	_ "time/tzdata"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
)

const (
	// JobKind é o kind do job de análise no scheduler.
	JobKind = "ai.analyze"

	// PromptVersion identifica a versão do prompt e entra na chave do cache
	// e na idempotência do reprocessamento.
	PromptVersion = "v1"
)

// Erros sentinela do pacote ai.
var (
	// ErrNoProvider indica que nenhum provedor habilitado está saudável.
	// É transitório: o scheduler deve tentar novamente com backoff.
	ErrNoProvider = errors.New("ai: nenhum provedor disponível")

	// ErrInvalidResponse indica resposta inutilizável do modelo (JSON inválido,
	// recusa ou limite de tokens), levando à queda na heurística.
	ErrInvalidResponse = errors.New("ai: resposta inválida do modelo")

	// ErrRefusal indica que o modelo recusou responder (stop_reason=refusal).
	ErrRefusal = fmt.Errorf("%w: recusa do modelo", ErrInvalidResponse)

	// ErrMaxTokens indica que a geração parou por limite de tokens.
	ErrMaxTokens = fmt.Errorf("%w: limite de tokens atingido", ErrInvalidResponse)
)

// ProviderError descreve um erro HTTP ou da API de um provedor.
type ProviderError struct {
	Provider   string
	StatusCode int
	Retryable  bool
	Err        error
}

// Error implementa error.
func (e *ProviderError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("ai/%s: status HTTP %d: %v", e.Provider, e.StatusCode, e.Err)
	}
	return fmt.Sprintf("ai/%s: %v", e.Provider, e.Err)
}

// Unwrap permite errors.Is e errors.As sobre a causa original.
func (e *ProviderError) Unwrap() error { return e.Err }

// IsRetryable informa se o erro merece nova tentativa (429, 5xx, rede, timeout
// ou ausência temporária de provedor). Erros 4xx (exceto 429) e respostas
// inválidas não são retentados como falha transitória.
func IsRetryable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, ErrInvalidResponse) {
		return false
	}
	if errors.Is(err, ErrNoProvider) {
		return true
	}
	var pe *ProviderError
	if errors.As(err, &pe) {
		return pe.Retryable
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne)
}

// KeyFunc resolve a chave de API de um provedor em nuvem a partir do cofre.
type KeyFunc func(ctx context.Context) (string, error)

// Request é uma chamada ao modelo.
type Request struct {
	System    string
	User      string
	Schema    json.RawMessage // esquema JSON da resposta
	MaxTokens int
}

// Response é a resposta do modelo.
type Response struct {
	Text                string
	Model               string
	InputTokens         int
	OutputTokens        int
	CacheCreationTokens int
	CacheReadTokens     int
	StopReason          string
	Duration            time.Duration
}

// Provider é um provedor de LLM.
type Provider interface {
	Name() string
	Local() bool // true = roda localmente ou na tailnet (Ollama); false = nuvem
	Health(ctx context.Context) error
	Generate(ctx context.Context, req Request) (Response, error)
}

// Options configura o Analyzer.
type Options struct {
	PromptVersion string
	Taxonomy      []core.Category
	Location      *time.Location
	MaxTextBytes  int
	Timeout       time.Duration
	MaxAge        time.Duration // e-mail mais antigo que isto não vai ao LLM; 0 = sem limite
	VIPs          []string
	Clock         scheduler.Clock
	Logger        *slog.Logger
}

// Migrations devolve as migrações de ai (faixa 400–499).
func Migrations() []store.Migration {
	return []store.Migration{
		{
			Module:  "ai",
			Version: 400,
			SQL: `
CREATE TABLE ai_cache (
	cache_key      TEXT    PRIMARY KEY,
	prompt_version TEXT    NOT NULL,
	taxonomy_hash  TEXT    NOT NULL,
	model          TEXT    NOT NULL DEFAULT '',
	response_json  TEXT    NOT NULL,
	created_at     INTEGER NOT NULL
);
CREATE INDEX ai_cache_created ON ai_cache (created_at);
`,
		},
		{
			Module:  "ai",
			Version: 401,
			SQL: `
CREATE TABLE ai_message_headers (
	message_id       INTEGER PRIMARY KEY REFERENCES messages(id) ON DELETE CASCADE,
	blob_sha256      TEXT    NOT NULL DEFAULT '',
	list_id          TEXT    NOT NULL DEFAULT '',
	list_unsubscribe TEXT    NOT NULL DEFAULT '',
	precedence       TEXT    NOT NULL DEFAULT '',
	auto_submitted   TEXT    NOT NULL DEFAULT '',
	updated_at       INTEGER NOT NULL
);
`,
		},
	}
}
