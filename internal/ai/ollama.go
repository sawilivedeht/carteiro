package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/platform"
)

const (
	// DefaultOllamaURL é o endereço padrão do Ollama local.
	DefaultOllamaURL = "http://127.0.0.1:11434"
	// DefaultOllamaModel é o modelo padrão configurado no plano (§8).
	DefaultOllamaModel = "gemma4:26b"
	// DefaultOllamaNumCtx é o tamanho padrão de contexto no Ollama.
	DefaultOllamaNumCtx = 8192
	// DefaultOllamaTimeout é o timeout padrão de uma geração no Ollama.
	DefaultOllamaTimeout = 3 * time.Minute

	maxProviderBodyBytes = 4 << 20
)

// OllamaConfig configura o provedor Ollama.
type OllamaConfig struct {
	BaseURL string
	Model   string
	Client  *http.Client
	Timeout time.Duration
	NumCtx  int
	// Think liga ou desliga o raciocínio de modelos que o suportam (como o
	// gemma4). nil = padrão do modelo.
	Think *bool
}

// copyBool copia o valor apontado, para o provedor não depender de uma
// variável que o chamador ainda possa mudar.
func copyBool(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

// OllamaProvider acessa o servidor Ollama (local ou pela Tailscale).
type OllamaProvider struct {
	baseURL string
	model   string
	client  *http.Client
	timeout time.Duration
	numCtx  int
	think   *bool
}

// NewOllamaProvider cria o provedor Ollama usando o *http.Client fornecido
// (ou platform.HTTPClient quando nil).
func NewOllamaProvider(cfg OllamaConfig) *OllamaProvider {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultOllamaURL
	}
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultOllamaModel
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultOllamaTimeout
	}
	numCtx := cfg.NumCtx
	if numCtx <= 0 {
		numCtx = DefaultOllamaNumCtx
	}
	client := cfg.Client
	if client == nil {
		client = platform.HTTPClient(0)
	}
	return &OllamaProvider{
		baseURL: base,
		model:   model,
		client:  client,
		timeout: timeout,
		numCtx:  numCtx,
		think:   copyBool(cfg.Think),
	}
}

// Name devolve "ollama".
func (p *OllamaProvider) Name() string { return "ollama" }

// Local devolve true (Ollama roda na máquina/tailnet do dono).
func (p *OllamaProvider) Local() bool { return true }

// Health verifica se o Ollama está respondendo via GET /api/tags.
func (p *OllamaProvider) Health(ctx context.Context) error {
	hctx, cancel := withOptionalTimeout(ctx, minDuration(p.timeout, 10*time.Second))
	defer cancel()

	req, err := http.NewRequestWithContext(hctx, http.MethodGet, p.baseURL+"/api/tags", nil)
	if err != nil {
		return fmt.Errorf("ai/ollama: criar requisição health: %w", err)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("ai/ollama: health: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return &ProviderError{
			Provider:   "ollama",
			StatusCode: resp.StatusCode,
			Retryable:  resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500,
			Err:        fmt.Errorf("GET /api/tags retornou %d", resp.StatusCode),
		}
	}
	return nil
}

type ollamaChatRequest struct {
	Model    string          `json:"model"`
	Messages []ollamaMessage `json:"messages"`
	Format   json.RawMessage `json:"format,omitempty"`
	Stream   bool            `json:"stream"`
	Think    *bool           `json:"think,omitempty"`
	Options  ollamaOptions   `json:"options"`
}

type ollamaMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type ollamaOptions struct {
	Temperature float64 `json:"temperature"`
	NumCtx      int     `json:"num_ctx"`
}

type ollamaChatResponse struct {
	Model           string        `json:"model"`
	DoneReason      string        `json:"done_reason"`
	PromptEvalCount int           `json:"prompt_eval_count"`
	EvalCount       int           `json:"eval_count"`
	Message         ollamaMessage `json:"message"`
	Error           string        `json:"error"`
}

// Generate chama POST {url}/api/chat com structured output e devolve message.content.
func (p *OllamaProvider) Generate(ctx context.Context, req Request) (Response, error) {
	gctx, cancel := withOptionalTimeout(ctx, p.timeout)
	defer cancel()

	msgs := make([]ollamaMessage, 0, 2)
	if req.System != "" {
		msgs = append(msgs, ollamaMessage{Role: "system", Content: req.System})
	}
	msgs = append(msgs, ollamaMessage{Role: "user", Content: req.User})

	payload := ollamaChatRequest{
		Model:    p.model,
		Messages: msgs,
		Format:   req.Schema,
		Stream:   false,
		Think:    p.think,
		Options: ollamaOptions{
			Temperature: 0,
			NumCtx:      p.numCtx,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Response{}, fmt.Errorf("ai/ollama: codificar requisição: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(gctx, http.MethodPost, p.baseURL+"/api/chat", bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("ai/ollama: criar requisição: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	start := time.Now()
	httpResp, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, fmt.Errorf("ai/ollama: chamar /api/chat: %w", err)
	}
	defer httpResp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(httpResp.Body, maxProviderBodyBytes))
	if err != nil {
		return Response{}, fmt.Errorf("ai/ollama: ler resposta: %w", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		return Response{}, &ProviderError{
			Provider:   "ollama",
			StatusCode: httpResp.StatusCode,
			Retryable:  httpResp.StatusCode == http.StatusTooManyRequests || httpResp.StatusCode >= 500,
			Err:        fmt.Errorf("erro HTTP %d", httpResp.StatusCode),
		}
	}

	var out ollamaChatResponse
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return Response{}, fmt.Errorf("%w: decodificar resposta ollama: %v", ErrInvalidResponse, err)
	}
	if out.Error != "" {
		return Response{}, fmt.Errorf("%w: ollama: %s", ErrInvalidResponse, out.Error)
	}
	model := out.Model
	if model == "" {
		model = p.model
	}
	return Response{
		Text:         out.Message.Content,
		Model:        model,
		InputTokens:  out.PromptEvalCount,
		OutputTokens: out.EvalCount,
		StopReason:   out.DoneReason,
		Duration:     time.Since(start),
	}, nil
}

func withOptionalTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 || a < b {
		return a
	}
	return b
}
