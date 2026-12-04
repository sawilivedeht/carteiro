package ai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/platform"
)

const (
	// DefaultOpenAIBaseURL é o endpoint padrão compatível com a OpenAI.
	DefaultOpenAIBaseURL = "https://api.openai.com/v1"
	// DefaultOpenAISchemaName é o nome do json_schema enviado no response_format.
	DefaultOpenAISchemaName = "carteiro_email"
	// DefaultOpenAITimeout é o timeout padrão de chamadas compatíveis com OpenAI.
	DefaultOpenAITimeout = 2 * time.Minute
)

// OpenAIConfig configura o provedor compatível com a API da OpenAI.
type OpenAIConfig struct {
	BaseURL    string
	Model      string
	APIKey     KeyFunc
	Client     *http.Client
	Timeout    time.Duration
	SchemaName string
}

// OpenAIProvider implementa Provider para APIs compatíveis com OpenAI.
type OpenAIProvider struct {
	baseURL    string
	model      string
	apiKey     KeyFunc
	client     *http.Client
	timeout    time.Duration
	schemaName string
}

// NewOpenAIProvider cria o provedor compatível com OpenAI sobre o *http.Client
// injetado (ou platform.HTTPClient quando nil).
func NewOpenAIProvider(cfg OpenAIConfig) *OpenAIProvider {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultOpenAIBaseURL
	}
	schemaName := strings.TrimSpace(cfg.SchemaName)
	if schemaName == "" {
		schemaName = DefaultOpenAISchemaName
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultOpenAITimeout
	}
	client := cfg.Client
	if client == nil {
		client = platform.HTTPClient(0)
	}
	return &OpenAIProvider{
		baseURL:    base,
		model:      strings.TrimSpace(cfg.Model),
		apiKey:     cfg.APIKey,
		client:     client,
		timeout:    timeout,
		schemaName: schemaName,
	}
}

// Name devolve "openai".
func (p *OpenAIProvider) Name() string { return "openai" }

// Local devolve false (provedor em nuvem; requer opt-in e redação).
func (p *OpenAIProvider) Local() bool { return false }

// Health verifica se modelo e chave no cofre estão disponíveis.
func (p *OpenAIProvider) Health(ctx context.Context) error {
	if p.model == "" {
		return errors.New("ai/openai: modelo não configurado")
	}
	_, err := p.resolveKey(ctx)
	return err
}

func (p *OpenAIProvider) resolveKey(ctx context.Context) (string, error) {
	if p.apiKey == nil {
		return "", errors.New("ai/openai: função de chave não configurada")
	}
	key, err := p.apiKey(ctx)
	if err != nil {
		return "", fmt.Errorf("ai/openai: ler chave do cofre: %w", err)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("ai/openai: chave vazia")
	}
	return key, nil
}

type openAIChatRequest struct {
	Model          string                `json:"model"`
	Messages       []openAIMessage       `json:"messages"`
	Temperature    float64               `json:"temperature"`
	MaxTokens      int                   `json:"max_tokens,omitempty"`
	ResponseFormat *openAIResponseFormat `json:"response_format,omitempty"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type openAIResponseFormat struct {
	Type       string            `json:"type"`
	JSONSchema *openAIJSONSchema `json:"json_schema,omitempty"`
}

type openAIJSONSchema struct {
	Name   string          `json:"name"`
	Strict bool            `json:"strict"`
	Schema json.RawMessage `json:"schema"`
}

type openAIChatResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content string `json:"content"`
			Refusal string `json:"refusal"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens        int `json:"prompt_tokens"`
		CompletionTokens    int `json:"completion_tokens"`
		PromptTokensDetails struct {
			CachedTokens int `json:"cached_tokens"`
		} `json:"prompt_tokens_details"`
	} `json:"usage"`
}

// Generate envia POST {base}/chat/completions com response_format json_schema estrito.
func (p *OpenAIProvider) Generate(ctx context.Context, req Request) (Response, error) {
	if p.model == "" {
		return Response{}, errors.New("ai/openai: modelo não configurado")
	}
	key, err := p.resolveKey(ctx)
	if err != nil {
		return Response{}, err
	}

	gctx, cancel := withOptionalTimeout(ctx, p.timeout)
	defer cancel()

	msgs := make([]openAIMessage, 0, 2)
	if req.System != "" {
		msgs = append(msgs, openAIMessage{Role: "system", Content: req.System})
	}
	msgs = append(msgs, openAIMessage{Role: "user", Content: req.User})

	payload := openAIChatRequest{
		Model:       p.model,
		Messages:    msgs,
		Temperature: 0,
		MaxTokens:   req.MaxTokens,
	}
	if len(req.Schema) > 0 {
		payload.ResponseFormat = &openAIResponseFormat{
			Type: "json_schema",
			JSONSchema: &openAIJSONSchema{
				Name:   p.schemaName,
				Strict: true,
				Schema: req.Schema,
			},
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return Response{}, fmt.Errorf("ai/openai: codificar requisição: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(gctx, http.MethodPost, p.baseURL+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return Response{}, fmt.Errorf("ai/openai: criar requisição: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+key)

	start := time.Now()
	httpResp, err := p.client.Do(httpReq)
	if err != nil {
		return Response{}, fmt.Errorf("ai/openai: chamar /chat/completions: %w", err)
	}
	defer httpResp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(httpResp.Body, maxProviderBodyBytes))
	if err != nil {
		return Response{}, fmt.Errorf("ai/openai: ler resposta: %w", err)
	}
	if httpResp.StatusCode != http.StatusOK {
		return Response{}, &ProviderError{
			Provider:   "openai",
			StatusCode: httpResp.StatusCode,
			Retryable:  httpResp.StatusCode == http.StatusTooManyRequests || httpResp.StatusCode >= 500,
			Err:        fmt.Errorf("erro HTTP %d", httpResp.StatusCode),
		}
	}

	var out openAIChatResponse
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return Response{}, fmt.Errorf("%w: decodificar resposta openai: %v", ErrInvalidResponse, err)
	}
	if len(out.Choices) == 0 {
		return Response{}, fmt.Errorf("%w: openai sem choices", ErrInvalidResponse)
	}
	choice := out.Choices[0]
	model := out.Model
	if model == "" {
		model = p.model
	}
	resp := Response{
		Text:            choice.Message.Content,
		Model:           model,
		InputTokens:     out.Usage.PromptTokens,
		OutputTokens:    out.Usage.CompletionTokens,
		CacheReadTokens: out.Usage.PromptTokensDetails.CachedTokens,
		StopReason:      choice.FinishReason,
		Duration:        time.Since(start),
	}
	if choice.Message.Refusal != "" || choice.FinishReason == "content_filter" {
		return resp, ErrRefusal
	}
	if choice.FinishReason == "length" {
		return resp, ErrMaxTokens
	}
	return resp, nil
}
