package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"

	"github.com/carteiro-app/carteiro/internal/platform"
)

const (
	// DefaultAnthropicModel é o modelo padrão da Anthropic.
	DefaultAnthropicModel = "claude-opus-5-5"
	// AnthropicHaikuModel é a opção econômica da Anthropic.
	AnthropicHaikuModel = "claude-haiku-5-5"
	// DefaultAnthropicEffort é o esforço padrão em OutputConfig.
	DefaultAnthropicEffort = "medium"
	// DefaultAnthropicMaxTokens é o max_tokens padrão enviado à Anthropic.
	DefaultAnthropicMaxTokens = 16000
	// AnthropicFallbackBeta habilita o fallback de recusa no servidor.
	AnthropicFallbackBeta = "server-side-fallback-2026-07-01"
	// DefaultAnthropicTimeout é o timeout padrão para chamadas à Anthropic.
	DefaultAnthropicTimeout = 3 * time.Minute
)

// AnthropicConfig configura o provedor Anthropic pelo SDK oficial v2.
type AnthropicConfig struct {
	BaseURL         string // opcional (usado em testes com option.WithBaseURL)
	Model           string // padrão "claude-opus-5-5"; alternativa econômica: "claude-haiku-5-5"
	Effort          string // padrão "medium" ("low", "medium", "high", "xhigh", "max")
	MaxTokens       int    // padrão 16000
	DisableFallback bool   // false = fallback de recusa ligado por padrão
	APIKey          KeyFunc
	Client          *http.Client
	Timeout         time.Duration
}

// AnthropicProvider implementa Provider via github.com/anthropics/anthropic-sdk-go/v2.
//
// Compatível com Claude Opus 5.5: não envia Thinking, Temperature, TopP,
// prefill nem tool_choice forçado.
type AnthropicProvider struct {
	baseURL         string
	model           string
	effort          string
	maxTokens       int
	disableFallback bool
	apiKey          KeyFunc
	client          *http.Client
	timeout         time.Duration
}

// NewAnthropicProvider cria o provedor Anthropic sobre o *http.Client injetado
// (ou platform.HTTPClient quando nil).
func NewAnthropicProvider(cfg AnthropicConfig) *AnthropicProvider {
	model := strings.TrimSpace(cfg.Model)
	if model == "" {
		model = DefaultAnthropicModel
	}
	effort := strings.TrimSpace(cfg.Effort)
	if effort == "" {
		effort = DefaultAnthropicEffort
	}
	maxTokens := cfg.MaxTokens
	if maxTokens <= 0 {
		maxTokens = DefaultAnthropicMaxTokens
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultAnthropicTimeout
	}
	client := cfg.Client
	if client == nil {
		client = platform.HTTPClient(0)
	}
	return &AnthropicProvider{
		baseURL:         strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		model:           model,
		effort:          effort,
		maxTokens:       maxTokens,
		disableFallback: cfg.DisableFallback,
		apiKey:          cfg.APIKey,
		client:          client,
		timeout:         timeout,
	}
}

// Name devolve "anthropic".
func (p *AnthropicProvider) Name() string { return "anthropic" }

// Local devolve false (provedor em nuvem; requer opt-in e redação).
func (p *AnthropicProvider) Local() bool { return false }

// Health verifica se a chave no cofre está disponível.
func (p *AnthropicProvider) Health(ctx context.Context) error {
	_, err := p.resolveKey(ctx)
	return err
}

func (p *AnthropicProvider) resolveKey(ctx context.Context) (string, error) {
	if p.apiKey == nil {
		return "", errors.New("ai/anthropic: função de chave não configurada")
	}
	key, err := p.apiKey(ctx)
	if err != nil {
		return "", fmt.Errorf("ai/anthropic: ler chave do cofre: %w", err)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return "", errors.New("ai/anthropic: chave vazia")
	}
	return key, nil
}

// Generate envia a requisição à API Messages da Anthropic via SDK oficial.
func (p *AnthropicProvider) Generate(ctx context.Context, req Request) (Response, error) {
	key, err := p.resolveKey(ctx)
	if err != nil {
		return Response{}, err
	}

	var schemaMap map[string]any
	if len(req.Schema) > 0 {
		if err := json.Unmarshal(req.Schema, &schemaMap); err != nil {
			return Response{}, fmt.Errorf("ai/anthropic: esquema JSON inválido: %w", err)
		}
	}

	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = p.maxTokens
	}

	opts := []option.RequestOption{
		option.WithAPIKey(key),
		option.WithHTTPClient(p.client),
		option.WithMaxRetries(0),
	}
	if p.baseURL != "" {
		opts = append(opts, option.WithBaseURL(p.baseURL))
	}
	if p.timeout > 0 {
		opts = append(opts, option.WithRequestTimeout(p.timeout))
	}
	client := anthropic.NewClient(opts...)

	gctx, cancel := withOptionalTimeout(ctx, p.timeout)
	defer cancel()

	start := time.Now()
	if !p.disableFallback {
		return p.generateBeta(gctx, client, req, schemaMap, maxTokens, start)
	}
	return p.generateStandard(gctx, client, req, schemaMap, maxTokens, start)
}

func (p *AnthropicProvider) generateBeta(
	ctx context.Context,
	client anthropic.Client,
	req Request,
	schemaMap map[string]any,
	maxTokens int,
	start time.Time,
) (Response, error) {
	params := anthropic.BetaMessageNewParams{
		Model:     anthropic.Model(p.model),
		MaxTokens: int64(maxTokens),
		Messages: []anthropic.BetaMessageParam{
			anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(req.User)),
		},
		OutputConfig: anthropic.BetaOutputConfigParam{
			Effort: anthropic.BetaOutputConfigEffort(p.effort),
		},
		Fallbacks: anthropic.BetaFallbacksParamOfDefault(),
	}
	if req.System != "" {
		params.System = []anthropic.BetaTextBlockParam{{Text: req.System}}
	}
	if len(schemaMap) > 0 {
		params.OutputConfig.Format = anthropic.BetaJSONOutputFormatParam{Schema: schemaMap}
	}

	msg, err := client.Beta.Messages.New(
		ctx,
		params,
		option.WithHeaderAdd("anthropic-beta", AnthropicFallbackBeta),
	)
	if err != nil {
		return Response{}, wrapAnthropicError(err)
	}

	var text strings.Builder
	for _, blk := range msg.Content {
		if blk.Type == "text" {
			text.WriteString(blk.Text)
		}
	}
	model := string(msg.Model)
	if model == "" {
		model = p.model
	}
	resp := Response{
		Text:                text.String(),
		Model:               model,
		InputTokens:         int(msg.Usage.InputTokens),
		OutputTokens:        int(msg.Usage.OutputTokens),
		CacheCreationTokens: int(msg.Usage.CacheCreationInputTokens),
		CacheReadTokens:     int(msg.Usage.CacheReadInputTokens),
		StopReason:          string(msg.StopReason),
		Duration:            time.Since(start),
	}
	return resp, checkAnthropicStopReason(string(msg.StopReason))
}

func (p *AnthropicProvider) generateStandard(
	ctx context.Context,
	client anthropic.Client,
	req Request,
	schemaMap map[string]any,
	maxTokens int,
	start time.Time,
) (Response, error) {
	params := anthropic.MessageNewParams{
		Model:     anthropic.Model(p.model),
		MaxTokens: int64(maxTokens),
		Messages: []anthropic.MessageParam{
			anthropic.NewUserMessage(anthropic.NewTextBlock(req.User)),
		},
		OutputConfig: anthropic.OutputConfigParam{
			Effort: anthropic.OutputConfigEffort(p.effort),
		},
	}
	if req.System != "" {
		params.System = []anthropic.TextBlockParam{{Text: req.System}}
	}
	if len(schemaMap) > 0 {
		params.OutputConfig.Format = anthropic.JSONOutputFormatParam{Schema: schemaMap}
	}

	msg, err := client.Messages.New(ctx, params)
	if err != nil {
		return Response{}, wrapAnthropicError(err)
	}

	var text strings.Builder
	for _, blk := range msg.Content {
		if blk.Type == "text" {
			text.WriteString(blk.Text)
		}
	}
	model := string(msg.Model)
	if model == "" {
		model = p.model
	}
	resp := Response{
		Text:                text.String(),
		Model:               model,
		InputTokens:         int(msg.Usage.InputTokens),
		OutputTokens:        int(msg.Usage.OutputTokens),
		CacheCreationTokens: int(msg.Usage.CacheCreationInputTokens),
		CacheReadTokens:     int(msg.Usage.CacheReadInputTokens),
		StopReason:          string(msg.StopReason),
		Duration:            time.Since(start),
	}
	return resp, checkAnthropicStopReason(string(msg.StopReason))
}

func checkAnthropicStopReason(reason string) error {
	switch reason {
	case "end_turn", "stop_sequence", "":
		return nil
	case "refusal":
		return ErrRefusal
	case "max_tokens":
		return ErrMaxTokens
	default:
		return fmt.Errorf("%w: stop_reason %q", ErrInvalidResponse, reason)
	}
}

func wrapAnthropicError(err error) error {
	if err == nil {
		return nil
	}
	var apiErr *anthropic.Error
	if errors.As(err, &apiErr) {
		retryable := apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
		return &ProviderError{
			Provider:   "anthropic",
			StatusCode: apiErr.StatusCode,
			Retryable:  retryable,
			Err:        err,
		}
	}
	return err
}
