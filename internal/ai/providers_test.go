package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

const sampleValidOutputJSON = `{"summary":"Fatura do cartão de R$ 120,00 vence em 10/12/2026.","folder":"financas","priority":"alta","priority_reason":"Fatura próxima do vencimento.","needs_reply":false,"language":"pt-BR","deadlines":[{"title":"Pagar fatura","kind":"pagamento","due_at":"2026-12-10T09:00:00-03:00","all_day":true,"source_quote":"vence em 10/12/2026","amount_brl":120.0,"confidence":0.95}]}`

func TestOllamaProvider(t *testing.T) {
	var (
		mu         sync.Mutex
		gotPath    string
		gotMethod  string
		gotBody    map[string]any
		healthHits int
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/tags":
			healthHits++
			if r.Method != http.MethodGet {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"models":[{"name":"gemma4:26b"}]}`))
		case "/api/chat":
			gotPath = r.URL.Path
			gotMethod = r.Method
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &gotBody)
			w.Header().Set("Content-Type", "application/json")
			resp := map[string]any{
				"model":             "gemma4:26b",
				"done_reason":       "stop",
				"prompt_eval_count": 410,
				"eval_count":        115,
				"message": map[string]any{
					"role":    "assistant",
					"content": sampleValidOutputJSON,
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	p := NewOllamaProvider(OllamaConfig{
		BaseURL: srv.URL,
		Model:   "gemma4:26b",
		Client:  srv.Client(),
	})

	if p.Name() != "ollama" || !p.Local() {
		t.Fatalf("esperado ollama/local=true, obtido %s/%v", p.Name(), p.Local())
	}

	ctx := testkit.Context(t)
	testkit.Must(t, p.Health(ctx))

	schema, err := BuildSchema(nil)
	testkit.Must(t, err)

	resp, err := p.Generate(ctx, Request{
		System: "sys-prompt",
		User:   "user-prompt",
		Schema: schema,
	})
	testkit.Must(t, err)

	if resp.Text != sampleValidOutputJSON {
		t.Fatalf("texto inesperado: %q", resp.Text)
	}
	if resp.Model != "gemma4:26b" || resp.InputTokens != 410 || resp.OutputTokens != 115 {
		t.Fatalf("metadados inesperados: %+v", resp)
	}

	mu.Lock()
	defer mu.Unlock()
	if healthHits != 1 {
		t.Fatalf("esperado 1 GET /api/tags, obtido %d", healthHits)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/chat" {
		t.Fatalf("requisição inesperada: %s %s", gotMethod, gotPath)
	}
	if gotBody["model"] != "gemma4:26b" {
		t.Fatalf("model inesperado: %v", gotBody["model"])
	}
	if stream, ok := gotBody["stream"].(bool); !ok || stream {
		t.Fatalf("esperado stream=false, obtido %v", gotBody["stream"])
	}
	opts, ok := gotBody["options"].(map[string]any)
	if !ok {
		t.Fatalf("options ausente: %v", gotBody)
	}
	if temp, ok := opts["temperature"].(float64); !ok || temp != 0 {
		t.Fatalf("esperado options.temperature=0, obtido %v", opts["temperature"])
	}
	if nctx, ok := opts["num_ctx"].(float64); !ok || int(nctx) != 8192 {
		t.Fatalf("esperado options.num_ctx=8192, obtido %v", opts["num_ctx"])
	}
	if _, ok := gotBody["format"].(map[string]any); !ok {
		t.Fatalf("format JSON schema ausente: %v", gotBody["format"])
	}
	msgs, ok := gotBody["messages"].([]any)
	if !ok || len(msgs) != 2 {
		t.Fatalf("esperado 2 mensagens [system, user], obtido %v", gotBody["messages"])
	}
	if _, present := gotBody["think"]; present {
		t.Fatalf("think não definido não deveria ir no payload: %v", gotBody["think"])
	}
}

// TestOllamaProviderThink: Think definido vai no payload como "think" (o
// gemma4 raciocina por padrão; false corta a latência no notebook).
func TestOllamaProviderThink(t *testing.T) {
	for _, want := range []bool{false, true} {
		var (
			mu      sync.Mutex
			gotBody map[string]any
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			_ = json.Unmarshal(raw, &gotBody)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gemma4:26b", "done_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": sampleValidOutputJSON},
			})
		}))
		think := want
		p := NewOllamaProvider(OllamaConfig{BaseURL: srv.URL, Client: srv.Client(), Think: &think})
		schema, err := BuildSchema(nil)
		testkit.Must(t, err)
		_, err = p.Generate(testkit.Context(t), Request{System: "s", User: "u", Schema: schema})
		srv.Close()
		testkit.Must(t, err)
		mu.Lock()
		got, ok := gotBody["think"].(bool)
		mu.Unlock()
		if !ok || got != want {
			t.Fatalf("esperado think=%v no payload, obtido %v", want, gotBody["think"])
		}
	}
}

func TestOllamaProviderErrors(t *testing.T) {
	var (
		mu     sync.Mutex
		status = http.StatusServiceUnavailable
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		code := status
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer srv.Close()

	p := NewOllamaProvider(OllamaConfig{BaseURL: srv.URL, Client: srv.Client()})
	ctx := testkit.Context(t)

	if err := p.Health(ctx); err == nil {
		t.Fatal("esperado erro no Health 503")
	}
	_, err := p.Generate(ctx, Request{User: "oi"})
	if err == nil || !IsRetryable(err) {
		t.Fatalf("esperado erro 503 retentável, obtido %v", err)
	}

	mu.Lock()
	status = http.StatusBadRequest
	mu.Unlock()
	_, err = p.Generate(ctx, Request{User: "oi"})
	if err == nil || IsRetryable(err) {
		t.Fatalf("esperado erro 400 não retentável, obtido %v", err)
	}
}

func TestOpenAIProvider(t *testing.T) {
	var (
		mu      sync.Mutex
		gotAuth string
		gotPath string
		gotBody map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"model": "modelo-compativel-falso",
			"choices": []map[string]any{
				{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": sampleValidOutputJSON,
					},
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     250,
				"completion_tokens": 80,
				"prompt_tokens_details": map[string]any{
					"cached_tokens": 100,
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := NewOpenAIProvider(OpenAIConfig{
		BaseURL: srv.URL + "/v1",
		Model:   "modelo-compativel-falso",
		APIKey:  func(context.Context) (string, error) { return "FAKE-OPENAI-KEY", nil },
		Client:  srv.Client(),
	})

	if p.Name() != "openai" || p.Local() {
		t.Fatalf("esperado openai/local=false, obtido %s/%v", p.Name(), p.Local())
	}

	ctx := testkit.Context(t)
	testkit.Must(t, p.Health(ctx))

	schema, err := BuildSchema(nil)
	testkit.Must(t, err)

	resp, err := p.Generate(ctx, Request{
		System: "sys",
		User:   "usr",
		Schema: schema,
	})
	testkit.Must(t, err)

	if resp.Text != sampleValidOutputJSON || resp.InputTokens != 250 || resp.OutputTokens != 80 || resp.CacheReadTokens != 100 {
		t.Fatalf("resposta openai inesperada: %+v", resp)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("caminho inesperado: %q", gotPath)
	}
	if gotAuth != "Bearer FAKE-OPENAI-KEY" {
		t.Fatalf("Authorization inesperado: %q", gotAuth)
	}
	rf, ok := gotBody["response_format"].(map[string]any)
	if !ok || rf["type"] != "json_schema" {
		t.Fatalf("response_format inesperado: %v", gotBody["response_format"])
	}
	js, ok := rf["json_schema"].(map[string]any)
	if !ok || js["name"] != "carteiro_email" || js["strict"] != true {
		t.Fatalf("json_schema inesperado: %v", rf["json_schema"])
	}
	if _, ok := js["schema"].(map[string]any); !ok {
		t.Fatalf("schema interno ausente: %v", js)
	}

	// Cofre bloqueado faz Health falhar.
	locked := NewOpenAIProvider(OpenAIConfig{
		BaseURL: srv.URL,
		Model:   "modelo-compativel-falso",
		APIKey:  func(context.Context) (string, error) { return "", core.ErrLocked },
		Client:  srv.Client(),
	})
	if err := locked.Health(ctx); !errors.Is(err, core.ErrLocked) {
		t.Fatalf("esperado ErrLocked, obtido %v", err)
	}
}

func TestOpenAIProviderRefusalAndErrors(t *testing.T) {
	var (
		mu       sync.Mutex
		mode     = "refusal"
		httpCode = http.StatusOK
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		m, code := mode, httpCode
		mu.Unlock()
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch m {
		case "refusal":
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"finish_reason":"stop","message":{"content":"","refusal":"recusado"}}]}`))
		case "length":
			_, _ = w.Write([]byte(`{"model":"m","choices":[{"finish_reason":"length","message":{"content":"{\"summary\":\"cort"}}]}`))
		}
	}))
	defer srv.Close()

	p := NewOpenAIProvider(OpenAIConfig{
		BaseURL: srv.URL,
		Model:   "m",
		APIKey:  func(context.Context) (string, error) { return "FAKE-KEY", nil },
		Client:  srv.Client(),
	})
	ctx := testkit.Context(t)

	if _, err := p.Generate(ctx, Request{User: "x"}); !errors.Is(err, ErrRefusal) {
		t.Fatalf("esperado ErrRefusal, obtido %v", err)
	}

	mu.Lock()
	mode = "length"
	mu.Unlock()
	if _, err := p.Generate(ctx, Request{User: "x"}); !errors.Is(err, ErrMaxTokens) {
		t.Fatalf("esperado ErrMaxTokens, obtido %v", err)
	}

	mu.Lock()
	httpCode = http.StatusTooManyRequests
	mu.Unlock()
	if _, err := p.Generate(ctx, Request{User: "x"}); err == nil || !IsRetryable(err) {
		t.Fatalf("esperado 429 retentável, obtido %v", err)
	}

	mu.Lock()
	httpCode = http.StatusUnauthorized
	mu.Unlock()
	if _, err := p.Generate(ctx, Request{User: "x"}); err == nil || IsRetryable(err) {
		t.Fatalf("esperado 401 não retentável, obtido %v", err)
	}
}

func TestAnthropicProviderDefaultFallback(t *testing.T) {
	var (
		mu       sync.Mutex
		gotKey   string
		gotBetas []string
		gotPath  string
		gotBody  map[string]any
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotKey = r.Header.Get("Authorization") // SDK v2 (API 2026-10-21) envia a chave como Bearer
		gotBetas = append([]string(nil), r.Header.Values("anthropic-beta")...)
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)

		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{
			"id":            "msg_fake_01",
			"type":          "message",
			"role":          "assistant",
			"model":         "claude-opus-5-5",
			"stop_reason":   "end_turn",
			"stop_sequence": nil,
			"content": []map[string]any{
				{"type": "text", "text": sampleValidOutputJSON},
			},
			"usage": map[string]any{
				"input_tokens":                320,
				"output_tokens":               95,
				"cache_creation_input_tokens": 1200,
				"cache_read_input_tokens":     800,
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := NewAnthropicProvider(AnthropicConfig{
		BaseURL: srv.URL,
		APIKey:  func(context.Context) (string, error) { return "FAKE-ANTHROPIC-KEY", nil },
		Client:  srv.Client(),
	})

	if p.Name() != "anthropic" || p.Local() {
		t.Fatalf("esperado anthropic/local=false, obtido %s/%v", p.Name(), p.Local())
	}

	ctx := testkit.Context(t)
	testkit.Must(t, p.Health(ctx))

	schema, err := BuildSchema(nil)
	testkit.Must(t, err)

	resp, err := p.Generate(ctx, Request{
		System: "system-ptbr",
		User:   "user-email",
		Schema: schema,
	})
	testkit.Must(t, err)

	if resp.Text != sampleValidOutputJSON {
		t.Fatalf("texto inesperado: %q", resp.Text)
	}
	if resp.Model != DefaultAnthropicModel || resp.StopReason != "end_turn" {
		t.Fatalf("modelo/stop_reason inesperados: %+v", resp)
	}
	if resp.InputTokens != 320 || resp.OutputTokens != 95 || resp.CacheCreationTokens != 1200 || resp.CacheReadTokens != 800 {
		t.Fatalf("usage inesperado: %+v", resp)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotPath != "/v1/messages" {
		t.Fatalf("path inesperado: %q", gotPath)
	}
	if gotKey != "Bearer FAKE-ANTHROPIC-KEY" {
		t.Fatalf("Authorization inesperado: %q", gotKey)
	}
	joinedBetas := strings.Join(gotBetas, ",")
	if !strings.Contains(joinedBetas, AnthropicFallbackBeta) {
		t.Fatalf("cabeçalho anthropic-beta sem %q: %v", AnthropicFallbackBeta, gotBetas)
	}
	if gotBody["model"] != DefaultAnthropicModel {
		t.Fatalf("model esperado %q, obtido %v", DefaultAnthropicModel, gotBody["model"])
	}
	if mt, ok := gotBody["max_tokens"].(float64); !ok || int(mt) != 16000 {
		t.Fatalf("max_tokens esperado 16000, obtido %v", gotBody["max_tokens"])
	}
	if gotBody["fallbacks"] != "default" {
		t.Fatalf("fallbacks esperado \"default\", obtido %v", gotBody["fallbacks"])
	}
	// Parâmetros proibidos no Claude Opus 5.5 (dão 400).
	for _, forbidden := range []string{"temperature", "top_p", "thinking", "tool_choice"} {
		if _, exists := gotBody[forbidden]; exists {
			t.Fatalf("campo proibido %q enviado ao Anthropic: %v", forbidden, gotBody)
		}
	}
	// Sem prefill (apenas mensagem do papel user).
	msgs, ok := gotBody["messages"].([]any)
	if !ok || len(msgs) != 1 {
		t.Fatalf("esperado exatamente 1 mensagem user (sem prefill), obtido %v", gotBody["messages"])
	}
	if m0, _ := msgs[0].(map[string]any); m0["role"] != "user" {
		t.Fatalf("esperado role=user, obtido %v", m0)
	}
	oc, ok := gotBody["output_config"].(map[string]any)
	if !ok {
		t.Fatalf("output_config ausente: %v", gotBody)
	}
	if oc["effort"] != "medium" {
		t.Fatalf("output_config.effort esperado \"medium\", obtido %v", oc["effort"])
	}
	fmtObj, ok := oc["format"].(map[string]any)
	if !ok || fmtObj["type"] != "json_schema" {
		t.Fatalf("output_config.format inesperado: %v", oc["format"])
	}
	if _, ok := fmtObj["schema"].(map[string]any); !ok {
		t.Fatalf("output_config.format.schema ausente: %v", fmtObj)
	}
}

func TestAnthropicProviderDisableFallbackAndHaiku(t *testing.T) {
	var (
		mu       sync.Mutex
		gotBetas []string
		gotBody  map[string]any
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gotBetas = append([]string(nil), r.Header.Values("anthropic-beta")...)
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &gotBody)

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_2","type":"message","role":"assistant","model":"claude-haiku-5-5","stop_reason":"end_turn","stop_sequence":null,"content":[{"type":"text","text":"{}"}],"usage":{"input_tokens":10,"output_tokens":2,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}`))
	}))
	defer srv.Close()

	p := NewAnthropicProvider(AnthropicConfig{
		BaseURL:         srv.URL,
		Model:           AnthropicHaikuModel,
		Effort:          "low",
		DisableFallback: true,
		APIKey:          func(context.Context) (string, error) { return "FAKE-ANTHROPIC-KEY", nil },
		Client:          srv.Client(),
	})

	schema, err := BuildSchema(nil)
	testkit.Must(t, err)

	_, err = p.Generate(testkit.Context(t), Request{
		System: "sys",
		User:   "usr",
		Schema: schema,
	})
	testkit.Must(t, err)

	mu.Lock()
	defer mu.Unlock()
	if strings.Contains(strings.Join(gotBetas, ","), AnthropicFallbackBeta) {
		t.Fatalf("fallback desligado não deve mandar beta %q: %v", AnthropicFallbackBeta, gotBetas)
	}
	if _, exists := gotBody["fallbacks"]; exists {
		t.Fatalf("fallback desligado não deve mandar fallbacks: %v", gotBody)
	}
	if gotBody["model"] != AnthropicHaikuModel {
		t.Fatalf("esperado %q, obtido %v", AnthropicHaikuModel, gotBody["model"])
	}
	if oc, _ := gotBody["output_config"].(map[string]any); oc["effort"] != "low" {
		t.Fatalf("esperado effort=low, obtido %v", oc)
	}
	for _, forbidden := range []string{"temperature", "top_p", "thinking", "tool_choice"} {
		if _, exists := gotBody[forbidden]; exists {
			t.Fatalf("campo proibido %q enviado: %v", forbidden, gotBody)
		}
	}
}

func TestAnthropicProviderStopReasonsAndErrors(t *testing.T) {
	var (
		mu         sync.Mutex
		statusCode = http.StatusOK
		stopReason = "refusal"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		code, sr := statusCode, stopReason
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"type":"error","error":{"type":"api_error","message":"falha simulada"}}`))
			return
		}
		resp := map[string]any{
			"id":            "msg_err",
			"type":          "message",
			"role":          "assistant",
			"model":         "claude-opus-5-5",
			"stop_reason":   sr,
			"stop_sequence": nil,
			"content":       []map[string]any{{"type": "text", "text": "não posso ajudar"}},
			"usage": map[string]any{
				"input_tokens":                20,
				"output_tokens":               5,
				"cache_creation_input_tokens": 0,
				"cache_read_input_tokens":     0,
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	p := NewAnthropicProvider(AnthropicConfig{
		BaseURL: srv.URL,
		APIKey:  func(context.Context) (string, error) { return "FAKE-KEY", nil },
		Client:  srv.Client(),
	})
	ctx := testkit.Context(t)

	// refusal -> ErrRefusal
	if _, err := p.Generate(ctx, Request{User: "u"}); !errors.Is(err, ErrRefusal) {
		t.Fatalf("esperado ErrRefusal, obtido %v", err)
	}

	// max_tokens -> ErrMaxTokens
	mu.Lock()
	stopReason = "max_tokens"
	mu.Unlock()
	if _, err := p.Generate(ctx, Request{User: "u"}); !errors.Is(err, ErrMaxTokens) {
		t.Fatalf("esperado ErrMaxTokens, obtido %v", err)
	}

	// 429 e 5xx são retentáveis e preservam *anthropic.Error no Unwrap.
	for _, code := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusServiceUnavailable} {
		mu.Lock()
		statusCode = code
		mu.Unlock()
		_, err := p.Generate(ctx, Request{User: "u"})
		if err == nil {
			t.Fatalf("status %d: esperado erro", code)
		}
		var apiErr *anthropic.Error
		if !errors.As(err, &apiErr) {
			t.Fatalf("status %d: esperado errors.As(*anthropic.Error), obtido %T (%v)", code, err, err)
		}
		if !IsRetryable(err) {
			t.Fatalf("status %d: esperado retentável", code)
		}
	}

	// 4xx (exceto 429) não são retentáveis.
	for _, code := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		mu.Lock()
		statusCode = code
		mu.Unlock()
		_, err := p.Generate(ctx, Request{User: "u"})
		if err == nil {
			t.Fatalf("status %d: esperado erro", code)
		}
		var apiErr *anthropic.Error
		if !errors.As(err, &apiErr) {
			t.Fatalf("status %d: esperado errors.As(*anthropic.Error), obtido %T (%v)", code, err, err)
		}
		if IsRetryable(err) {
			t.Fatalf("status %d: esperado não retentável", code)
		}
	}
}
