package ai

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/triage"
)

const (
	// MaxSummaryRunes é o limite máximo de caracteres do resumo.
	MaxSummaryRunes = 240
	// MaxDeadlinesPerEmail é o limite máximo de prazos aceitos por e-mail.
	MaxDeadlinesPerEmail = 5
	// MaxReasonRunes é o limite de caracteres do motivo de prioridade.
	MaxReasonRunes = 240
	// MaxTitleRunes é o limite de caracteres do título de um prazo.
	MaxTitleRunes = 120
)

var (
	schemaPriorities = []string{"urgente", "alta", "normal", "baixa"}
	schemaKinds      = []string{
		string(core.DeadlinePagamento),
		string(core.DeadlineEntrega),
		string(core.DeadlineReuniao),
		string(core.DeadlineResposta),
		string(core.DeadlineRenovacao),
		string(core.DeadlineOutro),
	}
	topRequiredFields = []string{
		"summary",
		"folder",
		"priority",
		"priority_reason",
		"needs_reply",
		"language",
		"deadlines",
	}
	deadlineRequiredFields = []string{
		"title",
		"kind",
		"due_at",
		"all_day",
		"source_quote",
		"amount_brl",
		"confidence",
	}
)

// LLMDeadline é um prazo retornado pelo modelo já validado.
type LLMDeadline struct {
	Title       string
	Kind        core.DeadlineKind
	DueAt       time.Time
	AllDay      bool
	SourceQuote string
	AmountBRL   *float64
	AmountCents *int64
	Confidence  float64
}

// LLMOutput é a saída estruturada validada do modelo.
type LLMOutput struct {
	Summary        string
	Folder         string
	Priority       core.Priority
	PriorityReason string
	NeedsReply     bool
	Language       string
	Deadlines      []LLMDeadline
}

// wireOutput é a representação JSON exata do esquema (usada no parse e cache).
type wireOutput struct {
	Summary        string         `json:"summary"`
	Folder         string         `json:"folder"`
	Priority       string         `json:"priority"`
	PriorityReason string         `json:"priority_reason"`
	NeedsReply     bool           `json:"needs_reply"`
	Language       string         `json:"language"`
	Deadlines      []wireDeadline `json:"deadlines"`
}

type wireDeadline struct {
	Title       string   `json:"title"`
	Kind        string   `json:"kind"`
	DueAt       string   `json:"due_at"`
	AllDay      bool     `json:"all_day"`
	SourceQuote string   `json:"source_quote"`
	AmountBRL   *float64 `json:"amount_brl"`
	Confidence  float64  `json:"confidence"`
}

func resolveTaxonomy(tax []core.Category) []core.Category {
	if len(tax) == 0 {
		return triage.DefaultTaxonomy()
	}
	return tax
}

// TaxonomyHash calcula um hash SHA-256 estável da taxonomia ativa.
func TaxonomyHash(taxonomy []core.Category) string {
	tax := resolveTaxonomy(taxonomy)
	h := sha256.New()
	for _, c := range tax {
		h.Write([]byte(c.Slug))
		h.Write([]byte{0})
		h.Write([]byte(c.Name))
		h.Write([]byte{0})
		h.Write([]byte(c.Description))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// BuildSchemaMap gera o esquema JSON único como map[string]any a partir da
// taxonomia ativa. Todo objeto tem additionalProperties:false e todos os campos
// em required, sem minLength, maxLength, minimum ou maximum.
func BuildSchemaMap(taxonomy []core.Category) map[string]any {
	tax := resolveTaxonomy(taxonomy)
	folders := make([]string, 0, len(tax))
	seen := make(map[string]struct{}, len(tax))
	for _, c := range tax {
		slug := strings.TrimSpace(c.Slug)
		if slug == "" {
			continue
		}
		if _, dup := seen[slug]; dup {
			continue
		}
		seen[slug] = struct{}{}
		folders = append(folders, slug)
	}

	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             append([]string(nil), topRequiredFields...),
		"properties": map[string]any{
			"summary": map[string]any{
				"type": "string",
			},
			"folder": map[string]any{
				"type": "string",
				"enum": folders,
			},
			"priority": map[string]any{
				"type": "string",
				"enum": append([]string(nil), schemaPriorities...),
			},
			"priority_reason": map[string]any{
				"type": "string",
			},
			"needs_reply": map[string]any{
				"type": "boolean",
			},
			"language": map[string]any{
				"type": "string",
			},
			"deadlines": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             append([]string(nil), deadlineRequiredFields...),
					"properties": map[string]any{
						"title": map[string]any{
							"type": "string",
						},
						"kind": map[string]any{
							"type": "string",
							"enum": append([]string(nil), schemaKinds...),
						},
						"due_at": map[string]any{
							"type":   "string",
							"format": "date-time",
						},
						"all_day": map[string]any{
							"type": "boolean",
						},
						"source_quote": map[string]any{
							"type": "string",
						},
						"amount_brl": map[string]any{
							"type": []string{"number", "null"},
						},
						"confidence": map[string]any{
							"type": "number",
						},
					},
				},
			},
		},
	}
}

// BuildSchema serializa o esquema JSON gerado para a taxonomia ativa.
func BuildSchema(taxonomy []core.Category) (json.RawMessage, error) {
	b, err := json.Marshal(BuildSchemaMap(taxonomy))
	if err != nil {
		return nil, fmt.Errorf("ai: serializar esquema: %w", err)
	}
	return json.RawMessage(b), nil
}

// Códigos estáticos de erro de validação da saída do LLM (seguros para retry).
const (
	ErrCodeEmptyResponse             = "empty_response"
	ErrCodeInvalidJSON               = "invalid_json"
	ErrCodeMissingField              = "missing_field"
	ErrCodeExtraField                = "extra_field"
	ErrCodeNullField                 = "null_field"
	ErrCodeInvalidSummary            = "invalid_summary"
	ErrCodeInvalidFolder             = "invalid_folder"
	ErrCodeInvalidPriority           = "invalid_priority"
	ErrCodeInvalidLanguage           = "invalid_language"
	ErrCodeInvalidDeadlines          = "invalid_deadlines"
	ErrCodeInvalidDeadlineTitle      = "invalid_deadline_title"
	ErrCodeInvalidDeadlineKind       = "invalid_deadline_kind"
	ErrCodeInvalidDeadlineDueAt      = "invalid_deadline_due_at"
	ErrCodeInvalidDeadlineQuote      = "invalid_deadline_quote"
	ErrCodeInvalidDeadlineConfidence = "invalid_deadline_confidence"
	ErrCodeInvalidDeadlineAmount     = "invalid_deadline_amount"
	ErrCodeSchemaViolation           = "schema_violation"
)

var allowedValidationCodes = map[string]struct{}{
	ErrCodeEmptyResponse:             {},
	ErrCodeInvalidJSON:               {},
	ErrCodeMissingField:              {},
	ErrCodeExtraField:                {},
	ErrCodeNullField:                 {},
	ErrCodeInvalidSummary:            {},
	ErrCodeInvalidFolder:             {},
	ErrCodeInvalidPriority:           {},
	ErrCodeInvalidLanguage:           {},
	ErrCodeInvalidDeadlines:          {},
	ErrCodeInvalidDeadlineTitle:      {},
	ErrCodeInvalidDeadlineKind:       {},
	ErrCodeInvalidDeadlineDueAt:      {},
	ErrCodeInvalidDeadlineQuote:      {},
	ErrCodeInvalidDeadlineConfidence: {},
	ErrCodeInvalidDeadlineAmount:     {},
	ErrCodeSchemaViolation:           {},
}

// ValidationError representa uma falha de validação da resposta JSON do modelo
// com um código estático seguro para reenvio em retry (sem ecoar texto do LLM).
type ValidationError struct {
	Code   string
	Detail string
}

// Error implementa error.
func (e *ValidationError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s: %s", ErrInvalidResponse.Error(), e.Code, e.Detail)
	}
	return fmt.Sprintf("%s: %s", ErrInvalidResponse.Error(), e.Code)
}

// Unwrap permite errors.Is(err, ErrInvalidResponse).
func (e *ValidationError) Unwrap() error { return ErrInvalidResponse }

func validationError(code, detail string) error {
	return &ValidationError{Code: code, Detail: detail}
}

func validationErrorCode(err error) string {
	var ve *ValidationError
	if errors.As(err, &ve) {
		if _, ok := allowedValidationCodes[ve.Code]; ok {
			return ve.Code
		}
	}
	return ErrCodeSchemaViolation
}

// ParseAndValidate faz o parse estrito e a validação semântica da resposta JSON
// do modelo. Aplica os limites no código: resumo cortado em 240 caracteres, no
// máximo 5 prazos, confiança em [0, 1] e data em RFC3339.
func ParseAndValidate(raw string, taxonomy []core.Category) (LLMOutput, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return LLMOutput{}, validationError(ErrCodeEmptyResponse, "resposta vazia")
	}

	// Confere que o topo é um objeto JSON com todos os campos obrigatórios e sem extras.
	var topMap map[string]json.RawMessage
	if err := decodeStrictJSON([]byte(trimmed), &topMap); err != nil {
		return LLMOutput{}, validationError(ErrCodeInvalidJSON, fmt.Sprintf("JSON inválido: %v", err))
	}
	if topMap == nil {
		return LLMOutput{}, validationError(ErrCodeInvalidJSON, "resposta não é um objeto JSON")
	}
	if err := checkExactKeys(topMap, topRequiredFields, "raiz"); err != nil {
		return LLMOutput{}, err
	}
	for _, k := range topRequiredFields {
		if isJSONNull(topMap[k]) {
			return LLMOutput{}, validationError(ErrCodeNullField, fmt.Sprintf("campo obrigatório %q é nulo", k))
		}
	}

	// Confere cada objeto em deadlines antes do decode tipado.
	var rawDeadlines []json.RawMessage
	if err := decodeStrictJSON(topMap["deadlines"], &rawDeadlines); err != nil {
		return LLMOutput{}, validationError(ErrCodeInvalidDeadlines, fmt.Sprintf("deadlines inválido: %v", err))
	}
	for i, item := range rawDeadlines {
		var dm map[string]json.RawMessage
		if err := decodeStrictJSON(item, &dm); err != nil || dm == nil {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlines, fmt.Sprintf("deadlines[%d] inválido", i))
		}
		if err := checkExactKeys(dm, deadlineRequiredFields, fmt.Sprintf("deadlines[%d]", i)); err != nil {
			return LLMOutput{}, err
		}
		for _, k := range deadlineRequiredFields {
			if k == "amount_brl" {
				continue // amount_brl pode ser null
			}
			if isJSONNull(dm[k]) {
				return LLMOutput{}, validationError(ErrCodeNullField, fmt.Sprintf("deadlines[%d].%s é nulo", i, k))
			}
		}
	}

	var w wireOutput
	if err := decodeStrictJSON([]byte(trimmed), &w); err != nil {
		return LLMOutput{}, validationError(ErrCodeInvalidJSON, fmt.Sprintf("campos inválidos: %v", err))
	}

	tax := resolveTaxonomy(taxonomy)
	allowedFolders := make(map[string]struct{}, len(tax))
	for _, c := range tax {
		allowedFolders[c.Slug] = struct{}{}
	}

	summary := strings.TrimSpace(w.Summary)
	if summary == "" {
		return LLMOutput{}, validationError(ErrCodeInvalidSummary, "summary vazio")
	}
	summary = truncateRunes(summary, MaxSummaryRunes)

	folder := strings.TrimSpace(w.Folder)
	if _, ok := allowedFolders[folder]; !ok {
		return LLMOutput{}, validationError(ErrCodeInvalidFolder, fmt.Sprintf("folder %q fora da taxonomia", folder))
	}

	prio, err := core.ParsePriority(w.Priority)
	if err != nil {
		return LLMOutput{}, validationError(ErrCodeInvalidPriority, err.Error())
	}

	reason := truncateRunes(strings.TrimSpace(w.PriorityReason), MaxReasonRunes)
	lang := truncateRunes(strings.TrimSpace(w.Language), 32)
	if lang == "" {
		return LLMOutput{}, validationError(ErrCodeInvalidLanguage, "language vazio")
	}

	limit := len(w.Deadlines)
	if limit > MaxDeadlinesPerEmail {
		limit = MaxDeadlinesPerEmail
	}
	deadlines := make([]LLMDeadline, 0, limit)
	for i := 0; i < limit; i++ {
		wd := w.Deadlines[i]
		title := truncateRunes(strings.TrimSpace(wd.Title), MaxTitleRunes)
		if title == "" {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlineTitle, fmt.Sprintf("deadlines[%d].title vazio", i))
		}
		kind := core.DeadlineKind(strings.TrimSpace(wd.Kind))
		if !kind.Valid() {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlineKind, fmt.Sprintf("deadlines[%d].kind %q inválido", i, wd.Kind))
		}
		dueAt, err := time.Parse(time.RFC3339, strings.TrimSpace(wd.DueAt))
		if err != nil {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlineDueAt, fmt.Sprintf("deadlines[%d].due_at %q não é RFC3339", i, wd.DueAt))
		}
		quote := strings.TrimSpace(wd.SourceQuote)
		if quote == "" {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlineQuote, fmt.Sprintf("deadlines[%d].source_quote vazio", i))
		}
		if math.IsNaN(wd.Confidence) || math.IsInf(wd.Confidence, 0) || wd.Confidence < 0 || wd.Confidence > 1 {
			return LLMOutput{}, validationError(ErrCodeInvalidDeadlineConfidence, fmt.Sprintf("deadlines[%d].confidence %v fora de [0,1]", i, wd.Confidence))
		}
		var amountCents *int64
		var amountBRL *float64
		if wd.AmountBRL != nil {
			v := *wd.AmountBRL
			if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > 1e11 {
				return LLMOutput{}, validationError(ErrCodeInvalidDeadlineAmount, fmt.Sprintf("deadlines[%d].amount_brl %v inválido", i, v))
			}
			val := v
			amountBRL = &val
			cents := int64(math.Round(v * 100))
			amountCents = &cents
		}
		deadlines = append(deadlines, LLMDeadline{
			Title:       title,
			Kind:        kind,
			DueAt:       dueAt,
			AllDay:      wd.AllDay,
			SourceQuote: quote,
			AmountBRL:   amountBRL,
			AmountCents: amountCents,
			Confidence:  wd.Confidence,
		})
	}

	return LLMOutput{
		Summary:        summary,
		Folder:         folder,
		Priority:       prio,
		PriorityReason: reason,
		NeedsReply:     w.NeedsReply,
		Language:       lang,
		Deadlines:      deadlines,
	}, nil
}

func (o LLMOutput) toWireJSON() (string, error) {
	w := wireOutput{
		Summary:        o.Summary,
		Folder:         o.Folder,
		Priority:       o.Priority.String(),
		PriorityReason: o.PriorityReason,
		NeedsReply:     o.NeedsReply,
		Language:       o.Language,
		Deadlines:      make([]wireDeadline, 0, len(o.Deadlines)),
	}
	for _, d := range o.Deadlines {
		w.Deadlines = append(w.Deadlines, wireDeadline{
			Title:       d.Title,
			Kind:        string(d.Kind),
			DueAt:       d.DueAt.Format(time.RFC3339),
			AllDay:      d.AllDay,
			SourceQuote: d.SourceQuote,
			AmountBRL:   d.AmountBRL,
			Confidence:  d.Confidence,
		})
	}
	b, err := json.Marshal(w)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("dados extras após o JSON")
	}
	return nil
}

func checkExactKeys(obj map[string]json.RawMessage, required []string, where string) error {
	allowed := make(map[string]struct{}, len(required))
	for _, k := range required {
		allowed[k] = struct{}{}
		if _, ok := obj[k]; !ok {
			return validationError(ErrCodeMissingField, fmt.Sprintf("%s: campo obrigatório ausente %q", where, k))
		}
	}
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			return validationError(ErrCodeExtraField, fmt.Sprintf("%s: campo extra não permitido %q", where, k))
		}
	}
	return nil
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return strings.TrimSpace(s[:i])
		}
		count++
	}
	return s
}
