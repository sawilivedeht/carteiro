package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

const defaultTelegramBaseURL = "https://api.telegram.org"

var telegramBotTokenRe = regexp.MustCompile(`/bot[^/\s]+/`)

// TelegramConfig configura o canal Telegram Bot API.
type TelegramConfig struct {
	Token   string
	ChatID  string
	BaseURL string
	Client  *http.Client
}

// TelegramChannel envia notificações via Bot API do Telegram.
type TelegramChannel struct {
	token   string
	chatID  string
	baseURL string
	client  *http.Client
}

// NewTelegram cria o canal Telegram com URL base e cliente HTTP injetáveis.
func NewTelegram(cfg TelegramConfig) *TelegramChannel {
	c := cfg.Client
	if c == nil {
		c = platform.HTTPClient(15 * time.Second)
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = defaultTelegramBaseURL
	}
	return &TelegramChannel{
		token:   strings.TrimSpace(cfg.Token),
		chatID:  strings.TrimSpace(cfg.ChatID),
		baseURL: base,
		client:  c,
	}
}

// Name devolve o nome do canal.
func (c *TelegramChannel) Name() string { return "telegram" }

type telegramPayload struct {
	ChatID      string               `json:"chat_id"`
	Text        string               `json:"text"`
	ReplyMarkup *telegramReplyMarkup `json:"reply_markup,omitempty"`
}

type telegramReplyMarkup struct {
	InlineKeyboard [][]telegramInlineButton `json:"inline_keyboard"`
}

type telegramInlineButton struct {
	Text string `json:"text"`
	URL  string `json:"url"`
}

type telegramAPIResponse struct {
	OK          bool   `json:"ok"`
	Description string `json:"description"`
}

// telegramMaxUnits fica abaixo do limite da API (4096 unidades UTF-16): uma
// mensagem maior volta com erro 400 e nunca seria entregue.
const telegramMaxUnits = 4000

// truncateTelegram corta o texto no limite, sem partir um caractere.
func truncateTelegram(s string) string {
	units := 0
	for i, r := range s {
		n := 1
		if r > 0xFFFF {
			n = 2
		}
		if units+n > telegramMaxUnits {
			return s[:i] + "\n… (continua na tela de prazos)"
		}
		units += n
	}
	return s
}

// Send envia a notificação por POST {baseURL}/bot<token>/sendMessage.
// O token nunca aparece em mensagens de erro nem em logs. Botões cuja URL seja
// loopback ou sem ponto no host são omitidos; se o envio com botões falhar com
// HTTP 400, tenta uma vez sem botões.
func (c *TelegramChannel) Send(ctx context.Context, n core.Notification) error {
	if c.token == "" || c.chatID == "" {
		return fmt.Errorf("%w: telegram sem token ou chat_id", core.ErrInvalid)
	}

	text := n.Title
	if n.Body != "" {
		if text != "" {
			text += "\n" + n.Body
		} else {
			text = n.Body
		}
	}

	markup := buildTelegramReplyMarkup(n.Actions)
	err := c.sendOnce(ctx, text, markup)
	if err != nil && markup != nil {
		var he *httpStatusError
		if errors.As(err, &he) && he.status == http.StatusBadRequest {
			return c.sendOnce(ctx, text, nil)
		}
	}
	return err
}

func (c *TelegramChannel) sendOnce(ctx context.Context, text string, markup *telegramReplyMarkup) error {
	payload := telegramPayload{
		ChatID:      c.chatID,
		Text:        truncateTelegram(text),
		ReplyMarkup: markup,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("telegram: codificar mensagem: %w", err)
	}

	endpoint := c.baseURL + "/bot" + c.token + "/sendMessage"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return redactTelegramError(err, c.token)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.client.Do(req)
	if err != nil {
		return redactTelegramError(err, c.token)
	}
	defer resp.Body.Close()

	rawResp, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var apiResp telegramAPIResponse
	_ = json.Unmarshal(rawResp, &apiResp)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 || (len(rawResp) > 0 && !apiResp.OK) {
		desc := redactTelegramString(apiResp.Description, c.token)
		return &httpStatusError{channel: "telegram", status: resp.StatusCode, detail: desc}
	}
	return nil
}

func buildTelegramReplyMarkup(actions []core.Action) *telegramReplyMarkup {
	if len(actions) == 0 {
		return nil
	}
	var rows [][]telegramInlineButton
	var row []telegramInlineButton
	for _, a := range actions {
		if strings.TrimSpace(a.Label) == "" || !telegramActionURLAllowed(a.URL) {
			continue
		}
		row = append(row, telegramInlineButton{
			Text: a.Label,
			URL:  a.URL,
		})
		if len(row) == 2 {
			rows = append(rows, row)
			row = nil
		}
	}
	if len(row) > 0 {
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil
	}
	return &telegramReplyMarkup{InlineKeyboard: rows}
}

// telegramActionURLAllowed rejeita URLs loopback ou cujo host não tenha ponto,
// que a Bot API do Telegram recusa com HTTP 400 em inline_keyboard.
func telegramActionURLAllowed(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return strings.Contains(host, ".")
}

// redactTelegramError constrói um erro seguro sem o token do bot (incluindo
// URLs dentro de *url.Error).
func redactTelegramError(err error, token string) error {
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("telegram: requisição cancelada: %w", context.Canceled)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("telegram: tempo esgotado: %w", context.DeadlineExceeded)
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := redactTelegramString(ue.URL, token)
		if ue.Timeout() {
			return fmt.Errorf("telegram: %s %s: %w", ue.Op, safeURL, errChannelTimeout)
		}
		inner := ""
		if ue.Err != nil {
			inner = redactTelegramString(ue.Err.Error(), token)
		}
		if inner != "" {
			return fmt.Errorf("telegram: %s %s: %w: %s", ue.Op, safeURL, errChannelNetwork, inner)
		}
		return fmt.Errorf("telegram: %s %s: %w", ue.Op, safeURL, errChannelNetwork)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("telegram: tempo esgotado: %w", errChannelTimeout)
	}
	return fmt.Errorf("telegram: %s", redactTelegramString(err.Error(), token))
}

func redactTelegramString(s, token string) string {
	s = telegramBotTokenRe.ReplaceAllString(s, "/bot[redigido]/")
	if token != "" {
		s = strings.ReplaceAll(s, token, "[redigido]")
	}
	return s
}
