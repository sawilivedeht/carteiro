package config

import (
	"strings"
	"testing"
)

// A API do Telegram aceita o @nome público de um canal e ids negativos de grupo.
func TestTelegramChatIDAcceptsChannelAndGroup(t *testing.T) {
	for _, id := range []string{"123456", "-1001234567890", "@meu_canal"} {
		c := parse(t, "[notify]\ntelegram_token_ref = \"notify/telegram\"\ntelegram_chat_id = \""+id+"\"\n")
		if err := c.Validate(); err != nil {
			t.Errorf("chat_id %q recusado: %v", id, err)
		}
	}
	for _, id := range []string{"abc", "@ab", "@canal com espaço", "@" + strings.Repeat("a", 33)} {
		c := parse(t, "[notify]\ntelegram_token_ref = \"notify/telegram\"\ntelegram_chat_id = \""+id+"\"\n")
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "telegram_chat_id") {
			t.Errorf("chat_id %q aceito: %v", id, err)
		}
	}
}
