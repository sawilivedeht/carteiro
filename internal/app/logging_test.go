package app

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestScrubCanaries(t *testing.T) {
	const (
		canaryBearer    = "CANARY-BEARER-9x8y7z6w"
		canaryAuthB     = "CANARY-AUTH-BEARER-5v4u"
		canaryAuthBasic = "CANARY_BASIC_CRED_3t2s"
		canaryAuthRaw   = "CANARY-RAW-AUTH-1r0q"
		canaryB64Tok    = "CANARY_Tok3n_aB3dE5fG7hI9jK1lM3nO"
		canaryHexTok    = "9f86d081884c7d659a2feaa0c55ad015"
		canaryAPIKey    = "sk-ant-api03-CANARYx9Y8z7W6v5U4t3"
		canaryQuery1    = "CANARY-OAUTH-CODE-7788"
		canaryQuery2    = "CANARY-CLIENT-SEC-9900"
		canaryICSQuery  = "CANARY-ICS-TOKEN-4455"
		canaryNtfy1     = "CANARY-NTFY-TOPIC-1"
		canaryNtfy2     = "CANARY-NTFY-TOPIC-2"
		canaryNtfyQ     = "CANARY-NTFY-AUTH-Q"
		canaryTelegram  = "123456:CANARY-TG-SECRET-TOKEN"
		canaryEmail     = "vitima.canario@exemplo.com.br"
	)

	var buf bytes.Buffer
	log := NewLogger(&buf, "debug")

	log.Warn("falha Authorization: Bearer "+canaryAuthB,
		"err", errors.New("Authorization: Basic "+canaryAuthBasic+"; Authorization: "+canaryAuthRaw+"; Bearer "+canaryBearer),
	)
	log.Warn("tokens vazados no texto: "+canaryB64Tok+" e "+canaryHexTok,
		"err", errors.New("chave rejeitada: "+canaryAPIKey),
	)
	log.Warn("redirect https://oauth.example/token?code="+canaryQuery1+"&secret="+canaryQuery2,
		"path", "/calendario.ics?t="+canaryICSQuery,
		"err", errors.New("POST https://ntfy.sh/"+canaryNtfy1+" e https://push.ntfy.example.com/"+canaryNtfy2+"/publish?auth="+canaryNtfyQ),
	)
	log.Warn("telegram https://api.telegram.org/bot"+canaryTelegram+"/sendMessage para "+canaryEmail,
		"account_id", 42,
		"dur_ms", 15,
	)
	// Textos comuns de baixa entropia não devem ser confundidos com tokens.
	log.Info("notificacao-enviada-com-sucesso aaaaaaaaaaaaaaaaaaaaaaaaaaaa", "status", "ok")

	out := buf.String()

	leaks := []string{
		canaryBearer,
		canaryAuthB,
		canaryAuthBasic,
		canaryAuthRaw,
		canaryB64Tok,
		canaryHexTok,
		canaryAPIKey,
		canaryQuery1,
		canaryQuery2,
		canaryICSQuery,
		canaryNtfy1,
		canaryNtfy2,
		canaryNtfyQ,
		canaryTelegram,
		canaryEmail,
	}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("vazou canário %q no log:\n%s", leak, out)
		}
	}

	wants := []string{
		"Authorization: [redigido]",
		"Bearer [redigido]",
		"[token]",
		"https://oauth.example/token?[redigido]",
		"/calendario.ics?[redigido]",
		"https://ntfy.sh/[redigido]",
		"https://push.ntfy.example.com/[redigido]?[redigido]",
		"/bot[redigido]/sendMessage",
		"[e-mail]",
		"account_id=42",
		"dur_ms=15",
		"notificacao-enviada-com-sucesso",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("faltou %q no log:\n%s", want, out)
		}
	}
}

func TestScrubEvasionCanaries(t *testing.T) {
	const (
		canarySufAuth    = "CANARY-SUF-AUTH-111"
		canarySufBearer  = "CANARY-SUF-BEARER-222"
		canarySufUpper   = "CANARY-SUF-UPPER-333"
		canarySufXAPI    = "CANARY-SUF-XAPI-444"
		canaryCaseSpace  = "CANARY-CASE-SPACE-555"
		canaryBearerSpc  = "CANARY-BEARER-SPC-666"
		canaryJSONBasic  = "CANARY-JSON-BASIC-777"
		canaryJSONXAPI   = "CANARY-JSON-XAPI-888"
		canaryGoMapAuth  = "CANARY-GOMAP-AUTH-999"
		canaryGoMapXAPI  = "CANARY-GOMAP-XAPI-000"
		canarySelfPush   = "CANARY-SELF-PUSH-TOPIC"
		canarySelfHost   = "CANARY-SELF-HOST-TOPIC"
		canaryFragTok    = "CANARY-FRAG-ACCESS-TOK"
		canaryQF1        = "CANARY-QF-CODE-1"
		canaryQF2        = "CANARY-QF-FRAG-2"
		canaryJWT        = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDQU5BUllKV1QifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk"
		canaryB64Std     = "Q0FOQVJZ+base64/Tok3n987=="
		canaryColonTok   = "987654:CANARY-COLON-SECRET-X9Y8"
		canaryTGBypass   = "CANARY-TG-PREFIX-BYPASS"
		canaryUInfoPass  = "CANARY-UINFO-PASS"
		canaryUInfoPath  = "CANARY-UINFO-PATH"
		canaryGrpEmail   = "vitima.grupo@exemplo.com"
		canaryGrpBearer  = "CANARY-WITHGROUP-TOK"
		canaryAttrGrpTop = "CANARY-ATTRGROUP-TOP"
	)

	var buf bytes.Buffer
	log := NewLogger(&buf, "debug")

	// Evasões em redactAuthHeaders: sufixo [redigido]/[REDIGIDO], maiúsculas e espaços extras.
	log.Warn("Authorization: Bearer "+canarySufAuth+"[redigido]",
		"err", errors.New(
			"Bearer "+canarySufBearer+"[redigido]; "+
				"BEARER   "+canarySufUpper+"[REDIGIDO]; "+
				"AUTHORIZATION  :   BEARER   "+canaryCaseSpace+"; "+
				"BEARER    "+canaryBearerSpc+"; "+
				"x-api-key :   "+canarySufXAPI+"[redigido]",
		),
	)

	// Formatos JSON e dump de mapa Go, incluindo X-Api-Key.
	log.Warn(`{"Authorization": "Basic `+canaryJSONBasic+`", "X-Api-Key": "`+canaryJSONXAPI+`"}`,
		"err", errors.New("map[Authorization:[Basic "+canaryGoMapAuth+"] X-Api-Key:["+canaryGoMapXAPI+"]]"),
	)

	// ntfy auto-hospedado sem "ntfy" no host e fragmentos #access_token=...
	log.Warn("push https://push.meudominio.example/"+canarySelfPush+" e https://casa.meudominio.com/"+canarySelfHost,
		"err", errors.New(
			"callback https://oauth.example/callback#access_token="+canaryFragTok+"&token_type=bearer "+
				"e https://oauth.example/authorize?code="+canaryQF1+"#access_token="+canaryQF2,
		),
	)

	// Tokens de alta entropia com '.', '+', '/', '=', ':'.
	log.Warn("jwt " + canaryJWT + " b64 " + canaryB64Std + " colon " + canaryColonTok)

	// Evasões por prefixo/sufixo em Telegram e userinfo de URL.
	log.Warn("tg https://api.telegram.org/bot[redigido]" + canaryTGBypass + "/sendMessage " +
		"url https://user:" + canaryUInfoPass + "[redigido]@push.meudominio.example/" + canaryUInfoPath)

	// Nomes de grupo em SafeHandler (WithGroup e slog.Group).
	log.WithGroup(canaryGrpEmail).Info("evento grupo email", "status", "ok")
	log.WithGroup("Bearer "+canaryGrpBearer).Info("evento grupo bearer", "status", "ok")
	log.Info("evento attr group", slog.Group("https://push.meudominio.example/"+canaryAttrGrpTop, "status", "ok"))

	out := buf.String()

	leaks := []string{
		canarySufAuth,
		canarySufBearer,
		canarySufUpper,
		canarySufXAPI,
		canaryCaseSpace,
		canaryBearerSpc,
		canaryJSONBasic,
		canaryJSONXAPI,
		canaryGoMapAuth,
		canaryGoMapXAPI,
		canarySelfPush,
		canarySelfHost,
		canaryFragTok,
		canaryQF1,
		canaryQF2,
		canaryJWT,
		canaryB64Std,
		canaryColonTok,
		canaryTGBypass,
		canaryUInfoPass,
		canaryUInfoPath,
		canaryGrpEmail,
		canaryGrpBearer,
		canaryAttrGrpTop,
	}
	for _, leak := range leaks {
		if strings.Contains(out, leak) {
			t.Errorf("vazou canário de evasão %q no log:\n%s", leak, out)
		}
	}

	wants := []string{
		"https://push.meudominio.example/[redigido]",
		"https://casa.meudominio.com/[redigido]",
		"https://oauth.example/callback#[redigido]",
		"https://oauth.example/authorize?[redigido]",
		"X-Api-Key: [redigido]",
		"[token]",
	}
	for _, want := range wants {
		if !strings.Contains(out, want) {
			t.Errorf("faltou %q no log:\n%s", want, out)
		}
	}
}

func TestScrubIdempotent(t *testing.T) {
	samples := []string{
		"Authorization: Bearer sk-ant-api03-FAKE-aB3dE5fG7hI9jK1lM3nO5pQ7",
		`{"Authorization": "Basic dXNlcjpzZWNyZXQ=", "X-Api-Key": "sk-ant-123456"}`,
		"map[Authorization:[Basic dXNlcjpzZWNyZXQ=] X-Api-Key:[sk-ant-123456]]",
		"Bearer my-secret-token-123",
		"Bearer segredo[redigido]",
		"https://ntfy.sh/meu-topico-secreto?auth=segredo",
		"https://push.meudominio.example/meu-topico-secreto",
		"https://oauth.example/callback#access_token=segredo&token_type=bearer",
		"https://user:pass@push.meudominio.example/topico",
		"https://api.telegram.org/bot123456:ABC-DEF123456/sendMessage?chat_id=99",
		"[https://example.com/callback?code=segredo]",
		"GET /calendario.ics?t=token-ics-secreto",
		"usuário fulano@exemplo.com com 9f86d081884c7d659a2feaa0c55ad015",
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk",
	}
	for _, s := range samples {
		once := scrub(s)
		twice := scrub(once)
		if once != twice {
			t.Errorf("scrub não foi idempotente para %q:\n 1x = %q\n 2x = %q", s, once, twice)
		}
	}
}
