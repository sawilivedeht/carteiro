package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/config"
)

// fakeTelegramToken tem o formato de um token do BotFather, mas é de mentira.
const fakeTelegramToken = "123456789:FAKE-" + "token-telegram-de-mentira-00000"

// TestSecretSetStoresOnlyConfigRefs: "carteiro secret set" grava no cofre só as
// referências que a config usa (chave de IA, tokens do ntfy e do Telegram) e
// recusa qualquer outra, inclusive as internas das contas e do backup.
func TestSecretSetStoresOnlyConfigRefs(t *testing.T) {
	cfgPath, _ := writeTestConfigFile(t, "[ai]\n[ai.openai]\nbase_url = \"https://llm.example/v1/\"\nmodel = \"modelo-x\"\napi_key_ref = \"ai/nuvem\"\n\n[notify]\ntelegram_token_ref = \"notify/telegram\"\ntelegram_chat_id = \"123\"\n")
	pass := "senha-mestra-cli-teste-2026"
	ctx := context.Background()

	eInit := &env{readSecret: func(string) ([]byte, error) { return []byte(pass), nil }}
	if code, _, errs := runCmdWithEnv(t, ctx, eInit, "-config", cfgPath, "init"); code != 0 {
		t.Fatalf("init falhou (%d): %s", code, errs)
	}

	for _, bad := range []string{"account:1:password", "system:age-identity", "system:signing-key",
		"drive:google:token", "oauth:google:client_secret", "ai/outra", "notify/ntfy", ""} {
		asked := 0
		e := &env{readSecret: func(string) ([]byte, error) { asked++; return []byte(pass), nil }}
		code, _, errs := runCmdWithEnv(t, ctx, e, "-config", cfgPath, "secret", "set", bad)
		if code != 2 || !strings.Contains(errs, "não é usada pela config") {
			t.Errorf("secret set %q deveria ser recusada: code=%d err=%q", bad, code, errs)
		}
		if asked != 0 {
			t.Errorf("secret set %q pediu segredo antes de recusar a referência", bad)
		}
	}

	set := func(ref, value string) {
		t.Helper()
		queue := []string{pass, value}
		e := &env{readSecret: func(string) ([]byte, error) {
			v := queue[0]
			queue = queue[1:]
			return []byte(v), nil
		}}
		code, out, errs := runCmdWithEnv(t, ctx, e, "-config", cfgPath, "secret", "set", ref)
		if code != 0 || !strings.Contains(out, ref) {
			t.Fatalf("secret set %s: code=%d out=%q err=%q", ref, code, out, errs)
		}
		if strings.Contains(out+errs, strings.TrimSpace(value)) {
			t.Fatalf("o valor de %s não pode aparecer na saída", ref)
		}
	}
	set("ai/nuvem", "  FAKE-chave-nuvem-0001\n")
	set("notify/telegram", fakeTelegramToken)

	// Lê de volta pelo mesmo caminho do daemon: cofre desbloqueado + GetSecret.
	eRead := &env{configPath: cfgPath, readSecret: func(string) ([]byte, error) { return []byte(pass), nil }}
	cfg, err := loadConfig(eRead)
	if err != nil {
		t.Fatal(err)
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	defer vault.Lock()
	if err := unlockVault(eRead, vault, ""); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{"ai/nuvem": "FAKE-chave-nuvem-0001", "notify/telegram": fakeTelegramToken} {
		got, err := vault.GetSecret(ctx, ref)
		if err != nil {
			t.Fatalf("%s: %v", ref, err)
		}
		if string(got) != want {
			t.Fatalf("%s gravado como %q, esperado %q", ref, got, want)
		}
	}

	// Mudança de token de notificação vale em até 1 minuto com o daemon ligado (sem reiniciar).
	queueN := []string{pass, fakeTelegramToken}
	eN := &env{readSecret: func(string) ([]byte, error) {
		v := queueN[0]
		queueN = queueN[1:]
		return []byte(v), nil
	}}
	if code, out, errs := runCmdWithEnv(t, ctx, eN, "-config", cfgPath, "secret", "set", "notify/telegram"); code != 0 || !strings.Contains(out, "em até 1 minuto, sem reiniciar") {
		t.Fatalf("secret set notify/telegram deveria avisar sobre recarga em até 1 minuto: code=%d out=%q err=%q", code, out, errs)
	}

	// Token do Telegram cortado (sem a parte antes dos dois-pontos) ou com "bot"
	// na frente: recusa com explicação e mantém o valor anterior.
	for _, bad := range []string{strings.SplitN(fakeTelegramToken, ":", 2)[1], "bot" + fakeTelegramToken, "987654321:", "meu_bot"} {
		qb := []string{pass, bad}
		eb := &env{readSecret: func(string) ([]byte, error) {
			v := qb[0]
			qb = qb[1:]
			return []byte(v), nil
		}}
		code, out, errs := runCmdWithEnv(t, ctx, eb, "-config", cfgPath, "secret", "set", "notify/telegram")
		if code == 0 || !strings.Contains(errs, "token completo") {
			t.Errorf("token inválido deveria ser recusado: code=%d err=%q", code, errs)
		}
		if strings.Contains(out+errs, bad) && bad != "meu_bot" {
			t.Error("o valor recusado não pode aparecer na saída")
		}
	}
	if got, err := vault.GetSecret(ctx, "notify/telegram"); err != nil || string(got) != fakeTelegramToken {
		t.Fatalf("token recusado alterou o segredo: %v", err)
	}

	// Senha mestra errada: não grava.
	queue := []string{"senha-errada-0000000000", "FAKE-nao-grava"}
	eBad := &env{readSecret: func(string) ([]byte, error) {
		v := queue[0]
		queue = queue[1:]
		return []byte(v), nil
	}}
	if code, _, _ := runCmdWithEnv(t, ctx, eBad, "-config", cfgPath, "secret", "set", "ai/nuvem"); code == 0 {
		t.Fatal("secret set com senha mestra errada deveria falhar")
	}
	got, err := vault.GetSecret(ctx, "ai/nuvem")
	if err != nil || string(got) != "FAKE-chave-nuvem-0001" {
		t.Fatalf("senha errada alterou o segredo: %q %v", got, err)
	}
}

// TestSecretSetRefusesInternalRefsFromConfig: um *_ref da config apontado para
// uma referência interna (config.Load não valida) não pode sobrescrever a
// identidade do backup, a chave de assinatura nem segredos das contas.
func TestSecretSetRefusesInternalRefsFromConfig(t *testing.T) {
	pass := "senha-mestra-cli-teste-2026"
	ctx := context.Background()
	for _, internal := range []string{"system:age-identity", "system:signing-key", "account:1:password", "drive:google:token", "oauth:google:client_secret"} {
		cfgPath, _ := writeTestConfigFile(t, fmt.Sprintf("[ai]\n[ai.openai]\nmodel = \"m\"\napi_key_ref = %q\n", internal))
		eInit := &env{readSecret: func(string) ([]byte, error) { return []byte(pass), nil }}
		// O init não usa api_key_ref; o resultado dele não importa para este teste.
		_, _, _ = runCmdWithEnv(t, ctx, eInit, "-config", cfgPath, "init")
		asked := 0
		e := &env{readSecret: func(string) ([]byte, error) { asked++; return []byte(pass), nil }}
		code, _, errs := runCmdWithEnv(t, ctx, e, "-config", cfgPath, "secret", "set", internal)
		if code == 0 {
			t.Fatalf("secret set %q aceitou uma referência interna vinda da config", internal)
		}
		if asked != 0 {
			t.Errorf("secret set %q pediu segredo antes de recusar (err=%q)", internal, errs)
		}
	}
	if refs := configSecretRefs(&config.Config{AI: config.AIConfig{OpenAI: config.ProviderConfig{APIKeyRef: "system:age-identity"}}}); len(refs) != 0 {
		t.Fatalf("configSecretRefs deveria descartar referências com ':': %v", refs)
	}
}
