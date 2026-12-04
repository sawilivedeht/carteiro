package main

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/carteiro-app/carteiro/internal/config"
)

// configSecretRefs devolve as referências de segredo que a config usa, com o
// campo de onde vêm. Só elas podem ser gravadas por "carteiro secret set".
// Os segredos internos (senhas e tokens das contas, chaves do backup, OAuth)
// usam ":" na referência: o chamador valida a config (refRe recusa ":") e,
// por defesa em profundidade, referências com ":" são descartadas aqui.
func configSecretRefs(cfg *config.Config) map[string]string {
	refs := map[string]string{}
	add := func(ref, field string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.ContainsRune(ref, ':') {
			return
		}
		if prev, ok := refs[ref]; ok {
			field = prev + ", " + field
		}
		refs[ref] = field
	}
	add(cfg.AI.OpenAI.APIKeyRef, "[ai.openai] api_key_ref")
	add(cfg.AI.Anthropic.APIKeyRef, "[ai.anthropic] api_key_ref")
	add(cfg.Notify.NtfyTokenRef, "[notify] ntfy_token_ref")
	add(cfg.Notify.TelegramTokenRef, "[notify] telegram_token_ref")
	return refs
}

// telegramTokenRe é o formato do token do BotFather. Um token cortado faz a API
// responder 404, sem dizer o motivo.
// #nosec G101 -- expressão regular de validação de formato, não é um segredo
var telegramTokenRe = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{30,64}$`)

func cmdSecret(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "secret", "carteiro secret set [opções] <ref>", args)
	if !ok {
		return code
	}
	switch sub {
	case "set":
		return cmdSecretSet(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro secret: subcomando desconhecido %q (use set)\n", sub)
		return 2
	}
}

// cmdSecretSet grava no cofre o valor de uma referência que a config aponta
// (chave de IA em nuvem, token do ntfy ou do bot do Telegram).
func cmdSecretSet(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "secret set")
	var passFile, valueFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.StringVar(&valueFile, "value-file", "", "arquivo 0600 com o valor do segredo (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro secret set [--passphrase-file arquivo] [--value-file arquivo] <ref>\n")
		fmt.Fprintf(e.stderr, "A <ref> é a de um campo *_ref da config (ex.: ai/nuvem em [ai.openai] api_key_ref).\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	ref := strings.TrimSpace(fs.Arg(0))
	cfg, err := loadConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: %v\n", err)
		return 1
	}
	// config.Load não valida: sem isto, um *_ref apontado para uma referência
	// interna (ex.: "system:age-identity") seria sobrescrito no cofre.
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: config inválida (corrija antes de gravar segredos): %v\n", err)
		return 2
	}
	refs := configSecretRefs(cfg)
	field, ok := refs[ref]
	if !ok {
		known := make([]string, 0, len(refs))
		for r := range refs {
			known = append(known, r)
		}
		sort.Strings(known)
		if len(known) == 0 {
			fmt.Fprintf(e.stderr, "carteiro secret set: a config não usa nenhuma referência de segredo; preencha primeiro um campo *_ref (ex.: api_key_ref = \"ai/nuvem\")\n")
		} else {
			fmt.Fprintf(e.stderr, "carteiro secret set: %q não é usada pela config (referências em uso: %s)\n", ref, strings.Join(known, ", "))
		}
		return 2
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	defer vault.Lock()
	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: %v\n", err)
		return 1
	}
	value, err := readSecretFromFileOrTTY(e, valueFile, "Valor do segredo ("+ref+"): ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: %v\n", err)
		return 1
	}
	defer clear(value)
	trimmed := bytes.TrimSpace(value)
	if len(trimmed) == 0 {
		fmt.Fprintf(e.stderr, "carteiro secret set: valor vazio\n")
		return 1
	}
	if ref == strings.TrimSpace(cfg.Notify.TelegramTokenRef) && !telegramTokenRe.Match(trimmed) {
		fmt.Fprintf(e.stderr, "carteiro secret set: isto não é um token completo de bot do Telegram. Copie o token inteiro, com os números e os dois-pontos do começo (formato 123456789:AA...), sem a palavra \"bot\"\n")
		return 1
	}
	if err := vault.PutSecret(ctx, ref, trimmed); err != nil {
		fmt.Fprintf(e.stderr, "carteiro secret set: %v\n", err)
		return 1
	}
	fmt.Fprintf(e.stdout, "Segredo gravado no cofre em %s (%s).\n", ref, field)
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintf(e.stdout, "Daemon em execução: a mudança vale em até 1 minuto, sem reiniciar (se você também editou o config.toml, reinicie o daemon).\n")
	} else {
		fmt.Fprintf(e.stdout, "Quando o daemon estiver ligado, mudanças em segredos valem em até 1 minuto, sem reiniciar; se você editou o config.toml, inicie ou reinicie o daemon.\n")
	}
	return 0
}
