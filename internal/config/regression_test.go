package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidatePairsAndLimitsRegression(t *testing.T) {
	dir := t.TempDir()
	missingCert := filepath.Join(dir, "nao-existe.pem")
	missingKey := filepath.Join(dir, "nao-existe.key")

	cases := []struct {
		name string
		toml string
		want string
	}{
		{
			name: "telegram_token_ref sem chat_id",
			toml: "[notify]\ntelegram_token_ref = \"notify/telegram\"\n",
			want: "telegram_token_ref e telegram_chat_id",
		},
		{
			name: "telegram_chat_id sem token_ref",
			toml: "[notify]\ntelegram_chat_id = \"123456\"\n",
			want: "telegram_token_ref e telegram_chat_id",
		},
		{
			name: "ntfy_token_ref sem ntfy_topic",
			toml: "[notify]\nntfy_token_ref = \"notify/ntfy\"\n",
			want: "ntfy_token_ref exige ntfy_topic",
		},
		{
			name: "openai api_key_ref sem model com cloud_enabled",
			toml: "[ai]\ncloud_enabled = true\n[ai.openai]\napi_key_ref = \"ai/openai\"\n",
			want: "[ai.openai] model",
		},
		{
			name: "anthropic api_key_ref sem model com cloud_enabled",
			toml: "[ai]\ncloud_enabled = true\n[ai.anthropic]\napi_key_ref = \"ai/claude\"\n",
			want: "[ai.anthropic] model",
		},
		{
			name: "tls_cert e tls_key inexistentes",
			toml: fmt.Sprintf("[server]\ntls_cert = %q\ntls_key = %q\n", missingCert, missingKey),
			want: "tls_cert",
		},
		{
			name: "max_conns_per_account menor que 2",
			toml: "[sync]\nmax_conns_per_account = 1\n",
			want: "entre 2 e 10",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := parse(t, tc.toml)
			err := c.Validate()
			if err == nil {
				t.Fatalf("esperava erro de validação contendo %q, mas passou", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("erro %q não contém %q", err.Error(), tc.want)
			}
		})
	}

	// Com arquivos TLS reais, Validate aceita.
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, []byte("FAKE-CERT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("FAKE-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	cTLS := parse(t, fmt.Sprintf("[server]\ntls_cert = %q\ntls_key = %q\n", certPath, keyPath))
	if err := cTLS.Validate(); err != nil {
		t.Fatalf("TLS existente deveria validar: %v", err)
	}

	// Com cloud_enabled = false, api_key_ref sem model continua permitido.
	cOff := parse(t, "[ai]\ncloud_enabled = false\n[ai.openai]\napi_key_ref = \"ai/openai\"\n")
	if err := cOff.Validate(); err != nil {
		t.Fatalf("nuvem desligada não deveria exigir model: %v", err)
	}
}

func TestAllowedHostsIncludesPublicURL(t *testing.T) {
	c := parse(t, "[server]\npublic_url = \"http://pc.tailnet.example:8765\"\n")
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if !contains(c.Server.AllowedHosts, "pc.tailnet.example:8765") {
		t.Fatalf("allowed_hosts derivado deveria incluir host de public_url: %v", c.Server.AllowedHosts)
	}

	cHTTPS := parse(t, "[server]\npublic_url = \"https://carteiro.example/painel\"\n")
	if !contains(cHTTPS.Server.AllowedHosts, "carteiro.example") {
		t.Fatalf("allowed_hosts derivado deveria incluir host HTTPS de public_url: %v", cHTTPS.Server.AllowedHosts)
	}

	// Quando allowed_hosts é explícito, não é sobrescrito.
	cExplicit := parse(t, "[server]\nallowed_hosts = [\"custom.example:8765\"]\npublic_url = \"http://pc.tailnet.example:8765\"\n")
	if len(cExplicit.Server.AllowedHosts) != 1 || cExplicit.Server.AllowedHosts[0] != "custom.example:8765" {
		t.Fatalf("allowed_hosts explícito não deveria ser alterado: %v", cExplicit.Server.AllowedHosts)
	}
}

func TestDefaultAITimeoutIs6Minutes(t *testing.T) {
	if got := Default().AI.Timeout.Duration; got != 6*time.Minute {
		t.Fatalf("Default().AI.Timeout = %v, esperado 6m", got)
	}
	c := parse(t, string(Example()))
	if got := c.AI.Timeout.Duration; got != 6*time.Minute {
		t.Fatalf("Example() AI.Timeout = %v, esperado 6m", got)
	}
}

func TestWarningsLocalDirAndNoRecipientWarning(t *testing.T) {
	dir := t.TempDir()
	dataDir := filepath.Join(dir, "dados")
	extBackup := filepath.Join(dir, "backup-externo")

	// local_dir padrão (dentro de data.dir) gera aviso; recipient vazio não gera aviso em Warnings().
	cInside := parse(t, fmt.Sprintf("[data]\ndir = %q\n", dataDir))
	warns := cInside.Warnings()
	hasLocalDirWarn := false
	for _, w := range warns {
		if strings.Contains(w, "recipient vazio") {
			t.Errorf("Warnings() não deveria mais avisar sobre recipient vazio: %q", w)
		}
		if strings.Contains(w, "local_dir") {
			hasLocalDirWarn = true
		}
	}
	if !hasLocalDirWarn {
		t.Fatalf("Warnings() deveria avisar quando local_dir está dentro de data.dir; avisos=%v", warns)
	}

	// local_dir fora de data.dir (inclusive com prefixo parecido) não gera aviso.
	similar := filepath.Join(dir, "dados-backup")
	for _, outDir := range []string{extBackup, similar} {
		cOut := parse(t, fmt.Sprintf("[data]\ndir = %q\n[backup]\nlocal_dir = %q\n", dataDir, outDir))
		for _, w := range cOut.Warnings() {
			if strings.Contains(w, "local_dir") {
				t.Errorf("local_dir=%q não está dentro de %q, mas gerou aviso: %q", outDir, dataDir, w)
			}
		}
	}

	// example.toml não sugere gerar chave manualmente com age-keygen.
	if strings.Contains(string(Example()), "age-keygen") {
		t.Fatal("example.toml não deveria sugerir gerar chave à mão com age-keygen")
	}
}
