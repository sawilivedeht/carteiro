package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
)

// Faixas da Tailscale: CGNAT 100.64.0.0/10 e ULA fd7a:115c:a1e0::/48.
var (
	tailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

var (
	refRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{0,127}$`)
	topicRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// Validate confere a configuração inteira e devolve todos os problemas juntos.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	// [server]
	if len(c.Server.Listen) == 0 {
		add("[server] listen: informe ao menos um endereço (padrão %s)", DefaultListen)
	}
	for _, l := range c.Server.Listen {
		if err := checkListen(l, c.Server.AllowAnyBind); err != nil {
			add("[server] listen %q: %v", l, err)
		}
	}
	for _, h := range c.Server.AllowedHosts {
		if h == "" || strings.ContainsAny(h, "/ @?#") {
			add("[server] allowed_hosts: valor inválido %q (use host ou host:porta)", h)
		}
	}
	if c.Server.PublicURL != "" {
		if err := checkURL(c.Server.PublicURL); err != nil {
			add("[server] public_url: %v", err)
		}
	}
	if (c.Server.TLSCert == "") != (c.Server.TLSKey == "") {
		add("[server] tls_cert e tls_key vêm juntos")
	} else if c.Server.TLSCert != "" {
		for _, pair := range []struct{ name, path string }{
			{"tls_cert", c.Server.TLSCert},
			{"tls_key", c.Server.TLSKey},
		} {
			fi, err := os.Stat(pair.path)
			if err != nil {
				add("[server] %s: %v", pair.name, err)
			} else if fi.IsDir() {
				add("[server] %s: %q é um diretório, esperado arquivo", pair.name, pair.path)
			}
		}
	}

	// [data]
	if c.Data.Dir == "" || !filepath.IsAbs(c.Data.Dir) {
		add("[data] dir: precisa ser um caminho absoluto (veio %q)", c.Data.Dir)
	}

	// [network]
	for _, s := range c.Network.DNSFallback {
		if !validDNSServer(s) {
			add("[network] dns_fallback: servidor inválido %q (use IP ou IP:porta)", s)
		}
	}

	// [sync]
	if c.Sync.InitialDays < 1 || c.Sync.InitialDays > 3650 {
		add("[sync] initial_days: entre 1 e 3650 (veio %d)", c.Sync.InitialDays)
	}
	if c.Sync.MaxConnsPerAccount < 2 || c.Sync.MaxConnsPerAccount > 10 {
		add("[sync] max_conns_per_account: entre 2 e 10 (veio %d)", c.Sync.MaxConnsPerAccount)
	}
	if c.Sync.MaxMessageMB < 1 || c.Sync.MaxMessageMB > 200 {
		add("[sync] max_message_mb: entre 1 e 200 (veio %d)", c.Sync.MaxMessageMB)
	}

	// [triage]
	if _, err := time.LoadLocation(c.Triage.Timezone); err != nil || c.Triage.Timezone == "" {
		add("[triage] timezone: fuso desconhecido %q", c.Triage.Timezone)
	}
	for _, v := range c.Triage.VIPs {
		if strings.TrimSpace(v) == "" || (!strings.Contains(v, "@") && !strings.Contains(v, ".")) {
			add("[triage] vips: use um endereço ou \"@dominio\" (veio %q)", v)
		}
	}

	// [ai]
	if c.AI.OllamaURL != "" {
		if err := checkURL(c.AI.OllamaURL); err != nil {
			add("[ai] ollama_url: %v", err)
		}
	}
	if c.AI.Timeout.Duration <= 0 {
		add("[ai] timeout: precisa ser positivo")
	}
	if c.AI.MaxAgeDays < 0 {
		add("[ai] max_age_days: use 0 (sem limite) ou um número de dias")
	}
	for _, item := range []struct {
		name string
		p    ProviderConfig
	}{
		{"openai", c.AI.OpenAI},
		{"anthropic", c.AI.Anthropic},
	} {
		p := item.p
		if p.BaseURL != "" {
			if err := checkURL(p.BaseURL); err != nil {
				add("[ai.%s] base_url: %v", item.name, err)
			}
		}
		if err := checkRef(p.APIKeyRef); err != nil {
			add("[ai.%s] api_key_ref: %v", item.name, err)
		}
		if c.AI.CloudEnabled && strings.TrimSpace(p.APIKeyRef) != "" && strings.TrimSpace(p.Model) == "" {
			add("[ai.%s] model: obrigatório quando cloud_enabled = true e api_key_ref está preenchido", item.name)
		}
	}

	// [notify]
	n := c.Notify
	if n.NtfyURL != "" {
		if err := checkURL(n.NtfyURL); err != nil {
			add("[notify] ntfy_url: %v", err)
		}
	}
	if n.NtfyTopic != "" && !topicRe.MatchString(n.NtfyTopic) {
		add("[notify] ntfy_topic: use só letras, números, _ e - (até 64)")
	}
	if err := checkRef(n.NtfyTokenRef); err != nil {
		add("[notify] ntfy_token_ref: %v", err)
	}
	if strings.TrimSpace(n.NtfyTokenRef) != "" && strings.TrimSpace(n.NtfyTopic) == "" {
		add("[notify] ntfy_token_ref exige ntfy_topic preenchido")
	}
	if err := checkRef(n.TelegramTokenRef); err != nil {
		add("[notify] telegram_token_ref: %v", err)
	}
	if n.TelegramChatID != "" && !validTelegramChatID(n.TelegramChatID) {
		add("[notify] telegram_chat_id: precisa ser numérico (grupos começam com -) ou @nome_do_canal")
	}
	if (strings.TrimSpace(n.TelegramTokenRef) == "") != (strings.TrimSpace(n.TelegramChatID) == "") {
		add("[notify] telegram_token_ref e telegram_chat_id vêm juntos")
	}
	if n.MaxPerHour < 1 || n.MaxPerHour > 60 {
		add("[notify] max_per_hour: entre 1 e 60 (veio %d)", n.MaxPerHour)
	}

	// [backup]
	b := c.Backup
	if b.Every.Duration < time.Hour {
		add("[backup] every: no mínimo 1h (veio %s)", b.Every.Duration)
	}
	if b.LocalDir != "" && !filepath.IsAbs(b.LocalDir) {
		add("[backup] local_dir: precisa ser um caminho absoluto")
	}
	if b.DriveParallel < 1 || b.DriveParallel > 8 {
		add("[backup] drive_parallel: use de 1 a 8")
	}
	if b.DriveRoot == "" || strings.ContainsAny(b.DriveRoot, `/\`) || b.DriveRoot == "." || b.DriveRoot == ".." {
		add("[backup] drive_root: nome de pasta simples, sem barras")
	}
	if b.Recipient != "" {
		if _, err := age.ParseX25519Recipient(b.Recipient); err != nil {
			add("[backup] recipient: chave pública age inválida (formato age1...)")
		}
	}
	if b.KeepWeekly < 1 || b.KeepWeekly > 520 {
		add("[backup] keep_weekly: entre 1 e 520 (veio %d)", b.KeepWeekly)
	}
	if b.KeepMonthly < 0 || b.KeepMonthly > 240 {
		add("[backup] keep_monthly: entre 0 e 240 (veio %d)", b.KeepMonthly)
	}

	// [log]
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		add("[log] level: use debug, info, warn ou error (veio %q)", c.Log.Level)
	}

	return errors.Join(errs...)
}

// Warnings devolve avisos que não impedem a execução.
func (c *Config) Warnings() []string {
	var w []string
	if c.Server.AllowAnyBind {
		w = append(w, "[server] allow_any_bind = true: a interface pode ficar exposta fora do loopback e da Tailscale")
	}
	if isSubPath(c.Data.Dir, c.Backup.LocalDir) {
		w = append(w, fmt.Sprintf("[backup] local_dir (%s) fica dentro de [data] dir (%s): o backup local ocupa o mesmo disco e pode sumir junto com os dados; prefira outro disco ou diretório externo", c.Backup.LocalDir, c.Data.Dir))
	}
	if c.Notify.NtfyTopic != "" && len(c.Notify.NtfyTopic) < 24 && strings.Contains(c.Notify.NtfyURL, "ntfy.sh") {
		w = append(w, "[notify] ntfy_topic curto num servidor público: use um tópico aleatório longo ou um token")
	}
	if c.AI.CloudEnabled {
		w = append(w, "[ai] cloud_enabled = true: só contas com opt-in usam a nuvem, sempre com redação")
	}
	if c.Server.TLSCert == "" && c.Server.PublicURL != "" && strings.HasPrefix(c.Server.PublicURL, "http://") {
		w = append(w, "[server] public_url sem HTTPS: sem PWA nem cookie Secure")
	}
	return w
}

func isSubPath(base, target string) bool {
	base = strings.TrimSpace(base)
	target = strings.TrimSpace(target)
	if base == "" || target == "" {
		return false
	}
	rel, err := filepath.Rel(filepath.Clean(base), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// checkListen aceita loopback e Tailscale; o resto só com allow_any_bind.
func checkListen(l string, anyBind bool) error {
	host, port, err := net.SplitHostPort(l)
	if err != nil {
		return errors.New("use host:porta")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 0 || p > 65535 {
		return errors.New("porta inválida")
	}
	if host == "localhost" {
		return nil
	}
	if host == "" && !anyBind {
		return errors.New("escutar em todas as interfaces exige allow_any_bind = true")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		if anyBind {
			return nil
		}
		return errors.New("use um IP explícito (127.0.0.1 ou o IP da Tailscale)")
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || tailnet4.Contains(addr) || tailnet6.Contains(addr) {
		return nil
	}
	if anyBind {
		return nil
	}
	if addr.IsUnspecified() {
		return errors.New("escutar em todas as interfaces exige allow_any_bind = true")
	}
	return errors.New("só loopback ou Tailscale (100.64.0.0/10); outros exigem allow_any_bind = true")
}

func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("URL inválida %q (use http:// ou https://)", s)
	}
	if u.User != nil {
		return errors.New("não coloque usuário ou senha na URL; use um *_ref")
	}
	return nil
}

// checkRef valida uma referência ao cofre (vazio = não configurado).
func checkRef(ref string) error {
	if ref == "" {
		return nil
	}
	if !refRe.MatchString(ref) || looksLikeSecret(ref) {
		return errors.New("isto parece um segredo ou não é uma referência válida; guarde o valor no cofre e use só a referência (ex.: \"ai/openai\")")
	}
	return nil
}

func looksLikeSecret(s string) bool {
	for _, p := range []string{"sk-", "sk_", "xox", "ghp_", "github_pat_", "ya29.", "1//"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return len(s) > 40 && !strings.ContainsAny(s, "/.")
}

func validDNSServer(s string) bool {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		host, port = s, "53"
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	p, err := strconv.Atoi(port)
	return net.ParseIP(host) != nil && err == nil && p > 0 && p < 65536
}

// validTelegramChatID aceita o id numérico (negativo em grupos) ou o @nome
// público de um canal, como a API do Telegram.
func validTelegramChatID(id string) bool {
	if _, err := strconv.ParseInt(id, 10, 64); err == nil {
		return true
	}
	name, ok := strings.CutPrefix(id, "@")
	if !ok || len(name) < 5 || len(name) > 32 {
		return false
	}
	for _, c := range name {
		if !(c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}
