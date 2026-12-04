// Package config lê o arquivo TOML do Carteiro, aplica padrões seguros e valida.
//
// Segredos nunca ficam no arquivo: só referências (*_ref) que o cofre
// (internal/secrets) resolve. Chaves desconhecidas são recusadas, o que impede
// que alguém cole uma senha ou token num campo inventado.
package config

import (
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/carteiro-app/carteiro/internal/platform"
)

// DefaultListen é o endereço padrão da interface web.
const DefaultListen = "127.0.0.1:8765"

//go:embed example.toml
var example []byte

// Example devolve o config.example.toml comentado.
func Example() []byte { return append([]byte(nil), example...) }

// Config é a configuração completa.
type Config struct {
	Server  ServerConfig  `toml:"server"`
	Data    DataConfig    `toml:"data"`
	Network NetworkConfig `toml:"network"`
	Sync    SyncConfig    `toml:"sync"`
	Triage  TriageConfig  `toml:"triage"`
	AI      AIConfig      `toml:"ai"`
	Notify  NotifyConfig  `toml:"notify"`
	Backup  BackupConfig  `toml:"backup"`
	Log     LogConfig     `toml:"log"`

	path string
}

// ServerConfig é a seção [server].
type ServerConfig struct {
	Listen       []string `toml:"listen"`
	AllowedHosts []string `toml:"allowed_hosts"`
	PublicURL    string   `toml:"public_url"`
	TLSCert      string   `toml:"tls_cert"`
	TLSKey       string   `toml:"tls_key"`
	AllowAnyBind bool     `toml:"allow_any_bind"`
}

// DataConfig é a seção [data].
type DataConfig struct {
	Dir string `toml:"dir"`
}

// NetworkConfig é a seção [network].
type NetworkConfig struct {
	DNSFallback []string `toml:"dns_fallback"`
}

// SyncConfig é a seção [sync].
type SyncConfig struct {
	InitialDays        int `toml:"initial_days"`
	MaxConnsPerAccount int `toml:"max_conns_per_account"`
	MaxMessageMB       int `toml:"max_message_mb"`
}

// TriageConfig é a seção [triage].
type TriageConfig struct {
	Timezone string   `toml:"timezone"`
	VIPs     []string `toml:"vips"`
}

// AIConfig é a seção [ai].
type AIConfig struct {
	OllamaURL   string `toml:"ollama_url"`
	OllamaModel string `toml:"ollama_model"`
	// OllamaThink liga ou desliga o raciocínio de modelos que o suportam
	// (gemma4...). nil = não envia o campo e vale o padrão do modelo.
	OllamaThink *bool `toml:"ollama_think"`
	// MaxAgeDays limita a análise por LLM aos e-mails recentes (0 = sem limite).
	MaxAgeDays   int            `toml:"max_age_days"`
	CloudEnabled bool           `toml:"cloud_enabled"`
	Timeout      Duration       `toml:"timeout"`
	OpenAI       ProviderConfig `toml:"openai"`
	Anthropic    ProviderConfig `toml:"anthropic"`
}

// MaxAge devolve MaxAgeDays como duração (0 = sem limite).
func (c AIConfig) MaxAge() time.Duration {
	if c.MaxAgeDays <= 0 {
		return 0
	}
	return time.Duration(c.MaxAgeDays) * 24 * time.Hour
}

// TooOld informa se um e-mail com a data date é antigo demais para ir ao LLM.
// Sem data conhecida, não é.
func (c AIConfig) TooOld(date, now time.Time) bool {
	m := c.MaxAge()
	return m > 0 && !date.IsZero() && date.Before(now.Add(-m))
}

// ProviderConfig configura um provedor de LLM na nuvem. A chave fica no cofre.
type ProviderConfig struct {
	BaseURL   string `toml:"base_url"`
	Model     string `toml:"model"`
	APIKeyRef string `toml:"api_key_ref"`
}

// NotifyConfig é a seção [notify].
type NotifyConfig struct {
	NtfyURL          string    `toml:"ntfy_url"`
	NtfyTopic        string    `toml:"ntfy_topic"`
	NtfyTokenRef     string    `toml:"ntfy_token_ref"`
	TelegramTokenRef string    `toml:"telegram_token_ref"`
	TelegramChatID   string    `toml:"telegram_chat_id"`
	Desktop          bool      `toml:"desktop"`
	Termux           bool      `toml:"termux"`
	QuietStart       TimeOfDay `toml:"quiet_start"`
	QuietEnd         TimeOfDay `toml:"quiet_end"`
	DigestAt         TimeOfDay `toml:"digest_at"`
	MaxPerHour       int       `toml:"max_per_hour"`
	Discreet         bool      `toml:"discreet"`
}

// BackupConfig é a seção [backup].
type BackupConfig struct {
	Every        Duration `toml:"every"`
	LocalDir     string   `toml:"local_dir"`
	DriveEnabled bool     `toml:"drive_enabled"`
	DriveRoot    string   `toml:"drive_root"`
	// DriveParallel é quantos arquivos são enviados ao Drive ao mesmo tempo.
	DriveParallel int    `toml:"drive_parallel"`
	Recipient     string `toml:"recipient"`
	KeepWeekly    int    `toml:"keep_weekly"`
	KeepMonthly   int    `toml:"keep_monthly"`
}

// LogConfig é a seção [log].
type LogConfig struct {
	Level string `toml:"level"`
}

// Default devolve a configuração padrão (segura). Campos que dependem do
// ambiente (diretórios, listas) são preenchidos por Parse/Load.
func Default() *Config {
	return &Config{
		Sync: SyncConfig{InitialDays: 14, MaxConnsPerAccount: 2, MaxMessageMB: 50},
		Triage: TriageConfig{
			Timezone: "America/Sao_Paulo",
		},
		AI: AIConfig{
			OllamaURL:   "http://127.0.0.1:11434",
			OllamaModel: "gemma4:26b",
			Timeout:     Duration{6 * time.Minute},
			MaxAgeDays:  30,
			OpenAI:      ProviderConfig{BaseURL: "https://api.openai.com/v1"},
			Anthropic:   ProviderConfig{BaseURL: "https://api.anthropic.com"},
		},
		Notify: NotifyConfig{
			NtfyURL:    "https://ntfy.sh",
			QuietStart: TimeOfDay{22, 0},
			QuietEnd:   TimeOfDay{7, 30},
			DigestAt:   TimeOfDay{8, 30},
			MaxPerHour: 3,
			Discreet:   true,
		},
		Backup: BackupConfig{
			Every:         Duration{168 * time.Hour},
			DriveRoot:     "Carteiro",
			DriveParallel: 4,
			KeepWeekly:    4,
			KeepMonthly:   3,
		},
		Log: LogConfig{Level: "info"},
	}
}

// Defaults devolve Default() com os campos dependentes do ambiente preenchidos.
func Defaults() *Config {
	c := Default()
	c.applyDefaults()
	return c
}

// Load lê e decodifica o arquivo. Não valida: chame Validate.
func Load(path string) (*Config, error) {
	// #nosec G304,G703 -- caminho do arquivo de configuração informado pelo dono via -config ou XDG
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer func() { _ = f.Close() }()
	c, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.path = path
	return c, nil
}

// Parse decodifica TOML sobre os padrões. Chaves desconhecidas são erro.
func Parse(r io.Reader) (*Config, error) {
	c := Default()
	dec := toml.NewDecoder(io.LimitReader(r, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		var sme *toml.StrictMissingError
		if errors.As(err, &sme) {
			return nil, fmt.Errorf("chaves desconhecidas (segredos nunca vão no arquivo; use os campos *_ref):\n%s", sme.String())
		}
		var de *toml.DecodeError
		if errors.As(err, &de) {
			row, col := de.Position()
			return nil, fmt.Errorf("linha %d, coluna %d: %s", row, col, de.Error())
		}
		return nil, err
	}
	c.applyDefaults()
	return c, nil
}

// Path devolve o arquivo de onde a configuração veio ("" se for a padrão).
func (c *Config) Path() string { return c.path }

func (c *Config) applyDefaults() {
	if c.Data.Dir == "" {
		if d, err := platform.Paths(); err == nil {
			c.Data.Dir = d.Data
		}
	}
	c.Data.Dir = expandHome(c.Data.Dir)
	c.Server.TLSCert = expandHome(c.Server.TLSCert)
	c.Server.TLSKey = expandHome(c.Server.TLSKey)
	if len(c.Server.Listen) == 0 {
		c.Server.Listen = []string{DefaultListen}
	}
	if len(c.Server.AllowedHosts) == 0 {
		c.Server.AllowedHosts = hostsFromListen(c.Server.Listen, c.Server.PublicURL)
	}
	if len(c.Network.DNSFallback) == 0 {
		c.Network.DNSFallback = append([]string(nil), platform.DefaultDNSFallback...)
	}
	if c.Backup.LocalDir == "" && c.Data.Dir != "" {
		c.Backup.LocalDir = filepath.Join(c.Data.Dir, "backup")
	}
	c.Backup.LocalDir = expandHome(c.Backup.LocalDir)
}

// hostsFromListen deriva os valores de Host aceitos a partir dos endereços
// de escuta (e "localhost:porta" para loopback) e do host de public_url.
func hostsFromListen(listen []string, publicURL string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, l := range listen {
		host, port, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		add(net.JoinHostPort(host, port))
		if ip := net.ParseIP(host); (ip != nil && ip.IsLoopback()) || host == "localhost" {
			add(net.JoinHostPort("localhost", port))
			add(net.JoinHostPort("127.0.0.1", port))
		}
	}
	if raw := strings.TrimSpace(publicURL); raw != "" {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			add(u.Host)
		}
	}
	return out
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}

// DBPath é o arquivo do banco SQLite.
func (c *Config) DBPath() string { return filepath.Join(c.Data.Dir, "carteiro.db") }

// BlobDir é a raiz dos blobs cifrados.
func (c *Config) BlobDir() string { return filepath.Join(c.Data.Dir, "blobs") }

// VaultDir é o diretório do cofre.
func (c *Config) VaultDir() string { return filepath.Join(c.Data.Dir, "vault") }

// SocketPath é o socket Unix de desbloqueio.
func (c *Config) SocketPath() string { return filepath.Join(c.Data.Dir, "unlock.sock") }

// Location carrega o fuso de [triage] timezone.
func (c *Config) Location() (*time.Location, error) {
	return time.LoadLocation(c.Triage.Timezone)
}

// MaxMessageBytes é o limite de tamanho de mensagem em bytes.
func (c *Config) MaxMessageBytes() int64 { return int64(c.Sync.MaxMessageMB) << 20 }
