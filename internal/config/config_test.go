package config

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func parse(t *testing.T, s string) *Config {
	t.Helper()
	c, err := Parse(strings.NewReader(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if c.Data.Dir == "" {
		c.Data.Dir = t.TempDir()
	}
	return c
}

func TestDefaultsAreValid(t *testing.T) {
	c := parse(t, "")
	if err := c.Validate(); err != nil {
		t.Fatalf("padrões inválidos: %v", err)
	}
	if c.Sync.InitialDays != 14 || c.Sync.MaxConnsPerAccount != 2 || c.Sync.MaxMessageMB != 50 {
		t.Errorf("sync: %+v", c.Sync)
	}
	if c.Triage.Timezone != "America/Sao_Paulo" || c.AI.OllamaModel != "gemma4:26b" || c.AI.CloudEnabled {
		t.Errorf("triage/ai: %+v %+v", c.Triage, c.AI)
	}
	n := c.Notify
	if n.QuietStart.String() != "22:00" || n.QuietEnd.String() != "07:30" || n.DigestAt.String() != "08:30" ||
		n.MaxPerHour != 3 || !n.Discreet {
		t.Errorf("notify: %+v", n)
	}
	b := c.Backup
	if b.Every.Duration != 168*time.Hour || b.DriveRoot != "Carteiro" || b.KeepWeekly != 4 || b.KeepMonthly != 3 || b.DriveEnabled {
		t.Errorf("backup: %+v", b)
	}
	if len(c.Server.Listen) != 1 || c.Server.Listen[0] != "127.0.0.1:8765" || c.Server.AllowAnyBind {
		t.Errorf("server: %+v", c.Server)
	}
	if !contains(c.Server.AllowedHosts, "localhost:8765") || !contains(c.Server.AllowedHosts, "127.0.0.1:8765") {
		t.Errorf("allowed_hosts derivados: %v", c.Server.AllowedHosts)
	}
	if c.Log.Level != "info" {
		t.Errorf("log: %q", c.Log.Level)
	}
	if _, err := c.Location(); err != nil {
		t.Errorf("Location: %v", err)
	}
	if c.MaxMessageBytes() != 50<<20 {
		t.Errorf("MaxMessageBytes = %d", c.MaxMessageBytes())
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestExampleParsesAndValidates(t *testing.T) {
	c := parse(t, string(Example()))
	if err := c.Validate(); err != nil {
		t.Fatalf("exemplo inválido: %v", err)
	}
	// Alvo atual = notebook: Ollama local; sem ollama_think, vale o padrão do modelo.
	if c.AI.OllamaURL != "http://127.0.0.1:11434" || c.AI.OllamaThink != nil || Defaults().AI.OllamaThink != nil {
		t.Fatalf("padrões do Ollama inesperados: url=%q think=%v", c.AI.OllamaURL, c.AI.OllamaThink)
	}
	if c.Backup.DriveParallel != 4 || Defaults().Backup.DriveParallel != 4 {
		t.Fatalf("drive_parallel padrão = %d, esperado 4", c.Backup.DriveParallel)
	}
	for _, bad := range []int{0, -1, 9} {
		if err := parse(t, fmt.Sprintf("[backup]\ndrive_parallel = %d\n", bad)).Validate(); err == nil {
			t.Fatalf("drive_parallel = %d deveria ser recusado", bad)
		}
	}
	if c.AI.MaxAgeDays != 30 || Defaults().AI.MaxAgeDays != 30 {
		t.Fatalf("max_age_days padrão = %d, esperado 30", c.AI.MaxAgeDays)
	}
	agora := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	if !c.AI.TooOld(agora.AddDate(0, 0, -31), agora) || c.AI.TooOld(agora.AddDate(0, 0, -29), agora) || c.AI.TooOld(time.Time{}, agora) {
		t.Fatal("TooOld: corte de 30 dias errado")
	}
	if parse(t, "[ai]\nmax_age_days = 0\n").AI.TooOld(agora.AddDate(-5, 0, 0), agora) {
		t.Fatal("max_age_days = 0 deveria ser sem limite")
	}
	if err := parse(t, "[ai]\nmax_age_days = -1\n").Validate(); err == nil {
		t.Fatal("max_age_days negativo deveria ser recusado")
	}
	for _, want := range []bool{false, true} {
		got := parse(t, fmt.Sprintf("[ai]\nollama_think = %v\n", want)).AI.OllamaThink
		if got == nil || *got != want {
			t.Fatalf("ollama_think = %v não foi lido: %v", want, got)
		}
	}
	// O config.example.toml da raiz é cópia do exemplo embutido.
	root, err := os.ReadFile(filepath.Join("..", "..", "config.example.toml"))
	if err != nil {
		t.Fatalf("config.example.toml na raiz: %v", err)
	}
	if !bytes.Equal(root, Example()) {
		t.Fatal("config.example.toml diverge de internal/config/example.toml; copie um sobre o outro")
	}
}

func TestOverrides(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	c := parse(t, `
[server]
listen = ["127.0.0.1:9000", "100.100.1.2:9000"]
[sync]
initial_days = 30
[notify]
quiet_start = "23:15"
discreet = false
[backup]
every = "7d"
local_dir = "/mnt/backup/carteiro"
recipient = "`+id.Recipient().String()+`"
[log]
level = "debug"
`)
	if err := c.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if c.Sync.InitialDays != 30 || c.Sync.MaxConnsPerAccount != 2 {
		t.Errorf("sync: %+v", c.Sync)
	}
	if c.Notify.QuietStart != (TimeOfDay{23, 15}) || c.Notify.Discreet || c.Notify.MaxPerHour != 3 {
		t.Errorf("notify: %+v", c.Notify)
	}
	if c.Backup.Every.Duration != 7*24*time.Hour {
		t.Errorf("every: %v", c.Backup.Every)
	}
	if len(c.Server.Listen) != 2 || !contains(c.Server.AllowedHosts, "100.100.1.2:9000") {
		t.Errorf("listen/hosts: %v %v", c.Server.Listen, c.Server.AllowedHosts)
	}
	if len(c.Warnings()) != 0 {
		t.Errorf("avisos inesperados: %v", c.Warnings())
	}
}

func TestUnknownKeysRejected(t *testing.T) {
	for _, s := range []string{
		"[ai.openai]\napi_key = \"sk-proj-abc\"\n",
		"[notify]\ntelegram_token = \"123:abc\"\n",
		"[nada]\nx = 1\n",
	} {
		if _, err := Parse(strings.NewReader(s)); err == nil {
			t.Errorf("chave desconhecida aceita: %q", s)
		}
	}
	if _, err := Parse(strings.NewReader("[sync]\ninitial_days = \"x\"\n")); err == nil {
		t.Error("tipo errado aceito")
	}
	if _, err := Parse(strings.NewReader("[notify]\nquiet_start = \"25:00\"\n")); err == nil {
		t.Error("horário inválido aceito")
	}
}

func TestValidateRejects(t *testing.T) {
	cases := []struct {
		name string
		toml string
	}{
		{"todas as interfaces", "[server]\nlisten = [\"0.0.0.0:8765\"]"},
		{"sem host", "[server]\nlisten = [\":8765\"]"},
		{"IP da LAN", "[server]\nlisten = [\"10.0.0.10:8765\"]"},
		{"hostname", "[server]\nlisten = [\"meu-host:8765\"]"},
		{"porta", "[server]\nlisten = [\"127.0.0.1:99999\"]"},
		{"tls pela metade", "[server]\ntls_cert = \"/x/cert.pem\""},
		{"dir relativo", "[data]\ndir = \"dados\""},
		{"initial_days", "[sync]\ninitial_days = 0"},
		{"conns", "[sync]\nmax_conns_per_account = 50"},
		{"fuso", "[triage]\ntimezone = \"Marte/Olimpo\""},
		{"segredo no ref", "[ai.openai]\napi_key_ref = \"sk-proj-abcdef\""},
		{"ref com maiúsculas", "[notify]\nntfy_token_ref = \"TkAbCdEf\""},
		{"url com senha", "[notify]\nntfy_url = \"https://u:p@ntfy.example\""},
		{"url sem esquema", "[ai]\nollama_url = \"notebook:11434\""},
		{"chat id", "[notify]\ntelegram_chat_id = \"abc\""},
		{"max_per_hour", "[notify]\nmax_per_hour = 0"},
		{"every curto", "[backup]\nevery = \"5m\""},
		{"recipient", "[backup]\nrecipient = \"age1naoeumachave\""},
		{"drive_root", "[backup]\ndrive_root = \"a/b\""},
		{"keep_weekly", "[backup]\nkeep_weekly = 0"},
		{"log", "[log]\nlevel = \"verbose\""},
		{"dns", "[network]\ndns_fallback = [\"dns.google\"]"},
	}
	for _, tc := range cases {
		c := parse(t, tc.toml)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: deveria ser inválido", tc.name)
		}
	}
}

func TestAllowAnyBind(t *testing.T) {
	c := parse(t, "[server]\nlisten = [\"0.0.0.0:8765\"]\nallow_any_bind = true\n")
	if err := c.Validate(); err != nil {
		t.Fatalf("allow_any_bind: %v", err)
	}
	if len(c.Warnings()) == 0 {
		t.Fatal("allow_any_bind deveria gerar aviso")
	}
	c = parse(t, "[server]\nlisten = [\"[::1]:8765\", \"[fd7a:115c:a1e0::1]:8765\", \"localhost:8765\"]\n")
	if err := c.Validate(); err != nil {
		t.Fatalf("loopback v6 e tailscale v6: %v", err)
	}
}

func TestLoadFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(p, []byte("[data]\ndir = \""+dir+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Path() != p || c.Data.Dir != dir || c.DBPath() != filepath.Join(dir, "carteiro.db") ||
		c.Backup.LocalDir != filepath.Join(dir, "backup") {
		t.Fatalf("Load: %+v", c)
	}
	if _, err := Load(filepath.Join(dir, "nao-existe.toml")); err == nil {
		t.Fatal("arquivo inexistente deveria falhar")
	}
}

func TestDurationAndTime(t *testing.T) {
	for in, want := range map[string]time.Duration{"168h": 168 * time.Hour, "7d": 168 * time.Hour, "90m": 90 * time.Minute} {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "x", "1.5d", "-1d"} {
		if _, err := ParseDuration(in); err == nil {
			t.Errorf("ParseDuration(%q) deveria falhar", in)
		}
	}
	for _, in := range []string{"7:30", "24:00", "12:60", "aa:bb", "1230"} {
		if _, err := ParseTimeOfDay(in); err == nil {
			t.Errorf("ParseTimeOfDay(%q) deveria falhar", in)
		}
	}
	loc, _ := time.LoadLocation("America/Sao_Paulo")
	ref := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	at := TimeOfDay{22, 0}.On(ref, loc)
	if at.Hour() != 22 || at.Day() != 25 || at.Location() != loc {
		t.Errorf("On: %v", at)
	}
	if (TimeOfDay{7, 30}).Minutes() != 450 {
		t.Error("Minutes")
	}
}
