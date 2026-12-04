// Comando carteiro: daemon, CLI e servidor web do Carteiro num binário só.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/carteiro-app/carteiro/internal/app"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
)

// version é definida no build: -ldflags "-X main.version=...".
var version = "dev"

const (
	projectLicense = "AGPL-3.0-or-later"
	projectURL     = "https://github.com/carteiro-app/carteiro"
)

type command struct {
	name    string
	summary string
	run     func(ctx context.Context, env *env, args []string) int
}

type env struct {
	stdout, stderr io.Writer
	configPath     string
	explicit       bool // -config foi passado
	readSecret     func(prompt string) ([]byte, error)
	httpClient     *http.Client
	clock          scheduler.Clock
}

func (e *env) httpClientOrDefault(timeout time.Duration) *http.Client {
	if e.httpClient != nil {
		if timeout == 0 {
			return e.httpClient
		}
		cp := *e.httpClient
		cp.Timeout = timeout
		return &cp
	}
	return platform.HTTPClient(timeout)
}

func (e *env) clockOrReal() scheduler.Clock {
	if e.clock != nil {
		return e.clock
	}
	return scheduler.RealClock{}
}

func commands() []command {
	return []command{
		{"serve", "roda o daemon (sincronização, avisos, backup e interface web)", cmdServe},
		{"status", "mostra o estado geral (daemon, contas, backups, fila da IA e próximo resumo)", cmdStatus},
		{"version", "mostra a versão e a licença", cmdVersion},
		{"config", "config check | config example", cmdConfig},
		{"init", "cria o cofre, a senha mestra e a chave de backup", cmdInit},
		{"unlock", "desbloqueia o daemon pelo socket local", cmdUnlock},
		{"vault", "gerencia a senha mestra do cofre (passwd, recover)", cmdVault},
		{"account", "gerencia contas (add, list, remove, password, enable, disable, cloud-ai)", cmdAccount},
		{"auth", "autoriza contas OAuth2 (google, microsoft)", cmdAuth},
		{"drive", "conecta o backup ao Google Drive (connect)", cmdDrive},
		{"sync", "sincroniza contas agora", cmdSync},
		{"ai", "gerencia a fila de análise por IA (retry)", cmdAI},
		{"backup", "backup run | verify | list | key", cmdBackup},
		{"restore", "restaura um backup (--readable gera .eml navegáveis)", cmdRestore},
		{"watch", "vigia outra instância pelo /healthz (dead-man's switch)", cmdWatch},
		{"secret", "guarda no cofre um segredo da config: chave de IA, token do ntfy ou do Telegram (set)", cmdSecret},
		{"eval", "roda o conjunto de avaliação da IA", cmdEval},
	}
}

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return runWithEnv(ctx, args, &env{stdout: stdout, stderr: stderr})
}

func runWithEnv(ctx context.Context, args []string, e *env) int {
	if e.stdout == nil {
		e.stdout = io.Discard
	}
	if e.stderr == nil {
		e.stderr = io.Discard
	}
	if e.readSecret == nil {
		e.readSecret = func(prompt string) ([]byte, error) {
			return defaultReadSecret(prompt, e.stderr)
		}
	}
	if e.clock == nil {
		e.clock = scheduler.RealClock{}
	}

	global := flag.NewFlagSet("carteiro", flag.ContinueOnError)
	global.SetOutput(e.stderr)
	global.StringVar(&e.configPath, "config", "", "arquivo de configuração (padrão ~/.config/carteiro/config.toml)")
	global.Usage = func() { usage(e.stderr) }
	if err := global.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	e.explicit = e.configPath != ""
	rest := global.Args()
	if len(rest) == 0 {
		usage(e.stderr)
		return 2
	}
	name, rest := rest[0], rest[1:]
	if name == "help" || name == "-h" || name == "--help" {
		usage(e.stdout)
		return 0
	}
	for _, c := range commands() {
		if c.name == name {
			return c.run(ctx, e, rest)
		}
	}
	fmt.Fprintf(e.stderr, "carteiro: comando desconhecido %q\n\n", name)
	usage(e.stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "Uso: carteiro [-config arquivo] <comando> [opções]\n\nComandos:\n")
	for _, c := range commands() {
		fmt.Fprintf(w, "  %-8s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(w, "\nUse \"carteiro <comando> -h\" para as opções de cada comando.\n")
}

// subFlags cria o FlagSet de um subcomando, que também aceita -config.
func subFlags(e *env, name string) *flag.FlagSet {
	fs := flag.NewFlagSet("carteiro "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.Func("config", "arquivo de configuração", func(v string) error {
		e.configPath, e.explicit = v, true
		return nil
	})
	return fs
}

func parseSub(fs *flag.FlagSet, args []string) (ok bool, code int) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return false, 0
		}
		return false, 2
	}
	return true, 0
}

// parseGroupArgs aceita flags de grupo (como -config) antes do subcomando de
// segundo nível (ex.: "carteiro account -config arq.toml list").
func parseGroupArgs(e *env, group, usageLine string, args []string) (sub string, rest []string, ok bool, code int) {
	fs := subFlags(e, group)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: %s\n", usageLine)
	}
	if parsed, c := parseSub(fs, args); !parsed {
		return "", nil, false, c
	}
	rest = fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		return "", nil, false, 2
	}
	return rest[0], rest[1:], true, 0
}

// loadConfig lê o arquivo de -config ou o padrão. Sem -config e sem o
// arquivo padrão, usa os padrões embutidos.
func loadConfig(e *env) (*config.Config, error) {
	path := e.configPath
	if path == "" {
		d, err := platform.Paths()
		if err != nil {
			return nil, err
		}
		path = d.ConfigFile()
	}
	c, err := config.Load(path)
	if err != nil && !e.explicit && errors.Is(err, os.ErrNotExist) {
		return config.Defaults(), nil
	}
	return c, err
}

// loadValidConfig lê e valida a configuração antes de abrir banco ou cofre.
func loadValidConfig(e *env) (*config.Config, error) {
	cfg, err := loadConfig(e)
	if err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("configuração inválida:\n%s", indent(err.Error()))
	}
	return cfg, nil
}

// loadRecoveryConfig carrega a config para comandos de consulta e recuperação
// (status, vault, unlock, restore, listas): só erro em [data], que impede achar
// o banco e o cofre, bloqueia. Os demais viram aviso, para uma linha errada em
// outra seção não impedir o dono de recuperar o acesso ou os backups.
func loadRecoveryConfig(e *env) (*config.Config, error) {
	cfg, err := loadConfig(e)
	if err != nil {
		return nil, err
	}
	verr := cfg.Validate()
	if verr == nil {
		return cfg, nil
	}
	list := []error{verr}
	if u, ok := verr.(interface{ Unwrap() []error }); ok {
		list = u.Unwrap()
	}
	var fatal, warn []string
	for _, x := range list {
		if strings.HasPrefix(x.Error(), "[data]") {
			fatal = append(fatal, x.Error())
		} else {
			warn = append(warn, x.Error())
		}
	}
	if len(fatal) > 0 {
		return nil, fmt.Errorf("configuração inválida:\n%s", indent(strings.Join(fatal, "\n")))
	}
	fmt.Fprintf(e.stderr, "aviso: a configuração tem problemas (veja \"carteiro config check\"); este comando segue mesmo assim:\n%s\n",
		indent(strings.Join(warn, "\n")))
	return cfg, nil
}

func defaultReadSecret(prompt string, out io.Writer) ([]byte, error) {
	// #nosec G115 -- descritor de arquivo de os.Stdin cabe em int
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("entrada padrão não é um terminal (TTY); execute num terminal interativo ou use --*-file com permissão 0600")
	}
	fmt.Fprint(out, prompt)
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(out)
	if err != nil {
		return nil, err
	}
	return b, nil
}

// readPrivateSecretFile lê um segredo de um arquivo com permissão 0600,
// removendo quebras de linha finais. Recusa arquivos abertos a grupo/outros.
func readPrivateSecretFile(path string) ([]byte, error) {
	if err := platform.CheckPrivate(path); err != nil {
		return nil, err
	}
	// #nosec G304,G703 -- caminho de segredo informado pelo dono, já validado por CheckPrivate (0600)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(data, "\r\n")
	if len(trimmed) == 0 {
		clear(data)
		return nil, fmt.Errorf("arquivo de segredo %q está vazio", path)
	}
	out := append([]byte(nil), trimmed...)
	clear(data)
	return out, nil
}

func readSecretFromFileOrTTY(e *env, filePath, prompt string) ([]byte, error) {
	if strings.TrimSpace(filePath) != "" {
		return readPrivateSecretFile(filePath)
	}
	b, err := e.readSecret(prompt)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, errors.New("segredo não pode ser vazio")
	}
	return b, nil
}

func readConfirmedPassphrase(e *env, filePath string) ([]byte, error) {
	return readConfirmedPassphrasePrompt(e, filePath, "Senha mestra: ", "Confirme a senha mestra: ")
}

func readConfirmedPassphrasePrompt(e *env, filePath, prompt1, prompt2 string) ([]byte, error) {
	if strings.TrimSpace(filePath) != "" {
		return readPrivateSecretFile(filePath)
	}
	p1, err := e.readSecret(prompt1)
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, errors.New("a senha mestra não pode ser vazia")
	}
	p2, err := e.readSecret(prompt2)
	if err != nil {
		clear(p1)
		return nil, err
	}
	defer clear(p2)
	if !bytes.Equal(p1, p2) {
		clear(p1)
		return nil, errors.New("as senhas informadas não conferem")
	}
	return p1, nil
}

func cmdVersion(_ context.Context, e *env, args []string) int {
	fs := subFlags(e, "version")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	fmt.Fprintf(e.stdout, "carteiro %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
	fmt.Fprintf(e.stdout, "Licença: %s\n", projectLicense)
	fmt.Fprintf(e.stdout, "Código-fonte: %s\n", projectURL)
	return 0
}

func cmdServe(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "serve")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro: %v\n", err)
		return 1
	}
	app.Version = version
	if err := app.Run(ctx, cfg); err != nil {
		fmt.Fprintf(e.stderr, "carteiro: %v\n", err)
		return 1
	}
	return 0
}

func cmdConfig(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "config")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro config check | carteiro config example\n")
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	switch fs.Arg(0) {
	case "example":
		_, _ = e.stdout.Write(config.Example())
		return 0
	case "check":
		cfg, err := loadConfig(e)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro: %v\n", err)
			return 1
		}
		if err := cfg.Validate(); err != nil {
			fmt.Fprintf(e.stderr, "configuração inválida:\n%v\n", indent(err.Error()))
			return 1
		}
		if _, err := os.Stat(cfg.Data.Dir); err == nil {
			if err := platform.CheckPrivate(cfg.Data.Dir); err != nil {
				fmt.Fprintf(e.stderr, "configuração inválida:\n%v\n", indent(fmt.Sprintf("[data] dir: %v", err)))
				return 1
			}
		}
		src := cfg.Path()
		if src == "" {
			src = "padrões embutidos (nenhum arquivo encontrado)"
		}
		fmt.Fprintf(e.stdout, "configuração válida: %s\n", src)
		for _, w := range cfg.Warnings() {
			fmt.Fprintf(e.stdout, "aviso: %s\n", w)
		}
		if strings.TrimSpace(cfg.Backup.Recipient) == "" {
			if msg, err := checkBackupRecipientInDB(ctx, cfg); err != nil {
				fmt.Fprintf(e.stderr, "carteiro: conferir destinatário de backup no banco: %v\n", err)
				return 1
			} else if msg != "" {
				fmt.Fprintf(e.stdout, "aviso: %s\n", msg)
			}
		}
		return 0
	default:
		fs.Usage()
		return 2
	}
}

func checkBackupRecipientInDB(ctx context.Context, cfg *config.Config) (string, error) {
	if _, err := os.Stat(cfg.DBPath()); errors.Is(err, os.ErrNotExist) {
		return "[backup] nenhum destinatário de backup configurado ainda; execute \"carteiro init\" para gerar a chave de backup", nil
	} else if err != nil {
		return "", err
	}
	db, err := openCLIStore(ctx, cfg)
	if err != nil {
		return "", err
	}
	defer func() { _ = db.Close() }()
	rec, _, err := app.ResolveBackupRecipient(ctx, cfg, db)
	if err != nil {
		return "", err
	}
	if rec == nil {
		return "[backup] nenhum destinatário de backup no banco nem em [backup] recipient; execute \"carteiro init\" ou configure [backup] recipient", nil
	}
	return "", nil
}

func indent(s string) string {
	return "  " + strings.ReplaceAll(s, "\n", "\n  ")
}
