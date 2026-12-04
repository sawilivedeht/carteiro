package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/app"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/drive"
	"github.com/carteiro-app/carteiro/internal/mailsync"
	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
	"github.com/carteiro-app/carteiro/internal/web"
)

func openDBAndVault(ctx context.Context, cfg *config.Config) (*store.DB, *secrets.Vault, *time.Location, error) {
	platform.SetUmask077()
	if err := platform.EnsurePrivateDir(cfg.Data.Dir); err != nil {
		return nil, nil, nil, err
	}
	if err := platform.CheckPrivate(cfg.Data.Dir); err != nil {
		return nil, nil, nil, fmt.Errorf("diretório de dados recusado: %w", err)
	}
	platform.SetDNSFallback(cfg.Network.DNSFallback)

	db, err := openCLIStore(ctx, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	loc, err := cfg.Location()
	if err != nil || loc == nil {
		loc, err = time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			loc = time.UTC
		}
	}
	db.SetLocation(loc)

	vault, err := secrets.Open(cfg.VaultDir(), db)
	if err != nil {
		_ = db.Close()
		return nil, nil, nil, err
	}
	return db, vault, loc, nil
}

func unlockVault(e *env, vault *secrets.Vault, passFile string) error {
	if !vault.Initialized() {
		return errors.New("cofre não inicializado; execute \"carteiro init\" primeiro")
	}
	pass, err := readSecretFromFileOrTTY(e, passFile, "Senha mestra: ")
	if err != nil {
		return err
	}
	defer clear(pass)
	if err := vault.Unlock(pass); err != nil {
		return fmt.Errorf("falha ao desbloquear o cofre: %w", err)
	}
	return nil
}

// errDaemonOutdated: o daemon no ar é de uma versão anterior à deste binário.
var errDaemonOutdated = errors.New("o daemon no ar é de uma versão anterior (o banco ainda não tem as migrações deste binário): " +
	"reinicie-o com \"systemctl --user restart carteiro\" (ou pare-o) e rode o comando de novo")

// openCLIStore abre o banco para um comando do terminal. Com o daemon no ar, não
// aplica migrações: mudar o esquema embaixo de um daemon antigo pode quebrá-lo e
// impede voltar de versão. Se faltar migração, pede para reiniciar o daemon.
func openCLIStore(ctx context.Context, cfg *config.Config) (*store.DB, error) {
	sets := app.AllMigrations()
	if !daemonRunning(cfg.SocketPath()) {
		return store.Open(ctx, cfg.DBPath(), sets...)
	}
	db, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		return nil, err
	}
	applied := map[string]map[int]bool{}
	for _, set := range sets {
		for _, m := range set {
			vs, ok := applied[m.Module]
			if !ok {
				list, err := db.Applied(ctx, m.Module)
				if err != nil {
					_ = db.Close()
					return nil, err
				}
				vs = make(map[int]bool, len(list))
				for _, v := range list {
					vs[v] = true
				}
				applied[m.Module] = vs
			}
			if !vs[m.Version] {
				_ = db.Close()
				return nil, errDaemonOutdated
			}
		}
	}
	return db, nil
}

func daemonRunning(sockPath string) bool {
	if strings.TrimSpace(sockPath) == "" {
		return false
	}
	conn, err := net.DialTimeout("unix", sockPath, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func signingPublicKeyFromVault(vault *secrets.Vault) (ed25519.PublicKey, error) {
	pub, err := vault.SigningPublicKey()
	if err != nil {
		return nil, err
	}
	if len(pub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: chave pública de assinatura inválida", core.ErrInvalid)
	}
	return pub, nil
}

func ensureLocalBackupRepo(ctx context.Context, cfg *config.Config, vault *secrets.Vault, backupRec age.Recipient) error {
	if strings.TrimSpace(cfg.Backup.LocalDir) == "" {
		return nil
	}
	if err := platform.EnsurePrivateDir(cfg.Backup.LocalDir); err != nil {
		return err
	}
	pub, err := signingPublicKeyFromVault(vault)
	if err != nil {
		return err
	}
	tgt := backup.NewLocalTarget(cfg.Backup.LocalDir)
	root := strings.Trim(cfg.Backup.DriveRoot, "/")
	if root == "" || root == backup.DefaultRoot {
		_, err = backup.EnsureRepo(ctx, tgt, backupRec, pub)
		return err
	}
	key := root + "/repo.json"
	exists, err := tgt.Has(ctx, key)
	if err != nil {
		return err
	}
	if exists {
		_, err = backup.ReadRepo(ctx, tgt, root)
		return err
	}
	repo, err := backup.NewRepo(backupRec, pub, time.Now().UTC())
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(repo, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return tgt.Put(ctx, key, bytes.NewReader(data), int64(len(data)))
}

// --- init ---

func cmdInit(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "init")
	var passFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 contendo a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro init [--passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if vault.Initialized() {
		fmt.Fprintf(e.stderr, "carteiro init: o cofre já está inicializado em %s\n", cfg.VaultDir())
		return 1
	}

	pass, err := readConfirmedPassphrase(e, passFile)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: %v\n", err)
		return 1
	}
	defer clear(pass)

	recoveryCode, err := vault.Init(pass)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: %v\n", err)
		return 1
	}

	// Com [backup] recipient preenchido, vale a chave do dono: gerar outra aqui
	// faria o dono guardar uma identidade que não abre backup nenhum.
	backupRecipient, backupIdentity := strings.TrimSpace(cfg.Backup.Recipient), ""
	if backupRecipient == "" {
		backupRecipient, backupIdentity, err = secrets.GenerateBackupKey()
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro init: gerar chave de backup: %v\n", err)
			return 1
		}
	}

	if err := db.Settings().Set(ctx, web.SettingBackupRecipient, backupRecipient); err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: gravar destinatário de backup: %v\n", err)
		return 1
	}

	rec, err := age.ParseX25519Recipient(backupRecipient)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: %v\n", err)
		return 1
	}
	if err := ensureLocalBackupRepo(ctx, cfg, vault, rec); err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: criar repositório de backup local: %v\n", err)
		return 1
	}
	signPub, err := signingPublicKeyFromVault(vault)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro init: ler chave pública de assinatura: %v\n", err)
		return 1
	}

	fmt.Fprintf(e.stdout, "Cofre inicializado com sucesso.\n\n")
	fmt.Fprintf(e.stdout, "ATENÇÃO — ESTES SEGREDOS SÃO MOSTRADOS APENAS UMA VEZ.\n")
	fmt.Fprintf(e.stdout, "Guarde-os OFFLINE (papel ou cofre de senhas fora do servidor) antes de continuar:\n\n")
	fmt.Fprintf(e.stdout, "  Código de recuperação do cofre:\n    %s\n\n", recoveryCode)
	if backupIdentity != "" {
		fmt.Fprintf(e.stdout, "  Identidade privada de backup (age — necessária para restaurar sem o aparelho):\n    %s\n\n", backupIdentity)
	} else {
		fmt.Fprintf(e.stdout, "  Chave de backup: a sua, já definida em [backup] recipient. Guarde a identidade privada dela.\n\n")
	}
	fmt.Fprintf(e.stdout, "  Chave pública de assinatura dos backups (Ed25519 — guarde JUNTO com a identidade de backup):\n    %s\n", backup.EncodeSigningPublicKey(signPub))
	fmt.Fprintf(e.stdout, "  Impressão digital da chave de assinatura:\n    %s\n\n", backup.SigningKeyFingerprint(signPub))
	fmt.Fprintf(e.stdout, "  Sem o aparelho, a restauração exige esta chave (carteiro restore --signing-pubkey <chave>):\n")
	fmt.Fprintf(e.stdout, "  ela prova que o backup é seu. A cópia que fica no Drive/pasta de backup não serve para isso.\n\n")
	fmt.Fprintf(e.stdout, "  Destinatário público de backup (gravado em settings):\n    %s\n\n", backupRecipient)
	fmt.Fprintf(e.stdout, "Repositório de backup local preparado em: %s\n", cfg.Backup.LocalDir)
	return 0
}

// --- unlock ---

func cmdUnlock(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "unlock")
	var passFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 contendo a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro unlock [--passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro unlock: %v\n", err)
		return 1
	}
	// O daemon pode estar subindo (systemd): espera o socket antes de pedir a senha.
	if !waitForDaemonSocket(ctx, cfg.SocketPath(), e.clockOrReal(), 10*time.Second) {
		fmt.Fprintf(e.stderr, "carteiro unlock: o daemon não está no ar (socket %s). Suba com \"carteiro serve\" ou \"systemctl --user start carteiro\".\n", cfg.SocketPath())
		return 1
	}
	pass, err := readSecretFromFileOrTTY(e, passFile, "Senha mestra: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro unlock: %v\n", err)
		return 1
	}
	defer clear(pass)

	if err := secrets.UnlockViaSocket(cfg.SocketPath(), pass); err != nil {
		fmt.Fprintf(e.stderr, "carteiro unlock: %v\n", err)
		return 1
	}
	fmt.Fprintln(e.stdout, "Cofre desbloqueado com sucesso.")
	return 0
}

// --- account ---

func cmdAccount(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "account", "carteiro account <add|list|remove|password|enable|disable|cloud-ai> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "add":
		return cmdAccountAdd(ctx, e, rest)
	case "list":
		return cmdAccountList(ctx, e, rest)
	case "remove":
		return cmdAccountRemove(ctx, e, rest)
	case "password":
		return cmdAccountPassword(ctx, e, rest)
	case "enable":
		return cmdAccountEnableDisable(ctx, e, rest, true)
	case "disable":
		return cmdAccountEnableDisable(ctx, e, rest, false)
	case "cloud-ai":
		return cmdAccountCloudAI(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro account: subcomando desconhecido %q (use add, list, remove, password, enable, disable ou cloud-ai)\n", sub)
		return 2
	}
}

// cmdAccountPassword troca a senha de app de uma conta. É também o jeito de
// liberar uma conta parada em auth_failed (o daemon não tenta de novo sozinho,
// para não entrar em loop de autenticação).
func cmdAccountPassword(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "account password")
	var passFile, appPassFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.StringVar(&appPassFile, "password-file", "", "arquivo 0600 com a nova senha de app (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro account password [--passphrase-file arquivo] [--password-file arquivo] <id>\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	idNum, err := strconv.ParseInt(fs.Arg(0), 10, 64)
	if err != nil || idNum <= 0 {
		fmt.Fprintf(e.stderr, "carteiro account password: id inválido %q\n", fs.Arg(0))
		return 2
	}
	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account password: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account password: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()
	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account password: %v\n", err)
		return 1
	}
	appPass, err := readSecretFromFileOrTTY(e, appPassFile, "Nova senha de app da conta: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account password: %v\n", err)
		return 1
	}
	defer clear(appPass)
	svc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	if err := svc.UpdatePassword(ctx, core.AccountID(idNum), appPass); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account password: %v\n", err)
		return 1
	}
	fmt.Fprintf(e.stdout, "Senha da conta %d atualizada; a sincronização volta no próximo ciclo.\n", idNum)
	return 0
}

func cmdAccountAdd(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "account add")
	var (
		address      string
		providerStr  string
		host         string
		port         int
		authStr      string
		displayName  string
		username     string
		allowCloudAI bool
		passFile     string
		passwordFile string
	)
	fs.StringVar(&address, "address", "", "endereço de e-mail da conta (obrigatório)")
	fs.StringVar(&providerStr, "provider", "", "provedor: gmail, outlook, yahoo, icloud ou imap (obrigatório)")
	fs.StringVar(&host, "host", "", "servidor IMAP (obrigatório para provider=imap)")
	fs.IntVar(&port, "port", 0, "porta IMAP (padrão 993 para presets)")
	fs.StringVar(&authStr, "auth", "", "autenticação: app_password, oauth_google ou oauth_microsoft")
	fs.StringVar(&displayName, "name", "", "nome de exibição da conta")
	fs.StringVar(&username, "username", "", "nome curto único (opcional; derivado do endereço)")
	fs.BoolVar(&allowCloudAI, "allow-cloud-ai", false, "permite fallback para IA em nuvem nesta conta")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.StringVar(&passwordFile, "password-file", "", "arquivo 0600 com a senha de app (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro account add --address <email> --provider <provedor> [opções]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(address) == "" || strings.TrimSpace(providerStr) == "" {
		fmt.Fprintf(e.stderr, "carteiro account add: --address e --provider são obrigatórios\n")
		fs.Usage()
		return 2
	}

	prov := core.Provider(strings.ToLower(strings.TrimSpace(providerStr)))
	if !prov.Valid() {
		fmt.Fprintf(e.stderr, "carteiro account add: provedor inválido %q\n", providerStr)
		return 2
	}

	var authKind core.AuthKind
	if strings.TrimSpace(authStr) != "" {
		authKind = core.AuthKind(strings.ToLower(strings.TrimSpace(authStr)))
	} else if p, ok := accounts.Presets()[prov]; ok && len(p.AuthKinds) > 0 {
		authKind = p.AuthKinds[0]
	}
	if !authKind.Valid() {
		fmt.Fprintf(e.stderr, "carteiro account add: tipo de autenticação inválido %q\n", authStr)
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account add: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account add: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account add: %v\n", err)
		return 1
	}

	var appPass []byte
	if authKind == core.AuthAppPassword {
		appPass, err = readSecretFromFileOrTTY(e, passwordFile, "Senha de app da conta: ")
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro account add: %v\n", err)
			return 1
		}
		defer clear(appPass)
	}

	svc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	acct, err := svc.Add(ctx, accounts.Spec{
		Address:      address,
		DisplayName:  displayName,
		Username:     username,
		Provider:     prov,
		IMAPHost:     host,
		IMAPPort:     port,
		AuthKind:     authKind,
		Password:     appPass,
		AllowCloudAI: allowCloudAI,
	})
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account add: %v\n", err)
		return 1
	}

	fmt.Fprintf(e.stdout, "Conta adicionada: id=%d usuario=%s endereco=%s provedor=%s auth=%s status=%s\n",
		acct.ID, acct.Username, acct.Address, acct.Provider, acct.AuthKind, acct.Status)
	printDaemonReloadHint(e, cfg)
	if acct.AuthKind == core.AuthOAuthGoogle {
		fmt.Fprintf(e.stdout, "Autorize o OAuth com: carteiro auth google --account %d --client-id <SEU_CLIENT_ID>\n", acct.ID)
	} else if acct.AuthKind == core.AuthOAuthMicrosoft {
		fmt.Fprintf(e.stdout, "Autorize o OAuth com: carteiro auth microsoft --account %d --client-id <SEU_CLIENT_ID>\n", acct.ID)
	}
	return 0
}

func cmdAccountList(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "account list")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account list: %v\n", err)
		return 1
	}
	db, _, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account list: %v\n", err)
		return 1
	}
	defer db.Close()

	accts, err := db.Accounts().List(ctx)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account list: %v\n", err)
		return 1
	}
	if len(accts) == 0 {
		fmt.Fprintln(e.stdout, "Nenhuma conta cadastrada.")
		return 0
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tUSUARIO\tENDERECO\tPROVEDOR\tAUTH\tSTATUS\tATIVA")
	for _, a := range accts {
		ativo := "sim"
		if !a.Enabled {
			ativo = "nao"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			a.ID, a.Username, a.Address, a.Provider, a.AuthKind, a.Status, ativo)
	}
	_ = tw.Flush()
	return 0
}

func cmdAccountRemove(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "account remove")
	var passFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro account remove [--passphrase-file arquivo] <id>\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	idNum, err := strconv.ParseInt(fs.Arg(0), 10, 64)
	if err != nil || idNum <= 0 {
		fmt.Fprintf(e.stderr, "carteiro account remove: id inválido %q\n", fs.Arg(0))
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account remove: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account remove: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account remove: %v\n", err)
		return 1
	}

	svc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	if err := svc.Remove(ctx, core.AccountID(idNum)); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account remove: %v\n", err)
		return 1
	}
	fmt.Fprintf(e.stdout, "Conta %d removida.\n", idNum)
	printDaemonReloadHint(e, cfg)
	return 0
}

// --- auth ---

func cmdAuth(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "auth", "carteiro auth <google|microsoft> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "google":
		return cmdAuthGoogle(ctx, e, rest)
	case "microsoft":
		return cmdAuthMicrosoft(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro auth: subcomando desconhecido %q (use google ou microsoft)\n", sub)
		return 2
	}
}

func cmdAuthGoogle(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "auth google")
	var (
		accountID        int64
		clientID         string
		clientSecretRef  string
		clientSecretFile string
		listenAddr       string
		passFile         string
	)
	fs.Int64Var(&accountID, "account", 0, "ID da conta Gmail OAuth (obrigatório)")
	fs.StringVar(&clientID, "client-id", "", "Client ID OAuth do seu projeto Google Cloud (obrigatório)")
	fs.StringVar(&clientSecretRef, "client-secret-ref", "", "referência oauth:... no cofre com o Client Secret (se houver)")
	fs.StringVar(&clientSecretFile, "client-secret-file", "", "arquivo 0600 com o Client Secret para gravar no cofre")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:0", "endereço loopback da callback OAuth (porta 0: livre)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro auth google --account <id> --client-id <id> [opções]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if accountID <= 0 || strings.TrimSpace(clientID) == "" {
		fmt.Fprintf(e.stderr, "carteiro auth google: --account e --client-id são obrigatórios\n")
		fs.Usage()
		return 2
	}

	if ref := strings.TrimSpace(clientSecretRef); ref != "" && !validOAuthSecretRef(ref) {
		fmt.Fprintf(e.stderr, "carteiro auth google: --client-secret-ref precisa começar com \"oauth:\" (veio %q)\n", ref)
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: %v\n", err)
		return 1
	}

	svc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	acct, err := svc.Get(ctx, core.AccountID(accountID))
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: conta %d: %v\n", accountID, err)
		return 1
	}
	if acct.AuthKind != core.AuthOAuthGoogle {
		fmt.Fprintf(e.stderr, "carteiro auth google: conta %d usa %q, não oauth_google\n", accountID, acct.AuthKind)
		return 1
	}

	if strings.TrimSpace(clientSecretFile) != "" {
		if strings.TrimSpace(clientSecretRef) == "" {
			clientSecretRef = defaultGoogleClientSecretRef(acct.ID)
		}
		sec, err := readPrivateSecretFile(clientSecretFile)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro auth google: %v\n", err)
			return 1
		}
		putErr := vault.PutSecret(ctx, clientSecretRef, sec)
		clear(sec)
		if putErr != nil {
			fmt.Fprintf(e.stderr, "carteiro auth google: gravar client_secret no cofre: %v\n", putErr)
			return 1
		}
	}

	oauthCfg := *accounts.Presets()[core.ProviderGmail].OAuth
	oauthCfg.ClientID = strings.TrimSpace(clientID)
	oauthCfg.ClientSecretRef = strings.TrimSpace(clientSecretRef)
	if oauthCfg.ClientSecretRef != "" {
		sec, err := vault.GetSecret(ctx, oauthCfg.ClientSecretRef)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro auth google: ler %q no cofre: %v\n", oauthCfg.ClientSecretRef, err)
			return 1
		}
		oauthCfg.ClientSecret = string(sec)
		clear(sec)
	}

	tok, err := accounts.GoogleLoopbackFlow(ctx, oauthCfg, listenAddr, func(authURL string) {
		fmt.Fprintf(e.stdout, "Abra a URL abaixo no navegador para autorizar a conta %s:\n\n  %s\n\n", acct.Address, authURL)
		printSSHTunnelHint(e, authURL, listenAddr)
		fmt.Fprintln(e.stdout, "Aguardando retorno da autorização (timeout 5 min)...")
	})
	oauthCfg.ClientSecret = ""
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: %v\n", err)
		return 1
	}

	if err := svc.UpdateToken(ctx, acct.ID, tok); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: gravar token: %v\n", err)
		return 1
	}
	if err := saveAccountOAuthCLI(ctx, db, acct.ID, oauthCfg); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth google: gravar metadados OAuth: %v\n", err)
		return 1
	}

	fmt.Fprintf(e.stdout, "Conta %d (%s) autorizada com sucesso.\n", acct.ID, acct.Address)
	printDaemonReloadHint(e, cfg)
	return 0
}

func cmdAuthMicrosoft(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "auth microsoft")
	var (
		accountID int64
		clientID  string
		tenant    string
		passFile  string
	)
	fs.Int64Var(&accountID, "account", 0, "ID da conta Outlook/Hotmail OAuth (obrigatório)")
	fs.StringVar(&clientID, "client-id", "", "Client ID do aplicativo público no Microsoft Entra (obrigatório)")
	fs.StringVar(&tenant, "tenant", accounts.DefaultMicrosoftTenant, "tenant Microsoft (padrão: consumers)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro auth microsoft --account <id> --client-id <id> [opções]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if accountID <= 0 || strings.TrimSpace(clientID) == "" {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: --account e --client-id são obrigatórios\n")
		fs.Usage()
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: %v\n", err)
		return 1
	}

	svc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	acct, err := svc.Get(ctx, core.AccountID(accountID))
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: conta %d: %v\n", accountID, err)
		return 1
	}
	if acct.AuthKind != core.AuthOAuthMicrosoft {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: conta %d usa %q, não oauth_microsoft\n", accountID, acct.AuthKind)
		return 1
	}

	oauthCfg := *accounts.Presets()[core.ProviderOutlook].OAuth
	oauthCfg.ClientID = strings.TrimSpace(clientID)
	if strings.TrimSpace(tenant) != "" {
		oauthCfg.TenantID = strings.TrimSpace(tenant)
	}

	tok, err := accounts.MicrosoftDeviceFlow(ctx, oauthCfg, func(userCode, verifyURL string) {
		fmt.Fprintf(e.stdout, "Para autorizar a conta %s:\n", acct.Address)
		fmt.Fprintf(e.stdout, "  1. Abra: %s\n", verifyURL)
		fmt.Fprintf(e.stdout, "  2. Informe o código: %s\n\n", userCode)
		fmt.Fprintln(e.stdout, "Aguardando confirmação...")
	})
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: %v\n", err)
		return 1
	}

	if err := svc.UpdateToken(ctx, acct.ID, tok); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: gravar token: %v\n", err)
		return 1
	}
	if err := saveAccountOAuthCLI(ctx, db, acct.ID, oauthCfg); err != nil {
		fmt.Fprintf(e.stderr, "carteiro auth microsoft: gravar metadados OAuth: %v\n", err)
		return 1
	}

	fmt.Fprintf(e.stdout, "Conta %d (%s) autorizada com sucesso.\n", acct.ID, acct.Address)
	printDaemonReloadHint(e, cfg)
	return 0
}

// saveAccountOAuthCLI persiste metadados OAuth na tabela account_oauth para que
// renovações futuras em accounts.Service.IMAPAuth encontrem client_id e
// client_secret_ref (contorno enquanto accounts.Service não exporta SetAccountOAuth).
func saveAccountOAuthCLI(ctx context.Context, db *store.DB, id core.AccountID, cfg accounts.OAuthConfig) error {
	scopesJSON, err := json.Marshal(cfg.Scopes)
	if err != nil {
		return err
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO account_oauth (account_id, client_id, client_secret_ref, tenant_id, auth_url, token_url, device_auth_url, scopes_json)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(account_id) DO UPDATE SET
			client_id = excluded.client_id,
			client_secret_ref = excluded.client_secret_ref,
			tenant_id = excluded.tenant_id,
			auth_url = excluded.auth_url,
			token_url = excluded.token_url,
			device_auth_url = excluded.device_auth_url,
			scopes_json = excluded.scopes_json`,
		id, cfg.ClientID, cfg.ClientSecretRef, cfg.TenantID, cfg.AuthURL, cfg.TokenURL, cfg.DeviceAuthURL, string(scopesJSON),
	)
	return err
}

// --- drive ---

func cmdDrive(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "drive", "carteiro drive connect --client-id <id> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "connect":
		return cmdDriveConnect(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro drive: subcomando desconhecido %q (use connect)\n", sub)
		return 2
	}
}

func cmdDriveConnect(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "drive connect")
	var (
		clientID         string
		clientSecretRef  string
		clientSecretFile string
		listenAddr       string
		passFile         string
	)
	fs.StringVar(&clientID, "client-id", "", "Client ID OAuth do seu projeto Google Cloud (obrigatório)")
	fs.StringVar(&clientSecretRef, "client-secret-ref", "", "referência oauth:... no cofre com o Client Secret (se houver)")
	fs.StringVar(&clientSecretFile, "client-secret-file", "", "arquivo 0600 com o Client Secret para gravar no cofre")
	fs.StringVar(&listenAddr, "listen", "127.0.0.1:0", "endereço loopback da callback OAuth (porta 0: livre)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro drive connect --client-id <id> [opções]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(clientID) == "" {
		fmt.Fprintf(e.stderr, "carteiro drive connect: --client-id é obrigatório\n")
		fs.Usage()
		return 2
	}

	if ref := strings.TrimSpace(clientSecretRef); ref != "" && !validOAuthSecretRef(ref) {
		fmt.Fprintf(e.stderr, "carteiro drive connect: --client-secret-ref precisa começar com \"oauth:\" (veio %q)\n", ref)
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: %v\n", err)
		return 1
	}

	if strings.TrimSpace(clientSecretFile) != "" {
		if strings.TrimSpace(clientSecretRef) == "" {
			// #nosec G101 -- URLs, escopos e nomes de referência públicos; nenhum segredo
			clientSecretRef = "oauth:drive:client_secret"
		}
		sec, err := readPrivateSecretFile(clientSecretFile)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro drive connect: %v\n", err)
			return 1
		}
		putErr := vault.PutSecret(ctx, clientSecretRef, sec)
		clear(sec)
		if putErr != nil {
			fmt.Fprintf(e.stderr, "carteiro drive connect: gravar client_secret no cofre: %v\n", putErr)
			return 1
		}
	}

	oauthCfg := accounts.GoogleDriveOAuthConfig(strings.TrimSpace(clientID), strings.TrimSpace(clientSecretRef))
	if oauthCfg.ClientSecretRef != "" {
		sec, err := vault.GetSecret(ctx, oauthCfg.ClientSecretRef)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro drive connect: ler %q no cofre: %v\n", oauthCfg.ClientSecretRef, err)
			return 1
		}
		oauthCfg.ClientSecret = string(sec)
		clear(sec)
	}

	tok, err := accounts.GoogleLoopbackFlow(ctx, oauthCfg, listenAddr, func(authURL string) {
		fmt.Fprintf(e.stdout, "Abra a URL abaixo no navegador para autorizar o Google Drive (escopo drive.file):\n\n  %s\n\n", authURL)
		printSSHTunnelHint(e, authURL, listenAddr)
		fmt.Fprintln(e.stdout, "Aguardando retorno da autorização (timeout 5 min)...")
	})
	oauthCfg.ClientSecret = ""
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: %v\n", err)
		return 1
	}

	// #nosec G117 -- token serializado só para ser cifrado no cofre
	rawTok, err := json.Marshal(tok)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: codificar token: %v\n", err)
		return 1
	}
	putErr := vault.PutSecret(ctx, accounts.DriveGoogleTokenRef, rawTok)
	clear(rawTok)
	if putErr != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: gravar token no cofre: %v\n", putErr)
		return 1
	}
	if err := db.Settings().SetJSON(ctx, app.SettingDriveOAuth, app.DriveOAuthSetting{
		ClientID:        oauthCfg.ClientID,
		ClientSecretRef: oauthCfg.ClientSecretRef,
	}); err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: gravar metadados do Drive: %v\n", err)
		return 1
	}

	// Pode ser outra conta Google: nada do que se sabia do Drive anterior vale.
	if err := drive.ResetCache(ctx, db); err != nil {
		fmt.Fprintf(e.stderr, "carteiro drive connect: limpar o cache do Drive: %v\n", err)
		return 1
	}

	fmt.Fprintln(e.stdout, "Google Drive conectado com sucesso (token salvo em drive:google:token).")
	printDaemonReloadHint(e, cfg)
	return 0
}

// --- sync ---

func cmdSync(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "sync")
	var (
		accountFilter string
		passFile      string
	)
	fs.StringVar(&accountFilter, "account", "", "ID, usuário ou endereço da conta (padrão: todas as habilitadas)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro sync [--account <id|usuario|email>] [--passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro sync: %v\n", err)
		return 1
	}
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintf(e.stderr, "carteiro sync: outro processo do Carteiro já está servindo (socket ativo em %s); sincronize pela interface web ou pare o daemon antes\n", cfg.SocketPath())
		return 1
	}

	db, vault, loc, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro sync: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro sync: %v\n", err)
		return 1
	}

	blobs, _, err := app.NewBlobStore(ctx, cfg, db, vault)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro sync: %v\n", err)
		return 1
	}
	clk := e.clockOrReal()
	logger := app.NewLogger(e.stderr, cfg.Log.Level)
	acctSvc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	sched := scheduler.New(db, clk)
	sink := app.NewIngestSink(db, blobs, sched, cfg, loc, clk, logger)
	syncer := mailsync.New(db, blobs, acctSvc, sink, mailsync.Options{
		InitialDays:     cfg.Sync.InitialDays,
		MaxConns:        cfg.Sync.MaxConnsPerAccount,
		MaxMessageBytes: cfg.MaxMessageBytes(),
		Clock:           clk,
		Scheduler:       sched,
		Logger:          logger.With("component", "mailsync"),
	})

	targets, err := selectAccounts(ctx, db, accountFilter)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro sync: %v\n", err)
		return 1
	}
	if len(targets) == 0 {
		fmt.Fprintln(e.stdout, "Nenhuma conta habilitada para sincronizar.")
		return 0
	}

	failed := false
	for _, ac := range targets {
		res, err := syncer.SyncAccount(ctx, ac.ID)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro sync: conta %s (id=%d): %v\n", ac.Username, ac.ID, err)
			failed = true
			continue
		}
		fmt.Fprintf(e.stdout, "Conta %s (id=%d): %d pastas, %d novas, %d atualizadas, %d removidas\n",
			ac.Username, ac.ID, res.Folders, res.New, res.Updated, res.Deleted)
	}
	if failed {
		return 1
	}
	return 0
}

func selectAccounts(ctx context.Context, db *store.DB, filter string) ([]core.Account, error) {
	accts, err := db.Accounts().List(ctx)
	if err != nil {
		return nil, err
	}
	filter = strings.TrimSpace(filter)
	if filter == "" {
		var out []core.Account
		for _, a := range accts {
			if a.Enabled {
				out = append(out, a)
			}
		}
		return out, nil
	}
	idNum, idErr := strconv.ParseInt(filter, 10, 64)
	for _, a := range accts {
		if (idErr == nil && int64(a.ID) == idNum) ||
			strings.EqualFold(a.Address, filter) ||
			strings.EqualFold(a.Username, filter) {
			return []core.Account{a}, nil
		}
	}
	return nil, fmt.Errorf("conta %q não encontrada", filter)
}

// --- backup ---

func cmdBackup(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "backup", "carteiro backup <run|verify|list|key> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "run":
		return cmdBackupRun(ctx, e, rest)
	case "verify":
		return cmdBackupVerify(ctx, e, rest)
	case "list":
		return cmdBackupList(ctx, e, rest)
	case "key":
		return cmdBackupKey(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro backup: subcomando desconhecido %q (use run, verify, list ou key)\n", sub)
		return 2
	}
}

func cmdBackupKey(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "backup key")
	var passFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro backup key [--passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup key: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup key: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup key: %v\n", err)
		return 1
	}

	signPub, err := signingPublicKeyFromVault(vault)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup key: ler chave pública de assinatura: %v\n", err)
		return 1
	}
	encoded := backup.EncodeSigningPublicKey(signPub)
	fmt.Fprintf(e.stdout, "Chave pública de assinatura dos backups (Ed25519 — guarde offline junto com a identidade de backup):\n  %s\n", encoded)
	fmt.Fprintf(e.stdout, "Impressão digital da chave de assinatura:\n  %s\n", backup.SigningKeyFingerprint(signPub))
	fmt.Fprintf(e.stdout, "Use em restaurações sem o aparelho: carteiro restore --signing-pubkey %s ...\n", encoded)
	return 0
}

func cmdBackupRun(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "backup run")
	var passFile string
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: %v\n", err)
		return 1
	}
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintf(e.stderr, "carteiro backup run: outro processo do Carteiro já está servindo (socket ativo em %s); execute o backup pela interface web ou pare o daemon antes\n", cfg.SocketPath())
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: %v\n", err)
		return 1
	}

	blobs, backupRec, err := app.NewBlobStore(ctx, cfg, db, vault)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: %v\n", err)
		return 1
	}
	if backupRec == nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: destinatário de backup não configurado (execute \"carteiro init\" ou defina [backup] recipient)\n")
		return 1
	}

	clk := e.clockOrReal()
	logger := app.NewLogger(e.stderr, cfg.Log.Level)
	acctSvc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	targets := app.BuildBackupTargets(ctx, cfg, db, acctSvc, e.httpClientOrDefault(0), clk, "", "", logger)
	if len(targets) == 0 {
		fmt.Fprintf(e.stderr, "carteiro backup run: nenhum destino de backup configurado\n")
		return 1
	}

	runner := backup.NewRunner(db, blobs, vault, targets, backup.Options{
		Root:               cfg.Backup.DriveRoot,
		Recipient:          backupRec,
		KeepWeekly:         cfg.Backup.KeepWeekly,
		KeepMonthly:        cfg.Backup.KeepMonthly,
		MaxMessageBytes:    cfg.MaxMessageBytes(),
		Clock:              clk,
		Logger:             logger.With("component", "backup"),
		ExtractAttachments: app.BackupExtractAttachments,
		SanitizeFilename:   mimex.SanitizeFilename,
	})

	runs, runErr := runner.Run(ctx)
	failed := runErr != nil
	for _, r := range runs {
		fmt.Fprintf(e.stdout, "destino=%s conta=%s status=%s objetos=%d enviados=%d bytes=%d snapshot=%s\n",
			r.Target, r.Account, r.Status, r.Objects, r.Uploaded, r.Bytes, r.Snapshot)
		if r.Status != core.BackupOK {
			failed = true
			if r.Error != "" {
				fmt.Fprintf(e.stderr, "  erro: %s\n", r.Error)
			}
		}
	}
	if runErr != nil {
		fmt.Fprintf(e.stderr, "carteiro backup run: %v\n", runErr)
	}
	if failed {
		return 1
	}
	return 0
}

func cmdBackupVerify(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "backup verify")
	var (
		accountFilter string
		targetFilter  string
		passFile      string
	)
	fs.StringVar(&accountFilter, "account", "", "conta a verificar (padrão: todas as habilitadas)")
	fs.StringVar(&targetFilter, "target", "all", "destino: local, drive ou all")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (opcional; padrão: TTY)")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup verify: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup verify: %v\n", err)
		return 1
	}
	defer db.Close()
	defer vault.Lock()

	if err := unlockVault(e, vault, passFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup verify: %v\n", err)
		return 1
	}

	clk := e.clockOrReal()
	logger := app.NewLogger(e.stderr, cfg.Log.Level)
	acctSvc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
	allTargets := app.BuildBackupTargets(ctx, cfg, db, acctSvc, e.httpClientOrDefault(0), clk, "", "", logger)

	var targets []backup.Target
	for _, t := range allTargets {
		if targetFilter == "" || targetFilter == "all" || strings.EqualFold(t.Name(), targetFilter) {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		fmt.Fprintf(e.stderr, "carteiro backup verify: nenhum destino disponível para %q\n", targetFilter)
		return 1
	}

	accts, err := selectAccounts(ctx, db, accountFilter)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup verify: %v\n", err)
		return 1
	}
	if len(accts) == 0 {
		fmt.Fprintln(e.stdout, "Nenhuma conta habilitada para verificar.")
		return 0
	}

	runner := backup.NewRunner(db, nil, vault, targets, backup.Options{
		Root:            cfg.Backup.DriveRoot,
		MaxMessageBytes: cfg.MaxMessageBytes(),
		Clock:           clk,
		Logger:          logger.With("component", "backup"),
	})

	failed := false
	for _, ac := range accts {
		for _, tgt := range targets {
			if err := runner.Verify(ctx, tgt, ac.Username); err != nil {
				fmt.Fprintf(e.stderr, "FALHA destino=%s conta=%s: %v\n", tgt.Name(), ac.Username, err)
				failed = true
				continue
			}
			fmt.Fprintf(e.stdout, "OK destino=%s conta=%s\n", tgt.Name(), ac.Username)
		}
	}
	if failed {
		return 1
	}
	return 0
}

func cmdBackupList(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "backup list")
	var limit int
	fs.IntVar(&limit, "limit", 20, "número máximo de execuções listadas")
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup list: %v\n", err)
		return 1
	}
	db, _, loc, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup list: %v\n", err)
		return 1
	}
	defer db.Close()

	runner := backup.NewRunner(db, nil, nil, nil, backup.Options{})
	runs, err := runner.ListRuns(ctx, limit)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro backup list: %v\n", err)
		return 1
	}
	if len(runs) == 0 {
		fmt.Fprintln(e.stdout, "Nenhuma execução de backup registrada.")
		return 0
	}
	tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "DATA\tDESTINO\tCONTA\tSTATUS\tOBJETOS\tENVIADOS\tSNAPSHOT")
	for _, r := range runs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
			r.StartedAt.In(loc).Format("2006-01-02 15:04"),
			r.Target, r.Account, r.Status, r.Objects, r.Uploaded, r.Snapshot)
	}
	_ = tw.Flush()
	return 0
}

// --- restore ---

func cmdRestore(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "restore")
	var (
		from         string
		account      string
		snapshot     string
		destDir      string
		sourceDir    string
		readable     bool
		identityFile string
		passFile     string
		signPubStr   string
		trustRepoKey bool
	)
	fs.StringVar(&from, "from", "", "origem do backup: local ou drive (obrigatório)")
	fs.StringVar(&account, "account", "", "nome de usuário da conta no backup (obrigatório)")
	fs.StringVar(&snapshot, "snapshot", "", "ID do snapshot (padrão: mais recente)")
	fs.StringVar(&sourceDir, "dir", "", "pasta que contém o backup, com --from local (padrão: [backup] local_dir)")
	fs.StringVar(&destDir, "to", "", "diretório de destino da restauração (obrigatório)")
	fs.BoolVar(&readable, "readable", false, "gera árvore navegável de .eml e anexos extraídos")
	fs.StringVar(&identityFile, "identity", "", "arquivo 0600 contendo a identidade privada age de backup (obrigatório)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (usado apenas com --from drive)")
	fs.StringVar(&signPubStr, "signing-pubkey", "", "chave pública Ed25519 de assinatura mostrada no \"carteiro init\" (base64 ou hex); obrigatória com --from local")
	fs.BoolVar(&trustRepoKey, "trust-repo-key", false, "aceita a chave de assinatura do repo.json do destino (INSEGURO: quem controla o destino pode forjar o backup)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro restore --from local|drive --account <usuario> --to <dir> --identity <arquivo> [--signing-pubkey <chave> | --trust-repo-key] [--dir <pasta>] [--snapshot <id>] [--readable]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	from = strings.ToLower(strings.TrimSpace(from))
	if (from != "local" && from != "drive") || strings.TrimSpace(account) == "" || strings.TrimSpace(destDir) == "" || strings.TrimSpace(identityFile) == "" {
		fmt.Fprintf(e.stderr, "carteiro restore: --from (local|drive), --account, --to e --identity são obrigatórios\n")
		fs.Usage()
		return 2
	}
	sourceDir = strings.TrimSpace(sourceDir)
	if sourceDir != "" && from != "local" {
		fmt.Fprintf(e.stderr, "carteiro restore: --dir só vale com --from local\n")
		return 2
	}
	var signPub ed25519.PublicKey
	if strings.TrimSpace(signPubStr) != "" {
		if trustRepoKey {
			fmt.Fprintf(e.stderr, "carteiro restore: use --signing-pubkey ou --trust-repo-key, não os dois\n")
			return 2
		}
		pub, perr := backup.ParseSigningPublicKey(signPubStr)
		if perr != nil {
			fmt.Fprintf(e.stderr, "carteiro restore: --signing-pubkey: %v\n", perr)
			return 2
		}
		signPub = pub
	}

	if err := platform.CheckPrivate(identityFile); err != nil {
		fmt.Fprintf(e.stderr, "carteiro restore: arquivo de identidade recusado: %v\n", err)
		return 1
	}
	// #nosec G304 -- arquivo informado pelo dono, já validado por CheckPrivate (0600)
	idBytes, err := os.ReadFile(identityFile)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro restore: ler identidade: %v\n", err)
		return 1
	}
	ids, parseErr := age.ParseIdentities(bytes.NewReader(idBytes))
	clear(idBytes)
	if parseErr != nil || len(ids) == 0 {
		fmt.Fprintf(e.stderr, "carteiro restore: arquivo de identidade age inválido: %v\n", parseErr)
		return 1
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro restore: %v\n", err)
		return 1
	}

	var (
		tgt        backup.Target
		runnerDB   *store.DB
		runnerKeys backup.Keys
	)
	switch from {
	case "local":
		if sourceDir == "" {
			sourceDir = cfg.Backup.LocalDir
		} else if fi, serr := os.Stat(sourceDir); serr != nil || !fi.IsDir() {
			fmt.Fprintf(e.stderr, "carteiro restore: --dir %q não é uma pasta legível\n", sourceDir)
			return 1
		}
		tgt = backup.NewLocalTarget(sourceDir)
	case "drive":
		db, vault, _, err := openDBAndVault(ctx, cfg)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro restore: %v\n", err)
			return 1
		}
		defer db.Close()
		defer vault.Lock()
		if err := unlockVault(e, vault, passFile); err != nil {
			fmt.Fprintf(e.stderr, "carteiro restore: %v\n", err)
			return 1
		}
		// Cofre aberto: sem chave explícita, a chave conhecida é a do cofre (nunca
		// a do repo.json) e o banco local é passado ao Runner para manter o
		// anti-rollback (last_seq). Num aparelho novo (cofre recriado) a chave do
		// cofre difere da guardada no setup; nesse caso informe --signing-pubkey.
		vaultPub, perr := signingPublicKeyFromVault(vault)
		if perr != nil {
			fmt.Fprintf(e.stderr, "carteiro restore: ler chave de assinatura do cofre: %v\n", perr)
			return 1
		}
		if signPub == nil && !trustRepoKey {
			signPub = vaultPub
			runnerDB = db
			runnerKeys = vault
		} else if signPub != nil && vaultPub.Equal(signPub) {
			runnerDB = db
			runnerKeys = vault
		}
		acctSvc := accounts.NewService(db, vault, e.httpClientOrDefault(30*time.Second))
		dt, err := app.BuildDriveTarget(ctx, cfg, db, acctSvc, e.httpClientOrDefault(0), e.clockOrReal(), "", "")
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro restore: conectar ao Drive: %v\n", err)
			return 1
		}
		if dt == nil {
			fmt.Fprintf(e.stderr, "carteiro restore: Google Drive não conectado (execute \"carteiro drive connect\")\n")
			return 1
		}
		tgt = dt
	}

	runner := backup.NewRunner(runnerDB, nil, runnerKeys, nil, backup.Options{
		Root:                cfg.Backup.DriveRoot,
		MaxMessageBytes:     cfg.MaxMessageBytes(),
		Clock:               e.clockOrReal(),
		Logger:              app.NewLogger(e.stderr, cfg.Log.Level).With("component", "backup"),
		SigningPublicKey:    signPub,
		TrustRepoSigningKey: trustRepoKey,
		OnSnapshotSelected: func(seq int64, createdAt time.Time) {
			fmt.Fprintf(e.stdout, "Snapshot selecionado: seq %d, criado em %s UTC.\n",
				seq, createdAt.UTC().Format("2006-01-02 15:04:05"))
		},
		OnManifestRejected: func(snapshotID string, err error) {
			fmt.Fprintf(e.stderr, "ATENÇÃO: manifesto inválido %q ignorado no destino: %v\n", snapshotID, err)
		},
		ExtractAttachments: app.BackupExtractAttachments,
		SanitizeFilename:   mimex.SanitizeFilename,
	})
	res, err := runner.RestoreWithResult(ctx, tgt, account, snapshot, destDir, readable, ids[0])
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro restore: %v\n", err)
		if res.Messages > 0 {
			fmt.Fprintf(e.stderr, "  %d mensagem(ns) conferidas e gravadas em %s; o arquivo de metadados não foi gravado.\n", res.Messages, destDir)
		}
		switch {
		case errors.Is(err, backup.ErrSigningKeyRequired):
			fmt.Fprintf(e.stderr, "  Informe --signing-pubkey com a chave pública de assinatura mostrada no \"carteiro init\".\n")
			fmt.Fprintf(e.stderr, "  Sem ela, só --trust-repo-key restaura, confiando na chave guardada no próprio destino (inseguro).\n")
		case errors.Is(err, backup.ErrInvalidSignature):
			fmt.Fprintf(e.stderr, "  A assinatura não confere com a chave conhecida. Confira se --signing-pubkey é a chave guardada no setup;\n")
			fmt.Fprintf(e.stderr, "  se for, o backup ou o repo.json no destino foi adulterado.\n")
		}
		return 1
	}

	mode := "bruto"
	if readable {
		mode = "legível"
	}
	fmt.Fprintf(e.stdout, "Snapshot restaurado: %s (seq %d, criado em %s UTC).\n",
		res.Snapshot, res.Seq, res.CreatedAt.UTC().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(e.stdout, "Assinatura conferida com a chave %s.\n", res.SigningKeyFingerprint)
	if trustRepoKey {
		fmt.Fprintf(e.stdout, "ATENÇÃO: chave aceita do repo.json (--trust-repo-key). Compare a impressão digital acima com a guardada no setup.\n")
	}
	if res.Rejected > 0 {
		fmt.Fprintf(e.stdout, "ATENÇÃO: %d manifesto(s) inválido(s) foram ignorados no destino; confira se a data e o seq acima são os esperados.\n", res.Rejected)
	}
	fmt.Fprintf(e.stdout, "Restauração (%s) concluída em %s: %d mensagem(ns), %d anexo(s).\n", mode, destDir, res.Messages, res.Attachments)
	if res.MetaFile != "" {
		fmt.Fprintf(e.stdout, "Classificações, resumos e prazos em claro: %s\n", filepath.Join(destDir, filepath.FromSlash(res.MetaFile)))
	}
	if res.AttachmentFailures > 0 {
		fmt.Fprintf(e.stdout, "ATENÇÃO: %d e-mail(s) sem anexos extraídos; os anexos continuam dentro do .eml.\n", res.AttachmentFailures)
	}
	if res.MetaErr != nil {
		fmt.Fprintf(e.stdout, "ATENÇÃO: meta.jsonl não foi restaurado: %v\n", res.MetaErr)
	}
	return 0
}

// --- watch ---

func cmdWatch(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "watch")
	var (
		targetURL string
		after     time.Duration
		interval  time.Duration
		passFile  string
	)
	fs.StringVar(&targetURL, "url", "", "URL de /healthz a monitorar (obrigatória)")
	fs.DurationVar(&after, "after", 30*time.Minute, "tempo fora do ar antes de avisar")
	fs.DurationVar(&interval, "interval", time.Minute, "intervalo entre verificações")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (se os canais usarem *_ref)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro watch --url http://<servidor>:8765/healthz [--after 30m] [--interval 1m]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if strings.TrimSpace(targetURL) == "" || after <= 0 || interval <= 0 {
		fmt.Fprintf(e.stderr, "carteiro watch: --url deve ser preenchido e --after/--interval devem ser maiores que zero\n")
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro watch: %v\n", err)
		return 1
	}

	httpc := e.httpClientOrDefault(10 * time.Second)
	chans, err := watchChannels(ctx, e, cfg, httpc, passFile)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro watch: %v\n", err)
		return 1
	}
	if len(chans) == 0 {
		fmt.Fprintf(e.stderr, "carteiro watch: aviso — nenhum canal de notificação configurado; alertas serão exibidos apenas no terminal\n")
	}

	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintf(e.stdout, "Monitorando %s a cada %s (alerta após %s sem resposta).\n", targetURL, interval, after)
	watchLoop(sigCtx, httpc, e.clockOrReal(), targetURL, after, interval, chans, cfg.Notify.Discreet, e.stdout, e.stderr)
	return 0
}

// watchChannels monta os canais e já tranca o cofre e fecha o banco: a vigília
// dura dias e só precisa dos tokens, que ficam nos canais.
func watchChannels(ctx context.Context, e *env, cfg *config.Config, httpc *http.Client, passFile string) ([]notify.Channel, error) {
	var vault *secrets.Vault
	if strings.TrimSpace(cfg.Notify.NtfyTokenRef) != "" || strings.TrimSpace(cfg.Notify.TelegramTokenRef) != "" {
		db, v, _, err := openDBAndVault(ctx, cfg)
		if err != nil {
			return nil, err
		}
		defer func() { _ = db.Close() }()
		defer v.Lock()
		if err := unlockVault(e, v, passFile); err != nil {
			return nil, err
		}
		vault = v
	}
	return app.BuildNotifyChannels(ctx, cfg, vault, httpc, app.NewLogger(e.stderr, cfg.Log.Level)), nil
}

func watchLoop(
	ctx context.Context,
	httpc *http.Client,
	clk scheduler.Clock,
	targetURL string,
	after, interval time.Duration,
	chans []notify.Channel,
	discreet bool,
	stdout, stderr io.Writer,
) {
	var (
		downSince time.Time
		alerted   bool
	)

	probe := func() bool {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return false
		}
		resp, err := httpc.Do(req)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}

	sendAll := func(n core.Notification) {
		for _, ch := range chans {
			if err := ch.Send(ctx, n); err != nil {
				fmt.Fprintf(stderr, "carteiro watch: falha ao avisar via %s: %v\n", ch.Name(), err)
			}
		}
	}

	step := func() {
		now := clk.Now()
		if probe() {
			if alerted {
				dur := now.Sub(downSince).Round(time.Second)
				fmt.Fprintf(stdout, "[%s] Instância voltou a responder após %s.\n", now.Format(time.RFC3339), dur)
				sendAll(core.Notification{
					Key:      fmt.Sprintf("watch-up:%d", now.UnixMilli()),
					Title:    "Carteiro voltou ao ar",
					Body:     fmt.Sprintf("A instância monitorada (%s) voltou a responder após %s fora do ar.", targetURL, dur),
					Priority: core.PriorityNormal,
					Discreet: discreet,
				})
			}
			downSince = time.Time{}
			alerted = false
			return
		}

		if downSince.IsZero() {
			downSince = now
			return
		}
		if !alerted && now.Sub(downSince) >= after {
			alerted = true
			dur := now.Sub(downSince).Round(time.Second)
			fmt.Fprintf(stderr, "[%s] ALERTA: instância sem resposta há %s.\n", now.Format(time.RFC3339), dur)
			sendAll(core.Notification{
				Key:      fmt.Sprintf("watch-down:%d", now.UnixMilli()),
				Title:    "Carteiro fora do ar",
				Body:     fmt.Sprintf("A instância monitorada (%s) não responde há %s.", targetURL, dur),
				Priority: core.PriorityUrgente,
				Discreet: discreet,
			})
		}
	}

	step()
	for {
		select {
		case <-ctx.Done():
			return
		case <-clk.After(interval):
			step()
		}
	}
}

// --- eval ---

func cmdEval(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "eval")
	var (
		dataset  string
		provider string
		passFile string
	)
	fs.StringVar(&dataset, "dataset", "eval/dataset_ptbr.jsonl", "arquivo JSONL com casos de avaliação")
	fs.StringVar(&provider, "provider", "auto", "provedor de IA: auto, ollama, openai, anthropic ou none (somente triagem)")
	fs.StringVar(&passFile, "passphrase-file", "", "arquivo 0600 com a senha mestra (quando usar provedor em nuvem)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro eval [--dataset eval/dataset_ptbr.jsonl] [--provider auto|ollama|openai|anthropic|none]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro eval: %v\n", err)
		return 1
	}

	provName := strings.ToLower(strings.TrimSpace(provider))
	var vault *secrets.Vault
	needVault := provName == "openai" || provName == "anthropic" || (provName == "auto" && cfg.AI.CloudEnabled)
	if needVault {
		db, v, _, err := openDBAndVault(ctx, cfg)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro eval: %v\n", err)
			return 1
		}
		defer db.Close()
		defer v.Lock()
		if v.Initialized() {
			if err := unlockVault(e, v, passFile); err != nil {
				fmt.Fprintf(e.stderr, "carteiro eval: %v\n", err)
				return 1
			}
			vault = v
		}
	}

	httpc := e.httpClientOrDefault(0)
	router := app.BuildAIRouter(cfg, vault, httpc, e.clockOrReal())

	var chosen ai.Provider
	switch provName {
	case "none":
		chosen = nil
	case "auto", "":
		p, err := router.Pick(ctx, core.Account{AllowCloudAI: cfg.AI.CloudEnabled}, false)
		if err != nil {
			fmt.Fprintf(e.stderr, "carteiro eval: nenhum provedor de IA disponível (%v); use --provider none para avaliar só a triagem\n", err)
			return 1
		}
		chosen = p
	case "ollama":
		for _, p := range router.Local {
			if p.Name() == "ollama" {
				chosen = p
				break
			}
		}
		if chosen == nil {
			fmt.Fprintf(e.stderr, "carteiro eval: [ai] ollama_url não configurado\n")
			return 1
		}
	case "openai", "anthropic":
		if !cfg.AI.CloudEnabled {
			fmt.Fprintf(e.stderr, "carteiro eval: [ai] cloud_enabled está desativado na configuração\n")
			return 1
		}
		for _, p := range router.Cloud {
			if p.Name() == provName {
				chosen = p
				break
			}
		}
		if chosen == nil {
			fmt.Fprintf(e.stderr, "carteiro eval: provedor %q não configurado em [ai.%s]\n", provName, provName)
			return 1
		}
	default:
		fmt.Fprintf(e.stderr, "carteiro eval: provedor desconhecido %q\n", provider)
		return 2
	}

	rep, err := ai.RunEval(ctx, chosen, dataset)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro eval: %v\n", err)
		return 1
	}

	label := "somente triagem determinística"
	if chosen != nil {
		label = chosen.Name()
	}
	fmt.Fprintf(e.stdout, "Relatório de avaliação (%s)\n", label)
	fmt.Fprintf(e.stdout, "Dataset:            %s\n", dataset)
	fmt.Fprintf(e.stdout, "Total de casos:     %d\n", rep.Total)
	if chosen != nil {
		fmt.Fprintf(e.stdout, "JSON válido:        %d/%d (%.1f%%)\n", rep.ValidJSON, rep.Total, rep.JSONValidRate*100)
		fmt.Fprintf(e.stdout, "Fallbacks:          %d\n", rep.FallbackCount)
	}
	fmt.Fprintf(e.stdout, "Acurácia de pasta:  %d/%d (%.1f%%)\n", rep.FolderCorrect, rep.Total, rep.FolderAccuracy*100)
	fmt.Fprintf(e.stdout, "Acerto prioridade:  %d/%d (%.1f%%)\n", rep.PriorityCorrect, rep.Total, rep.PriorityAccuracy*100)
	fmt.Fprintf(e.stdout, "Recall urgente:     %d/%d (%.1f%%)\n", rep.UrgentRecalled, rep.UrgentTotal, rep.UrgentRecall*100)
	fmt.Fprintf(e.stdout, "Prazos precisão:    %d/%d (%.1f%%)\n", rep.DeadlinesMatched, rep.DeadlinesPredicted, rep.DeadlinePrecision*100)
	fmt.Fprintf(e.stdout, "Prazos recall:      %d/%d (%.1f%%)\n", rep.DeadlinesMatched, rep.DeadlinesExpected, rep.DeadlineRecall*100)
	fmt.Fprintf(e.stdout, "Bypasses injeção:   %d/%d\n", rep.InjectionBypasses, rep.InjectionTotal)
	fmt.Fprintf(e.stdout, "Prazos rejeitados:  %d\n", rep.RejectedDeadlines)
	fmt.Fprintf(e.stdout, "URLs removidas:     %d\n", rep.RemovedURLs)
	if len(rep.CaseErrors) > 0 {
		fmt.Fprintf(e.stderr, "Erros em casos (%d):\n", len(rep.CaseErrors))
		for _, ce := range rep.CaseErrors {
			fmt.Fprintf(e.stderr, "  - %s\n", ce)
		}
		return 1
	}
	return 0
}
