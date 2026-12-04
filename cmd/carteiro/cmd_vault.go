package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/carteiro-app/carteiro/internal/store"
)

// cmdVault gerencia a senha mestra do cofre (passwd e recover).
//
// Decisão sobre rodar com o daemon servindo: tanto ChangePassphrase quanto
// ResetPassphraseWithRecovery apenas reenvelopam a mesma chave mestra (MK) em
// vault.json com escrita atômica (temporário + rename), sem alterar a MK nem
// recifrar os segredos do banco. No daemon, Unlock e CheckPassphrase releem
// vault.json do disco a cada pedido, então a senha nova já vale no próximo
// login/desbloqueio (permitindo inclusive rodar "vault recover" com o daemon
// no ar aguardando "carteiro unlock"). Por isso os comandos não recusam rodar
// com o daemon ativo. Depois da troca, as sessões da web são encerradas.
func cmdVault(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "vault", "carteiro vault <passwd|recover> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "passwd":
		return cmdVaultPasswd(ctx, e, rest)
	case "recover":
		return cmdVaultRecover(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro vault: subcomando desconhecido %q (use passwd ou recover)\n", sub)
		return 2
	}
}

func cmdVaultPasswd(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "vault passwd")
	var oldPassFile, newPassFile string
	fs.StringVar(&oldPassFile, "passphrase-file", "", "arquivo 0600 com a senha mestra atual (opcional; padrão: TTY)")
	fs.StringVar(&newPassFile, "new-passphrase-file", "", "arquivo 0600 com a nova senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro vault passwd [--passphrase-file arquivo] [--new-passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	defer vault.Lock()

	if !vault.Initialized() {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: cofre não inicializado; execute \"carteiro init\" primeiro\n")
		return 1
	}

	oldPass, err := readSecretFromFileOrTTY(e, oldPassFile, "Senha mestra atual: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: %v\n", err)
		return 1
	}
	defer clear(oldPass)

	newPass, err := readConfirmedPassphrasePrompt(e, newPassFile, "Nova senha mestra: ", "Confirme a nova senha mestra: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: %v\n", err)
		return 1
	}
	defer clear(newPass)

	if err := vault.ChangePassphrase(oldPass, newPass); err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault passwd: %v\n", err)
		return 1
	}

	fmt.Fprintln(e.stdout, "Senha mestra alterada com sucesso (o código de recuperação não muda).")
	endWebSessions(ctx, e, db)
	return 0
}

func cmdVaultRecover(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "vault recover")
	var recoveryFile, newPassFile string
	fs.StringVar(&recoveryFile, "recovery-file", "", "arquivo 0600 com o código de recuperação (opcional; padrão: TTY)")
	fs.StringVar(&newPassFile, "new-passphrase-file", "", "arquivo 0600 com a nova senha mestra (opcional; padrão: TTY)")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro vault recover [--recovery-file arquivo] [--new-passphrase-file arquivo]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault recover: %v\n", err)
		return 1
	}
	db, vault, _, err := openDBAndVault(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault recover: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	defer vault.Lock()

	if !vault.Initialized() {
		fmt.Fprintf(e.stderr, "carteiro vault recover: cofre não inicializado; execute \"carteiro init\" primeiro\n")
		return 1
	}

	rawCode, err := readSecretFromFileOrTTY(e, recoveryFile, "Código de recuperação: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault recover: %v\n", err)
		return 1
	}
	codeStr := strings.TrimSpace(string(rawCode))
	clear(rawCode)
	if codeStr == "" {
		fmt.Fprintf(e.stderr, "carteiro vault recover: código de recuperação vazio\n")
		return 1
	}

	newPass, err := readConfirmedPassphrasePrompt(e, newPassFile, "Nova senha mestra: ", "Confirme a nova senha mestra: ")
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault recover: %v\n", err)
		return 1
	}
	defer clear(newPass)

	if err := vault.ResetPassphraseWithRecovery(codeStr, newPass); err != nil {
		fmt.Fprintf(e.stderr, "carteiro vault recover: %v\n", err)
		return 1
	}

	fmt.Fprintln(e.stdout, "Senha mestra redefinida com sucesso usando o código de recuperação.")
	endWebSessions(ctx, e, db)
	return 0
}

// endWebSessions encerra todas as sessões da interface web: quem troca a senha
// por suspeita de vazamento não pode deixar um cookie roubado valendo. O daemon
// lê a sessão do banco a cada pedido, então vale na hora, sem reiniciar.
func endWebSessions(ctx context.Context, e *env, db *store.DB) {
	if _, err := db.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		fmt.Fprintf(e.stderr, "aviso: não consegui encerrar as sessões da web: %v\n", err)
		return
	}
	fmt.Fprintln(e.stdout, "Sessões da interface web encerradas: entre de novo com a senha nova.")
}
