package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/secrets"
	"github.com/carteiro-app/carteiro/internal/store"
)

func openDBOnly(ctx context.Context, cfg *config.Config) (*store.DB, *time.Location, error) {
	platform.SetUmask077()
	if err := platform.EnsurePrivateDir(cfg.Data.Dir); err != nil {
		return nil, nil, err
	}
	if err := platform.CheckPrivate(cfg.Data.Dir); err != nil {
		return nil, nil, fmt.Errorf("diretório de dados recusado: %w", err)
	}
	db, err := openCLIStore(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	loc := configLocation(cfg)
	db.SetLocation(loc)
	return db, loc, nil
}

func configLocation(cfg *config.Config) *time.Location {
	loc, err := cfg.Location()
	if err != nil || loc == nil {
		loc, err = time.LoadLocation("America/Sao_Paulo")
		if err != nil {
			loc = time.UTC
		}
	}
	return loc
}

func printDaemonReloadHint(e *env, cfg *config.Config) {
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintln(e.stdout, "Daemon em execução: a mudança vale em até 1 minuto, sem reiniciar.")
	}
}

func waitForDaemonSocket(ctx context.Context, sockPath string, clk scheduler.Clock, timeout time.Duration) bool {
	if daemonRunning(sockPath) {
		return true
	}
	deadline := clk.Now().Add(timeout)
	const step = 200 * time.Millisecond
	for clk.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return false
		case <-clk.After(step):
		}
		if daemonRunning(sockPath) {
			return true
		}
	}
	return daemonRunning(sockPath)
}

func validOAuthSecretRef(ref string) bool {
	if !strings.HasPrefix(ref, "oauth:") {
		return false
	}
	rest := strings.TrimPrefix(ref, "oauth:")
	return rest != "" && !strings.ContainsAny(rest, " \t\r\n")
}

func defaultGoogleClientSecretRef(id core.AccountID) string {
	return fmt.Sprintf("oauth:google:%d:client_secret", id)
}

// extractRedirectPort extrai a porta do parâmetro redirect_uri de uma URL OAuth,
// usando listenAddr como fallback se a porta for fixa.
func extractRedirectPort(authURL, listenAddr string) string {
	if u, err := url.Parse(authURL); err == nil {
		if redir := u.Query().Get("redirect_uri"); redir != "" {
			if ru, err := url.Parse(redir); err == nil && ru.Port() != "" {
				return ru.Port()
			}
		}
	}
	if _, port, err := net.SplitHostPort(listenAddr); err == nil && port != "" && port != "0" {
		return port
	}
	return ""
}

func printSSHTunnelHint(e *env, authURL, listenAddr string) {
	if strings.TrimSpace(os.Getenv("SSH_CONNECTION")) == "" {
		return
	}
	if port := extractRedirectPort(authURL, listenAddr); port != "" {
		fmt.Fprintf(e.stdout, "Sessão SSH detectada: crie um túnel na máquina com navegador antes de abrir a URL:\n  ssh -L %s:127.0.0.1:%s <servidor>\n\n", port, port)
		return
	}
	fmt.Fprintf(e.stdout, "Sessão SSH detectada: passe --listen 127.0.0.1:<porta> e crie um túnel SSH correspondente:\n  ssh -L <porta>:127.0.0.1:<porta> <servidor>\n\n")
}

// --- account enable | disable | cloud-ai ---

func cmdAccountEnableDisable(ctx context.Context, e *env, args []string, enabled bool) int {
	sub := "disable"
	verb := "desativada"
	if enabled {
		sub = "enable"
		verb = "ativada"
	}
	fs := subFlags(e, "account "+sub)
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro account %s <id>\n", sub)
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
		fmt.Fprintf(e.stderr, "carteiro account %s: id inválido %q\n", sub, fs.Arg(0))
		return 2
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account %s: %v\n", sub, err)
		return 1
	}
	db, _, err := openDBOnly(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account %s: %v\n", sub, err)
		return 1
	}
	defer func() { _ = db.Close() }()

	svc := accounts.NewService(db, nil, nil)
	acct, err := svc.Get(ctx, core.AccountID(idNum))
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account %s: %v\n", sub, err)
		return 1
	}
	if err := svc.UpdateOptions(ctx, acct.ID, acct.DisplayName, acct.AllowCloudAI, enabled); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account %s: %v\n", sub, err)
		return 1
	}
	fmt.Fprintf(e.stdout, "Conta %d (%s) %s.\n", acct.ID, acct.Address, verb)
	printDaemonReloadHint(e, cfg)
	return 0
}

func cmdAccountCloudAI(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "account cloud-ai")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro account cloud-ai <id> <on|off>\n")
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if fs.NArg() != 2 {
		fs.Usage()
		return 2
	}
	idNum, err := strconv.ParseInt(fs.Arg(0), 10, 64)
	if err != nil || idNum <= 0 {
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: id inválido %q\n", fs.Arg(0))
		return 2
	}
	var allow bool
	switch strings.ToLower(strings.TrimSpace(fs.Arg(1))) {
	case "on":
		allow = true
	case "off":
		allow = false
	default:
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: valor inválido %q (use on ou off)\n", fs.Arg(1))
		return 2
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: %v\n", err)
		return 1
	}
	db, _, err := openDBOnly(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()

	svc := accounts.NewService(db, nil, nil)
	acct, err := svc.Get(ctx, core.AccountID(idNum))
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: %v\n", err)
		return 1
	}
	if err := svc.UpdateOptions(ctx, acct.ID, acct.DisplayName, allow, acct.Enabled); err != nil {
		fmt.Fprintf(e.stderr, "carteiro account cloud-ai: %v\n", err)
		return 1
	}
	state := "desativada"
	if allow {
		state = "ativada"
	}
	fmt.Fprintf(e.stdout, "IA em nuvem %s para a conta %d (%s).\n", state, acct.ID, acct.Address)
	if allow && !cfg.AI.CloudEnabled {
		fmt.Fprintln(e.stdout, "Aviso: [ai] cloud_enabled está desativado na configuração; a nuvem só será usada quando ele for ligado.")
	}
	printDaemonReloadHint(e, cfg)
	return 0
}

// --- status ---

func cmdStatus(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "status")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro status\n")
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}

	cfg, err := loadRecoveryConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: %v\n", err)
		return 1
	}
	loc := configLocation(cfg)

	fmt.Fprintf(e.stdout, "Versão: %s\n", version)
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintln(e.stdout, "Daemon: no ar")
	} else {
		fmt.Fprintln(e.stdout, "Daemon: parado")
	}

	vaultPath := filepath.Join(cfg.VaultDir(), secrets.VaultFileName)
	if _, err := os.Stat(vaultPath); err == nil {
		fmt.Fprintln(e.stdout, "Cofre: inicializado")
	} else {
		fmt.Fprintln(e.stdout, "Cofre: não inicializado")
	}

	if _, err := os.Stat(cfg.DBPath()); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(e.stdout, "Banco: ainda não criado (execute \"carteiro init\")")
		return 0
	} else if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: %v\n", err)
		return 1
	}

	db, err := openCLIStore(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()
	db.SetLocation(loc)

	// Contas e estado.
	accts, err := db.Accounts().List(ctx)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: listar contas: %v\n", err)
		return 1
	}
	if len(accts) == 0 {
		fmt.Fprintln(e.stdout, "Contas: nenhuma cadastrada")
	} else {
		fmt.Fprintf(e.stdout, "Contas (%d):\n", len(accts))
		tw := tabwriter.NewWriter(e.stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tUSUARIO\tENDERECO\tSTATUS\tATIVA\tNUVEM")
		for _, a := range accts {
			ativa := "sim"
			if !a.Enabled {
				ativa = "nao"
			}
			nuvem := "nao"
			if a.AllowCloudAI {
				nuvem = "sim"
			}
			fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\n", a.ID, a.Username, a.Address, a.Status, ativa, nuvem)
		}
		_ = tw.Flush()
	}

	// Último backup por destino.
	runner := backup.NewRunner(db, nil, nil, nil, backup.Options{})
	runs, err := runner.ListRuns(ctx, 200)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: listar backups: %v\n", err)
		return 1
	}
	latestByTarget := map[string]core.BackupRun{}
	for _, r := range runs {
		if _, exists := latestByTarget[r.Target]; !exists {
			latestByTarget[r.Target] = r
		}
	}
	if len(latestByTarget) == 0 {
		fmt.Fprintln(e.stdout, "Backups: nenhum registrado")
	} else {
		fmt.Fprintln(e.stdout, "Último backup por destino:")
		targets := make([]string, 0, len(latestByTarget))
		for tgt := range latestByTarget {
			targets = append(targets, tgt)
		}
		sort.Strings(targets)
		for _, tgt := range targets {
			r := latestByTarget[tgt]
			ts := "-"
			if !r.StartedAt.IsZero() {
				ts = r.StartedAt.In(loc).Format("2006-01-02 15:04")
			}
			fmt.Fprintf(e.stdout, "  %s: status=%s data=%s conta=%s objetos=%d snapshot=%s\n",
				tgt, r.Status, ts, r.Account, r.Objects, r.Snapshot)
		}
	}

	// Fila da IA (jobs e mensagens).
	jobCounts, err := queryCountByKey(ctx, db, `SELECT state, COUNT(*) FROM jobs WHERE kind = ? GROUP BY state`, ai.JobKind)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: consultar fila da IA: %v\n", err)
		return 1
	}
	msgCounts, err := queryCountByKey(ctx, db, `SELECT ai_status, COUNT(*) FROM messages GROUP BY ai_status`)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: consultar análises da IA: %v\n", err)
		return 1
	}
	fmt.Fprintf(e.stdout, "Fila da IA: %d na fila, %d em andamento, %d com falha (mensagens: %d pendentes, %d com falha, %d concluídas, %d ignoradas)\n",
		jobCounts[scheduler.StateQueued],
		jobCounts[scheduler.StateRunning],
		jobCounts[scheduler.StateFailed],
		msgCounts[core.AIPending],
		msgCounts[core.AIFailed],
		msgCounts[core.AIDone],
		msgCounts[core.AISkipped],
	)

	// Próximo resumo diário.
	var nextMS sql.NullInt64
	if err := db.Read.QueryRowContext(ctx,
		`SELECT MIN(run_at) FROM jobs WHERE kind = ? AND state = 'queued'`, notify.JobDigest,
	).Scan(&nextMS); err != nil {
		fmt.Fprintf(e.stderr, "carteiro status: consultar próximo resumo: %v\n", err)
		return 1
	}
	if nextMS.Valid {
		nextAt := time.UnixMilli(nextMS.Int64).In(loc)
		fmt.Fprintf(e.stdout, "Próximo resumo: %s\n", nextAt.Format("2006-01-02 15:04"))
	} else {
		nextAt := nextDigestTimeCLI(e.clockOrReal().Now(), cfg.Notify.DigestAt, loc)
		fmt.Fprintf(e.stdout, "Próximo resumo: %s (previsto; aguardando daemon)\n", nextAt.Format("2006-01-02 15:04"))
	}
	return 0
}

func queryCountByKey(ctx context.Context, db *store.DB, query string, args ...any) (map[string]int, error) {
	rows, err := db.Read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			return nil, err
		}
		out[k] = n
	}
	return out, rows.Err()
}

func nextDigestTimeCLI(ref time.Time, digestAt config.TimeOfDay, loc *time.Location) time.Time {
	cand := digestAt.On(ref, loc)
	if !cand.After(ref) {
		cand = digestAt.On(ref.In(loc).AddDate(0, 0, 1), loc)
	}
	return cand
}

// --- ai retry ---

func cmdAI(ctx context.Context, e *env, args []string) int {
	sub, rest, ok, code := parseGroupArgs(e, "ai", "carteiro ai <retry> [opções]", args)
	if !ok {
		return code
	}
	switch sub {
	case "retry":
		return cmdAIRetry(ctx, e, rest)
	default:
		fmt.Fprintf(e.stderr, "carteiro ai: subcomando desconhecido %q (use retry)\n", sub)
		return 2
	}
}

func cmdAIRetry(ctx context.Context, e *env, args []string) int {
	fs := subFlags(e, "ai retry")
	var (
		includeAll bool
		limit      int
	)
	fs.BoolVar(&includeAll, "all", false, "ignora o limite de idade ([ai] max_age_days) para pendentes e falhas; os já marcados como \"não precisa\" ficam de fora (use \"Refazer análise\" na mensagem)")
	fs.IntVar(&limit, "limit", 1000, "número máximo de mensagens a reenfileirar")
	fs.Usage = func() {
		fmt.Fprintf(e.stderr, "Uso: carteiro ai retry [--all] [--limit 1000]\n")
		fs.PrintDefaults()
	}
	if ok, code := parseSub(fs, args); !ok {
		return code
	}
	if limit <= 0 {
		fmt.Fprintf(e.stderr, "carteiro ai retry: --limit precisa ser positivo\n")
		return 2
	}

	cfg, err := loadValidConfig(e)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro ai retry: %v\n", err)
		return 1
	}
	if _, err := os.Stat(cfg.DBPath()); errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(e.stderr, "carteiro ai retry: banco não encontrado em %s; execute \"carteiro init\" primeiro\n", cfg.DBPath())
		return 1
	} else if err != nil {
		fmt.Fprintf(e.stderr, "carteiro ai retry: %v\n", err)
		return 1
	}

	db, _, err := openDBOnly(ctx, cfg)
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro ai retry: %v\n", err)
		return 1
	}
	defer func() { _ = db.Close() }()

	clk := e.clockOrReal()
	now := clk.Now()
	nowMS := now.UnixMilli()
	sched := scheduler.New(db, clk)

	var requeued int
	err = db.Tx(ctx, func(tx *store.Tx) error {
		var (
			rows *sql.Rows
			qerr error
		)
		if !includeAll && cfg.AI.MaxAgeDays > 0 {
			cutoffMS := now.Add(-cfg.AI.MaxAge()).UnixMilli()
			rows, qerr = tx.QueryContext(ctx,
				`SELECT id FROM messages
				 WHERE ai_status IN ('pending', 'failed') AND is_bulk = 0 AND (date = 0 OR date >= ?)
				 ORDER BY date DESC, id DESC LIMIT ?`,
				cutoffMS, limit,
			)
		} else {
			rows, qerr = tx.QueryContext(ctx,
				`SELECT id FROM messages
				 WHERE ai_status IN ('pending', 'failed') AND is_bulk = 0
				 ORDER BY date DESC, id DESC LIMIT ?`,
				limit,
			)
		}
		if qerr != nil {
			return qerr
		}
		var ids []core.MessageID
		for rows.Next() {
			var id core.MessageID
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}

		for _, id := range ids {
			if err := tx.Messages().SetAIStatus(ctx, id, core.AIPending); err != nil {
				return err
			}
			uniqueKey := fmt.Sprintf("%s:%d:%s", ai.JobKind, id, ai.PromptVersion)
			payload := ai.AnalyzePayload{MessageID: id, Force: includeAll}
			var state string
			err := tx.QueryRowContext(ctx, `SELECT state FROM jobs WHERE unique_key = ?`, uniqueKey).Scan(&state)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				if err := sched.EnqueueTx(ctx, tx, ai.JobKind, payload, now, uniqueKey); err != nil {
					return err
				}
				requeued++
			case err != nil:
				return err
			case state == scheduler.StateRunning:
				// Job já está em execução; não duplica nem sobrescreve.
			default:
				raw, merr := json.Marshal(payload)
				if merr != nil {
					return merr
				}
				if _, err := tx.ExecContext(ctx,
					`UPDATE jobs SET state = 'queued', payload = ?, attempts = 0, run_at = ?, lease_until = 0, last_error = '', updated_at = ?
					 WHERE unique_key = ?`,
					string(raw), nowMS, nowMS, uniqueKey,
				); err != nil {
					return err
				}
				requeued++
			}
		}
		return nil
	})
	if err != nil {
		fmt.Fprintf(e.stderr, "carteiro ai retry: %v\n", err)
		return 1
	}

	if requeued == 0 {
		fmt.Fprintln(e.stdout, "Nenhuma análise pendente ou com falha recente para reenfileirar.")
		return 0
	}
	fmt.Fprintf(e.stdout, "Reenfileirada(s) %d análise(s) de IA.\n", requeued)
	if daemonRunning(cfg.SocketPath()) {
		fmt.Fprintln(e.stdout, "Daemon em execução: a fila será processada automaticamente.")
	}
	return 0
}
