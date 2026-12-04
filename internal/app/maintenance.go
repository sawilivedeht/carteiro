package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/carteiro-app/carteiro/internal/accounts"
	"github.com/carteiro-app/carteiro/internal/ai"
	"github.com/carteiro-app/carteiro/internal/backup"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/notify"
	"github.com/carteiro-app/carteiro/internal/scheduler"
)

// Manutenção do daemon: ciclo de 60 s com o cofre aberto, avisos operacionais,
// recarga de canais e destinos, cura da IA e poda do banco.
const (
	// JobKindPrune é o job diário que apaga o que não serve mais.
	JobKindPrune = "maintenance.prune"

	pruneInterval = 24 * time.Hour

	// pruneBatch é o máximo de linhas apagadas por transação: há uma única
	// conexão de escrita, e um DELETE grande seguraria a ingestão e o heartbeat.
	pruneBatch = 2000

	maintainInterval     = time.Minute
	unlockFailAlertAfter = 10 * time.Minute
	dailyInterval        = 24 * time.Hour

	// Reenfileiramento das mensagens com IA pendente.
	pendingAIBatch      = 500
	pendingAIMaxBatches = 20
	defaultAIHorizon    = 30 * 24 * time.Hour
)

// opsState é o estado do ciclo de manutenção (protegido por App.opsMu).
type opsState struct {
	// alerted guarda, por chave, o estado já avisado ao dono: um aviso por
	// transição (conta que parou, Drive ausente, desbloqueio que não sobe).
	alerted map[string]string

	// unlockFailSince é quando o desbloqueio começou a falhar (zero = bem).
	unlockFailSince time.Time

	// reloadSig é a assinatura de segredos/Drive vista da última vez.
	reloadSig    string
	reloadSigSet bool

	// lastDaily é a última execução das tarefas diárias.
	lastDaily time.Time
}

func (a *App) noteUnlockFailure() {
	a.opsMu.Lock()
	defer a.opsMu.Unlock()
	if a.ops.unlockFailSince.IsZero() {
		a.ops.unlockFailSince = a.clock.Now()
	}
}

func (a *App) noteUnlockOK() {
	a.opsMu.Lock()
	a.ops.unlockFailSince = time.Time{}
	a.opsMu.Unlock()
}

// alertState avisa o dono uma única vez por transição: state é o estado atual
// (vazio = tudo bem); o aviso só sai quando o estado muda para um valor não
// vazio diferente do último avisado.
func (a *App) alertState(ctx context.Context, key, state string, n core.Notification) {
	a.opsMu.Lock()
	if a.ops.alerted == nil {
		a.ops.alerted = make(map[string]string)
	}
	if state == "" {
		delete(a.ops.alerted, key)
		a.opsMu.Unlock()
		return
	}
	if a.ops.alerted[key] == state {
		a.opsMu.Unlock()
		return
	}
	a.ops.alerted[key] = state
	a.opsMu.Unlock()
	a.sendAlert(ctx, n)
}

// maintain é o ciclo de manutenção: roda a cada minuto enquanto o daemon vive.
func (a *App) maintain(ctx context.Context) {
	defer a.wg.Done()
	a.warnLockedAtStart(ctx)
	for {
		a.maintainOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-a.clock.After(maintainInterval):
		}
	}
}

// warnLockedAtStart avisa na área de trabalho que o daemon subiu trancado. O
// canal de desktop não precisa de segredo do cofre, então funciona trancado.
func (a *App) warnLockedAtStart(ctx context.Context) {
	if !a.cfg.Notify.Desktop || a.vault == nil || !a.vault.Initialized() || !a.vault.Locked() {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := notify.NewDesktop("").Send(sctx, core.Notification{
		Key:      "locked-at-start",
		Title:    "Carteiro",
		Body:     "Carteiro bloqueado: rode carteiro unlock",
		Priority: core.PriorityNormal,
	})
	if err != nil {
		a.log.Warn("falha ao avisar na área de trabalho que o cofre está trancado", "component", "app", "err", err)
	}
}

// maintainOnce é uma volta do ciclo. Só faz algo com o cofre aberto.
func (a *App) maintainOnce(ctx context.Context) {
	if ctx.Err() != nil || a.vault == nil || a.vault.Locked() {
		return
	}
	if !a.Unlocked() {
		// O desbloqueio anterior falhou com o cofre aberto: tenta de novo.
		started, err := a.startUnlocked()
		switch {
		case err != nil && !errors.Is(err, errWaitingBackupRecipient):
			a.log.Warn("nova tentativa de iniciar os módulos falhou", "component", "app", "err", err)
		case started:
			a.log.Info("cofre desbloqueado; workers iniciados", "component", "app")
		}
	}
	a.checkUnlockFailureAlert(ctx)
	if !a.Unlocked() {
		return
	}

	a.SyncWatchers()
	a.reloadIfChanged(ctx)
	a.checkOperationalAlerts(ctx)
	a.dailyTasks(ctx)
}

// checkUnlockFailureAlert avisa se o desbloqueio falha há mais de 10 minutos.
func (a *App) checkUnlockFailureAlert(ctx context.Context) {
	a.opsMu.Lock()
	since := a.ops.unlockFailSince
	a.opsMu.Unlock()
	state := ""
	if !since.IsZero() && a.clock.Now().Sub(since) >= unlockFailAlertAfter {
		state = "falhando"
	}
	a.alertState(ctx, "unlock-fail", state, core.Notification{
		Key:      "unlock-fail",
		Title:    "Carteiro não iniciou · Carteiro",
		Body:     "O cofre está aberto, mas os módulos do Carteiro não conseguiram iniciar há mais de 10 minutos. Nenhum e-mail está sendo sincronizado; veja o log do serviço.",
		Priority: core.PriorityAlta,
		Discreet: a.cfg.Notify.Discreet,
	})
}

// checkOperationalAlerts avisa, uma vez por transição, de conta parada (login
// recusado ou autorização expirada) e de Drive ligado sem destino montado.
func (a *App) checkOperationalAlerts(ctx context.Context) {
	if accts, err := a.db.Accounts().List(ctx); err == nil {
		for _, ac := range accts {
			state := ""
			if ac.Enabled && accounts.AuthBlocked(ac.Status) {
				state = ac.Status
			}
			name := ac.Address
			if a.cfg.Notify.Discreet {
				name = "uma conta"
			}
			body := fmt.Sprintf("O servidor recusou o login da conta %s. Ela não está sincronizando; troque a senha na tela de Contas.", name)
			if ac.Status == core.AccountReauth {
				body = fmt.Sprintf("A conta %s precisa ser autorizada de novo e não está sincronizando. Refaça a autorização.", name)
			}
			a.alertState(ctx, fmt.Sprintf("acct-auth:%d", ac.ID), state, core.Notification{
				Key:       fmt.Sprintf("account-stopped:%d:%s", ac.ID, ac.Status),
				Title:     "Conta parada · Carteiro",
				Body:      body,
				Priority:  core.PriorityAlta,
				AccountID: ac.ID,
				Discreet:  a.cfg.Notify.Discreet,
			})
		}
	} else if ctx.Err() == nil {
		a.log.Warn("falha ao listar contas para os avisos operacionais", "component", "app", "err", err)
	}

	driveMissing := ""
	if a.cfg.Backup.DriveEnabled && !hasDriveTarget(a.BackupTargets()) {
		driveMissing = "ausente"
	}
	a.alertState(ctx, "drive-missing", driveMissing, core.Notification{
		Key:      "drive-missing",
		Title:    "Google Drive fora do backup · Carteiro",
		Body:     "O envio ao Google Drive está ligado, mas o destino não foi montado (falta autorizar o Drive ou a autorização expirou). O backup está só no disco local.",
		Priority: core.PriorityAlta,
		Discreet: a.cfg.Notify.Discreet,
	})
}

func hasDriveTarget(targets []backup.Target) bool {
	for _, t := range targets {
		if strings.Contains(strings.ToLower(t.Name()), "drive") {
			return true
		}
	}
	return false
}

// reloadSignature resume o que, quando muda, exige reconstruir canais e
// destinos: a última gravação no cofre de segredos e a configuração OAuth do
// Drive. ok é false se a leitura falhou.
func (a *App) reloadSignature(ctx context.Context) (sig string, ok bool) {
	var maxUpdated int64
	if err := a.db.Read.QueryRowContext(ctx, `SELECT COALESCE(MAX(updated_at), 0) FROM secrets`).Scan(&maxUpdated); err != nil {
		if ctx.Err() == nil {
			a.log.Warn("falha ao ler a marca de alteração dos segredos", "component", "app", "err", err)
		}
		return "", false
	}
	oauth, _, err := a.db.Settings().Get(ctx, SettingDriveOAuth)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%d|%s", maxUpdated, oauth), true
}

// captureReloadBaseline grava a assinatura de antes de montar canais e destinos.
func (a *App) captureReloadBaseline(ctx context.Context) {
	sig, ok := a.reloadSignature(ctx)
	if !ok {
		return
	}
	a.opsMu.Lock()
	a.ops.reloadSig, a.ops.reloadSigSet = sig, true
	a.opsMu.Unlock()
}

// reloadIfChanged reconstrói canais de aviso e destinos de backup quando um
// segredo ou a configuração do Drive mudou (CLI com o daemon ligado).
func (a *App) reloadIfChanged(ctx context.Context) {
	sig, ok := a.reloadSignature(ctx)
	if !ok {
		return
	}
	a.opsMu.Lock()
	prev, had := a.ops.reloadSig, a.ops.reloadSigSet
	a.ops.reloadSig, a.ops.reloadSigSet = sig, true
	a.opsMu.Unlock()
	if !had || sig == prev {
		return
	}
	a.reloadIntegrations(ctx)
}

func (a *App) reloadIntegrations(ctx context.Context) {
	a.mu.RLock()
	disp, runner, acctSvc := a.dispatcher, a.backupRunner, a.accounts
	a.mu.RUnlock()
	if disp == nil {
		return
	}
	chans := BuildNotifyChannels(ctx, a.cfg, a.vault, a.httpClient(15*time.Second), a.log)
	disp.SetChannels(chans)
	a.mu.Lock()
	a.notifyChans = chans
	a.mu.Unlock()

	targets := -1
	if runner != nil && acctSvc != nil {
		newTargets := BuildBackupTargets(
			ctx, a.cfg, a.db, acctSvc,
			a.httpClient(0), a.clock,
			a.opt.DriveBaseURL, a.opt.DriveUploadURL,
			a.log,
		)
		runner.SetTargets(newTargets)
		a.mu.Lock()
		a.backupTargets = newTargets
		a.mu.Unlock()
		targets = len(newTargets)
	}
	a.log.Info("canais de aviso e destinos de backup recarregados",
		"component", "app", "channels", len(chans), "targets", targets)
}

// dailyTasks roda ao desbloquear e depois uma vez por dia.
func (a *App) dailyTasks(ctx context.Context) {
	now := a.clock.Now()
	a.opsMu.Lock()
	due := a.ops.lastDaily.IsZero() || now.Sub(a.ops.lastDaily) >= dailyInterval
	if due {
		a.ops.lastDaily = now
	}
	a.opsMu.Unlock()
	if !due {
		return
	}
	n, err := a.requeuePendingAI(ctx)
	switch {
	case err != nil:
		a.opsMu.Lock()
		a.ops.lastDaily = time.Time{} // tenta de novo no próximo ciclo
		a.opsMu.Unlock()
		if ctx.Err() == nil {
			a.log.Warn("falha ao reenfileirar mensagens com IA pendente", "component", "app", "err", err)
		}
	case n > 0:
		a.log.Info("mensagens com IA pendente reenfileiradas", "component", "app", "count", n)
	}
}

// requeuePendingAI reenfileira a análise de IA das mensagens ai_status='pending'
// dentro da idade-limite que não têm job vivo (o e-mail chegou com o Ollama
// desligado e o job esgotou as tentativas em versões antigas). O job failed
// antigo ocupa a unique_key, então é reativado (Scheduler.Revive) em vez de
// criado de novo. Mensagens passadas da idade (com MaxAge configurado) viram
// skipped, como o próprio job faria.
func (a *App) requeuePendingAI(ctx context.Context) (int, error) {
	now := a.clock.Now()
	horizon := a.cfg.AI.MaxAge()
	limited := horizon > 0
	if !limited {
		horizon = defaultAIHorizon
	}
	cutoff := now.Add(-horizon).UnixMilli()

	if limited {
		if _, err := a.db.ExecContext(ctx,
			`UPDATE messages SET ai_status = ?, updated_at = ? WHERE ai_status = ? AND date < ?`,
			core.AISkipped, now.UnixMilli(), core.AIPending, cutoff); err != nil {
			return 0, err
		}
	}

	keyPrefix := ai.JobKind + ":"
	keySuffix := ":" + ai.PromptVersion
	total := 0
	for batch := 0; batch < pendingAIMaxBatches; batch++ {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		rows, err := a.db.Read.QueryContext(ctx,
			`SELECT m.id FROM messages m
			 WHERE m.ai_status = 'pending' AND m.date >= ?
			   AND NOT EXISTS (SELECT 1 FROM jobs j
			                   WHERE j.state IN ('queued', 'running') AND j.unique_key = ? || m.id || ?)
			 ORDER BY m.date DESC, m.id DESC LIMIT ?`,
			cutoff, keyPrefix, keySuffix, pendingAIBatch)
		if err != nil {
			return total, err
		}
		var ids []core.MessageID
		for rows.Next() {
			var id core.MessageID
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return total, err
			}
			ids = append(ids, id)
		}
		err = rows.Err()
		_ = rows.Close()
		if err != nil {
			return total, err
		}
		if len(ids) == 0 {
			break
		}
		queued := 0
		for _, id := range ids {
			key := fmt.Sprintf("%s:%d:%s", ai.JobKind, id, ai.PromptVersion)
			ok, err := a.sched.Revive(ctx, ai.JobKind, ai.AnalyzePayload{MessageID: id}, now, key)
			if err != nil {
				return total, err
			}
			if ok {
				queued++
			}
		}
		total += queued
		if queued == 0 || len(ids) < pendingAIBatch {
			break // nada a reativar (evita repetir o mesmo lote) ou acabou
		}
	}
	return total, nil
}

// handlePrune é o job diário de poda.
func (a *App) handlePrune(ctx context.Context, _ scheduler.Job) error {
	n, err := a.prune(ctx, a.clock.Now())
	if n > 0 {
		a.log.Info("poda do banco concluída", "component", "app", "removed", n)
	}
	return err
}

// prune apaga o que não serve mais, em lotes de pruneBatch linhas por
// transação, e encolhe o WAL. Devolve quantas linhas saíram.
//
//   - jobs done com mais de 7 dias e failed com mais de 30;
//   - entregas de notificação com mais de 60 dias;
//   - lembretes sent/skipped e registro de avisos com mais de 60 dias, só de
//     prazos que não estão mais abertos nem adiados (a dedupe_key de um prazo
//     aberto evita reenviar o aviso); exceção: avisos "overdue:*" ignorados, de
//     mais de 30 dias, que podem sair mesmo com o prazo aberto.
func (a *App) prune(ctx context.Context, now time.Time) (int64, error) {
	cut := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	const day = 24 * time.Hour
	steps := []struct {
		name  string
		query string
		args  []any
	}{
		{"jobs concluídos",
			`DELETE FROM jobs WHERE id IN (SELECT id FROM jobs WHERE state = 'done' AND updated_at < ? LIMIT ?)`,
			[]any{cut(7 * day)}},
		{"jobs que falharam",
			`DELETE FROM jobs WHERE id IN (SELECT id FROM jobs WHERE state = 'failed' AND updated_at < ? LIMIT ?)`,
			[]any{cut(30 * day)}},
		{"entregas de aviso",
			`DELETE FROM notification_deliveries WHERE id IN (
				SELECT id FROM notification_deliveries WHERE sent_at < ? LIMIT ?)`,
			[]any{cut(60 * day)}},
		{"lembretes",
			`DELETE FROM reminders WHERE id IN (
				SELECT r.id FROM reminders r JOIN deadlines d ON d.id = r.deadline_id
				WHERE r.status IN ('skipped', 'sent')
				  AND ((r.updated_at < ? AND d.status NOT IN ('open', 'snoozed'))
				       OR (r.status = 'skipped' AND r.stage LIKE 'overdue:%' AND r.due_at < ?))
				LIMIT ?)`,
			[]any{cut(60 * day), cut(30 * day)}},
		{"registro de avisos",
			`DELETE FROM notifications_log WHERE id IN (
				SELECT n.id FROM notifications_log n LEFT JOIN deadlines d ON d.id = n.deadline_id
				WHERE (n.created_at < ? AND (n.deadline_id IS NULL OR d.status NOT IN ('open', 'snoozed')))
				   OR (n.status = 'skipped' AND n.stage LIKE 'overdue:%' AND n.created_at < ?)
				LIMIT ?)`,
			[]any{cut(60 * day), cut(30 * day)}},
	}

	var total int64
	for _, st := range steps {
		for {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			args := append(append([]any(nil), st.args...), pruneBatch)
			res, err := a.db.ExecContext(ctx, st.query, args...)
			if err != nil {
				return total, fmt.Errorf("poda de %s: %w", st.name, err)
			}
			n, _ := res.RowsAffected()
			total += n
			if n < pruneBatch {
				break
			}
		}
	}

	// O arquivo do banco só encolhe com VACUUM, mas o WAL volta a zero.
	var busy, logFrames, checkpointed int
	if err := a.db.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil && ctx.Err() == nil {
		a.log.Warn("falha ao compactar o WAL", "component", "app", "err", err)
	}
	return total, nil
}

// cleanupVerifyLeftovers apaga do diretório temporário os restos
// carteiro-verify-* (restaurações de teste de versões antigas, que deixavam os
// e-mails em claro) que sejam diretórios do próprio usuário.
func cleanupVerifyLeftovers(log *slog.Logger) {
	dir := os.TempDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	// #nosec G115 -- no Linux o UID do processo cabe em uint32
	uid := uint32(os.Getuid())
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "carteiro-verify-") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		info, err := os.Lstat(path) // Lstat: um link simbólico não é seguido
		if err != nil || !info.IsDir() {
			continue
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			continue
		}
		if err := os.RemoveAll(path); err != nil {
			log.Warn("falha ao apagar resto de verificação de backup", "component", "app", "path", path, "err", err)
			continue
		}
		log.Info("resto de verificação de backup apagado", "component", "app", "path", path)
	}
}
