// Package notify implementa canais, planejador, despachante e tokens de ação
// para notificações de prazos do Carteiro.
package notify

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Kinds dos jobs do notify.
const (
	JobTick   = "notify.tick"
	JobDigest = "notify.digest"
)

const (
	defaultMaxPerHour  = 3
	catchupThreshold   = 15 * time.Minute
	permanentRetryWait = time.Hour
)

var transientRetryBackoff = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
	60 * time.Minute,
	3 * time.Hour,
	6 * time.Hour,
}

// Channel é um canal de aviso.
type Channel interface {
	Name() string
	Send(ctx context.Context, n core.Notification) error
}

// OverdueNotifyWindow é por quanto tempo um prazo vencido e aberto ainda gera
// aviso e entra no resumo diário. Depois disso ele continua na tela de prazos.
const OverdueNotifyWindow = 7 * 24 * time.Hour

// Options configura o Dispatcher.
// BaseURL é usada nos links /a/{token}; ActionKey ou KeyDeriver (satisfeito por
// *secrets.Vault) assinam os tokens; ActionTTL define a validade (padrão 7d);
// DisableQuietHours desativa explicitamente o horário de silêncio;
// ShowDetails exibe título e valor nos avisos (valor zero = modo discreto ativo,
// falhando fechado inclusive em Options parciais).
type Options struct {
	QuietStart        config.TimeOfDay
	QuietEnd          config.TimeOfDay
	DigestAt          config.TimeOfDay
	MaxPerHour        int
	ShowDetails       bool
	Location          *time.Location
	BaseURL           string
	ActionKey         []byte
	Policy            Policy
	KeyDeriver        KeyDeriver
	ActionTTL         time.Duration
	DisableQuietHours bool
	Logger            *slog.Logger
}

// DefaultOptions devolve opções padrão seguras (modo discreto ativo via
// ShowDetails=false, silêncio 22:00–07:30).
func DefaultOptions() Options {
	return Options{
		QuietStart:  config.TimeOfDay{Hour: 22, Minute: 0},
		QuietEnd:    config.TimeOfDay{Hour: 7, Minute: 30},
		DigestAt:    config.TimeOfDay{Hour: 8, Minute: 30},
		MaxPerHour:  defaultMaxPerHour,
		ShowDetails: false,
		Location:    defaultLocation(),
		Policy:      DefaultPolicy(),
		ActionTTL:   DefaultActionTokenTTL,
	}
}

// Dispatcher planeja e envia os avisos.
type Dispatcher struct {
	db     *store.DB
	clock  scheduler.Clock
	opt    Options
	loc    *time.Location
	policy Policy

	logMu sync.RWMutex
	log   *slog.Logger

	chanMu sync.RWMutex
	chans  []Channel
}

// SetChannels troca os canais em uso (ex.: token do Telegram regravado com o
// daemon ligado).
func (d *Dispatcher) SetChannels(chans []Channel) {
	d.chanMu.Lock()
	defer d.chanMu.Unlock()
	d.chans = append([]Channel(nil), chans...)
}

// channels devolve uma cópia dos canais em uso.
func (d *Dispatcher) channels() []Channel {
	d.chanMu.RLock()
	defer d.chanMu.RUnlock()
	return append([]Channel(nil), d.chans...)
}

// NewDispatcher cria o Dispatcher.
func NewDispatcher(db *store.DB, chans []Channel, clock scheduler.Clock, opt Options) *Dispatcher {
	if clock == nil {
		clock = scheduler.RealClock{}
	}
	loc := opt.Location
	if loc == nil {
		loc = defaultLocation()
	}
	if !opt.DisableQuietHours && opt.QuietStart == (config.TimeOfDay{}) && opt.QuietEnd == (config.TimeOfDay{}) {
		opt.QuietStart = config.TimeOfDay{Hour: 22, Minute: 0}
		opt.QuietEnd = config.TimeOfDay{Hour: 7, Minute: 30}
	}
	if opt.DigestAt == (config.TimeOfDay{}) {
		opt.DigestAt = config.TimeOfDay{Hour: 8, Minute: 30}
	}
	if opt.MaxPerHour <= 0 {
		opt.MaxPerHour = defaultMaxPerHour
	}
	if opt.ActionTTL <= 0 {
		opt.ActionTTL = DefaultActionTokenTTL
	}

	pol := opt.Policy
	if pol.Location == nil {
		pol.Location = loc
	}
	pol = pol.resolved()

	logger := opt.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Dispatcher{
		db:     db,
		chans:  append([]Channel(nil), chans...),
		clock:  clock,
		opt:    opt,
		loc:    loc,
		policy: pol,
		log:    logger,
	}
}

func (d *Dispatcher) discreet() bool {
	return !d.opt.ShowDetails
}

// SetLogger define o logger usado pelo Dispatcher.
func (d *Dispatcher) SetLogger(l *slog.Logger) {
	if l == nil {
		return
	}
	d.logMu.Lock()
	d.log = l
	d.logMu.Unlock()
}

func (d *Dispatcher) logger() *slog.Logger {
	d.logMu.RLock()
	l := d.log
	d.logMu.RUnlock()
	return l
}

type pendingItem struct {
	reminderID int64
	deadline   core.Deadline
	account    core.Account
	hasAccount bool
	stage      string
	dueAt      time.Time
	critical   bool
	attempts   int
}

func dedupeKey(dlID core.DeadlineID, stage string) string {
	return fmt.Sprintf("dl:%d:%s", int64(dlID), stage)
}

func batchDedupeKey(prefix string, items []pendingItem) string {
	ids := make([]int64, len(items))
	for i, it := range items {
		ids[i] = it.reminderID
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	h := sha256.New()
	for _, id := range ids {
		fmt.Fprintf(h, "%d,", id)
	}
	return fmt.Sprintf("%s:%x", prefix, h.Sum(nil)[:8])
}

// Tick é o job "notify.tick" (executado a cada minuto).
// Devolve erro apenas por falha de banco; falhas de canal ficam registradas
// no log com espera crescente por lembrete para não multiplicar tentativas.
func (d *Dispatcher) Tick(ctx context.Context, _ scheduler.Job) error {
	if d.db == nil {
		return fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	now := d.clock.Now().In(d.loc)
	nowMS := now.UnixMilli()

	// 1. Lê os prazos abertos e adiados, reabrindo snoozes vencidos e
	// garantindo os lembretes planejados na tabela reminders.
	deadlines, err := d.activeDeadlines(ctx, now)
	if err != nil {
		return fmt.Errorf("notify: listar prazos ativos: %w", err)
	}
	if len(deadlines) == 0 {
		return d.expireOldReminders(ctx, now)
	}

	accountsList, err := d.db.Accounts().List(ctx)
	if err != nil {
		return fmt.Errorf("notify: listar contas: %w", err)
	}
	accounts := make(map[core.AccountID]core.Account, len(accountsList))
	for _, a := range accountsList {
		accounts[a.ID] = a
	}

	openByID := make(map[core.DeadlineID]core.Deadline, len(deadlines))
	for _, dl := range deadlines {
		if dl.Status == core.DeadlineSnoozed {
			if dl.SnoozeUntil == nil || dl.SnoozeUntil.After(now) {
				continue
			}
			snoozeAt := *dl.SnoozeUntil
			if err := d.reopenSnoozedDeadline(ctx, dl, snoozeAt, now); err != nil {
				return err
			}
			dl.Status = core.DeadlineOpen
			dl.SnoozeUntil = nil
		}

		if dl.Status != core.DeadlineOpen {
			continue
		}
		openByID[dl.ID] = dl

		if err := d.ensurePlannedReminders(ctx, dl, now); err != nil {
			return err
		}
	}

	if err := d.expireOldReminders(ctx, now); err != nil {
		return err
	}

	if len(openByID) == 0 {
		return nil
	}

	// Sem nenhum canal configurado, mantém lembretes pendentes para depois sem
	// marcar como enviados nem gerar laço de tentativas.
	if len(d.channels()) == 0 {
		return nil
	}

	// 2. Busca lembretes pendentes, devidos e fora da espera de nova tentativa.
	dueItems, err := d.loadDueReminders(ctx, now, openByID, accounts)
	if err != nil {
		return err
	}
	if len(dueItems) == 0 {
		return nil
	}

	// 3. Aplica horário de silêncio (adiando não-críticos para o fim do silêncio).
	if !d.opt.DisableQuietHours {
		inQuiet, quietEnd := InQuietHours(now, d.opt.QuietStart, d.opt.QuietEnd, d.loc)
		if inQuiet {
			var allowed []pendingItem
			for _, it := range dueItems {
				if it.critical {
					allowed = append(allowed, it)
					continue
				}
				if _, err := d.db.ExecContext(ctx,
					`UPDATE reminders SET due_at = ?, updated_at = ? WHERE id = ?`,
					quietEnd.UnixMilli(), nowMS, it.reminderID,
				); err != nil {
					return fmt.Errorf("notify: adiar lembrete para fim do silêncio: %w", err)
				}
			}
			dueItems = allowed
		}
	}
	if len(dueItems) == 0 {
		return nil
	}

	// 4. Recuperação do atraso: se um prazo teve vários estágios perdidos,
	// marca os antigos como skipped; se vários estágios ficaram acumulados
	// (servidor offline), consolida num único aviso.
	byDeadline := make(map[core.DeadlineID][]pendingItem)
	dlOrder := make([]core.DeadlineID, 0)
	for _, it := range dueItems {
		if _, seen := byDeadline[it.deadline.ID]; !seen {
			dlOrder = append(dlOrder, it.deadline.ID)
		}
		byDeadline[it.deadline.ID] = append(byDeadline[it.deadline.ID], it)
	}

	hadSkipped := false
	active := make([]pendingItem, 0, len(dlOrder))
	staleCount := 0
	for _, dlID := range dlOrder {
		group := byDeadline[dlID]
		if len(group) > 1 {
			hadSkipped = true
			for _, old := range group[:len(group)-1] {
				if err := d.markSkipped(ctx, old, nowMS); err != nil {
					return err
				}
			}
		}
		latest := group[len(group)-1]
		if now.Sub(latest.dueAt) > catchupThreshold {
			staleCount++
		}
		active = append(active, latest)
	}

	catchupMode := hadSkipped || staleCount >= 2
	if catchupMode && len(active) > 1 {
		key := batchDedupeKey("catchup", active)
		notif := d.buildGroupedNotification(active, now, key, true)
		return d.dispatchBatch(ctx, notif, "catchup", active, now)
	}
	if catchupMode && len(active) == 1 {
		notif := d.buildNotification(active[0], now, true)
		return d.dispatchSingle(ctx, notif, "catchup", active[0], now)
	}

	// 5. Respeita max_per_hour e agrupa o excedente numa única notificação.
	sentLastHour, err := d.countSentLastHour(ctx, now)
	if err != nil {
		return err
	}
	budget := d.opt.MaxPerHour - sentLastHour
	if budget < 0 {
		budget = 0
	}

	// Ordena por criticidade/prioridade decrescente e prazo crescente.
	sort.SliceStable(active, func(i, j int) bool {
		if active[i].critical != active[j].critical {
			return active[i].critical
		}
		pi := reminderPriority(active[i].deadline, effectiveDue(active[i].deadline, d.policy), now, active[i].critical)
		pj := reminderPriority(active[j].deadline, effectiveDue(active[j].deadline, d.policy), now, active[j].critical)
		if pi != pj {
			return pi > pj
		}
		return active[i].dueAt.Before(active[j].dueAt)
	})

	var errs []error
	if len(active) <= budget {
		for _, it := range active {
			notif := d.buildNotification(it, now, false)
			if err := d.dispatchSingle(ctx, notif, "reminder", it, now); err != nil {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	}

	if budget >= 1 {
		indivCount := budget - 1
		for _, it := range active[:indivCount] {
			notif := d.buildNotification(it, now, false)
			if err := d.dispatchSingle(ctx, notif, "reminder", it, now); err != nil {
				errs = append(errs, err)
			}
		}
		rest := active[indivCount:]
		key := batchDedupeKey("group", rest)
		notif := d.buildGroupedNotification(rest, now, key, false)
		if err := d.dispatchBatch(ctx, notif, "grouped", rest, now); err != nil {
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	}

	// budget == 0: críticos ainda furam o limite; não-críticos são adiados para
	// o momento em que a janela de 1 hora libera espaço (evitando virar catch-up).
	var criticals []pendingItem
	var deferred []pendingItem
	for _, it := range active {
		if it.critical {
			criticals = append(criticals, it)
		} else {
			deferred = append(deferred, it)
		}
	}
	if len(deferred) > 0 {
		nextSlot, err := d.nextRateLimitSlot(ctx, now)
		if err != nil {
			errs = append(errs, err)
		} else {
			for _, it := range deferred {
				if _, err := d.db.ExecContext(ctx,
					`UPDATE reminders SET due_at = ?, updated_at = ? WHERE id = ?`,
					nextSlot.UnixMilli(), nowMS, it.reminderID,
				); err != nil {
					errs = append(errs, fmt.Errorf("notify: adiar lembrete por limite horário: %w", err))
				}
			}
		}
	}
	for _, it := range criticals {
		notif := d.buildNotification(it, now, false)
		if err := d.dispatchSingle(ctx, notif, "reminder", it, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// activeDeadlines devolve os prazos que ainda merecem aviso: futuros, vencidos
// há no máximo OverdueNotifyWindow, adiados, criados pelo dono e os que têm um
// retorno de adiamento pendente (mesmo com o vencimento original já antigo).
func (d *Dispatcher) activeDeadlines(ctx context.Context, now time.Time) ([]core.Deadline, error) {
	list, err := d.db.Deadlines().ListActiveSince(ctx, now.Add(-OverdueNotifyWindow), 1000)
	if err != nil {
		return nil, err
	}
	have := make(map[core.DeadlineID]bool, len(list))
	for _, dl := range list {
		have[dl.ID] = true
	}
	ids, err := d.pendingSnoozeDeadlines(ctx)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if have[id] {
			continue
		}
		dl, err := d.db.Deadlines().Get(ctx, id)
		if errors.Is(err, core.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if dl.Status == core.DeadlineOpen {
			list = append(list, dl)
		}
	}
	return list, nil
}

func (d *Dispatcher) pendingSnoozeDeadlines(ctx context.Context) ([]core.DeadlineID, error) {
	rows, err := d.db.Read.QueryContext(ctx,
		`SELECT DISTINCT deadline_id FROM reminders WHERE status = 'pending' AND stage LIKE 'snooze:%' LIMIT 200`)
	if err != nil {
		return nil, fmt.Errorf("notify: listar retornos de adiamento: %w", err)
	}
	defer rows.Close()
	var out []core.DeadlineID
	for rows.Next() {
		var id core.DeadlineID
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("notify: ler retorno de adiamento: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// Digest é o job "notify.digest" (resumo diário às digest_at).
func (d *Dispatcher) Digest(ctx context.Context, _ scheduler.Job) error {
	if d.db == nil {
		return fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	now := d.clock.Now().In(d.loc)
	key := "digest:" + now.Format("2006-01-02")

	already, err := d.isDedupeDelivered(ctx, key)
	if err != nil {
		return err
	}
	if already {
		return nil
	}

	if !d.opt.DisableQuietHours {
		if inQuiet, quietEnd := InQuietHours(now, d.opt.QuietStart, d.opt.QuietEnd, d.loc); inQuiet {
			wait := quietEnd.Sub(now)
			if wait < time.Second {
				wait = time.Second
			}
			return scheduler.Defer(wait, errors.New("notify: resumo diário adiado para o fim do horário de silêncio"))
		}
	}

	if len(d.channels()) == 0 {
		return nil
	}

	deadlines, err := d.activeDeadlines(ctx, now)
	if err != nil {
		return fmt.Errorf("notify: digest listar prazos: %w", err)
	}

	startOfToday := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, d.loc)
	startOfTomorrow := startOfToday.AddDate(0, 0, 1)
	endOf3Days := startOfTomorrow.AddDate(0, 0, 3)

	var buckets digestBuckets
	for _, dl := range deadlines {
		if dl.Status != core.DeadlineOpen {
			continue
		}
		due := effectiveDue(dl, d.policy)
		switch {
		case (!dl.AllDay && due.Before(now)) || (dl.AllDay && due.Before(startOfToday)):
			buckets.overdue = append(buckets.overdue, dl)
		case due.Before(startOfTomorrow):
			buckets.today = append(buckets.today, dl)
		case due.Before(endOf3Days):
			buckets.next3Days = append(buckets.next3Days, dl)
		}
	}

	urg := core.PriorityUrgente
	inbox, err := d.db.Messages().Inbox(ctx, store.InboxQuery{
		MinPriority: &urg,
		UnreadOnly:  true,
		Limit:       store.MaxPageSize,
	})
	if err != nil {
		return fmt.Errorf("notify: digest consultar urgentes não lidos: %w", err)
	}
	buckets.unreadUrgent = len(inbox.Items)

	if len(buckets.overdue) == 0 && len(buckets.today) == 0 && len(buckets.next3Days) == 0 && buckets.unreadUrgent == 0 {
		return nil
	}

	accountsList, err := d.db.Accounts().List(ctx)
	if err != nil {
		return fmt.Errorf("notify: digest listar contas: %w", err)
	}
	accounts := make(map[core.AccountID]core.Account, len(accountsList))
	for _, a := range accountsList {
		accounts[a.ID] = a
	}

	notif := d.buildDigestNotification(buckets, accounts, now, key)
	results, status := d.sendAllChannels(ctx, notif)
	if status == "no_channels" {
		return nil
	}
	if err := d.recordLog(ctx, key, 0, "digest", "digest", status, now, results); err != nil {
		return err
	}
	if status == "failed" {
		return joinDeliveryErrors(results)
	}
	return nil
}

func (d *Dispatcher) reopenSnoozedDeadline(ctx context.Context, dl core.Deadline, snoozeAt, now time.Time) error {
	nowMS := now.UnixMilli()
	snoozeMS := snoozeAt.UnixMilli()
	stage := fmt.Sprintf("snooze:%d", snoozeMS)
	crit := isCriticalAt(dl, effectiveDue(dl, d.policy), now)

	return d.db.Tx(ctx, func(tx *store.Tx) error {
		if err := tx.Deadlines().SetStatus(ctx, dl.ID, core.DeadlineOpen, nil); err != nil {
			return fmt.Errorf("notify: reabrir prazo adiado: %w", err)
		}
		// Pula estágios pendentes que venceram durante o adiamento para não
		// colidirem com snooze:* nem dispararem falso catch-up ("período offline").
		rows, err := tx.QueryContext(ctx,
			`SELECT id, stage FROM reminders
			 WHERE deadline_id = ? AND status = 'pending' AND stage NOT LIKE 'snooze:%' AND due_at <= ?`,
			int64(dl.ID), nowMS,
		)
		if err != nil {
			return fmt.Errorf("notify: listar lembretes vencidos no adiamento: %w", err)
		}
		type oldRem struct {
			id    int64
			stage string
		}
		var olds []oldRem
		for rows.Next() {
			var r oldRem
			if err := rows.Scan(&r.id, &r.stage); err != nil {
				_ = rows.Close()
				return err
			}
			olds = append(olds, r)
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, r := range olds {
			if _, err := tx.ExecContext(ctx,
				`UPDATE reminders SET status = 'skipped', next_retry_at = 0, updated_at = ? WHERE id = ?`,
				nowMS, r.id,
			); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
				 VALUES (?, ?, ?, 'reminder', 'skipped', 0, ?)
				 ON CONFLICT (dedupe_key) DO NOTHING`,
				dedupeKey(dl.ID, r.stage), int64(dl.ID), r.stage, nowMS,
			); err != nil {
				return err
			}
		}
		// Com o notebook desligado além da janela de atraso, o retorno do adiamento
		// seria expirado no mesmo minuto: agenda-o para agora.
		at := snoozeAt
		if at.Before(now) {
			at = now
		}
		if err := d.insertReminder(ctx, tx, dl.ID, stage, at, crit, nowMS); err != nil {
			return fmt.Errorf("notify: agendar retorno de adiamento: %w", err)
		}
		return nil
	})
}

func (d *Dispatcher) ensurePlannedReminders(ctx context.Context, dl core.Deadline, now time.Time) error {
	if dl.Kind == core.DeadlineOutro && dl.Source == core.SourceHeuristic {
		return d.clearAutoReminders(ctx, dl.ID)
	}

	nowMS := now.UnixMilli()
	wantDueMS := dl.DueAt.UnixMilli()
	wantAllDay := 0
	if dl.AllDay {
		wantAllDay = 1
	}
	wantKind := string(dl.Kind)

	var planDueMS int64
	var planAllDay int
	var planKind string
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT due_at, all_day, kind FROM reminder_plans WHERE deadline_id = ?`, int64(dl.ID),
	).Scan(&planDueMS, &planAllDay, &planKind)

	hasPlan := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("notify: ler plano de lembretes: %w", err)
	}

	justPlanned := false
	if !hasPlan {
		var existingAuto int
		if err := d.db.Read.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM reminders WHERE deadline_id = ? AND stage NOT LIKE 'snooze:%'`, int64(dl.ID),
		).Scan(&existingAuto); err != nil {
			return fmt.Errorf("notify: verificar lembretes do prazo: %w", err)
		}
		if existingAuto > 0 {
			// Banco vindo de migração anterior (sem reminder_plans): registra o
			// retrato atual sem apagar lembretes já gravados.
			if err := d.upsertReminderPlan(ctx, d.db, dl.ID, wantDueMS, wantAllDay, wantKind, nowMS); err != nil {
				return err
			}
		} else {
			if err := d.replanReminders(ctx, dl, now, false); err != nil {
				return err
			}
			justPlanned = true
		}
	} else if planDueMS != wantDueMS || planAllDay != wantAllDay || planKind != wantKind {
		if err := d.replanReminders(ctx, dl, now, true); err != nil {
			return err
		}
		justPlanned = true
	}

	// Para pagamento/renovação já atrasados, garante apenas overdue:<hoje> às
	// 09:00 (nunca linhas retroativas) e pula quando há adiamento pendente ou
	// reaberto hoje.
	if !justPlanned && (dl.Kind == core.DeadlinePagamento || dl.Kind == core.DeadlineRenovacao) && d.policy.OverdueEvery > 0 {
		due := effectiveDue(dl, d.policy)
		if now.After(due) {
			at := d.policy.OverdueAt.On(now, d.loc)
			if at.After(due) && !at.After(now) {
				hasSnooze, err := d.hasSnoozeTodayOrPending(ctx, dl.ID, now)
				if err != nil {
					return err
				}
				if !hasSnooze {
					if err := d.insertReminder(ctx, d.db, dl.ID, overdueStageName(at), at, false, nowMS); err != nil {
						return fmt.Errorf("notify: gravar lembrete de atraso: %w", err)
					}
				}
			}
		}
	}
	return nil
}

func (d *Dispatcher) clearAutoReminders(ctx context.Context, dlID core.DeadlineID) error {
	var n int
	if err := d.db.Read.QueryRowContext(ctx,
		`SELECT (SELECT COUNT(*) FROM reminders WHERE deadline_id = ? AND status = 'pending' AND stage NOT LIKE 'snooze:%')
		      + (SELECT COUNT(*) FROM reminder_plans WHERE deadline_id = ?)`,
		int64(dlID), int64(dlID),
	).Scan(&n); err != nil {
		return fmt.Errorf("notify: verificar lembretes do prazo: %w", err)
	}
	if n == 0 {
		return nil
	}
	return d.db.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM reminders WHERE deadline_id = ? AND status = 'pending' AND stage NOT LIKE 'snooze:%'`,
			int64(dlID),
		); err != nil {
			return fmt.Errorf("notify: limpar lembretes pendentes: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM reminder_plans WHERE deadline_id = ?`,
			int64(dlID),
		); err != nil {
			return fmt.Errorf("notify: limpar plano de lembretes: %w", err)
		}
		return nil
	})
}

func (d *Dispatcher) replanReminders(ctx context.Context, dl core.Deadline, now time.Time, replacePending bool) error {
	nowMS := now.UnixMilli()
	wantDueMS := dl.DueAt.UnixMilli()
	wantAllDay := 0
	if dl.AllDay {
		wantAllDay = 1
	}
	wantKind := string(dl.Kind)

	planned := PlanReminders(dl, now, d.policy)

	return d.db.Tx(ctx, func(tx *store.Tx) error {
		dateMoved := false
		if replacePending {
			var planDue int64
			var planAllDay int
			err := tx.QueryRowContext(ctx,
				`SELECT due_at, all_day FROM reminder_plans WHERE deadline_id = ?`, int64(dl.ID),
			).Scan(&planDue, &planAllDay)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("notify: ler plano ao replanejar: %w", err)
			}
			dateMoved = err == nil && (planDue != wantDueMS || planAllDay != wantAllDay)
		}
		if replacePending && !dateMoved {
			// Só o tipo mudou: refaz os pendentes; os já enviados valem para a mesma data.
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM reminders WHERE deadline_id = ? AND status = 'pending' AND stage NOT LIKE 'snooze:%'`,
				int64(dl.ID),
			); err != nil {
				return fmt.Errorf("notify: remover lembretes pendentes ao replanejar: %w", err)
			}
		}
		if dateMoved {
			// A data mudou: um estágio ("1d", "day_08h"...) que o plano novo agenda de
			// novo vale para a data nova. Sai o registro antigo dele, senão a mesma
			// chave de deduplicação calaria o aviso. Os que não voltam ao plano
			// (já passados) ficam como histórico; "detected" e adiamentos também.
			if _, err := tx.ExecContext(ctx,
				`DELETE FROM reminders WHERE deadline_id = ? AND status = 'pending' AND stage NOT LIKE 'snooze:%'`,
				int64(dl.ID),
			); err != nil {
				return fmt.Errorf("notify: remover lembretes pendentes ao replanejar: %w", err)
			}
			for _, r := range planned {
				if r.Stage == stageDetected {
					continue
				}
				if _, err := tx.ExecContext(ctx,
					`DELETE FROM notifications_log WHERE dedupe_key = ?`, dedupeKey(dl.ID, r.Stage),
				); err != nil {
					return fmt.Errorf("notify: limpar registro ao replanejar: %w", err)
				}
				if _, err := tx.ExecContext(ctx,
					`DELETE FROM reminders WHERE deadline_id = ? AND stage = ?`, int64(dl.ID), r.Stage,
				); err != nil {
					return fmt.Errorf("notify: remover lembrete ao replanejar: %w", err)
				}
			}
		}
		var suppressDetected int
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS(
				SELECT 1 FROM reminders
				WHERE deadline_id = ?
				  AND (status = 'sent' OR (status = 'pending' AND stage LIKE 'snooze:%'))
			)`,
			int64(dl.ID),
		).Scan(&suppressDetected); err != nil {
			return fmt.Errorf("notify: verificar lembretes já enviados: %w", err)
		}
		for _, r := range planned {
			if suppressDetected != 0 && r.Stage == stageDetected {
				continue
			}
			if err := d.insertReminder(ctx, tx, r.DeadlineID, r.Stage, r.At, r.Critical, nowMS); err != nil {
				return fmt.Errorf("notify: gravar lembrete planejado: %w", err)
			}
		}
		return d.upsertReminderPlan(ctx, tx, dl.ID, wantDueMS, wantAllDay, wantKind, nowMS)
	})
}

func (d *Dispatcher) upsertReminderPlan(ctx context.Context, q store.Querier, dlID core.DeadlineID, dueMS int64, allDay int, kind string, nowMS int64) error {
	_, err := q.ExecContext(ctx,
		`INSERT INTO reminder_plans (deadline_id, due_at, all_day, kind, updated_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (deadline_id) DO UPDATE SET
			due_at = excluded.due_at,
			all_day = excluded.all_day,
			kind = excluded.kind,
			updated_at = excluded.updated_at`,
		int64(dlID), dueMS, allDay, kind, nowMS,
	)
	if err != nil {
		return fmt.Errorf("notify: gravar plano de lembretes: %w", err)
	}
	return nil
}

func (d *Dispatcher) hasSnoozeTodayOrPending(ctx context.Context, dlID core.DeadlineID, now time.Time) (bool, error) {
	nowL := now.In(d.loc)
	startOfToday := time.Date(nowL.Year(), nowL.Month(), nowL.Day(), 0, 0, 0, 0, d.loc).UnixMilli()
	startOfTomorrow := time.Date(nowL.Year(), nowL.Month(), nowL.Day()+1, 0, 0, 0, 0, d.loc).UnixMilli()
	var exists int
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM reminders
			WHERE deadline_id = ?
			  AND stage LIKE 'snooze:%'
			  AND (status = 'pending' OR (status = 'sent' AND due_at >= ? AND due_at < ?))
		)`,
		int64(dlID), startOfToday, startOfTomorrow,
	).Scan(&exists)
	if err != nil {
		return false, fmt.Errorf("notify: verificar adiamento do prazo: %w", err)
	}
	return exists != 0, nil
}

func (d *Dispatcher) expireOldReminders(ctx context.Context, now time.Time) error {
	cutoffMS := now.Add(-OverdueNotifyWindow).UnixMilli()
	rows, err := d.db.Read.QueryContext(ctx,
		`SELECT id, deadline_id, stage FROM reminders WHERE status = 'pending' AND due_at < ?`,
		cutoffMS,
	)
	if err != nil {
		return fmt.Errorf("notify: listar lembretes expirados: %w", err)
	}
	defer rows.Close()

	type expRem struct {
		id         int64
		deadlineID core.DeadlineID
		stage      string
	}
	var expired []expRem
	for rows.Next() {
		var r expRem
		var dlID int64
		if err := rows.Scan(&r.id, &dlID, &r.stage); err != nil {
			return err
		}
		r.deadlineID = core.DeadlineID(dlID)
		expired = append(expired, r)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(expired) == 0 {
		return nil
	}

	nowMS := now.UnixMilli()
	return d.db.Tx(ctx, func(tx *store.Tx) error {
		for _, r := range expired {
			if _, err := tx.ExecContext(ctx,
				`UPDATE reminders SET status = 'skipped', next_retry_at = 0, updated_at = ? WHERE id = ?`,
				nowMS, r.id,
			); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
				 VALUES (?, ?, ?, 'reminder', 'skipped', 0, ?)
				 ON CONFLICT (dedupe_key) DO UPDATE SET status = 'skipped' WHERE status = 'failed'`,
				dedupeKey(r.deadlineID, r.stage), int64(r.deadlineID), r.stage, nowMS,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func (d *Dispatcher) insertReminder(ctx context.Context, q store.Querier, dlID core.DeadlineID, stage string, at time.Time, critical bool, nowMS int64) error {
	crit := 0
	if critical {
		crit = 1
	}
	_, err := q.ExecContext(ctx,
		`INSERT INTO reminders (deadline_id, stage, due_at, critical, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, 'pending', ?, ?)
		 ON CONFLICT (deadline_id, stage) DO NOTHING`,
		int64(dlID), stage, at.UnixMilli(), crit, nowMS, nowMS,
	)
	return err
}

func (d *Dispatcher) loadDueReminders(ctx context.Context, now time.Time, openByID map[core.DeadlineID]core.Deadline, accounts map[core.AccountID]core.Account) ([]pendingItem, error) {
	nowMS := now.UnixMilli()
	rows, err := d.db.Read.QueryContext(ctx,
		`SELECT id, deadline_id, stage, due_at, critical, attempts
		 FROM reminders
		 WHERE status = 'pending' AND due_at <= ? AND next_retry_at <= ?
		 ORDER BY due_at ASC, id ASC`,
		nowMS, nowMS,
	)
	if err != nil {
		return nil, fmt.Errorf("notify: ler lembretes devidos: %w", err)
	}
	defer rows.Close()

	type rawRem struct {
		id         int64
		deadlineID core.DeadlineID
		stage      string
		dueMS      int64
		critical   bool
		attempts   int
	}
	var raw []rawRem
	for rows.Next() {
		var r rawRem
		var dlID int64
		var crit int
		if err := rows.Scan(&r.id, &dlID, &r.stage, &r.dueMS, &crit, &r.attempts); err != nil {
			return nil, err
		}
		r.deadlineID = core.DeadlineID(dlID)
		r.critical = crit != 0
		raw = append(raw, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	var out []pendingItem
	for _, r := range raw {
		dl, ok := openByID[r.deadlineID]
		if !ok {
			continue
		}
		key := dedupeKey(dl.ID, r.stage)
		delivered, err := d.isDedupeDelivered(ctx, key)
		if err != nil {
			return nil, err
		}
		if delivered {
			_, _ = d.db.ExecContext(ctx,
				`UPDATE reminders SET status = 'sent', next_retry_at = 0, updated_at = ? WHERE id = ?`,
				nowMS, r.id,
			)
			continue
		}

		crit := (!dl.AllDay && r.critical) || isCriticalAt(dl, effectiveDue(dl, d.policy), now)
		if !crit && dl.MessageID != 0 {
			if cls, err := d.db.Classifications().Get(ctx, dl.MessageID); err == nil {
				if cls.Category == "seguranca" && cls.Priority == core.PriorityUrgente {
					crit = true
				}
			}
		}

		acct, hasAcct := accounts[dl.AccountID]
		out = append(out, pendingItem{
			reminderID: r.id,
			deadline:   dl,
			account:    acct,
			hasAccount: hasAcct,
			stage:      r.stage,
			dueAt:      time.UnixMilli(r.dueMS).In(d.loc),
			critical:   crit,
			attempts:   r.attempts,
		})
	}
	return out, nil
}

func (d *Dispatcher) isDedupeDelivered(ctx context.Context, key string) (bool, error) {
	var status string
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT status FROM notifications_log WHERE dedupe_key = ?`, key,
	).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("notify: consultar deduplicação: %w", err)
	}
	return status == "sent" || status == "partial" || status == "skipped", nil
}

func (d *Dispatcher) countSentLastHour(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notifications_log
		 WHERE status IN ('sent', 'partial') AND kind != 'digest' AND sent_at > ? AND sent_at <= ?`,
		now.Add(-time.Hour).UnixMilli(), now.UnixMilli(),
	).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("notify: contar avisos da última hora: %w", err)
	}
	return n, nil
}

func (d *Dispatcher) nextRateLimitSlot(ctx context.Context, now time.Time) (time.Time, error) {
	var oldest sql.NullInt64
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT MIN(sent_at) FROM notifications_log
		 WHERE status IN ('sent', 'partial') AND kind != 'digest' AND sent_at > ? AND sent_at <= ?`,
		now.Add(-time.Hour).UnixMilli(), now.UnixMilli(),
	).Scan(&oldest)
	if err != nil {
		return time.Time{}, fmt.Errorf("notify: calcular próximo espaço horário: %w", err)
	}
	if !oldest.Valid {
		return now, nil
	}
	return time.UnixMilli(oldest.Int64).In(d.loc).Add(time.Hour), nil
}

func (d *Dispatcher) markSkipped(ctx context.Context, it pendingItem, nowMS int64) error {
	key := dedupeKey(it.deadline.ID, it.stage)
	return d.db.Tx(ctx, func(tx *store.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE reminders SET status = 'skipped', updated_at = ? WHERE id = ?`,
			nowMS, it.reminderID,
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
			 VALUES (?, ?, ?, 'reminder', 'skipped', 0, ?)
			 ON CONFLICT (dedupe_key) DO NOTHING`,
			key, int64(it.deadline.ID), it.stage, nowMS,
		)
		return err
	})
}

type channelResult struct {
	name string
	err  error
}

func (d *Dispatcher) sendAllChannels(ctx context.Context, n core.Notification) ([]channelResult, string) {
	chans := d.channels()
	if len(chans) == 0 {
		return nil, "no_channels"
	}
	results := make([]channelResult, 0, len(chans))
	okCount := 0
	for _, ch := range chans {
		err := ch.Send(ctx, n)
		results = append(results, channelResult{name: ch.Name(), err: err})
		if err == nil {
			okCount++
			d.logger().Debug("aviso enviado", "target", ch.Name(), "deadline_id", n.DeadlineID, "status", "sent")
		} else {
			d.logger().Warn("falha ao enviar aviso", "target", ch.Name(), "deadline_id", n.DeadlineID, "err", err)
		}
	}
	switch {
	case okCount == len(chans):
		return results, "sent"
	case okCount > 0:
		return results, "partial"
	default:
		return results, "failed"
	}
}

func (d *Dispatcher) dispatchSingle(ctx context.Context, n core.Notification, kind string, it pendingItem, now time.Time) error {
	results, status := d.sendAllChannels(ctx, n)
	if status == "no_channels" {
		return nil
	}
	key := dedupeKey(it.deadline.ID, it.stage)
	if err := d.recordLog(ctx, key, it.deadline.ID, it.stage, kind, status, now, results); err != nil {
		return err
	}
	nowMS := now.UnixMilli()
	if status == "sent" || status == "partial" {
		if _, err := d.db.ExecContext(ctx,
			`UPDATE reminders SET status = 'sent', next_retry_at = 0, updated_at = ? WHERE id = ?`,
			nowMS, it.reminderID,
		); err != nil {
			return err
		}
		return nil
	}
	nextAttempts := it.attempts + 1
	nextRetry := now.Add(retryDelay(nextAttempts, results)).UnixMilli()
	if _, err := d.db.ExecContext(ctx,
		`UPDATE reminders SET attempts = ?, next_retry_at = ?, updated_at = ? WHERE id = ?`,
		nextAttempts, nextRetry, nowMS, it.reminderID,
	); err != nil {
		return err
	}
	return nil
}

func (d *Dispatcher) dispatchBatch(ctx context.Context, n core.Notification, kind string, items []pendingItem, now time.Time) error {
	results, status := d.sendAllChannels(ctx, n)
	if status == "no_channels" {
		return nil
	}
	if err := d.recordLog(ctx, n.Key, 0, kind, kind, status, now, results); err != nil {
		return err
	}
	nowMS := now.UnixMilli()
	if status == "failed" {
		return d.db.Tx(ctx, func(tx *store.Tx) error {
			for _, it := range items {
				nextAttempts := it.attempts + 1
				nextRetry := now.Add(retryDelay(nextAttempts, results)).UnixMilli()
				if _, err := tx.ExecContext(ctx,
					`UPDATE reminders SET attempts = ?, next_retry_at = ?, updated_at = ? WHERE id = ?`,
					nextAttempts, nextRetry, nowMS, it.reminderID,
				); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return d.db.Tx(ctx, func(tx *store.Tx) error {
		for _, it := range items {
			if _, err := tx.ExecContext(ctx,
				`UPDATE reminders SET status = 'sent', next_retry_at = 0, updated_at = ? WHERE id = ?`,
				nowMS, it.reminderID,
			); err != nil {
				return err
			}
			// Registra a chave de cada estágio agrupado com sent_at=0 para não
			// inflar a contagem horária, mas garantindo deduplicação futura.
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
				 VALUES (?, ?, ?, ?, 'sent', 0, ?)
				 ON CONFLICT (dedupe_key) DO UPDATE SET status = 'sent'`,
				dedupeKey(it.deadline.ID, it.stage), int64(it.deadline.ID), it.stage, kind+"_member", nowMS,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func retryDelay(attempts int, results []channelResult) time.Duration {
	if allPermanentErrors(results) {
		return permanentRetryWait
	}
	idx := attempts - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(transientRetryBackoff) {
		idx = len(transientRetryBackoff) - 1
	}
	return transientRetryBackoff[idx]
}

func allPermanentErrors(results []channelResult) bool {
	if len(results) == 0 {
		return false
	}
	for _, r := range results {
		if r.err == nil || !isPermanentErrorCode(deliveryErrorCode(r.err)) {
			return false
		}
	}
	return true
}

func isPermanentErrorCode(code string) bool {
	switch code {
	case "http:400", "http:401", "http:403", "http:404", "config:invalid":
		return true
	default:
		return false
	}
}

func (d *Dispatcher) recordLog(ctx context.Context, key string, dlID core.DeadlineID, stage, kind, status string, now time.Time, results []channelResult) error {
	nowMS := now.UnixMilli()
	sentMS := int64(0)
	if status == "sent" || status == "partial" {
		sentMS = nowMS
	}
	var dlArg any
	if dlID != 0 {
		dlArg = int64(dlID)
	}
	return d.db.Tx(ctx, func(tx *store.Tx) error {
		var notifID int64
		err := tx.QueryRowContext(ctx,
			`INSERT INTO notifications_log (dedupe_key, deadline_id, stage, kind, status, sent_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT (dedupe_key) DO UPDATE SET status = excluded.status, sent_at = excluded.sent_at
			 RETURNING id`,
			key, dlArg, stage, kind, status, sentMS, nowMS,
		).Scan(&notifID)
		if err != nil {
			return fmt.Errorf("notify: gravar log de notificação: %w", err)
		}
		for _, r := range results {
			st := "sent"
			errStr := ""
			if r.err != nil {
				st = "failed"
				errStr = deliveryErrorCode(r.err)
			}
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO notification_deliveries (notification_id, channel, status, error, sent_at)
				 VALUES (?, ?, ?, ?, ?)`,
				notifID, r.name, st, errStr, nowMS,
			); err != nil {
				return fmt.Errorf("notify: gravar entrega por canal: %w", err)
			}
		}
		return nil
	})
}

var (
	errChannelTimeout = errors.New("tempo esgotado")
	errChannelNetwork = errors.New("erro de rede")
)

type httpStatusError struct {
	channel string
	status  int
	detail  string
}

func (e *httpStatusError) Error() string {
	if e.detail != "" {
		return fmt.Sprintf("%s: resposta HTTP %d: %s", e.channel, e.status, e.detail)
	}
	return fmt.Sprintf("%s: resposta HTTP %d", e.channel, e.status)
}

// ErrorCategory resume um erro de entrega num código seguro para a tela e o
// banco (http:404, network:timeout...), sem token, URL nem tópico.
func ErrorCategory(err error) string { return deliveryErrorCode(err) }

// deliveryErrorCode reduz o erro de um canal a "categoria:codigo" para gravação
// em notification_deliveries.error, evitando vazar URLs, tópicos, tokens ou stderr.
func deliveryErrorCode(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.Canceled) {
		return "context:canceled"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, errChannelTimeout) {
		return "network:timeout"
	}
	var he *httpStatusError
	if errors.As(err, &he) {
		return fmt.Sprintf("http:%d", he.status)
	}
	var ee *execExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exec:%d", ee.code)
	}
	if errors.Is(err, os.ErrPermission) {
		return "exec:permission"
	}
	if errors.Is(err, syscall.ENOEXEC) {
		return "exec:enoexec"
	}
	if errors.Is(err, errExecStart) {
		if errors.Is(err, os.ErrNotExist) {
			return "exec:not_found"
		}
		return "exec:start"
	}
	if errors.Is(err, core.ErrInvalid) {
		return "config:invalid"
	}
	var ne net.Error
	if errors.As(err, &ne) {
		if ne.Timeout() {
			return "network:timeout"
		}
		return "network:transport"
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		if ue.Timeout() {
			return "network:timeout"
		}
		return "network:transport"
	}
	if errors.Is(err, errChannelNetwork) {
		return "network:transport"
	}
	return "channel:error"
}

func joinDeliveryErrors(results []channelResult) error {
	var errs []error
	for _, r := range results {
		if r.err != nil {
			errs = append(errs, fmt.Errorf("canal %s: %w", r.name, r.err))
		}
	}
	return errors.Join(errs...)
}
