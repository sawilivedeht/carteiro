package notify

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

func kindLabel(k core.DeadlineKind) string {
	switch k {
	case core.DeadlinePagamento:
		return "Pagamento"
	case core.DeadlineRenovacao:
		return "Renovação"
	case core.DeadlineReuniao:
		return "Reunião"
	case core.DeadlineEntrega:
		return "Entrega"
	case core.DeadlineResposta:
		return "Resposta"
	default:
		return "Prazo"
	}
}

func accountLabel(a core.Account, ok bool) string {
	if !ok {
		return ""
	}
	if s := strings.TrimSpace(a.DisplayName); s != "" {
		return s
	}
	return strings.TrimSpace(a.Username)
}

func formatWhen(dl core.Deadline, due, now time.Time, loc *time.Location) string {
	dueL := due.In(loc)
	nowL := now.In(loc)

	dueDay := time.Date(dueL.Year(), dueL.Month(), dueL.Day(), 0, 0, 0, 0, loc)
	nowDay := time.Date(nowL.Year(), nowL.Month(), nowL.Day(), 0, 0, 0, 0, loc)
	days := int(math.Round(dueDay.Sub(nowDay).Hours() / 24))

	overdue := (!dl.AllDay && dueL.Before(nowL)) || (dl.AllDay && days < 0)
	if overdue {
		if days < -1 {
			return fmt.Sprintf("atrasado há %d dias", -days)
		}
		if days == -1 {
			return "atrasado há 1 dia"
		}
		return "atrasado"
	}

	verb := "vence"
	switch dl.Kind {
	case core.DeadlineReuniao:
		verb = "acontece"
	case core.DeadlineEntrega:
		verb = "chega"
	case core.DeadlineResposta:
		verb = "até"
	}

	switch {
	case days == 0:
		if dl.AllDay {
			if dl.Kind == core.DeadlineReuniao {
				return "hoje"
			}
			return verb + " hoje"
		}
		rem := dueL.Sub(nowL)
		if rem < time.Hour {
			mins := int(math.Round(rem.Minutes()))
			if mins < 1 {
				mins = 1
			}
			return fmt.Sprintf("em %d min", mins)
		}
		if rem <= 6*time.Hour {
			hrs := int(math.Round(rem.Hours()))
			if hrs < 1 {
				hrs = 1
			}
			return fmt.Sprintf("em %dh", hrs)
		}
		return fmt.Sprintf("hoje às %s", dueL.Format("15:04"))
	case days == 1:
		if dl.Kind == core.DeadlineReuniao {
			return "amanhã"
		}
		return verb + " amanhã"
	default:
		if dl.Kind == core.DeadlineReuniao {
			return fmt.Sprintf("em %d dias", days)
		}
		return fmt.Sprintf("%s em %d dias", verb, days)
	}
}

// FormatBRL formata um valor em centavos como "R$ 1.240,50".
func FormatBRL(cents int64) string {
	neg := cents < 0
	if neg {
		cents = -cents
	}
	reais := cents / 100
	centavos := cents % 100

	raw := fmt.Sprintf("%d", reais)
	var grouped strings.Builder
	rem := len(raw) % 3
	if rem > 0 {
		grouped.WriteString(raw[:rem])
	}
	for i := rem; i < len(raw); i += 3 {
		if grouped.Len() > 0 {
			grouped.WriteByte('.')
		}
		grouped.WriteString(raw[i : i+3])
	}
	if neg {
		return fmt.Sprintf("-R$ %s,%02d", grouped.String(), centavos)
	}
	return fmt.Sprintf("R$ %s,%02d", grouped.String(), centavos)
}

func formatDueDateTime(dl core.Deadline, due time.Time, loc *time.Location) string {
	d := due.In(loc)
	if dl.AllDay {
		return d.Format("02/01/2006")
	}
	return d.Format("02/01/2006 15:04")
}

func reminderPriority(dl core.Deadline, due, now time.Time, critical bool) core.Priority {
	if critical {
		return core.PriorityUrgente
	}
	if due.Before(now) || due.Sub(now) <= 24*time.Hour {
		return core.PriorityAlta
	}
	return core.PriorityNormal
}

func (d *Dispatcher) buildNotification(item pendingItem, now time.Time, catchup bool) core.Notification {
	due := effectiveDue(item.deadline, d.policy)
	when := formatWhen(item.deadline, due, now, d.loc)
	kind := kindLabel(item.deadline.Kind)
	acct := accountLabel(item.account, item.hasAccount)
	prio := reminderPriority(item.deadline, due, now, item.critical)

	var title, body string
	if d.discreet() {
		title = kind + " " + when
		if acct != "" {
			title += " · " + acct
		}
		body = fmt.Sprintf("Prazo previsto para %s.", formatDueDateTime(item.deadline, due, d.loc))
		if catchup {
			body += " (Resumo após período offline.)"
		}
	} else {
		title = item.deadline.Title
		if item.deadline.AmountCents != nil {
			title += " (" + FormatBRL(*item.deadline.AmountCents) + ")"
		}
		title += " · " + when
		parts := []string{kind}
		if acct != "" {
			parts = append(parts, acct)
		}
		parts = append(parts, "Prazo: "+formatDueDateTime(item.deadline, due, d.loc))
		if item.deadline.AmountCents != nil {
			parts = append(parts, FormatBRL(*item.deadline.AmountCents))
		}
		body = strings.Join(parts, " · ")
		if catchup {
			body += " (Resumo após período offline.)"
		}
	}

	return core.Notification{
		Key:        dedupeKey(item.deadline.ID, item.stage),
		Title:      title,
		Body:       body,
		Priority:   prio,
		AccountID:  item.deadline.AccountID,
		DeadlineID: item.deadline.ID,
		Actions:    d.buildActions(item.deadline.ID, now),
		Discreet:   d.discreet(),
	}
}

func (d *Dispatcher) buildGroupedNotification(items []pendingItem, now time.Time, key string, catchup bool) core.Notification {
	maxPrio := core.PriorityNormal
	lines := make([]string, 0, len(items))
	for _, it := range items {
		due := effectiveDue(it.deadline, d.policy)
		when := formatWhen(it.deadline, due, now, d.loc)
		p := reminderPriority(it.deadline, due, now, it.critical)
		if p > maxPrio {
			maxPrio = p
		}
		acct := accountLabel(it.account, it.hasAccount)
		if d.discreet() {
			line := fmt.Sprintf("- %s %s", kindLabel(it.deadline.Kind), when)
			if acct != "" {
				line += " · " + acct
			}
			lines = append(lines, line)
		} else {
			line := fmt.Sprintf("- %s", it.deadline.Title)
			if it.deadline.AmountCents != nil {
				line += " (" + FormatBRL(*it.deadline.AmountCents) + ")"
			}
			line += " · " + when
			lines = append(lines, line)
		}
	}

	title := fmt.Sprintf("%d prazos com aviso · Carteiro", len(items))
	if catchup {
		title = fmt.Sprintf("Resumo de recuperação: %d prazos pendentes", len(items))
	}

	return core.Notification{
		Key:      key,
		Title:    title,
		Body:     strings.Join(lines, "\n"),
		Priority: maxPrio,
		Discreet: d.discreet(),
	}
}

func (d *Dispatcher) buildActions(dlID core.DeadlineID, now time.Time) []core.Action {
	base := strings.TrimRight(strings.TrimSpace(d.opt.BaseURL), "/")
	if base == "" {
		return nil
	}
	key, err := d.resolveActionKey()
	if err != nil {
		return nil
	}
	ttl := d.opt.ActionTTL
	if ttl <= 0 {
		ttl = DefaultActionTokenTTL
	}
	expiry := now.Add(ttl)

	specs := []struct {
		label string
		kind  ActionKind
	}{
		{label: "Concluir", kind: ActionDone},
		{label: "Adiar 3h", kind: ActionSnooze3h},
		{label: "Adiar 1d", kind: ActionSnooze1d},
		{label: "Não é prazo", kind: ActionNotDeadline},
	}

	actions := make([]core.Action, 0, len(specs))
	for _, sp := range specs {
		tok, err := NewActionToken(key, dlID, sp.kind, expiry)
		if err != nil {
			continue
		}
		actions = append(actions, core.Action{
			Label: sp.label,
			URL:   base + "/a/" + tok,
		})
	}
	return actions
}

const maxDigestItemsPerSection = 10

type digestBuckets struct {
	overdue      []core.Deadline
	today        []core.Deadline
	next3Days    []core.Deadline
	unreadUrgent int
}

func (d *Dispatcher) buildDigestNotification(b digestBuckets, accounts map[core.AccountID]core.Account, now time.Time, key string) core.Notification {
	prio := core.PriorityNormal
	if len(b.overdue) > 0 || b.unreadUrgent > 0 {
		prio = core.PriorityAlta
	}

	var sections []string
	formatList := func(label string, list []core.Deadline) {
		if len(list) == 0 {
			return
		}
		shown := list
		extra := 0
		if len(shown) > maxDigestItemsPerSection {
			extra = len(shown) - maxDigestItemsPerSection
			shown = shown[:maxDigestItemsPerSection]
		}
		if d.discreet() {
			items := make([]string, 0, len(shown)+1)
			for _, dl := range shown {
				s := kindLabel(dl.Kind)
				if acct, ok := accounts[dl.AccountID]; ok {
					if name := accountLabel(acct, true); name != "" {
						s += " · " + name
					}
				}
				items = append(items, s)
			}
			if extra > 0 {
				items = append(items, fmt.Sprintf("e mais %d", extra))
			}
			sections = append(sections, fmt.Sprintf("%s: %d (%s)", label, len(list), strings.Join(items, "; ")))
			return
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s (%d):", label, len(list))
		for _, dl := range shown {
			due := effectiveDue(dl, d.policy)
			fmt.Fprintf(&sb, "\n- %s", dl.Title)
			if dl.AmountCents != nil {
				fmt.Fprintf(&sb, " (%s)", FormatBRL(*dl.AmountCents))
			}
			fmt.Fprintf(&sb, " · %s", formatDueDateTime(dl, due, d.loc))
		}
		if extra > 0 {
			fmt.Fprintf(&sb, "\ne mais %d", extra)
		}
		sections = append(sections, sb.String())
	}

	formatList("Atrasados", b.overdue)
	formatList("Hoje", b.today)
	formatList("Próximos 3 dias", b.next3Days)
	if b.unreadUrgent > 0 {
		sections = append(sections, fmt.Sprintf("Urgentes não lidos: %d", b.unreadUrgent))
	}

	return core.Notification{
		Key:      key,
		Title:    "Resumo diário · Carteiro",
		Body:     strings.Join(sections, "\n"),
		Priority: prio,
		Discreet: d.discreet(),
	}
}
