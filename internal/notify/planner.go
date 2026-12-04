package notify

import (
	"sort"
	"time"
	_ "time/tzdata"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
)

const (
	stageDetected    = "detected"
	stageDeliveryDay = "day_08h"
	stageDueDay      = "day"
	stageOverduePref = "overdue:"
	criticalWindow   = 3 * time.Hour
)

// Stage é um estágio de lembrete: Before antes do prazo (negativo = depois).
type Stage struct {
	Name   string
	Before time.Duration
}

// Policy é a cadência de lembretes por tipo de prazo.
// OverdueEvery repete avisos diários em OverdueAt (padrão 09:00) enquanto
// atrasado; DeliveryDayAt é o horário no dia da entrega (padrão 08:00);
// AllDayRef é a hora de referência para prazos AllDay (padrão 09:00).
type Policy struct {
	Stages        map[core.DeadlineKind][]Stage
	OverdueEvery  time.Duration
	OverdueAt     config.TimeOfDay
	DeliveryDayAt config.TimeOfDay
	AllDayRef     config.TimeOfDay
	Location      *time.Location
}

// Reminder é um aviso planejado para um prazo. Critical indica que fura o
// horário de silêncio.
type Reminder struct {
	DeadlineID core.DeadlineID
	Stage      string
	At         time.Time
	Critical   bool
}

// DefaultPolicy devolve a cadência padrão dos avisos.
func DefaultPolicy() Policy {
	paymentStages := []Stage{
		{Name: "7d", Before: 7 * 24 * time.Hour},
		{Name: "3d", Before: 3 * 24 * time.Hour},
		{Name: "1d", Before: 24 * time.Hour},
		{Name: "3h", Before: 3 * time.Hour},
	}
	return Policy{
		Stages: map[core.DeadlineKind][]Stage{
			core.DeadlinePagamento: paymentStages,
			core.DeadlineRenovacao: append([]Stage(nil), paymentStages...),
			core.DeadlineReuniao: {
				{Name: "1d", Before: 24 * time.Hour},
				{Name: "2h", Before: 2 * time.Hour},
				{Name: "15m", Before: 15 * time.Minute},
			},
			core.DeadlineEntrega: {
				{Name: stageDetected, Before: 0},
				{Name: stageDeliveryDay, Before: 0},
			},
			core.DeadlineResposta: {
				{Name: "1d", Before: 24 * time.Hour},
				{Name: "3h", Before: 3 * time.Hour},
			},
			core.DeadlineOutro: {
				{Name: "1d", Before: 24 * time.Hour},
			},
		},
		OverdueEvery:  24 * time.Hour,
		OverdueAt:     config.TimeOfDay{Hour: 9, Minute: 0},
		DeliveryDayAt: config.TimeOfDay{Hour: 8, Minute: 0},
		AllDayRef:     config.TimeOfDay{Hour: 9, Minute: 0},
		Location:      defaultLocation(),
	}
}

func defaultLocation() *time.Location {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		return time.UTC
	}
	return loc
}

func isZeroPolicy(p Policy) bool {
	return len(p.Stages) == 0 && p.OverdueEvery == 0 && p.OverdueAt == (config.TimeOfDay{}) && p.DeliveryDayAt == (config.TimeOfDay{}) && p.AllDayRef == (config.TimeOfDay{})
}

func (p Policy) resolved() Policy {
	def := DefaultPolicy()
	if isZeroPolicy(p) {
		if p.Location != nil {
			def.Location = p.Location
		}
		return def
	}
	if p.Location == nil {
		p.Location = def.Location
	}
	if p.OverdueAt == (config.TimeOfDay{}) {
		p.OverdueAt = def.OverdueAt
	}
	if p.DeliveryDayAt == (config.TimeOfDay{}) {
		p.DeliveryDayAt = def.DeliveryDayAt
	}
	if p.AllDayRef == (config.TimeOfDay{}) {
		p.AllDayRef = def.AllDayRef
	}
	return p
}

// effectiveDue resolve o instante efetivo do prazo no fuso loc, aplicando a
// hora de referência quando AllDay é verdadeiro.
func effectiveDue(dl core.Deadline, p Policy) time.Time {
	loc := p.Location
	if loc == nil {
		loc = defaultLocation()
	}
	if dl.AllDay {
		ref := p.AllDayRef
		if ref == (config.TimeOfDay{}) {
			ref = config.TimeOfDay{Hour: 9, Minute: 0}
		}
		return ref.On(dl.DueAt, loc)
	}
	return dl.DueAt.In(loc)
}

func isCriticalAt(dl core.Deadline, due, at time.Time) bool {
	if dl.AllDay {
		return false
	}
	rem := due.Sub(at)
	return rem > 0 && rem < criticalWindow
}

// PlanReminders calcula os lembretes futuros de um prazo a partir de now.
//
// Prazos AllDay usam a hora de referência da política (padrão 09:00 no fuso),
// trocando o estágio 3h por um aviso no dia na hora de referência.
// Prazos "outro" de origem heurística não geram lembretes automáticos.
// Estágios que já passaram em now não disparam, exceto o primeiro, que vira o
// aviso de "detected" em now. Para pagamento e renovação já atrasados e
// abertos, agenda também o próximo aviso diário às 09:00.
func PlanReminders(dl core.Deadline, now time.Time, p Policy) []Reminder {
	if dl.Status == core.DeadlineDone || dl.Status == core.DeadlineDismissed {
		return nil
	}
	if dl.Kind == core.DeadlineOutro && dl.Source == core.SourceHeuristic {
		return nil
	}
	if dl.DueAt.IsZero() {
		return nil
	}

	p = p.resolved()
	loc := p.Location
	nowL := now.In(loc)
	due := effectiveDue(dl, p)

	stages := p.Stages[dl.Kind]
	if len(stages) == 0 {
		stages = p.Stages[core.DeadlineOutro]
	}

	var out []Reminder

	if dl.Kind == core.DeadlineEntrega && isDefaultDeliveryStages(stages) {
		out = append(out, Reminder{
			DeadlineID: dl.ID,
			Stage:      stageDetected,
			At:         nowL,
			Critical:   isCriticalAt(dl, due, nowL),
		})
		dayAt := p.DeliveryDayAt.On(due, loc)
		if dayAt.After(nowL) {
			out = append(out, Reminder{
				DeadlineID: dl.ID,
				Stage:      stageDeliveryDay,
				At:         dayAt,
				Critical:   isCriticalAt(dl, due, dayAt),
			})
		}
		return out
	}

	// Calcula os instantes de todos os estágios em ordem cronológica.
	type candidate struct {
		name string
		at   time.Time
	}
	cands := make([]candidate, 0, len(stages))
	for _, st := range stages {
		name := st.Name
		var at time.Time
		switch {
		case st.Name == stageDetected:
			at = nowL
		case st.Name == stageDeliveryDay:
			at = p.DeliveryDayAt.On(due, loc)
		case dl.AllDay && st.Name == "3h":
			name = stageDueDay
			at = due
		default:
			at = due.Add(-st.Before)
		}
		cands = append(cands, candidate{name: name, at: at})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		return cands[i].at.Before(cands[j].at)
	})

	hadPast := false
	hasDetected := false
	for _, c := range cands {
		if c.name == stageDetected {
			if !hasDetected {
				hasDetected = true
				out = append(out, Reminder{
					DeadlineID: dl.ID,
					Stage:      stageDetected,
					At:         nowL,
					Critical:   isCriticalAt(dl, due, nowL),
				})
			}
			continue
		}
		if c.at.Before(nowL) {
			hadPast = true
			continue
		}
		out = append(out, Reminder{
			DeadlineID: dl.ID,
			Stage:      c.name,
			At:         c.at,
			Critical:   isCriticalAt(dl, due, c.at),
		})
	}

	if hadPast && !hasDetected {
		// Só adiciona "detected" se não houver já um estágio exatamente em nowL.
		exactNow := false
		for _, r := range out {
			if r.At.Equal(nowL) {
				exactNow = true
				break
			}
		}
		if !exactNow {
			out = append([]Reminder{{
				DeadlineID: dl.ID,
				Stage:      stageDetected,
				At:         nowL,
				Critical:   isCriticalAt(dl, due, nowL),
			}}, out...)
		}
	}

	// Pagamento e renovação atrasados e abertos: agenda o próximo aviso diário às 09:00.
	if (dl.Kind == core.DeadlinePagamento || dl.Kind == core.DeadlineRenovacao) && p.OverdueEvery > 0 && nowL.After(due) {
		nextOverdue := nextOverdueAt(due, nowL, p.OverdueAt, loc)
		if !nextOverdue.IsZero() {
			out = append(out, Reminder{
				DeadlineID: dl.ID,
				Stage:      overdueStageName(nextOverdue),
				At:         nextOverdue,
				Critical:   false,
			})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return out[i].At.Before(out[j].At)
	})
	return out
}

func isDefaultDeliveryStages(stages []Stage) bool {
	if len(stages) != 2 {
		return false
	}
	return stages[0].Name == stageDetected && stages[1].Name == stageDeliveryDay
}

func overdueStageName(at time.Time) string {
	return stageOverduePref + at.Format("2006-01-02")
}

// nextOverdueAt devolve o próximo instante no horário overdueAt que seja
// estritamente posterior a due e igual ou posterior a now.
func nextOverdueAt(due, now time.Time, overdueAt config.TimeOfDay, loc *time.Location) time.Time {
	cand := overdueAt.On(now, loc)
	if !cand.After(due) || cand.Before(now) {
		cand = overdueAt.On(now.AddDate(0, 0, 1), loc)
	}
	return cand
}

// InQuietHours informa se now cai dentro do horário de silêncio [start, end)
// no fuso loc e, em caso positivo, devolve o instante em que o silêncio acaba.
func InQuietHours(now time.Time, start, end config.TimeOfDay, loc *time.Location) (bool, time.Time) {
	if loc == nil {
		loc = defaultLocation()
	}
	startMin := start.Minutes()
	endMin := end.Minutes()
	if startMin == endMin {
		return false, time.Time{}
	}
	t := now.In(loc)
	nowMin := t.Hour()*60 + t.Minute()

	if startMin > endMin {
		// Janela cruza a meia-noite (ex.: 22:00–07:30).
		if nowMin >= startMin {
			return true, end.On(t.AddDate(0, 0, 1), loc)
		}
		if nowMin < endMin {
			return true, end.On(t, loc)
		}
		return false, time.Time{}
	}

	// Janela no mesmo dia (ex.: 13:00–15:00).
	if nowMin >= startMin && nowMin < endMin {
		return true, end.On(t, loc)
	}
	return false, time.Time{}
}
