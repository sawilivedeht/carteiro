package notify

import (
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/config"
	"github.com/carteiro-app/carteiro/internal/core"
)

func mustSaoPaulo(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatalf("carregar America/Sao_Paulo: %v", err)
	}
	return loc
}

func TestPlanRemindersTable(t *testing.T) {
	loc := mustSaoPaulo(t)
	pol := DefaultPolicy()
	pol.Location = loc

	// Referência: 2026-12-01 10:00 -03:00.
	baseNow := time.Date(2026, 12, 1, 10, 0, 0, 0, loc)

	type wantRem struct {
		stage    string
		at       time.Time
		critical bool
	}

	tests := []struct {
		name string
		dl   core.Deadline
		now  time.Time
		want []wantRem
	}{
		{
			name: "pagamento futuro todos os estagios",
			dl: core.Deadline{
				ID:     1,
				Kind:   core.DeadlinePagamento,
				Title:  "Fatura cartao",
				DueAt:  time.Date(2026, 12, 15, 18, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "7d", at: time.Date(2026, 12, 8, 18, 0, 0, 0, loc)},
				{stage: "3d", at: time.Date(2026, 12, 12, 18, 0, 0, 0, loc)},
				{stage: "1d", at: time.Date(2026, 12, 14, 18, 0, 0, 0, loc)},
				{stage: "3h", at: time.Date(2026, 12, 15, 15, 0, 0, 0, loc)},
			},
		},
		{
			name: "renovacao com estagios passados vira unico detected",
			dl: core.Deadline{
				ID:     2,
				Kind:   core.DeadlineRenovacao,
				Title:  "Renovacao dominio",
				DueAt:  time.Date(2026, 12, 3, 18, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "detected", at: baseNow},
				{stage: "1d", at: time.Date(2026, 12, 2, 18, 0, 0, 0, loc)},
				{stage: "3h", at: time.Date(2026, 12, 3, 15, 0, 0, 0, loc)},
			},
		},
		{
			name: "pagamento AllDay usa hora de referencia 09:00",
			dl: core.Deadline{
				ID:     3,
				Kind:   core.DeadlinePagamento,
				Title:  "Boleto luz",
				DueAt:  time.Date(2026, 12, 15, 23, 59, 0, 0, loc),
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "7d", at: time.Date(2026, 12, 8, 9, 0, 0, 0, loc)},
				{stage: "3d", at: time.Date(2026, 12, 12, 9, 0, 0, 0, loc)},
				{stage: "1d", at: time.Date(2026, 12, 14, 9, 0, 0, 0, loc)},
				{stage: "day", at: time.Date(2026, 12, 15, 9, 0, 0, 0, loc)},
			},
		},
		{
			name: "pagamento AllDay com virada de dia UTC para Sao Paulo",
			dl: core.Deadline{
				ID:     4,
				Kind:   core.DeadlinePagamento,
				Title:  "Boleto agua",
				DueAt:  time.Date(2026, 12, 16, 1, 30, 0, 0, time.UTC), // 2026-12-15 22:30 -03:00
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "7d", at: time.Date(2026, 12, 8, 9, 0, 0, 0, loc)},
				{stage: "3d", at: time.Date(2026, 12, 12, 9, 0, 0, 0, loc)},
				{stage: "1d", at: time.Date(2026, 12, 14, 9, 0, 0, 0, loc)},
				{stage: "day", at: time.Date(2026, 12, 15, 9, 0, 0, 0, loc)},
			},
		},
		{
			name: "pagamento ja atrasado agenda detected e diario 09:00",
			dl: core.Deadline{
				ID:     5,
				Kind:   core.DeadlinePagamento,
				Title:  "Fatura vencida",
				DueAt:  time.Date(2026, 11, 30, 9, 0, 0, 0, loc),
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: time.Date(2026, 12, 1, 8, 0, 0, 0, loc),
			want: []wantRem{
				{stage: "detected", at: time.Date(2026, 12, 1, 8, 0, 0, 0, loc)},
				{stage: "overdue:2026-12-01", at: time.Date(2026, 12, 1, 9, 0, 0, 0, loc)},
			},
		},
		{
			name: "pagamento atrasado apos 09:00 agenda proximo dia 09:00",
			dl: core.Deadline{
				ID:     6,
				Kind:   core.DeadlinePagamento,
				Title:  "Fatura vencida tarde",
				DueAt:  time.Date(2026, 11, 30, 9, 0, 0, 0, loc),
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: baseNow, // 10:00
			want: []wantRem{
				{stage: "detected", at: baseNow},
				{stage: "overdue:2026-12-02", at: time.Date(2026, 12, 2, 9, 0, 0, 0, loc)},
			},
		},
		{
			name: "reuniao 1d 2h 15m com 2h e 15m criticos",
			dl: core.Deadline{
				ID:     7,
				Kind:   core.DeadlineReuniao,
				Title:  "Alinhamento",
				DueAt:  time.Date(2026, 12, 4, 14, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "1d", at: time.Date(2026, 12, 3, 14, 0, 0, 0, loc), critical: false},
				{stage: "2h", at: time.Date(2026, 12, 4, 12, 0, 0, 0, loc), critical: true},
				{stage: "15m", at: time.Date(2026, 12, 4, 13, 45, 0, 0, loc), critical: true},
			},
		},
		{
			name: "reuniao em 1h dispara apenas detected critico e 15m critico",
			dl: core.Deadline{
				ID:     8,
				Kind:   core.DeadlineReuniao,
				Title:  "Call urgente",
				DueAt:  time.Date(2026, 12, 1, 11, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "detected", at: baseNow, critical: true},
				{stage: "15m", at: time.Date(2026, 12, 1, 10, 45, 0, 0, loc), critical: true},
			},
		},
		{
			name: "entrega futura dispara na deteccao e 08:00 do dia",
			dl: core.Deadline{
				ID:     9,
				Kind:   core.DeadlineEntrega,
				Title:  "Pacote Correios",
				DueAt:  time.Date(2026, 12, 5, 18, 0, 0, 0, loc),
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "detected", at: baseNow},
				{stage: "day_08h", at: time.Date(2026, 12, 5, 8, 0, 0, 0, loc), critical: false},
			},
		},
		{
			name: "entrega detectada apos 08:00 do proprio dia so dispara deteccao",
			dl: core.Deadline{
				ID:     10,
				Kind:   core.DeadlineEntrega,
				Title:  "Pacote hoje",
				DueAt:  time.Date(2026, 12, 1, 18, 0, 0, 0, loc),
				AllDay: true,
				Status: core.DeadlineOpen,
			},
			now: baseNow, // 10:00
			want: []wantRem{
				{stage: "detected", at: baseNow},
			},
		},
		{
			name: "resposta 1d e 3h antes",
			dl: core.Deadline{
				ID:     11,
				Kind:   core.DeadlineResposta,
				Title:  "Responder proposta",
				DueAt:  time.Date(2026, 12, 4, 17, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "1d", at: time.Date(2026, 12, 3, 17, 0, 0, 0, loc)},
				{stage: "3h", at: time.Date(2026, 12, 4, 14, 0, 0, 0, loc)},
			},
		},
		{
			name: "outro 1d antes",
			dl: core.Deadline{
				ID:     12,
				Kind:   core.DeadlineOutro,
				Title:  "Enviar documento",
				DueAt:  time.Date(2026, 12, 4, 12, 0, 0, 0, loc),
				Status: core.DeadlineOpen,
			},
			now: baseNow,
			want: []wantRem{
				{stage: "1d", at: time.Date(2026, 12, 3, 12, 0, 0, 0, loc)},
			},
		},
		{
			name: "prazo concluido nao gera lembretes",
			dl: core.Deadline{
				ID:     13,
				Kind:   core.DeadlinePagamento,
				Title:  "Ja pago",
				DueAt:  time.Date(2026, 12, 15, 9, 0, 0, 0, loc),
				Status: core.DeadlineDone,
			},
			now:  baseNow,
			want: nil,
		},
		{
			name: "prazo descartado nao gera lembretes",
			dl: core.Deadline{
				ID:     14,
				Kind:   core.DeadlinePagamento,
				Title:  "Descartado",
				DueAt:  time.Date(2026, 12, 15, 9, 0, 0, 0, loc),
				Status: core.DeadlineDismissed,
			},
			now:  baseNow,
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := PlanReminders(tc.dl, tc.now, pol)
			if len(got) != len(tc.want) {
				t.Fatalf("PlanReminders() retornou %d lembretes, esperava %d: %+v", len(got), len(tc.want), got)
			}
			for i, w := range tc.want {
				g := got[i]
				if g.DeadlineID != tc.dl.ID {
					t.Errorf("[%d] DeadlineID = %d, esperava %d", i, g.DeadlineID, tc.dl.ID)
				}
				if g.Stage != w.stage {
					t.Errorf("[%d] Stage = %q, esperava %q", i, g.Stage, w.stage)
				}
				if !g.At.Equal(w.at) {
					t.Errorf("[%d] At = %s, esperava %s", i, g.At.Format(time.RFC3339), w.at.Format(time.RFC3339))
				}
				if g.Critical != w.critical {
					t.Errorf("[%d] Critical = %v, esperava %v", i, g.Critical, w.critical)
				}
			}
		})
	}
}

func TestInQuietHours(t *testing.T) {
	loc := mustSaoPaulo(t)
	start := config.TimeOfDay{Hour: 22, Minute: 0}
	end := config.TimeOfDay{Hour: 7, Minute: 30}

	tests := []struct {
		name    string
		now     time.Time
		inQuiet bool
		wantEnd time.Time
	}{
		{
			name:    "antes do silencio 21:59",
			now:     time.Date(2026, 12, 1, 21, 59, 0, 0, loc),
			inQuiet: false,
		},
		{
			name:    "inicio exato 22:00",
			now:     time.Date(2026, 12, 1, 22, 0, 0, 0, loc),
			inQuiet: true,
			wantEnd: time.Date(2026, 12, 2, 7, 30, 0, 0, loc),
		},
		{
			name:    "madrugada 03:15",
			now:     time.Date(2026, 12, 2, 3, 15, 0, 0, loc),
			inQuiet: true,
			wantEnd: time.Date(2026, 12, 2, 7, 30, 0, 0, loc),
		},
		{
			name:    "fim exato 07:30 fora do silencio",
			now:     time.Date(2026, 12, 2, 7, 30, 0, 0, loc),
			inQuiet: false,
		},
		{
			name:    "meio do dia 14:00",
			now:     time.Date(2026, 12, 2, 14, 0, 0, 0, loc),
			inQuiet: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, until := InQuietHours(tc.now, start, end, loc)
			if got != tc.inQuiet {
				t.Fatalf("InQuietHours = %v, esperava %v", got, tc.inQuiet)
			}
			if tc.inQuiet && !until.Equal(tc.wantEnd) {
				t.Errorf("quietEnd = %s, esperava %s", until.Format(time.RFC3339), tc.wantEnd.Format(time.RFC3339))
			}
		})
	}
}
