package ical

import (
	"strings"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

func TestFeedTimezoneDurationAndFilterOutroHeuristic(t *testing.T) {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatalf("carregar America/Sao_Paulo: %v", err)
	}

	timed := core.Deadline{
		ID:        101,
		AccountID: 1,
		Kind:      core.DeadlineReuniao,
		Title:     "Alinhamento trimestral",
		DueAt:     time.Date(2026, 12, 15, 14, 0, 0, 0, loc),
		AllDay:    false,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	}
	allDay := core.Deadline{
		ID:        102,
		AccountID: 1,
		Kind:      core.DeadlinePagamento,
		Title:     "Boleto mensal",
		DueAt:     time.Date(2026, 12, 16, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	}
	outroHeur := core.Deadline{
		ID:        103,
		AccountID: 1,
		Kind:      core.DeadlineOutro,
		Title:     "Data genérica de regra",
		DueAt:     time.Date(2026, 12, 17, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceHeuristic,
	}
	outroUser := core.Deadline{
		ID:        104,
		AccountID: 1,
		Kind:      core.DeadlineOutro,
		Title:     "Prazo manual",
		DueAt:     time.Date(2026, 12, 18, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceUser,
	}
	outroLLM := core.Deadline{
		ID:        105,
		AccountID: 1,
		Kind:      core.DeadlineOutro,
		Title:     "Prazo confirmado por IA",
		DueAt:     time.Date(2026, 12, 19, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineOpen,
		Source:    core.SourceLLM,
	}
	done := core.Deadline{
		ID:        106,
		AccountID: 1,
		Kind:      core.DeadlinePagamento,
		Title:     "Pago",
		DueAt:     time.Date(2026, 12, 20, 9, 0, 0, 0, loc),
		AllDay:    true,
		Status:    core.DeadlineDone,
		Source:    core.SourceUser,
	}

	opt := DefaultOptions()
	opt.Discreet = false
	opt.Location = loc

	now1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	now2 := time.Date(2026, 12, 5, 22, 15, 30, 0, time.UTC)

	feed1 := string(FeedWithOptions([]core.Deadline{timed, allDay, outroHeur, outroUser, outroLLM, done}, now1, opt))
	assertStrictCRLF(t, []byte(feed1))

	// X-WR-TIMEZONE presente.
	if !strings.Contains(feed1, "X-WR-TIMEZONE:America/Sao_Paulo\r\n") {
		t.Errorf("faltou X-WR-TIMEZONE:America/Sao_Paulo:\n%s", feed1)
	}

	// Evento com hora tem DURATION:PT30M; evento dia inteiro não tem DURATION.
	timedOnly := string(FeedWithOptions([]core.Deadline{timed}, now1, opt))
	if !strings.Contains(timedOnly, "DURATION:PT30M\r\n") {
		t.Errorf("evento com hora deveria conter DURATION:PT30M:\n%s", timedOnly)
	}
	allDayOnly := string(FeedWithOptions([]core.Deadline{allDay}, now1, opt))
	if strings.Contains(allDayOnly, "DURATION:") {
		t.Errorf("evento dia inteiro não deveria conter DURATION:\n%s", allDayOnly)
	}

	// Prazo outro de origem heuristic fica fora; outro user/llm e pagamento heuristic ficam.
	if strings.Contains(feed1, "UID:deadline-103@carteiro") {
		t.Errorf("outro/heuristic não deveria aparecer no feed:\n%s", feed1)
	}
	for _, wantUID := range []string{
		"UID:deadline-101@carteiro",
		"UID:deadline-102@carteiro",
		"UID:deadline-104@carteiro",
		"UID:deadline-105@carteiro",
	} {
		if !strings.Contains(feed1, wantUID) {
			t.Errorf("faltou %s no feed:\n%s", wantUID, feed1)
		}
	}
	// Sem STATUS:CANCELLED nesta rodada; concluídos continuam fora.
	if strings.Contains(feed1, "STATUS:CANCELLED") || strings.Contains(feed1, "UID:deadline-106@carteiro") {
		t.Errorf("concluído/CANCELLED não deveria aparecer:\n%s", feed1)
	}

	// Sem SEQUENCE/LAST-MODIFIED inventados: um SEQUENCE que não cresce faz o
	// aplicativo de agenda ignorar a atualização do evento.
	for _, f := range []string{feed1, string(FeedWithOptions([]core.Deadline{timed}, now2, opt))} {
		if strings.Contains(f, "SEQUENCE:") || strings.Contains(f, "LAST-MODIFIED:") {
			t.Fatalf("revisão inventada no feed:\n%s", f)
		}
	}
}
