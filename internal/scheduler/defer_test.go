package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/testkit"
)

// TestDeferDoesNotConsumeAttempts: Defer devolve o job à fila no tempo pedido,
// sem gastar tentativa, quantas vezes for preciso; depois ele conclui.
func TestDeferDoesNotConsumeAttempts(t *testing.T) {
	s, clk, db := newTest(t)
	var calls atomic.Int32
	s.Register("ia", func(context.Context, Job) error {
		if calls.Add(1) <= 20 {
			return fmt.Errorf("analisar: %w", Defer(5*time.Minute, errors.New("modelo desligado")))
		}
		return nil
	}, JobOpts{MaxAttempts: 3})
	testkit.Must(t, s.Enqueue(ctx, "ia", nil, clk.Now(), "k"))
	for i := 0; i < 21; i++ {
		runOnce(t, s)
		clk.Advance(4 * time.Minute)
		runOnce(t, s) // antes da hora: não roda
		if got := int(calls.Load()); got != i+1 {
			t.Fatalf("volta %d: %d chamadas", i, got)
		}
		clk.Advance(time.Minute + time.Second)
	}
	if j := getJob(t, db, "ia"); j.state != StateDone {
		t.Fatalf("job adiado 20 vezes deveria concluir: %+v", j)
	}
	if Defer(time.Minute, nil) != nil {
		t.Fatal("Defer(nil) deveria ser nil")
	}
	if d, ok := DeferredAfter(Defer(0, errors.New("x"))); !ok || d < time.Second {
		t.Fatalf("Defer sem espera viraria laço: %v %v", d, ok)
	}
}
