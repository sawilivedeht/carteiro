package testkit

import (
	"sort"
	"sync"
	"testing"
	"time"
)

// FakeClock é um relógio controlado pelo teste. Satisfaz scheduler.Clock
// (Now e After). After só dispara quando Advance/Set passa do prazo.
type FakeClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []fakeWaiter
}

type fakeWaiter struct {
	at time.Time
	ch chan time.Time
}

// NewFakeClock cria o relógio parado em start (zero = 2026-01-05 12:00 UTC).
func NewFakeClock(start time.Time) *FakeClock {
	if start.IsZero() {
		start = time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	}
	return &FakeClock{now: start}
}

// Now devolve o instante atual do relógio.
func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After devolve um canal que recebe o instante quando o relógio avançar d.
func (c *FakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	if d <= 0 {
		ch <- c.now
		return ch
	}
	c.waiters = append(c.waiters, fakeWaiter{at: c.now.Add(d), ch: ch})
	return ch
}

// Advance avança o relógio e dispara os After vencidos, em ordem.
func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.setLocked(c.now.Add(d))
	c.mu.Unlock()
}

// Set leva o relógio a t (que pode ser no passado; nada dispara nesse caso).
func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.setLocked(t)
	c.mu.Unlock()
}

func (c *FakeClock) setLocked(t time.Time) {
	c.now = t
	sort.SliceStable(c.waiters, func(i, j int) bool { return c.waiters[i].at.Before(c.waiters[j].at) })
	keep := c.waiters[:0]
	for _, w := range c.waiters {
		if !w.at.After(t) {
			w.ch <- t
			continue
		}
		keep = append(keep, w)
	}
	c.waiters = keep
}

// Waiters devolve quantos After ainda esperam.
func (c *FakeClock) Waiters() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiters)
}

// BlockUntilWaiters espera (em tempo real, até 5 s) haver ao menos n After
// pendentes. Use antes de Advance para evitar corrida com a goroutine testada.
func (c *FakeClock) BlockUntilWaiters(t testing.TB, n int) {
	t.Helper()
	Eventually(t, 5*time.Second, func() bool { return c.Waiters() >= n }, "esperando After no relógio falso")
}
