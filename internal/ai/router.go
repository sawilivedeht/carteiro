package ai

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/scheduler"
)

// DefaultHealthTTL é o tempo de cache das verificações de saúde dos provedores.
const DefaultHealthTTL = 2 * time.Minute

type healthKey struct {
	local bool
	index int
	name  string
}

type healthEntry struct {
	err       error
	checkedAt time.Time
}

type healthCache struct {
	mu      sync.Mutex
	entries map[healthKey]healthEntry
}

func newHealthCache() *healthCache {
	return &healthCache{entries: make(map[healthKey]healthEntry)}
}

// Router escolhe o provedor de cada mensagem.
//
// Ordem: provedores locais (Ollama) primeiro, depois nuvem apenas quando
// CloudEnabled && acct.AllowCloudAI são verdadeiros. O resultado de Health
// fica em cache por HealthTTL (padrão 2 min).
type Router struct {
	Local        []Provider
	Cloud        []Provider
	CloudEnabled bool
	HealthTTL    time.Duration
	Clock        scheduler.Clock

	cache *healthCache
}

// NewRouter cria um Router com cache de saúde inicializado.
func NewRouter(local, cloud []Provider, cloudEnabled bool) Router {
	return Router{
		Local:        append([]Provider(nil), local...),
		Cloud:        append([]Provider(nil), cloud...),
		CloudEnabled: cloudEnabled,
		HealthTTL:    DefaultHealthTTL,
		Clock:        scheduler.RealClock{},
		cache:        newHealthCache(),
	}
}

// InvalidateHealth limpa o cache de saúde (útil em testes ou gatilho manual).
func (r Router) InvalidateHealth() {
	if r.cache == nil {
		return
	}
	r.cache.mu.Lock()
	clear(r.cache.entries)
	r.cache.mu.Unlock()
}

// Pick devolve o provedor para a conta (nil, nil se a mensagem não deve ir ao
// LLM, como envio em massa). Quando nenhum provedor elegível está saudável,
// devolve ErrNoProvider (nunca scheduler.Permanent).
func (r Router) Pick(ctx context.Context, acct core.Account, bulk bool) (Provider, error) {
	if bulk {
		return nil, nil
	}
	for i, p := range r.Local {
		if p == nil {
			continue
		}
		if err := r.checkHealth(ctx, healthKey{local: true, index: i, name: p.Name()}, p); err == nil {
			return p, nil
		}
	}
	if r.CloudEnabled && acct.AllowCloudAI {
		for i, p := range r.Cloud {
			if p == nil {
				continue
			}
			if err := r.checkHealth(ctx, healthKey{local: false, index: i, name: p.Name()}, p); err == nil {
				return p, nil
			}
		}
	}
	return nil, ErrNoProvider
}

func (r Router) checkHealth(ctx context.Context, key healthKey, p Provider) error {
	ttl := r.HealthTTL
	if ttl <= 0 {
		ttl = DefaultHealthTTL
	}
	clk := r.Clock
	if clk == nil {
		clk = scheduler.RealClock{}
	}
	now := clk.Now()

	if r.cache != nil {
		r.cache.mu.Lock()
		ent, ok := r.cache.entries[key]
		r.cache.mu.Unlock()
		if ok && now.Sub(ent.checkedAt) < ttl && !now.Before(ent.checkedAt) {
			return ent.err
		}
	}

	err := p.Health(ctx)
	// Não envenena o cache quando o próprio contexto do chamador foi cancelado.
	if r.cache != nil && !errors.Is(err, context.Canceled) {
		r.cache.mu.Lock()
		r.cache.entries[key] = healthEntry{err: err, checkedAt: now}
		r.cache.mu.Unlock()
	}
	return err
}
