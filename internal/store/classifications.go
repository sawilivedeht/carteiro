package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/carteiro-app/carteiro/internal/core"
)

// ClassificationRepo guarda pasta e prioridade por mensagem.
type ClassificationRepo struct{ q queries }

// Get busca a classificação de uma mensagem.
func (r *ClassificationRepo) Get(ctx context.Context, id core.MessageID) (core.Classification, error) {
	return getClassification(ctx, r.q.r, id)
}

func getClassification(ctx context.Context, q Querier, id core.MessageID) (core.Classification, error) {
	c := core.Classification{MessageID: id}
	var prio int
	var src string
	var upd int64
	err := q.QueryRowContext(ctx, `SELECT category, priority, source, confidence, reason, model, prompt_version,
		updated_at FROM classifications WHERE message_id = ?`, id).
		Scan(&c.Category, &prio, &src, &c.Confidence, &c.Reason, &c.Model, &c.PromptVersion, &upd)
	c.Priority, c.Source, c.UpdatedAt = core.Priority(prio), core.Source(src), fromMS(upd)
	return c, notFound(err)
}

// Put grava a classificação respeitando a precedência
// usuário > regras > LLM > heurística: só substitui a existente se a nova
// origem tiver peso maior ou igual. Devolve se gravou.
func (r *ClassificationRepo) Put(ctx context.Context, c core.Classification) (bool, error) {
	if !c.Source.Valid() || !c.Priority.Valid() || c.Category == "" {
		return false, fmt.Errorf("%w: classificação incompleta", core.ErrInvalid)
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = now()
	}
	applied := false
	err := r.q.atomic(ctx, func(q queries) error {
		cur, err := getClassification(ctx, q.w, c.MessageID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil && c.Source.Rank() < cur.Source.Rank() {
			return nil
		}
		_, err = q.w.ExecContext(ctx, `INSERT INTO classifications (message_id, category, priority, source,
			confidence, reason, model, prompt_version, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (message_id) DO UPDATE SET category = excluded.category, priority = excluded.priority,
				source = excluded.source, confidence = excluded.confidence, reason = excluded.reason,
				model = excluded.model, prompt_version = excluded.prompt_version, updated_at = excluded.updated_at`,
			c.MessageID, c.Category, int(c.Priority), string(c.Source), c.Confidence, c.Reason, c.Model,
			c.PromptVersion, ms(c.UpdatedAt))
		applied = err == nil
		return err
	})
	return applied, err
}

// Delete remove a classificação.
func (r *ClassificationRepo) Delete(ctx context.Context, id core.MessageID) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM classifications WHERE message_id = ?`, id))
}

// SummaryRepo guarda o resumo por mensagem.
type SummaryRepo struct{ q queries }

// Get busca o resumo de uma mensagem.
func (r *SummaryRepo) Get(ctx context.Context, id core.MessageID) (core.Summary, error) {
	return getSummary(ctx, r.q.r, id)
}

func getSummary(ctx context.Context, q Querier, id core.MessageID) (core.Summary, error) {
	s := core.Summary{MessageID: id}
	var src string
	err := q.QueryRowContext(ctx, `SELECT text, source, model, prompt_version FROM summaries WHERE message_id = ?`, id).
		Scan(&s.Text, &src, &s.Model, &s.PromptVersion)
	s.Source = core.Source(src)
	if errors.Is(err, sql.ErrNoRows) {
		return s, core.ErrNotFound
	}
	return s, err
}

// Put grava o resumo com a mesma precedência de ClassificationRepo.Put.
func (r *SummaryRepo) Put(ctx context.Context, s core.Summary) (bool, error) {
	if !s.Source.Valid() {
		return false, fmt.Errorf("%w: resumo sem origem", core.ErrInvalid)
	}
	applied := false
	err := r.q.atomic(ctx, func(q queries) error {
		cur, err := getSummary(ctx, q.w, s.MessageID)
		if err != nil && !errors.Is(err, core.ErrNotFound) {
			return err
		}
		if err == nil && s.Source.Rank() < cur.Source.Rank() {
			return nil
		}
		_, err = q.w.ExecContext(ctx, `INSERT INTO summaries (message_id, text, source, model, prompt_version,
			updated_at) VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (message_id) DO UPDATE SET text = excluded.text, source = excluded.source,
				model = excluded.model, prompt_version = excluded.prompt_version, updated_at = excluded.updated_at`,
			s.MessageID, s.Text, string(s.Source), s.Model, s.PromptVersion, ms(now()))
		applied = err == nil
		return err
	})
	return applied, err
}
