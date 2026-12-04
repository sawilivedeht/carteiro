package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/carteiro-app/carteiro/internal/core"
)

// ExtractRepo guarda boletos, chaves PIX e códigos de rastreio.
type ExtractRepo struct{ q queries }

// Put grava a extração (repetida é ignorada).
func (r *ExtractRepo) Put(ctx context.Context, e core.Extract) error {
	switch e.Kind {
	case core.ExtractBoleto, core.ExtractPix, core.ExtractRastreio:
	default:
		return fmt.Errorf("%w: extração %q", core.ErrInvalid, e.Kind)
	}
	_, err := r.q.w.ExecContext(ctx, `INSERT INTO extracts (message_id, kind, value) VALUES (?, ?, ?)
		ON CONFLICT (message_id, kind, value) DO NOTHING`, int64(e.MessageID), e.Kind, e.Value)
	return err
}

// List devolve as extrações de uma mensagem.
func (r *ExtractRepo) List(ctx context.Context, msg core.MessageID) ([]core.Extract, error) {
	rows, err := r.q.r.QueryContext(ctx, `SELECT kind, value FROM extracts WHERE message_id = ? ORDER BY id`, int64(msg))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Extract
	for rows.Next() {
		e := core.Extract{MessageID: msg}
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// RuleRepo guarda as regras do dono.
type RuleRepo struct{ q queries }

const ruleCols = `id, account_id, name, enabled, position, field, op, value, category, priority, mark_bulk,
	skip_ai, created_at`

func scanRule(s rowScanner) (core.Rule, error) {
	var x core.Rule
	var acct, prio sql.NullInt64
	var enabled, bulk, skip int
	var field, op string
	var created int64
	err := s.Scan(&x.ID, &acct, &x.Name, &enabled, &x.Position, &field, &op, &x.Value, &x.Category, &prio,
		&bulk, &skip, &created)
	x.AccountID = core.AccountID(acct.Int64)
	x.Enabled, x.MarkBulk, x.SkipAI = enabled != 0, bulk != 0, skip != 0
	x.Field, x.Op = core.RuleField(field), core.RuleOp(op)
	if prio.Valid {
		p := core.Priority(prio.Int64)
		x.Priority = &p
	}
	x.CreatedAt = fromMS(created)
	return x, err
}

func validateRule(x core.Rule) error {
	switch {
	case !x.Field.Valid():
		return fmt.Errorf("%w: campo da regra %q", core.ErrInvalid, x.Field)
	case !x.Op.Valid():
		return fmt.Errorf("%w: operação da regra %q", core.ErrInvalid, x.Op)
	case x.Value == "":
		return fmt.Errorf("%w: regra sem valor", core.ErrInvalid)
	case x.Priority != nil && !x.Priority.Valid():
		return fmt.Errorf("%w: prioridade da regra", core.ErrInvalid)
	}
	return nil
}

func rulePriority(p *core.Priority) sql.NullInt64 {
	if p == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: int64(*p), Valid: true}
}

// Create insere a regra e devolve o ID.
func (r *RuleRepo) Create(ctx context.Context, x core.Rule) (int64, error) {
	if err := validateRule(x); err != nil {
		return 0, err
	}
	if x.CreatedAt.IsZero() {
		x.CreatedAt = now()
	}
	var id int64
	err := r.q.w.QueryRowContext(ctx, `INSERT INTO rules (account_id, name, enabled, position, field, op, value,
		category, priority, mark_bulk, skip_ai, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		nullID(int64(x.AccountID)), x.Name, b2i(x.Enabled), x.Position, string(x.Field), string(x.Op), x.Value,
		x.Category, rulePriority(x.Priority), b2i(x.MarkBulk), b2i(x.SkipAI), ms(x.CreatedAt)).Scan(&id)
	return id, err
}

// Update grava a regra inteira.
func (r *RuleRepo) Update(ctx context.Context, x core.Rule) error {
	if err := validateRule(x); err != nil {
		return err
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE rules SET account_id = ?, name = ?, enabled = ?, position = ?,
		field = ?, op = ?, value = ?, category = ?, priority = ?, mark_bulk = ?, skip_ai = ? WHERE id = ?`,
		nullID(int64(x.AccountID)), x.Name, b2i(x.Enabled), x.Position, string(x.Field), string(x.Op), x.Value,
		x.Category, rulePriority(x.Priority), b2i(x.MarkBulk), b2i(x.SkipAI), x.ID))
}

// Get busca pelo ID.
func (r *RuleRepo) Get(ctx context.Context, id int64) (core.Rule, error) {
	x, err := scanRule(r.q.r.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM rules WHERE id = ?`, id))
	return x, notFound(err)
}

// List devolve as regras por (position, id). enabledOnly filtra as ativas.
// acct 0 devolve todas; senão, as globais e as da conta.
func (r *RuleRepo) List(ctx context.Context, acct core.AccountID, enabledOnly bool) ([]core.Rule, error) {
	q := `SELECT ` + ruleCols + ` FROM rules WHERE 1 = 1`
	var args []any
	if acct != 0 {
		q += ` AND (account_id IS NULL OR account_id = ?)`
		args = append(args, int64(acct))
	}
	if enabledOnly {
		q += ` AND enabled = 1`
	}
	rows, err := r.q.r.QueryContext(ctx, q+` ORDER BY position, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Rule
	for rows.Next() {
		x, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// Delete remove a regra.
func (r *RuleRepo) Delete(ctx context.Context, id int64) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM rules WHERE id = ?`, id))
}

// SettingsRepo é um armazenamento chave-valor de preferências da UI.
// Segredos nunca vão aqui (use o cofre).
type SettingsRepo struct{ q queries }

// Get devolve o valor e se a chave existe.
func (r *SettingsRepo) Get(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := r.q.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// Set grava o valor.
func (r *SettingsRepo) Set(ctx context.Context, key, value string) error {
	if key == "" {
		return fmt.Errorf("%w: chave vazia", core.ErrInvalid)
	}
	_, err := r.q.w.ExecContext(ctx, `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, ms(now()))
	return err
}

// Delete remove a chave (ausente não é erro).
func (r *SettingsRepo) Delete(ctx context.Context, key string) error {
	_, err := r.q.w.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}

// GetJSON decodifica o valor em v; devolve false se a chave não existir.
func (r *SettingsRepo) GetJSON(ctx context.Context, key string, v any) (bool, error) {
	s, ok, err := r.Get(ctx, key)
	if err != nil || !ok {
		return false, err
	}
	return true, json.Unmarshal([]byte(s), v)
}

// SetJSON codifica v em JSON e grava.
func (r *SettingsRepo) SetJSON(ctx context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return r.Set(ctx, key, string(b))
}
