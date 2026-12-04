package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

// DeadlineRepo guarda os prazos.
type DeadlineRepo struct{ q queries }

const deadlineCols = `id, message_id, account_id, kind, title, due_at, all_day, source_quote, amount_cents,
	status, snooze_until, source, confidence`

func scanDeadline(s rowScanner) (core.Deadline, error) {
	var d core.Deadline
	var msg, acct, amount, snooze sql.NullInt64
	var kind, status, src string
	var due int64
	var allDay int
	err := s.Scan(&d.ID, &msg, &acct, &kind, &d.Title, &due, &allDay, &d.SourceQuote, &amount,
		&status, &snooze, &src, &d.Confidence)
	d.MessageID, d.AccountID = core.MessageID(msg.Int64), core.AccountID(acct.Int64)
	d.Kind, d.Status, d.Source = core.DeadlineKind(kind), core.DeadlineStatus(status), core.Source(src)
	d.DueAt, d.AllDay = fromMS(due), allDay != 0
	d.AmountCents, d.SnoozeUntil = fromNullInt(amount), fromNullMS(snooze)
	return d, err
}

func validateDeadline(d core.Deadline) error {
	switch {
	case !d.Kind.Valid():
		return fmt.Errorf("%w: tipo de prazo %q", core.ErrInvalid, d.Kind)
	case !d.Source.Valid():
		return fmt.Errorf("%w: origem do prazo %q", core.ErrInvalid, d.Source)
	case d.DueAt.IsZero():
		return fmt.Errorf("%w: prazo sem data", core.ErrInvalid)
	case strings.TrimSpace(d.Title) == "":
		return fmt.Errorf("%w: prazo sem título", core.ErrInvalid)
	case d.Status != "" && !d.Status.Valid():
		return fmt.Errorf("%w: estado do prazo %q", core.ErrInvalid, d.Status)
	}
	return nil
}

// DueDay é a data local (AAAA-MM-DD) de um instante no fuso dado; é a parte
// "date(due_at)" da chave de deduplicação.
func DueDay(t time.Time, loc *time.Location) string { return t.In(loc).Format("2006-01-02") }

// Create insere um prazo (manual ou não) sem deduplicação.
func (r *DeadlineRepo) Create(ctx context.Context, d core.Deadline) (core.DeadlineID, error) {
	if err := validateDeadline(d); err != nil {
		return 0, err
	}
	return insertDeadline(ctx, r.q, d)
}

func insertDeadline(ctx context.Context, q queries, d core.Deadline) (core.DeadlineID, error) {
	if d.Status == "" {
		d.Status = core.DeadlineOpen
	}
	t := ms(now())
	var id core.DeadlineID
	err := q.w.QueryRowContext(ctx, `INSERT INTO deadlines (message_id, account_id, kind, title, due_at, due_day,
		all_day, source_quote, amount_cents, status, snooze_until, source, confidence, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		nullID(int64(d.MessageID)), nullID(int64(d.AccountID)), string(d.Kind), d.Title, ms(d.DueAt),
		DueDay(d.DueAt, q.loc), b2i(d.AllDay), d.SourceQuote, nullInt(d.AmountCents), string(d.Status),
		nullMS(d.SnoozeUntil), string(d.Source), d.Confidence, t, t).Scan(&id)
	return id, err
}

// Upsert grava um prazo detectado num e-mail de forma idempotente pela chave
// (message_id, kind, date(due_at)). Se já existir:
//   - o status (e o adiamento) é sempre preservado;
//   - se a origem existente for "user", nada muda;
//   - senão, os dados são atualizados quando a nova origem tem peso maior ou
//     igual (usuário > regras > LLM > heurística).
//
// Devolve o ID e se o prazo foi criado. Prazos sem MessageID vão para Create.
func (r *DeadlineRepo) Upsert(ctx context.Context, d core.Deadline) (core.DeadlineID, bool, error) {
	if err := validateDeadline(d); err != nil {
		return 0, false, err
	}
	if d.MessageID == 0 {
		id, err := insertDeadline(ctx, r.q, d)
		return id, err == nil, err
	}
	var id core.DeadlineID
	created := false
	err := r.q.atomic(ctx, func(q queries) error {
		cur, err := scanDeadline(q.w.QueryRowContext(ctx, `SELECT `+deadlineCols+` FROM deadlines
			WHERE message_id = ? AND kind = ? AND due_day = ?`,
			int64(d.MessageID), string(d.Kind), DueDay(d.DueAt, q.loc)))
		if errors.Is(err, sql.ErrNoRows) {
			created = true
			id, err = insertDeadline(ctx, q, d)
			return err
		}
		if err != nil {
			return err
		}
		id = cur.ID
		if cur.Source == core.SourceUser || d.Source.Rank() < cur.Source.Rank() {
			return nil
		}
		_, err = q.w.ExecContext(ctx, `UPDATE deadlines SET account_id = ?, title = ?, due_at = ?, all_day = ?,
			source_quote = ?, amount_cents = ?, source = ?, confidence = ?, updated_at = ? WHERE id = ?`,
			nullID(int64(d.AccountID)), d.Title, ms(d.DueAt), b2i(d.AllDay), d.SourceQuote, nullInt(d.AmountCents),
			string(d.Source), d.Confidence, ms(now()), int64(cur.ID))
		return err
	})
	if err != nil {
		return 0, false, err
	}
	return id, created, nil
}

// Get busca pelo ID.
func (r *DeadlineRepo) Get(ctx context.Context, id core.DeadlineID) (core.Deadline, error) {
	d, err := scanDeadline(r.q.r.QueryRowContext(ctx, `SELECT `+deadlineCols+` FROM deadlines WHERE id = ?`, id))
	return d, notFound(err)
}

func (r *DeadlineRepo) list(ctx context.Context, where string, args ...any) ([]core.Deadline, error) {
	rows, err := r.q.r.QueryContext(ctx, `SELECT `+deadlineCols+` FROM deadlines WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Deadline
	for rows.Next() {
		d, err := scanDeadline(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListOpen devolve os prazos abertos por due_at crescente (limit ≤ 0 = 1000).
func (r *DeadlineRepo) ListOpen(ctx context.Context, limit int) ([]core.Deadline, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.list(ctx, `status = 'open' ORDER BY due_at, id LIMIT ?`, limit)
}

// ListActive devolve os abertos e os adiados (para o .ics e o planejador).
func (r *DeadlineRepo) ListActive(ctx context.Context, limit int) ([]core.Deadline, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.list(ctx, `status IN ('open', 'snoozed') ORDER BY due_at, id LIMIT ?`, limit)
}

// ListActiveSince é ListActive sem os prazos abertos vencidos antes de since.
// Sem o corte, o histórico baixado (anos de boletos já vencidos) ocupa o limite
// da lista, que vem por due_at, e os prazos futuros nem chegam a ser lidos.
// Ficam sempre: os adiados e os criados pelo dono. Nada é alterado no banco.
func (r *DeadlineRepo) ListActiveSince(ctx context.Context, since time.Time, limit int) ([]core.Deadline, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.list(ctx, `(status = 'snoozed' OR (status = 'open' AND (due_at >= ? OR source = ?)))
		ORDER BY due_at, id LIMIT ?`, ms(since), string(core.SourceUser), limit)
}

// ListByStatus devolve os prazos num estado, por due_at.
func (r *DeadlineRepo) ListByStatus(ctx context.Context, status core.DeadlineStatus, limit int) ([]core.Deadline, error) {
	if limit <= 0 {
		limit = 1000
	}
	return r.list(ctx, `status = ? ORDER BY due_at, id LIMIT ?`, string(status), limit)
}

// ListDueBetween devolve os prazos ativos com due_at em [from, to).
func (r *DeadlineRepo) ListDueBetween(ctx context.Context, from, to time.Time) ([]core.Deadline, error) {
	return r.list(ctx, `status IN ('open', 'snoozed') AND due_at >= ? AND due_at < ? ORDER BY due_at, id`,
		ms(from), ms(to))
}

// ListForMessage devolve os prazos de uma mensagem.
func (r *DeadlineRepo) ListForMessage(ctx context.Context, msg core.MessageID) ([]core.Deadline, error) {
	return r.list(ctx, `message_id = ? ORDER BY due_at, id`, int64(msg))
}

// SetStatus muda o estado. "snoozed" exige snoozeUntil; nos demais estados o
// adiamento é limpo.
func (r *DeadlineRepo) SetStatus(ctx context.Context, id core.DeadlineID, status core.DeadlineStatus, snoozeUntil *time.Time) error {
	if !status.Valid() {
		return fmt.Errorf("%w: estado %q", core.ErrInvalid, status)
	}
	if status == core.DeadlineSnoozed && (snoozeUntil == nil || snoozeUntil.IsZero()) {
		return fmt.Errorf("%w: adiar exige a data de retorno", core.ErrInvalid)
	}
	if status != core.DeadlineSnoozed {
		snoozeUntil = nil
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE deadlines SET status = ?, snooze_until = ?, updated_at = ?
		WHERE id = ?`, string(status), nullMS(snoozeUntil), ms(now()), int64(id)))
}

// Update grava uma edição do usuário (a origem vira "user").
func (r *DeadlineRepo) Update(ctx context.Context, d core.Deadline) error {
	d.Source = core.SourceUser
	if err := validateDeadline(d); err != nil {
		return err
	}
	if d.Status == "" {
		d.Status = core.DeadlineOpen
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE deadlines SET kind = ?, title = ?, due_at = ?, due_day = ?,
		all_day = ?, source_quote = ?, amount_cents = ?, status = ?, snooze_until = ?, source = ?, confidence = ?,
		updated_at = ? WHERE id = ?`,
		string(d.Kind), d.Title, ms(d.DueAt), DueDay(d.DueAt, r.q.loc), b2i(d.AllDay), d.SourceQuote,
		nullInt(d.AmountCents), string(d.Status), nullMS(d.SnoozeUntil), string(d.Source), d.Confidence,
		ms(now()), int64(d.ID)))
}

// Delete remove o prazo.
func (r *DeadlineRepo) Delete(ctx context.Context, id core.DeadlineID) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM deadlines WHERE id = ?`, int64(id)))
}
