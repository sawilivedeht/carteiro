package store

import (
	"context"

	"github.com/carteiro-app/carteiro/internal/core"
)

// MessageText é o texto limpo de uma mensagem, indexado no FTS5.
type MessageText struct {
	MessageID core.MessageID
	Subject   string
	From      string
	Body      string
}

// TextRepo guarda o texto limpo e consulta o índice FTS5 (messages_fts).
type TextRepo struct{ q queries }

// Put grava (ou substitui) o texto; os gatilhos mantêm o FTS5 em dia.
func (r *TextRepo) Put(ctx context.Context, t MessageText) error {
	_, err := r.q.w.ExecContext(ctx, `INSERT INTO message_text (message_id, subject, from_text, body)
		VALUES (?, ?, ?, ?)
		ON CONFLICT (message_id) DO UPDATE SET subject = excluded.subject, from_text = excluded.from_text,
			body = excluded.body`, t.MessageID, t.Subject, t.From, t.Body)
	return err
}

// Get busca o texto de uma mensagem.
func (r *TextRepo) Get(ctx context.Context, id core.MessageID) (MessageText, error) {
	t := MessageText{MessageID: id}
	err := r.q.r.QueryRowContext(ctx, `SELECT subject, from_text, body FROM message_text WHERE message_id = ?`, id).
		Scan(&t.Subject, &t.From, &t.Body)
	return t, notFound(err)
}

// Delete remove o texto (e a entrada no FTS5).
func (r *TextRepo) Delete(ctx context.Context, id core.MessageID) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM message_text WHERE message_id = ?`, id))
}

// Search devolve os IDs que casam com o texto (ver FTSQuery), por relevância.
func (r *TextRepo) Search(ctx context.Context, text string, limit int) ([]core.MessageID, error) {
	q := FTSQuery(text)
	if q == "" {
		return nil, nil
	}
	if limit <= 0 || limit > MaxPageSize {
		limit = MaxPageSize
	}
	rows, err := r.q.r.QueryContext(ctx,
		`SELECT rowid FROM messages_fts WHERE messages_fts MATCH ? ORDER BY rank LIMIT ?`, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.MessageID
	for rows.Next() {
		var id core.MessageID
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
