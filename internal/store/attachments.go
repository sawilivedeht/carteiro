package store

import (
	"context"

	"github.com/carteiro-app/carteiro/internal/core"
)

// Attachment são os metadados de um anexo. O conteúdo fica no blob da
// mensagem; PartPath localiza a parte MIME. Filename é só para exibição
// (nunca vira caminho; ver mimex.SanitizeFilename).
type Attachment struct {
	ID        int64
	MessageID core.MessageID
	PartPath  string
	Filename  string
	MIME      string
	Size      int64
	SHA256    string
	Inline    bool
	ContentID string
}

// AttachmentRepo guarda os metadados dos anexos.
type AttachmentRepo struct{ q queries }

const attachmentCols = `id, message_id, part_path, filename, mime, size, sha256, inline, content_id`

func scanAttachment(s rowScanner) (Attachment, error) {
	var a Attachment
	var inline int
	err := s.Scan(&a.ID, &a.MessageID, &a.PartPath, &a.Filename, &a.MIME, &a.Size, &a.SHA256, &inline, &a.ContentID)
	a.Inline = inline != 0
	return a, err
}

// Replace troca todos os anexos de uma mensagem (operação atômica).
func (r *AttachmentRepo) Replace(ctx context.Context, msg core.MessageID, list []Attachment) error {
	return r.q.atomic(ctx, func(q queries) error {
		if _, err := q.w.ExecContext(ctx, `DELETE FROM attachments WHERE message_id = ?`, msg); err != nil {
			return err
		}
		for _, a := range list {
			if a.MIME == "" {
				a.MIME = "application/octet-stream"
			}
			if _, err := q.w.ExecContext(ctx, `INSERT INTO attachments (message_id, part_path, filename, mime, size,
				sha256, inline, content_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				msg, a.PartPath, a.Filename, a.MIME, a.Size, a.SHA256, b2i(a.Inline), a.ContentID); err != nil {
				return err
			}
		}
		return nil
	})
}

// List devolve os anexos de uma mensagem por part_path.
func (r *AttachmentRepo) List(ctx context.Context, msg core.MessageID) ([]Attachment, error) {
	rows, err := r.q.r.QueryContext(ctx,
		`SELECT `+attachmentCols+` FROM attachments WHERE message_id = ? ORDER BY part_path`, msg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Attachment
	for rows.Next() {
		a, err := scanAttachment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Get busca um anexo pelo ID.
func (r *AttachmentRepo) Get(ctx context.Context, id int64) (Attachment, error) {
	a, err := scanAttachment(r.q.r.QueryRowContext(ctx, `SELECT `+attachmentCols+` FROM attachments WHERE id = ?`, id))
	return a, notFound(err)
}
