package store

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
)

// MessageRepo guarda os metadados das mensagens e responde à caixa unificada.
type MessageRepo struct{ q queries }

const messageCols = `m.id, m.account_id, m.folder_id, m.uid, m.gmail_msgid, m.message_id_header, m.thread_key,
	m.from_name, m.from_email, m.to_json, m.cc_json, m.subject, m.date, m.size, m.flags_json, m.labels_json,
	m.has_attachments, m.blob_sha256, m.snippet, m.is_bulk, m.ai_status`

func scanMessage(s rowScanner, extra ...any) (core.Message, error) {
	var m core.Message
	var uid, gmail, date int64
	var to, cc, flags, labels string
	var hasAtt, bulk int
	dest := []any{&m.ID, &m.AccountID, &m.FolderID, &uid, &gmail, &m.MessageIDHeader, &m.ThreadKey,
		&m.From.Name, &m.From.Email, &to, &cc, &m.Subject, &date, &m.Size, &flags, &labels,
		&hasAtt, &m.BlobSHA256, &m.Snippet, &bulk, &m.AIStatus}
	err := s.Scan(append(dest, extra...)...)
	// #nosec G115 -- uint64 ↔ int64 são inversas bit a bit: o SQLite guarda os 64 bits do X-GM-MSGID sem perda
	m.UID, m.GmailMsgID, m.Date = UIDFromDB(uid), uint64(gmail), fromMS(date)
	m.To, m.Cc, m.Flags, m.Labels = parseAddrs(to), parseAddrs(cc), parseStrings(flags), parseStrings(labels)
	m.HasAttachments, m.IsBulk = hasAtt != 0, bulk != 0
	return m, err
}

// Upsert grava a mensagem pela chave (folder_id, uid). Na atualização, os
// metadados vindos do servidor são sobrescritos; AIStatus é preservado, e
// BlobSHA256/Snippet vazios não apagam os existentes. Devolve o ID e se a
// linha foi criada.
func (r *MessageRepo) Upsert(ctx context.Context, m *core.Message) (core.MessageID, bool, error) {
	if m.AccountID == 0 || m.FolderID == 0 || m.UID == 0 {
		return 0, false, fmt.Errorf("%w: mensagem sem conta, pasta ou UID", core.ErrInvalid)
	}
	if m.AIStatus == "" {
		m.AIStatus = core.AIPending
	}
	var id core.MessageID
	created := false
	err := r.q.atomic(ctx, func(q queries) error {
		t := ms(now())
		err := q.w.QueryRowContext(ctx, `SELECT id FROM messages WHERE folder_id = ? AND uid = ?`,
			m.FolderID, int64(m.UID)).Scan(&id)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			created = true
			return q.w.QueryRowContext(ctx, `INSERT INTO messages (account_id, folder_id, uid, gmail_msgid,
				message_id_header, thread_key, from_name, from_email, to_json, cc_json, subject, date, size,
				flags_json, labels_json, seen, has_attachments, blob_sha256, snippet, is_bulk, ai_status,
				created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
				// #nosec G115 -- uint64 ↔ int64 são inversas bit a bit: o SQLite guarda os 64 bits do X-GM-MSGID sem perda
				m.AccountID, m.FolderID, int64(m.UID), int64(m.GmailMsgID), m.MessageIDHeader, m.ThreadKey,
				m.From.Name, m.From.Email, jsonAddrs(m.To), jsonAddrs(m.Cc), m.Subject, ms(m.Date), m.Size,
				jsonStrings(m.Flags), jsonStrings(m.Labels), b2i(m.Seen()), b2i(m.HasAttachments),
				m.BlobSHA256, m.Snippet, b2i(m.IsBulk), m.AIStatus, t, t).Scan(&id)
		case err != nil:
			return err
		}
		_, err = q.w.ExecContext(ctx, `UPDATE messages SET account_id = ?, gmail_msgid = ?,
			message_id_header = ?, thread_key = ?, from_name = ?, from_email = ?, to_json = ?, cc_json = ?,
			subject = ?, date = ?, size = ?, flags_json = ?, labels_json = ?, seen = ?, has_attachments = ?,
			blob_sha256 = CASE WHEN ? = '' THEN blob_sha256 ELSE ? END,
			snippet = CASE WHEN ? = '' THEN snippet ELSE ? END,
			is_bulk = ?, updated_at = ? WHERE id = ?`,
			// #nosec G115 -- uint64 ↔ int64 são inversas bit a bit: o SQLite guarda os 64 bits do X-GM-MSGID sem perda
			m.AccountID, int64(m.GmailMsgID), m.MessageIDHeader, m.ThreadKey, m.From.Name, m.From.Email,
			jsonAddrs(m.To), jsonAddrs(m.Cc), m.Subject, ms(m.Date), m.Size, jsonStrings(m.Flags),
			jsonStrings(m.Labels), b2i(m.Seen()), b2i(m.HasAttachments), m.BlobSHA256, m.BlobSHA256,
			m.Snippet, m.Snippet, b2i(m.IsBulk), t, id)
		return err
	})
	if err != nil {
		return 0, false, err
	}
	m.ID = id
	return id, created, nil
}

// Get busca pelo ID.
func (r *MessageRepo) Get(ctx context.Context, id core.MessageID) (core.Message, error) {
	m, err := scanMessage(r.q.r.QueryRowContext(ctx, `SELECT `+messageCols+` FROM messages m WHERE m.id = ?`, id))
	return m, notFound(err)
}

// GetByUID busca pela chave IMAP (folder_id, uid).
func (r *MessageRepo) GetByUID(ctx context.Context, folderID int64, uid uint32) (core.Message, error) {
	m, err := scanMessage(r.q.r.QueryRowContext(ctx,
		`SELECT `+messageCols+` FROM messages m WHERE m.folder_id = ? AND m.uid = ?`, folderID, int64(uid)))
	return m, notFound(err)
}

// UIDs devolve os UIDs conhecidos de uma pasta, em ordem.
func (r *MessageRepo) UIDs(ctx context.Context, folderID int64) ([]uint32, error) {
	rows, err := r.q.r.QueryContext(ctx, `SELECT uid FROM messages WHERE folder_id = ? AND uid > 0 ORDER BY uid`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint32
	for rows.Next() {
		var u int64
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, UIDFromDB(u))
	}
	return out, rows.Err()
}

// SetFlags atualiza as flags (e o "lido" derivado de \Seen).
func (r *MessageRepo) SetFlags(ctx context.Context, id core.MessageID, flags []string) error {
	m := core.Message{Flags: flags}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE messages SET flags_json = ?, seen = ?, updated_at = ? WHERE id = ?`,
		jsonStrings(flags), b2i(m.Seen()), ms(now()), id))
}

// SetAIStatus muda o estado da análise por IA.
func (r *MessageRepo) SetAIStatus(ctx context.Context, id core.MessageID, status string) error {
	switch status {
	case core.AIPending, core.AIDone, core.AIFailed, core.AISkipped:
	default:
		return fmt.Errorf("%w: ai_status %q", core.ErrInvalid, status)
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE messages SET ai_status = ?, updated_at = ? WHERE id = ?`,
		status, ms(now()), id))
}

// SetBulk marca ou desmarca a mensagem como envio em massa.
func (r *MessageRepo) SetBulk(ctx context.Context, id core.MessageID, bulk bool) error {
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE messages SET is_bulk = ?, updated_at = ? WHERE id = ?`,
		b2i(bulk), ms(now()), id))
}

// Delete remove a mensagem (texto, anexos, classificação e prazos em cascata).
func (r *MessageRepo) Delete(ctx context.Context, id core.MessageID) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM messages WHERE id = ?`, id))
}

// DeleteUIDs remove as mensagens de uma pasta que sumiram do servidor.
func (r *MessageRepo) DeleteUIDs(ctx context.Context, folderID int64, uids []uint32) (int, error) {
	total := 0
	err := r.q.atomic(ctx, func(q queries) error {
		for _, u := range uids {
			res, err := q.w.ExecContext(ctx, `DELETE FROM messages WHERE folder_id = ? AND uid = ?`, folderID, int64(u))
			if err != nil {
				return err
			}
			n, _ := res.RowsAffected()
			total += int(n)
		}
		return nil
	})
	return total, err
}

// PendingAI devolve até limit IDs com ai_status "pending", mais recentes primeiro.
func (r *MessageRepo) PendingAI(ctx context.Context, limit int) ([]core.MessageID, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := r.q.r.QueryContext(ctx,
		`SELECT id FROM messages WHERE ai_status = 'pending' ORDER BY date DESC, id DESC LIMIT ?`, limit)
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

// Count devolve o número de mensagens de uma conta (0 = todas).
func (r *MessageRepo) Count(ctx context.Context, acct core.AccountID) (int, error) {
	var n int
	var err error
	if acct == 0 {
		err = r.q.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages`).Scan(&n)
	} else {
		err = r.q.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM messages WHERE account_id = ?`, acct).Scan(&n)
	}
	return n, err
}

// Tamanhos de página da caixa unificada.
const (
	DefaultPageSize = 25
	MaxPageSize     = 200
)

// InboxQuery filtra a caixa unificada. Campos zero não filtram.
type InboxQuery struct {
	AccountIDs   []core.AccountID
	FolderID     int64
	Category     string
	MinPriority  *core.Priority // prioridade sem classificação conta como normal
	UnreadOnly   bool
	WithDeadline bool   // só com prazo aberto ou adiado
	Text         string // busca FTS5 (assunto, remetente, corpo)
	Limit        int    // padrão DefaultPageSize, máximo MaxPageSize
	Cursor       string // NextCursor da página anterior
}

// InboxItem é uma linha da caixa unificada.
type InboxItem struct {
	core.Message
	Category     string
	Priority     core.Priority
	Summary      string
	NextDeadline *time.Time
}

// InboxPage é uma página da caixa unificada. NextCursor vazio = fim.
type InboxPage struct {
	Items      []InboxItem
	NextCursor string
}

// Inbox lista mensagens por (date, id) decrescente, com cursor estável.
func (r *MessageRepo) Inbox(ctx context.Context, f InboxQuery) (InboxPage, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultPageSize
	}
	if limit > MaxPageSize {
		limit = MaxPageSize
	}
	var where []string
	var args []any
	if len(f.AccountIDs) > 0 {
		ph := make([]string, len(f.AccountIDs))
		for i, id := range f.AccountIDs {
			ph[i] = "?"
			args = append(args, int64(id))
		}
		where = append(where, "m.account_id IN ("+strings.Join(ph, ",")+")")
	}
	if f.FolderID != 0 {
		where = append(where, "m.folder_id = ?")
		args = append(args, f.FolderID)
	}
	if f.Category != "" {
		where = append(where, "c.category = ?")
		args = append(args, f.Category)
	}
	if f.MinPriority != nil {
		where = append(where, "COALESCE(c.priority, 1) >= ?")
		args = append(args, int(*f.MinPriority))
	}
	if f.UnreadOnly {
		where = append(where, "m.seen = 0")
	}
	if f.WithDeadline {
		where = append(where, "EXISTS (SELECT 1 FROM deadlines d WHERE d.message_id = m.id AND d.status IN ('open', 'snoozed'))")
	}
	if q := FTSQuery(f.Text); q != "" {
		where = append(where, "m.id IN (SELECT rowid FROM messages_fts WHERE messages_fts MATCH ?)")
		args = append(args, q)
	}
	if f.Cursor != "" {
		date, id, err := parseCursor(f.Cursor)
		if err != nil {
			return InboxPage{}, err
		}
		where = append(where, "(m.date < ? OR (m.date = ? AND m.id < ?))")
		args = append(args, date, date, id)
	}
	query := `SELECT ` + messageCols + `, COALESCE(c.category, ''), COALESCE(c.priority, 1), COALESCE(s.text, ''),
		(SELECT MIN(d.due_at) FROM deadlines d WHERE d.message_id = m.id AND d.status IN ('open', 'snoozed'))
		FROM messages m
		LEFT JOIN classifications c ON c.message_id = m.id
		LEFT JOIN summaries s ON s.message_id = m.id`
	if len(where) > 0 {
		query += "\nWHERE " + strings.Join(where, " AND ")
	}
	query += "\nORDER BY m.date DESC, m.id DESC LIMIT ?"
	args = append(args, limit+1)

	rows, err := r.q.r.QueryContext(ctx, query, args...)
	if err != nil {
		return InboxPage{}, err
	}
	defer rows.Close()
	var page InboxPage
	for rows.Next() {
		var it InboxItem
		var prio int
		var due sql.NullInt64
		m, err := scanMessage(rows, &it.Category, &prio, &it.Summary, &due)
		if err != nil {
			return InboxPage{}, err
		}
		it.Message, it.Priority, it.NextDeadline = m, core.Priority(prio), fromNullMS(due)
		page.Items = append(page.Items, it)
	}
	if err := rows.Err(); err != nil {
		return InboxPage{}, err
	}
	if len(page.Items) > limit {
		page.Items = page.Items[:limit]
		last := page.Items[limit-1]
		page.NextCursor = makeCursor(ms(last.Date), int64(last.ID))
	}
	return page, nil
}

func makeCursor(date, id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(date, 10) + ":" + strconv.FormatInt(id, 10)))
}

func parseCursor(c string) (date, id int64, err error) {
	bad := fmt.Errorf("%w: cursor", core.ErrInvalid)
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || len(b) > 64 {
		return 0, 0, bad
	}
	ds, is, ok := strings.Cut(string(b), ":")
	if !ok {
		return 0, 0, bad
	}
	date, err1 := strconv.ParseInt(ds, 10, 64)
	id, err2 := strconv.ParseInt(is, 10, 64)
	if err1 != nil || err2 != nil || id <= 0 {
		return 0, 0, bad
	}
	return date, id, nil
}

// FTSQuery transforma o texto digitado numa expressão FTS5 segura: cada
// palavra vira um termo entre aspas com busca por prefixo, todos obrigatórios.
// Operadores e sintaxe do FTS5 digitados pelo usuário não têm efeito.
func FTSQuery(text string) string {
	var terms []string
	for _, w := range strings.Fields(text) {
		w = strings.Map(func(r rune) rune {
			switch r {
			case '"', '*', '^', ':', '(', ')', '{', '}', '+', '-':
				return ' '
			}
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, w)
		for _, p := range strings.Fields(w) {
			if len(terms) == 16 {
				break
			}
			terms = append(terms, `"`+p+`"*`)
		}
	}
	return strings.Join(terms, " ")
}

// UIDFromDB converte o uid gravado. Fora da faixa de um UID IMAP (o valor
// negativo -id marca mensagem invalidada por troca de UIDVALIDITY) vira 0, que
// nenhum servidor usa, em vez de um UID falso como 4294967295.
func UIDFromDB(v int64) uint32 {
	if v <= 0 || v > math.MaxUint32 {
		return 0
	}
	return uint32(v) // #nosec G115 -- faixa conferida acima
}
