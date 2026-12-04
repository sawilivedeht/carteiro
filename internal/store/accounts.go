package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/carteiro-app/carteiro/internal/core"
)

// Repositórios a partir do banco (fora de transação).
func (db *DB) Accounts() *AccountRepo               { return &AccountRepo{db.q()} }
func (db *DB) Folders() *FolderRepo                 { return &FolderRepo{db.q()} }
func (db *DB) Messages() *MessageRepo               { return &MessageRepo{db.q()} }
func (db *DB) Texts() *TextRepo                     { return &TextRepo{db.q()} }
func (db *DB) Attachments() *AttachmentRepo         { return &AttachmentRepo{db.q()} }
func (db *DB) Classifications() *ClassificationRepo { return &ClassificationRepo{db.q()} }
func (db *DB) Summaries() *SummaryRepo              { return &SummaryRepo{db.q()} }
func (db *DB) Deadlines() *DeadlineRepo             { return &DeadlineRepo{db.q()} }
func (db *DB) Extracts() *ExtractRepo               { return &ExtractRepo{db.q()} }
func (db *DB) Rules() *RuleRepo                     { return &RuleRepo{db.q()} }
func (db *DB) Settings() *SettingsRepo              { return &SettingsRepo{db.q()} }

// Repositórios dentro de uma transação.
func (tx *Tx) Accounts() *AccountRepo               { return &AccountRepo{tx.q()} }
func (tx *Tx) Folders() *FolderRepo                 { return &FolderRepo{tx.q()} }
func (tx *Tx) Messages() *MessageRepo               { return &MessageRepo{tx.q()} }
func (tx *Tx) Texts() *TextRepo                     { return &TextRepo{tx.q()} }
func (tx *Tx) Attachments() *AttachmentRepo         { return &AttachmentRepo{tx.q()} }
func (tx *Tx) Classifications() *ClassificationRepo { return &ClassificationRepo{tx.q()} }
func (tx *Tx) Summaries() *SummaryRepo              { return &SummaryRepo{tx.q()} }
func (tx *Tx) Deadlines() *DeadlineRepo             { return &DeadlineRepo{tx.q()} }
func (tx *Tx) Extracts() *ExtractRepo               { return &ExtractRepo{tx.q()} }
func (tx *Tx) Rules() *RuleRepo                     { return &RuleRepo{tx.q()} }
func (tx *Tx) Settings() *SettingsRepo              { return &SettingsRepo{tx.q()} }

// AccountRepo guarda as contas de e-mail.
type AccountRepo struct{ q queries }

const accountCols = `id, address, username, display_name, provider, imap_host, imap_port,
	auth_kind, secret_ref, status, enabled, allow_cloud_ai, created_at`

func scanAccount(s rowScanner) (core.Account, error) {
	var a core.Account
	var provider, auth string
	var enabled, cloud int
	var created int64
	err := s.Scan(&a.ID, &a.Address, &a.Username, &a.DisplayName, &provider, &a.IMAPHost, &a.IMAPPort,
		&auth, &a.SecretRef, &a.Status, &enabled, &cloud, &created)
	a.Provider, a.AuthKind = core.Provider(provider), core.AuthKind(auth)
	a.Enabled, a.AllowCloudAI = enabled != 0, cloud != 0
	a.CreatedAt = fromMS(created)
	return a, err
}

func validateAccount(a core.Account) error {
	switch {
	case !strings.Contains(a.Address, "@"):
		return fmt.Errorf("%w: endereço da conta", core.ErrInvalid)
	case !core.ValidUsername(a.Username):
		return fmt.Errorf("%w: nome de usuário %q (use ^[a-z0-9._-]{1,64}$)", core.ErrInvalid, a.Username)
	case !a.Provider.Valid():
		return fmt.Errorf("%w: provedor %q", core.ErrInvalid, a.Provider)
	case !a.AuthKind.Valid():
		return fmt.Errorf("%w: autenticação %q", core.ErrInvalid, a.AuthKind)
	}
	return nil
}

// Create insere a conta e devolve o ID. Status vazio vira "active" e
// CreatedAt zero vira agora.
func (r *AccountRepo) Create(ctx context.Context, a core.Account) (core.AccountID, error) {
	if err := validateAccount(a); err != nil {
		return 0, err
	}
	if a.Status == "" {
		a.Status = core.AccountActive
	}
	if a.CreatedAt.IsZero() {
		a.CreatedAt = now()
	}
	if a.IMAPPort == 0 {
		a.IMAPPort = 993
	}
	var id core.AccountID
	err := r.q.w.QueryRowContext(ctx, `INSERT INTO accounts (address, username, display_name, provider,
		imap_host, imap_port, auth_kind, secret_ref, status, enabled, allow_cloud_ai, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		strings.TrimSpace(a.Address), a.Username, a.DisplayName, string(a.Provider), a.IMAPHost, a.IMAPPort,
		string(a.AuthKind), a.SecretRef, a.Status, b2i(a.Enabled), b2i(a.AllowCloudAI), ms(a.CreatedAt),
	).Scan(&id)
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return 0, fmt.Errorf("%w: conta ou nome de usuário já existe", core.ErrConflict)
	}
	return id, err
}

// Get busca pelo ID.
func (r *AccountRepo) Get(ctx context.Context, id core.AccountID) (core.Account, error) {
	a, err := scanAccount(r.q.r.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE id = ?`, id))
	return a, notFound(err)
}

// GetByAddress busca pelo endereço (sem diferenciar maiúsculas).
func (r *AccountRepo) GetByAddress(ctx context.Context, address string) (core.Account, error) {
	a, err := scanAccount(r.q.r.QueryRowContext(ctx,
		`SELECT `+accountCols+` FROM accounts WHERE address = ?`, strings.TrimSpace(address)))
	return a, notFound(err)
}

// GetByUsername busca pelo slug de usuário.
func (r *AccountRepo) GetByUsername(ctx context.Context, username string) (core.Account, error) {
	a, err := scanAccount(r.q.r.QueryRowContext(ctx,
		`SELECT `+accountCols+` FROM accounts WHERE username = ?`, username))
	return a, notFound(err)
}

// List devolve todas as contas por ID.
func (r *AccountRepo) List(ctx context.Context) ([]core.Account, error) {
	rows, err := r.q.r.QueryContext(ctx, `SELECT `+accountCols+` FROM accounts ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []core.Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// Update grava os campos editáveis (tudo menos ID e CreatedAt).
func (r *AccountRepo) Update(ctx context.Context, a core.Account) error {
	if err := validateAccount(a); err != nil {
		return err
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE accounts SET address = ?, username = ?, display_name = ?,
		provider = ?, imap_host = ?, imap_port = ?, auth_kind = ?, secret_ref = ?, status = ?, enabled = ?,
		allow_cloud_ai = ? WHERE id = ?`,
		strings.TrimSpace(a.Address), a.Username, a.DisplayName, string(a.Provider), a.IMAPHost, a.IMAPPort,
		string(a.AuthKind), a.SecretRef, a.Status, b2i(a.Enabled), b2i(a.AllowCloudAI), a.ID))
}

// SetStatus muda só o estado (ex.: core.AccountReauth).
func (r *AccountRepo) SetStatus(ctx context.Context, id core.AccountID, status string) error {
	if status == "" {
		return fmt.Errorf("%w: estado vazio", core.ErrInvalid)
	}
	return mustAffect(r.q.w.ExecContext(ctx, `UPDATE accounts SET status = ? WHERE id = ?`, status, id))
}

// Delete remove a conta e, em cascata, pastas, mensagens e prazos.
func (r *AccountRepo) Delete(ctx context.Context, id core.AccountID) error {
	return mustAffect(r.q.w.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, id))
}
