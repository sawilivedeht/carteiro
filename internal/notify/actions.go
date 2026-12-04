package notify

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

const (
	// ActionKeyPurpose é o propósito passado a DeriveKey para os tokens de ação.
	ActionKeyPurpose = "notify-action"

	// DefaultActionTokenTTL é a validade padrão de um token de ação (7 dias).
	DefaultActionTokenTTL = 7 * 24 * time.Hour

	actionTokenVersion = "v1"
	actionNonceBytes   = 8
)

// ActionKind identifica uma ação disparada a partir de uma notificação.
type ActionKind string

const (
	ActionDone        ActionKind = "done"
	ActionSnooze3h    ActionKind = "snooze3h"
	ActionSnooze1d    ActionKind = "snooze1d"
	ActionNotDeadline ActionKind = "notdeadline"
)

// Valid informa se a ação é conhecida.
func (a ActionKind) Valid() bool {
	switch a {
	case ActionDone, ActionSnooze3h, ActionSnooze1d, ActionNotDeadline:
		return true
	}
	return false
}

// Erros sentinela dos tokens de ação.
var (
	ErrInvalidToken = fmt.Errorf("%w: token de ação inválido", core.ErrInvalid)
	ErrTokenExpired = errors.New("notify: token de ação expirado")
	ErrTokenUsed    = errors.New("notify: token de ação já utilizado")
	ErrNoActionKey  = errors.New("notify: chave de token de ação indisponível")
)

// KeyDeriver é a interface mínima para derivar a chave HMAC dos tokens de ação.
// *secrets.Vault satisfaz esta interface.
type KeyDeriver interface {
	DeriveKey(purpose string, acct core.AccountID) ([]byte, error)
}

// DeriveActionKey deriva a chave HMAC de tokens de ação usando o propósito padrão.
func DeriveActionKey(kd KeyDeriver) ([]byte, error) {
	if kd == nil {
		return nil, ErrNoActionKey
	}
	key, err := kd.DeriveKey(ActionKeyPurpose, 0)
	if err != nil {
		return nil, err
	}
	if len(key) == 0 {
		return nil, ErrNoActionKey
	}
	return key, nil
}

// NewActionToken gera um token assinado no formato base64url(payload|HMAC-SHA256(key, payload)).
func NewActionToken(key []byte, deadlineID core.DeadlineID, action ActionKind, expiry time.Time) (string, error) {
	if len(key) == 0 {
		return "", ErrNoActionKey
	}
	if deadlineID <= 0 {
		return "", fmt.Errorf("%w: deadline_id inválido", core.ErrInvalid)
	}
	if !action.Valid() {
		return "", fmt.Errorf("%w: ação %q", core.ErrInvalid, action)
	}
	if expiry.IsZero() {
		return "", fmt.Errorf("%w: expiração vazia", core.ErrInvalid)
	}

	var nonce [actionNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("notify: gerar nonce do token: %w", err)
	}

	payload := fmt.Sprintf("%s:%d:%s:%d:%s",
		actionTokenVersion,
		int64(deadlineID),
		string(action),
		expiry.UTC().Unix(),
		hex.EncodeToString(nonce[:]),
	)
	mac := computeActionMAC(key, []byte(payload))

	raw := make([]byte, 0, len(payload)+1+len(mac))
	raw = append(raw, payload...)
	raw = append(raw, '|')
	raw = append(raw, mac...)
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func computeActionMAC(key, payload []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(payload)
	return h.Sum(nil)
}

func parseAndVerifyToken(key []byte, now time.Time, token string) (core.DeadlineID, ActionKind, time.Time, error) {
	if len(key) == 0 {
		return 0, "", time.Time{}, ErrNoActionKey
	}
	if token == "" || len(token) > 512 {
		return 0, "", time.Time{}, ErrInvalidToken
	}

	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	sep := len(raw) - 1 - sha256.Size
	if sep <= 0 || raw[sep] != '|' {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	payload := raw[:sep]
	gotMAC := raw[sep+1:]
	wantMAC := computeActionMAC(key, payload)
	if !hmac.Equal(gotMAC, wantMAC) {
		return 0, "", time.Time{}, ErrInvalidToken
	}

	parts := strings.Split(string(payload), ":")
	if len(parts) != 5 || parts[0] != actionTokenVersion {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	idNum, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || idNum <= 0 {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	act := ActionKind(parts[2])
	if !act.Valid() {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	expUnix, err := strconv.ParseInt(parts[3], 10, 64)
	if err != nil || expUnix <= 0 {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	if len(parts[4]) != actionNonceBytes*2 {
		return 0, "", time.Time{}, ErrInvalidToken
	}
	expiry := time.Unix(expUnix, 0).UTC()
	if now.UTC().After(expiry) {
		return 0, "", time.Time{}, ErrTokenExpired
	}
	return core.DeadlineID(idNum), act, expiry, nil
}

// PeekAction valida assinatura (tempo constante), expiração e verifica em modo
// somente leitura se o token já foi utilizado em action_tokens_used, devolvendo
// ErrTokenUsed nesse caso, sem gravar nada no banco.
func PeekAction(ctx context.Context, db *store.DB, key []byte, now time.Time, token string) (core.DeadlineID, ActionKind, error) {
	dlID, act, _, err := parseAndVerifyToken(key, now, token)
	if err != nil {
		return 0, "", err
	}
	if db == nil {
		return 0, "", fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}

	sum := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(sum[:])

	var exists int
	err = db.Read.QueryRowContext(ctx,
		`SELECT 1 FROM action_tokens_used WHERE token_hash = ?`,
		tokenHash,
	).Scan(&exists)
	if err == nil {
		return 0, "", ErrTokenUsed
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, "", fmt.Errorf("notify: consultar uso do token: %w", err)
	}
	return dlID, act, nil
}

func consumeActionTokenTx(ctx context.Context, q store.Querier, token string, dlID core.DeadlineID, act ActionKind, now, expiry time.Time) error {
	sum := sha256.Sum256([]byte(token))
	tokenHash := hex.EncodeToString(sum[:])

	res, err := q.ExecContext(ctx,
		`INSERT INTO action_tokens_used (token_hash, deadline_id, action, used_at, expires_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT (token_hash) DO NOTHING`,
		tokenHash, int64(dlID), string(act), now.UnixMilli(), expiry.UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("notify: registrar uso do token: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("notify: verificar uso do token: %w", err)
	}
	if affected == 0 {
		return ErrTokenUsed
	}
	return nil
}

// VerifyAction valida assinatura (tempo constante), expiração e garante uso único
// gravando o hash do token na tabela action_tokens_used.
func VerifyAction(ctx context.Context, db *store.DB, key []byte, now time.Time, token string) (core.DeadlineID, ActionKind, error) {
	dlID, act, expiry, err := parseAndVerifyToken(key, now, token)
	if err != nil {
		return 0, "", err
	}
	if db == nil {
		return 0, "", fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	if err := consumeActionTokenTx(ctx, db, token, dlID, act, now, expiry); err != nil {
		return 0, "", err
	}
	return dlID, act, nil
}

// ApplyAction aplica a ação ao prazo no store. Para notdeadline, marca o prazo
// como dismissed e registra o motivo em deadline_feedback.
func ApplyAction(ctx context.Context, db *store.DB, now time.Time, deadlineID core.DeadlineID, action ActionKind) error {
	if db == nil {
		return fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	if !action.Valid() {
		return fmt.Errorf("%w: ação %q", core.ErrInvalid, action)
	}

	return db.Tx(ctx, func(tx *store.Tx) error {
		return applyActionTx(ctx, tx, now, deadlineID, action)
	})
}

func applyActionTx(ctx context.Context, tx *store.Tx, now time.Time, deadlineID core.DeadlineID, action ActionKind) error {
	nowMS := now.UnixMilli()
	switch action {
	case ActionDone:
		if err := tx.Deadlines().SetStatus(ctx, deadlineID, core.DeadlineDone, nil); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`UPDATE reminders SET status = 'skipped', updated_at = ? WHERE deadline_id = ? AND status = 'pending'`,
			nowMS, int64(deadlineID),
		)
		return err

	case ActionSnooze3h:
		until := now.Add(3 * time.Hour)
		return tx.Deadlines().SetStatus(ctx, deadlineID, core.DeadlineSnoozed, &until)

	case ActionSnooze1d:
		until := now.Add(24 * time.Hour)
		return tx.Deadlines().SetStatus(ctx, deadlineID, core.DeadlineSnoozed, &until)

	case ActionNotDeadline:
		if err := tx.Deadlines().SetStatus(ctx, deadlineID, core.DeadlineDismissed, nil); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE reminders SET status = 'skipped', updated_at = ? WHERE deadline_id = ? AND status = 'pending'`,
			nowMS, int64(deadlineID),
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO deadline_feedback (deadline_id, action, reason, created_at) VALUES (?, ?, ?, ?)`,
			int64(deadlineID), string(ActionNotDeadline), "marcado pelo usuário como não é prazo", nowMS,
		)
		return err
	}
	return fmt.Errorf("%w: ação %q", core.ErrInvalid, action)
}

func (d *Dispatcher) resolveActionKey() ([]byte, error) {
	if d.opt.KeyDeriver != nil {
		return DeriveActionKey(d.opt.KeyDeriver)
	}
	if len(d.opt.ActionKey) > 0 {
		return d.opt.ActionKey, nil
	}
	return nil, ErrNoActionKey
}

// NewActionToken cria um token assinado para a ação sobre deadlineID.
// Se expiry for zero, usa clock.Now() + ActionTTL (padrão 7 dias).
func (d *Dispatcher) NewActionToken(deadlineID core.DeadlineID, action ActionKind, expiry time.Time) (string, error) {
	key, err := d.resolveActionKey()
	if err != nil {
		return "", err
	}
	if expiry.IsZero() {
		ttl := d.opt.ActionTTL
		if ttl <= 0 {
			ttl = DefaultActionTokenTTL
		}
		expiry = d.clock.Now().Add(ttl)
	}
	return NewActionToken(key, deadlineID, action, expiry)
}

// PeekAction valida assinatura, expiração e uso prévio do token em modo
// somente leitura (sem consumi-lo).
func (d *Dispatcher) PeekAction(ctx context.Context, token string) (core.DeadlineID, ActionKind, error) {
	key, err := d.resolveActionKey()
	if err != nil {
		return 0, "", err
	}
	return PeekAction(ctx, d.db, key, d.clock.Now(), token)
}

// VerifyAction valida e consome um token de ação (uso único).
func (d *Dispatcher) VerifyAction(ctx context.Context, token string) (core.DeadlineID, ActionKind, error) {
	key, err := d.resolveActionKey()
	if err != nil {
		return 0, "", err
	}
	return VerifyAction(ctx, d.db, key, d.clock.Now(), token)
}

// ApplyAction aplica a ação ao prazo usando o store e o relógio do Dispatcher.
func (d *Dispatcher) ApplyAction(ctx context.Context, deadlineID core.DeadlineID, action ActionKind) error {
	return ApplyAction(ctx, d.db, d.clock.Now(), deadlineID, action)
}

// ExecuteActionToken valida, consome (uso único) e aplica o token de /a/{token}
// na mesma transação. Se a aplicação falhar, o token não fica marcado como usado.
func (d *Dispatcher) ExecuteActionToken(ctx context.Context, token string) (core.DeadlineID, ActionKind, error) {
	key, err := d.resolveActionKey()
	if err != nil {
		return 0, "", err
	}
	now := d.clock.Now()
	dlID, act, expiry, err := parseAndVerifyToken(key, now, token)
	if err != nil {
		return 0, "", err
	}
	if d.db == nil {
		return 0, "", fmt.Errorf("%w: banco ausente", core.ErrInvalid)
	}
	err = d.db.Tx(ctx, func(tx *store.Tx) error {
		if err := consumeActionTokenTx(ctx, tx, token, dlID, act, now, expiry); err != nil {
			return err
		}
		return applyActionTx(ctx, tx, now, dlID, act)
	})
	if err != nil {
		if errors.Is(err, ErrTokenUsed) {
			return 0, "", err
		}
		return dlID, act, err
	}
	return dlID, act, nil
}

// DismissReason devolve o último motivo de descarte registrado para um prazo.
func (d *Dispatcher) DismissReason(ctx context.Context, deadlineID core.DeadlineID) (string, error) {
	var reason string
	err := d.db.Read.QueryRowContext(ctx,
		`SELECT reason FROM deadline_feedback WHERE deadline_id = ? ORDER BY id DESC LIMIT 1`,
		int64(deadlineID),
	).Scan(&reason)
	if err != nil {
		return "", err
	}
	return reason, nil
}
