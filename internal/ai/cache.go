package ai

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

// CacheKey calcula a chave de cache sem âncora de data (compatibilidade):
// prefira CacheKeyForDate para incluir o dia local da data do e-mail.
func CacheKey(text, subject, senderDomain string, taxonomy []core.Category, promptVersion string) string {
	return CacheKeyForDate(text, subject, senderDomain, taxonomy, promptVersion, time.Time{}, nil)
}

// CacheKeyForDate calcula a chave de cache:
// sha256(texto normalizado + assunto + domínio + hash da taxonomia + PromptVersion + dia local).
func CacheKeyForDate(text, subject, senderDomain string, taxonomy []core.Category, promptVersion string, emailDate time.Time, loc *time.Location) string {
	if promptVersion == "" {
		promptVersion = PromptVersion
	}
	normText := normalizeForCache(text)
	normSubj := normalizeForCache(subject)
	normDom := strings.ToLower(strings.TrimSpace(senderDomain))
	taxHash := TaxonomyHash(taxonomy)
	day := ""
	if !emailDate.IsZero() {
		day = emailDate.In(resolveLocation(loc)).Format("2006-01-02")
	}

	h := sha256.New()
	h.Write([]byte(normText))
	h.Write([]byte{0})
	h.Write([]byte(normSubj))
	h.Write([]byte{0})
	h.Write([]byte(normDom))
	h.Write([]byte{0})
	h.Write([]byte(taxHash))
	h.Write([]byte{0})
	h.Write([]byte(promptVersion))
	h.Write([]byte{0})
	h.Write([]byte(day))
	return hex.EncodeToString(h.Sum(nil))
}

func normalizeForCache(s string) string {
	if s == "" {
		return ""
	}
	s = norm.NFC.String(s)
	s = strings.ToLower(s)
	return strings.Join(strings.Fields(s), " ")
}

type cacheEntry struct {
	ResponseJSON string
	Model        string
}

func cacheGet(ctx context.Context, db *store.DB, key string) (cacheEntry, bool, error) {
	var e cacheEntry
	err := db.Read.QueryRowContext(ctx,
		`SELECT response_json, model FROM ai_cache WHERE cache_key = ?`, key).
		Scan(&e.ResponseJSON, &e.Model)
	if errors.Is(err, sql.ErrNoRows) {
		return cacheEntry{}, false, nil
	}
	if err != nil {
		return cacheEntry{}, false, err
	}
	return e, true, nil
}

func cachePut(ctx context.Context, q store.Querier, key, promptVersion, taxHash, model, responseJSON string, at time.Time) error {
	_, err := q.ExecContext(ctx, `INSERT INTO ai_cache (cache_key, prompt_version, taxonomy_hash, model, response_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (cache_key) DO UPDATE SET prompt_version = excluded.prompt_version,
			taxonomy_hash = excluded.taxonomy_hash, model = excluded.model,
			response_json = excluded.response_json, created_at = excluded.created_at`,
		key, promptVersion, taxHash, model, responseJSON, at.UnixMilli())
	return err
}
