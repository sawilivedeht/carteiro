package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/klauspost/compress/zstd"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
)

// Constantes de formato do repositório de backup.
const (
	DefaultRoot            = "Carteiro"
	RepoVersion            = 1
	ManifestVersion        = 1
	dedupPurpose           = "backup-dedup"
	maxRepoBytes           = 1 << 20
	maxManifestPlainBytes  = 64 << 20
	maxManifestCipherBytes = maxManifestPlainBytes + (1 << 20)
	maxMetaPlainBytes      = 64 << 20
	maxMetaCipherBytes     = maxMetaPlainBytes + (1 << 20)
	// defaultMaxObjectPlainBytes é o teto de reserva (50 MiB, mesmo padrão de
	// [sync] max_message_mb) para objetos cujo tamanho assinado no manifesto é
	// desconhecido (Size <= 0) quando Options.MaxMessageBytes não for definido.
	defaultMaxObjectPlainBytes = 50 << 20
	// snapshotIDLayout é o formato UTC do nome do snapshot (snapshots/<id>.json.age).
	snapshotIDLayout = "2006-01-02T15-04-05Z"
)

// Erros sentinela de verificação e restauração.
var (
	ErrInvalidSignature = errors.New("backup: assinatura do manifesto inválida")
	ErrRollback         = errors.New("backup: rollback detectado (seq menor que o último visto)")
	ErrAccountMismatch  = errors.New("backup: manifesto pertence a outra conta")
	ErrCorrupt          = errors.New("backup: objeto corrompido ou hash divergente")
	// ErrSigningKeyRequired indica restauração sem cofre e sem chave pública de
	// assinatura conhecida (Options.SigningPublicKey); a chave do repo.json só é
	// aceita com Options.TrustRepoSigningKey.
	ErrSigningKeyRequired = errors.New("backup: chave pública de assinatura obrigatória para restaurar sem o cofre (informe a chave guardada no setup)")
)

var fingerprintBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// SigningKeyFingerprint devolve a impressão digital da chave pública Ed25519
// no formato "ed25519:" seguido dos primeiros 20 bytes do SHA-256 da chave em
// base32 sem padding, em grupos de 4 caracteres. Devolve "" se pub for inválida.
func SigningKeyFingerprint(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	enc := fingerprintBase32.EncodeToString(sum[:20])
	var b strings.Builder
	b.Grow(len("ed25519:") + len(enc) + len(enc)/4)
	b.WriteString("ed25519:")
	for i := 0; i < len(enc); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := min(i+4, len(enc))
		b.WriteString(enc[i:end])
	}
	return b.String()
}

// EncodeSigningPublicKey devolve a chave pública Ed25519 em base64 padrão, o
// mesmo formato de repo.json e o aceito por ParseSigningPublicKey.
func EncodeSigningPublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// ParseSigningPublicKey decodifica uma chave pública Ed25519 completa (32 bytes)
// em hexadecimal (64 dígitos) ou base64 (padrão ou URL, com ou sem padding).
func ParseSigningPublicKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, fmt.Errorf("%w: chave pública de assinatura vazia", core.ErrInvalid)
	}
	if len(s) == hex.EncodedLen(ed25519.PublicKeySize) {
		if b, err := hex.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) == ed25519.PublicKeySize {
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, fmt.Errorf("%w: chave pública de assinatura inválida (esperado base64 ou hex de 32 bytes)", core.ErrInvalid)
}

// Repo é o arquivo Carteiro/repo.json presente em cada destino.
type Repo struct {
	Version          int       `json:"version"`
	Recipient        string    `json:"recipient"`
	SigningPublicKey string    `json:"signing_public_key"`
	CreatedAt        time.Time `json:"created_at"`
}

// PublicKey decodifica a chave pública Ed25519 registrada em Repo.
func (r Repo) PublicKey() (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(r.SigningPublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: chave pública de assinatura em repo.json inválida", core.ErrInvalid)
	}
	return ed25519.PublicKey(b), nil
}

// NewRepo monta a estrutura de repo.json validando o destinatário e a chave pública.
func NewRepo(recipient age.Recipient, signingPub ed25519.PublicKey, now time.Time) (Repo, error) {
	if recipient == nil {
		return Repo{}, fmt.Errorf("%w: destinatário age de backup ausente", core.ErrInvalid)
	}
	if len(signingPub) != ed25519.PublicKeySize {
		return Repo{}, fmt.Errorf("%w: chave pública Ed25519 inválida", core.ErrInvalid)
	}
	var recStr string
	if s, ok := recipient.(fmt.Stringer); ok {
		recStr = s.String()
	}
	if recStr == "" {
		return Repo{}, fmt.Errorf("%w: destinatário age sem representação textual", core.ErrInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return Repo{
		Version:          RepoVersion,
		Recipient:        recStr,
		SigningPublicKey: base64.StdEncoding.EncodeToString(signingPub),
		CreatedAt:        now.UTC(),
	}, nil
}

// EnsureRepo cria Carteiro/repo.json no destino se ainda não existir.
// Se já existir, valida compatibilidade com recipient e signingPub.
func EnsureRepo(ctx context.Context, target Target, recipient age.Recipient, signingPub ed25519.PublicKey) (Repo, error) {
	repo, _, err := ensureRepoAt(ctx, target, DefaultRoot, recipient, signingPub, time.Now().UTC())
	return repo, err
}

// ReadRepo lê e valida <root>/repo.json do destino.
func ReadRepo(ctx context.Context, target Target, root string) (Repo, error) {
	if target == nil {
		return Repo{}, fmt.Errorf("%w: destino ausente", core.ErrInvalid)
	}
	rc, err := target.Get(ctx, joinKey(root, "repo.json"))
	if err != nil {
		return Repo{}, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, maxRepoBytes+1))
	if err != nil {
		return Repo{}, err
	}
	if int64(len(data)) > maxRepoBytes {
		return Repo{}, fmt.Errorf("%w: repo.json excede o limite de tamanho", core.ErrInvalid)
	}
	var repo Repo
	if err := json.Unmarshal(data, &repo); err != nil {
		return Repo{}, fmt.Errorf("backup: repo.json inválido: %w", err)
	}
	if repo.Version != RepoVersion {
		return Repo{}, fmt.Errorf("%w: versão de repo.json não suportada (%d)", core.ErrInvalid, repo.Version)
	}
	if _, err := repo.PublicKey(); err != nil {
		return Repo{}, err
	}
	return repo, nil
}

func ensureRepoAt(ctx context.Context, target Target, root string, recipient age.Recipient, signingPub ed25519.PublicKey, now time.Time) (repo Repo, created bool, err error) {
	if target == nil {
		return Repo{}, false, fmt.Errorf("%w: destino ausente", core.ErrInvalid)
	}
	want, err := NewRepo(recipient, signingPub, now)
	if err != nil {
		return Repo{}, false, err
	}
	key := joinKey(root, "repo.json")
	exists, err := target.Has(ctx, key)
	if err != nil {
		return Repo{}, false, err
	}
	if exists {
		got, err := ReadRepo(ctx, target, root)
		if err != nil {
			return Repo{}, false, err
		}
		if got.Recipient != want.Recipient || got.SigningPublicKey != want.SigningPublicKey {
			return Repo{}, false, fmt.Errorf("%w: repo.json existente tem chaves diferentes", core.ErrConflict)
		}
		return got, false, nil
	}
	data, err := json.MarshalIndent(want, "", "  ")
	if err != nil {
		return Repo{}, false, err
	}
	data = append(data, '\n')
	if err := target.Put(ctx, key, bytes.NewReader(data), int64(len(data))); err != nil {
		return Repo{}, false, err
	}
	return want, true, nil
}

// ManifestEnvelope é o envelope assinado armazenado (cifrado com age) em
// snapshots/<UTC>.json.age. A assinatura Ed25519 cobre os bytes exatos de Body.
type ManifestEnvelope struct {
	Body json.RawMessage `json:"body"`
	Sig  string          `json:"sig"`
}

// Manifest é o corpo assinado do manifesto de um snapshot de uma conta.
// MetaSHA256 e MetaSize cobrem o JSONL em claro de MetaObject (omitidos em
// manifestos anteriores à v2 dos metadados, aceitos por compatibilidade).
type Manifest struct {
	Version    int             `json:"version"`
	Account    string          `json:"account"`
	Seq        int64           `json:"seq"`
	CreatedAt  time.Time       `json:"created_at"`
	MetaObject string          `json:"meta_object"`
	MetaSHA256 string          `json:"meta_sha256,omitempty"`
	MetaSize   int64           `json:"meta_size,omitempty"`
	Entries    []ManifestEntry `json:"entries"`
}

// ManifestEntry descreve uma mensagem presente no snapshot.
type ManifestEntry struct {
	HMAC        string               `json:"hmac"`
	SHA256      string               `json:"sha256"`
	Size        int64                `json:"size"`
	Folder      string               `json:"folder"`
	UID         uint32               `json:"uid"`
	MessageID   string               `json:"message_id,omitempty"`
	Subject     string               `json:"subject,omitempty"`
	Date        time.Time            `json:"date"`
	Flags       []string             `json:"flags,omitempty"`
	Labels      []string             `json:"labels,omitempty"`
	Category    string               `json:"category,omitempty"`
	Attachments []ManifestAttachment `json:"attachments,omitempty"`
}

// ManifestAttachment descreve os metadados de um anexo no manifesto.
type ManifestAttachment struct {
	Filename string `json:"filename"`
	MIME     string `json:"mime"`
	Size     int64  `json:"size"`
	PartPath string `json:"part_path"`
}

// ExtractedAttachment representa um anexo extraído do .eml na restauração legível.
type ExtractedAttachment struct {
	Filename string
	MIME     string
	PartPath string
	Data     []byte
}

// VerificationResult registra o resultado de uma execução de Verify.
type VerificationResult struct {
	ID         int64
	Target     string
	Account    string
	Snapshot   string
	Seq        int64
	Checked    int
	Status     string
	Error      string
	VerifiedAt time.Time
}

// objectHMAC calcula hex(HMAC-SHA256(dedupKey, rawSHA256)).
func objectHMAC(dedupKey []byte, shaHex string) (string, error) {
	if len(dedupKey) == 0 {
		return "", fmt.Errorf("%w: chave de deduplicação vazia", core.ErrInvalid)
	}
	if !blob.ValidSHA(shaHex) {
		return "", fmt.Errorf("%w: sha256 inválido", core.ErrInvalid)
	}
	rawSHA, err := hex.DecodeString(shaHex)
	if err != nil {
		return "", fmt.Errorf("%w: sha256: %v", core.ErrInvalid, err)
	}
	mac := hmac.New(sha256.New, dedupKey)
	mac.Write(rawSHA)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// sealManifest serializa, assina (Ed25519) e cifra (age) um manifesto.
func sealManifest(m Manifest, signingKey ed25519.PrivateKey, recipients []age.Recipient) ([]byte, error) {
	if len(signingKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: chave de assinatura inválida", core.ErrInvalid)
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("%w: nenhum destinatário age configurado", core.ErrInvalid)
	}
	body, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(signingKey, body)
	env := ManifestEnvelope{
		Body: json.RawMessage(body),
		Sig:  base64.StdEncoding.EncodeToString(sig),
	}
	plain, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	// Um manifesto acima do teto de leitura seria irrecuperável: falha já no envio.
	if len(plain) > maxManifestPlainBytes {
		return nil, fmt.Errorf("%w: manifesto com %d bytes excede o limite de %d", core.ErrInvalid, len(plain), maxManifestPlainBytes)
	}
	var buf bytes.Buffer
	aw, err := age.Encrypt(&buf, recipients...)
	if err != nil {
		return nil, fmt.Errorf("backup: cifrar manifesto: %w", err)
	}
	if _, err := aw.Write(plain); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// openManifest decifra (age), verifica a assinatura Ed25519 sobre os bytes exatos
// do corpo e valida a conta e versão do manifesto. Falhas de I/O na leitura do
// fluxo são devolvidas sem ErrInvalidSignature para permitir distinguir erro de
// rede de adulteração; falhas de decifra age, JSON corrompido ou assinatura
// inválida sempre embrulham ErrInvalidSignature.
func openManifest(ctx context.Context, r io.Reader, id age.Identity, pub ed25519.PublicKey, wantAccount string) (Manifest, error) {
	if err := ctx.Err(); err != nil {
		return Manifest{}, err
	}
	if id == nil {
		return Manifest{}, core.ErrLocked
	}
	if len(pub) != ed25519.PublicKeySize {
		return Manifest{}, fmt.Errorf("%w: chave pública Ed25519 inválida", core.ErrInvalid)
	}
	raw, err := io.ReadAll(io.LimitReader(&ctxReader{ctx: ctx, r: r}, maxManifestCipherBytes+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("backup: ler manifesto: %w", err)
	}
	if int64(len(raw)) > maxManifestCipherBytes {
		return Manifest{}, fmt.Errorf("%w: manifesto excede o limite de tamanho", ErrInvalidSignature)
	}
	ar, err := age.Decrypt(bytes.NewReader(raw), id)
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: decifrar manifesto: %w", ErrInvalidSignature, err)
	}
	plain, err := io.ReadAll(io.LimitReader(ar, maxManifestPlainBytes+1))
	if err != nil {
		return Manifest{}, fmt.Errorf("%w: decifrar manifesto: %w", ErrInvalidSignature, err)
	}
	if int64(len(plain)) > maxManifestPlainBytes {
		return Manifest{}, fmt.Errorf("%w: manifesto excede o limite de tamanho", ErrInvalidSignature)
	}
	return VerifyManifestEnvelope(plain, pub, wantAccount)
}

// VerifyManifestEnvelope verifica um envelope JSON decifrado (assinatura Ed25519
// sobre os bytes exatos de body, versão e conta esperada).
func VerifyManifestEnvelope(plain []byte, pub ed25519.PublicKey, wantAccount string) (Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Manifest{}, fmt.Errorf("%w: chave pública Ed25519 inválida", core.ErrInvalid)
	}
	var env ManifestEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return Manifest{}, fmt.Errorf("%w: envelope do manifesto inválido: %w", ErrInvalidSignature, err)
	}
	if len(env.Body) == 0 || env.Sig == "" {
		return Manifest{}, ErrInvalidSignature
	}
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return Manifest{}, ErrInvalidSignature
	}
	if !ed25519.Verify(pub, env.Body, sig) {
		return Manifest{}, ErrInvalidSignature
	}
	var m Manifest
	if err := json.Unmarshal(env.Body, &m); err != nil {
		return Manifest{}, fmt.Errorf("%w: corpo do manifesto inválido: %w", ErrInvalidSignature, err)
	}
	if m.Version != ManifestVersion {
		return Manifest{}, fmt.Errorf("%w: versão do manifesto %d", core.ErrInvalid, m.Version)
	}
	if m.Seq <= 0 {
		return Manifest{}, fmt.Errorf("%w: seq inválido %d", core.ErrInvalid, m.Seq)
	}
	if !core.ValidUsername(m.Account) {
		return Manifest{}, fmt.Errorf("%w: conta inválida no manifesto", core.ErrInvalid)
	}
	if wantAccount != "" && m.Account != wantAccount {
		return Manifest{}, ErrAccountMismatch
	}
	return m, nil
}

// decryptObjectStream decifra (age) e descomprime (zstd) um objeto de backup,
// escrevendo o texto claro em dst e devolvendo o SHA-256 em hex e bytes escritos.
// A saída é limitada a maxPlain bytes (o ManifestEntry.Size assinado ou, se
// <= 0, o teto configurado em Options.MaxMessageBytes / defaultMaxObjectPlainBytes):
// lê no máximo maxPlain+1 bytes e falha com ErrCorrupt se passar do limite, o
// que impede que uma bomba de descompressão encha o disco antes da conferência
// do hash.
// Erros de integridade criptográfica ou de formato zstd embrulham ErrCorrupt;
// erros de rede/I/O em src, escrita em dst ou cancelamento de ctx são preservados.
func decryptObjectStream(ctx context.Context, dst io.Writer, src io.Reader, id age.Identity, maxPlain int64) (shaHex string, n int64, err error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if id == nil {
		return "", 0, core.ErrLocked
	}
	if maxPlain <= 0 || maxPlain >= 1<<62 {
		maxPlain = defaultMaxObjectPlainBytes
	}
	cr := &errCaptureReader{ctx: ctx, r: src}
	ar, err := age.Decrypt(cr, id)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", 0, ctxErr
		}
		if cr.err != nil {
			return "", 0, fmt.Errorf("backup: ler objeto: %w", cr.err)
		}
		return "", 0, fmt.Errorf("%w: decifrar objeto: %w", ErrCorrupt, err)
	}
	zr, err := zstd.NewReader(ar,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return "", 0, err
	}
	defer zr.Close()
	h := sha256.New()
	cw := &errCaptureWriter{w: dst}
	limited := io.LimitReader(&ctxReader{ctx: ctx, r: zr}, maxPlain+1)
	n, err = io.Copy(io.MultiWriter(cw, h), limited)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", n, ctxErr
		}
		if cw.err != nil {
			return "", n, cw.err
		}
		if cr.err != nil {
			return "", n, fmt.Errorf("backup: ler objeto: %w", cr.err)
		}
		return "", n, fmt.Errorf("%w: descomprimir objeto: %w", ErrCorrupt, err)
	}
	if n > maxPlain {
		return "", n, fmt.Errorf("%w: objeto descomprimido excede o tamanho assinado (%d bytes)", ErrCorrupt, maxPlain)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// OpenMeta decifra (age) e descomprime (zstd) um arquivo meta/<id>.jsonl.zst.age
// e devolve o JSONL em claro. Texto cifrado e texto claro têm teto de 64 MiB
// (mais folga no cifrado); acima disso falha com ErrCorrupt, sem alocar além do teto.
func OpenMeta(ctx context.Context, r io.Reader, id age.Identity) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == nil {
		return nil, core.ErrLocked
	}
	cr := &errCaptureReader{ctx: ctx, r: io.LimitReader(r, maxMetaCipherBytes+1)}
	ar, err := age.Decrypt(cr, id)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if cr.err != nil {
			return nil, fmt.Errorf("backup: ler meta: %w", cr.err)
		}
		return nil, fmt.Errorf("%w: decifrar meta: %w", ErrCorrupt, err)
	}
	// Texto cifrado acima do teto é truncado pelo LimitReader e o age acusa o
	// fluxo incompleto durante a leitura (vira ErrCorrupt abaixo).
	zr, err := zstd.NewReader(ar,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	plain, err := io.ReadAll(io.LimitReader(&ctxReader{ctx: ctx, r: zr}, maxMetaPlainBytes+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if cr.err != nil {
			return nil, fmt.Errorf("backup: ler meta: %w", cr.err)
		}
		return nil, fmt.Errorf("%w: descomprimir meta: %w", ErrCorrupt, err)
	}
	if int64(len(plain)) > maxMetaPlainBytes {
		return nil, fmt.Errorf("%w: meta descomprimida excede o limite de %d bytes", ErrCorrupt, maxMetaPlainBytes)
	}
	return plain, nil
}

// decryptMetaStream decifra (age) e descomprime (zstd) meta/<id>.jsonl.zst.age
// em streaming para dst, respeitando o teto de 64 MiB (e wantSize quando > 0)
// e conferindo tamanho e SHA-256 assinados no manifesto quando preenchidos.
func decryptMetaStream(ctx context.Context, dst io.Writer, src io.Reader, id age.Identity, wantSHA string, wantSize int64) (shaHex string, n int64, err error) {
	if err := ctx.Err(); err != nil {
		return "", 0, err
	}
	if id == nil {
		return "", 0, core.ErrLocked
	}
	if wantSize < 0 || wantSize > maxMetaPlainBytes {
		return "", 0, fmt.Errorf("%w: tamanho de meta inválido (%d)", ErrCorrupt, wantSize)
	}
	if wantSHA != "" && !blob.ValidSHA(wantSHA) {
		return "", 0, fmt.Errorf("%w: sha256 de meta inválido", ErrCorrupt)
	}
	maxPlain := int64(maxMetaPlainBytes)
	if wantSize > 0 && wantSize < maxPlain {
		maxPlain = wantSize
	}
	cr := &errCaptureReader{ctx: ctx, r: io.LimitReader(src, maxMetaCipherBytes+1)}
	ar, err := age.Decrypt(cr, id)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", 0, ctxErr
		}
		if cr.err != nil {
			return "", 0, fmt.Errorf("backup: ler meta: %w", cr.err)
		}
		return "", 0, fmt.Errorf("%w: decifrar meta: %w", ErrCorrupt, err)
	}
	zr, err := zstd.NewReader(ar,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxMemory(256<<20))
	if err != nil {
		return "", 0, err
	}
	defer zr.Close()
	h := sha256.New()
	cw := &errCaptureWriter{w: dst}
	n, err = io.Copy(io.MultiWriter(cw, h), io.LimitReader(&ctxReader{ctx: ctx, r: zr}, maxPlain+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", n, ctxErr
		}
		if cw.err != nil {
			return "", n, cw.err
		}
		if cr.err != nil {
			return "", n, fmt.Errorf("backup: ler meta: %w", cr.err)
		}
		return "", n, fmt.Errorf("%w: descomprimir meta: %w", ErrCorrupt, err)
	}
	if n > maxPlain {
		return "", n, fmt.Errorf("%w: meta descomprimida excede o limite de %d bytes", ErrCorrupt, maxPlain)
	}
	if wantSize > 0 && n != wantSize {
		return "", n, fmt.Errorf("%w: tamanho da meta divergente (recebido %d, esperado %d)", ErrCorrupt, n, wantSize)
	}
	gotSHA := hex.EncodeToString(h.Sum(nil))
	if wantSHA != "" && gotSHA != wantSHA {
		return "", n, fmt.Errorf("%w: sha256 da meta não confere", ErrCorrupt)
	}
	return gotSHA, n, nil
}

// validateSnapshotID confere que o nome do arquivo do snapshot corresponde ao
// CreatedAt assinado no manifesto (formato UTC, com o sufixo "-<seq>" usado em
// colisão no mesmo segundo). O nome fica fora da assinatura; sem esta conferência
// um snapshot antigo renomeado para uma data futura pareceria o mais recente.
func validateSnapshotID(sid string, m Manifest) error {
	want := m.CreatedAt.UTC().Format(snapshotIDLayout)
	if sid == want || sid == fmt.Sprintf("%s-%06d", want, m.Seq) {
		return nil
	}
	return fmt.Errorf("%w: nome do snapshot %q não corresponde à data assinada %q", ErrInvalidSignature, sid, want)
}

type errCaptureReader struct {
	ctx context.Context
	r   io.Reader
	err error
}

func (c *errCaptureReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		if c.err == nil {
			c.err = err
		}
		return 0, err
	}
	n, err := c.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && c.err == nil {
		c.err = err
	}
	return n, err
}

type errCaptureWriter struct {
	w   io.Writer
	err error
}

func (c *errCaptureWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

func dedupRecipients(list ...age.Recipient) []age.Recipient {
	seen := make(map[string]bool, len(list))
	out := make([]age.Recipient, 0, len(list))
	for _, r := range list {
		if r == nil {
			continue
		}
		key := ""
		if s, ok := r.(fmt.Stringer); ok {
			key = s.String()
		}
		if key != "" {
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		out = append(out, r)
	}
	return out
}

func joinKey(parts ...string) string {
	var clean []string
	for _, p := range parts {
		p = strings.Trim(p, "/")
		if p == "" || p == "." {
			continue
		}
		clean = append(clean, p)
	}
	return strings.Join(clean, "/")
}

func snapshotIDFromKey(key string) (string, bool) {
	base := key
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		base = key[i+1:]
	}
	if !strings.HasSuffix(base, ".json.age") {
		return "", false
	}
	id := strings.TrimSuffix(base, ".json.age")
	if id == "" || strings.ContainsAny(id, "/\\") {
		return "", false
	}
	return id, true
}
