// Package secrets implementa o cofre de segredos do Carteiro.
//
// A chave mestra (MK, 32 bytes aleatórios) é envelopada em vault.json (0600)
// com XChaCha20-Poly1305 sob duas chaves:
//   - KEK derivada da senha por Argon2id (m=64 MiB, t=2, p=1);
//   - chave de recuperação aleatória de 32 bytes (mostrada uma vez em base32).
//
// Os segredos por referência ficam cifrados na tabela SQLite secrets (migração
// 100) com XChaCha20-Poly1305 e AAD "carteiro/secret/v1|" + ref.
package secrets

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/store"
)

const (
	// VaultFileName é o arquivo de metadados do cofre dentro do diretório dir.
	VaultFileName = "vault.json"

	// Referências reservadas geradas no Init.
	RefAgeIdentity = "system:age-identity"
	RefSigningKey  = "system:signing-key"

	vaultVersion  = 1
	kdfAlgArgon2  = "argon2id"
	masterKeySize = chacha20poly1305.KeySize
	recoverySize  = 32
	saltSize      = 16
	secretAADPref = "carteiro/secret/v1|"
)

// Erros específicos do cofre.
var (
	ErrWrongPassphrase     = errors.New("secrets: senha incorreta")
	ErrInvalidRecoveryCode = errors.New("secrets: código de recuperação inválido")
	ErrNotInitialized      = errors.New("secrets: cofre não inicializado")
	ErrAlreadyInitialized  = fmt.Errorf("%w: cofre já inicializado", core.ErrConflict)
	ErrCorrupt             = errors.New("secrets: dados cifrados corrompidos ou adulterados")
	ErrRateLimited         = errors.New("secrets: muitas tentativas de desbloqueio; aguarde um minuto")
)

// KDFParams guarda os parâmetros do Argon2id persistidos em vault.json para
// permitir recalibração futura sem quebrar cofres existentes.
type KDFParams struct {
	Alg       string `json:"alg"`
	MemoryKiB uint32 `json:"m_kib"`
	Time      uint32 `json:"t"`
	Threads   uint8  `json:"p"`
	Salt      string `json:"salt"`
}

// DefaultKDFParams devolve os parâmetros padrão (m=64 MiB, t=2, p=1; ~2,1 s num celular de 32 bits).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		Alg:       kdfAlgArgon2,
		MemoryKiB: 65536,
		Time:      2,
		Threads:   1,
	}
}

type wrappedKey struct {
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type vaultFile struct {
	Version           int        `json:"version"`
	KDF               KDFParams  `json:"kdf"`
	WrappedMKPass     wrappedKey `json:"wrapped_mk_pass"`
	WrappedMKRecovery wrappedKey `json:"wrapped_mk_recovery"`
	CreatedAt         string     `json:"created_at"`
}

// Vault é o cofre. Enquanto bloqueado, as operações devolvem core.ErrLocked.
type Vault struct {
	dir string
	db  *store.DB

	opMu sync.Mutex // serializa Init, Unlock, UnlockRecovery, ResetPassphraseWithRecovery e ChangePassphrase

	mu          sync.Mutex
	mk          []byte
	ageIdentity *age.X25519Identity
	signingKey  ed25519.PrivateKey
	onUnlock    []func()
}

// Open abre o cofre guardado em dir (metadados) e db (tabela secrets).
func Open(dir string, db *store.DB) (*Vault, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: diretório do cofre vazio", core.ErrInvalid)
	}
	if db == nil {
		return nil, fmt.Errorf("%w: banco de dados ausente", core.ErrInvalid)
	}
	if err := platform.EnsurePrivateDir(dir); err != nil {
		return nil, fmt.Errorf("secrets: preparar diretório: %w", err)
	}
	return &Vault{dir: dir, db: db}, nil
}

func (v *Vault) vaultPath() string {
	return filepath.Join(v.dir, VaultFileName)
}

// Initialized informa se o cofre já foi criado (Init).
func (v *Vault) Initialized() bool {
	if v == nil {
		return false
	}
	_, err := os.Stat(v.vaultPath())
	return err == nil
}

// Init cria o cofre com a senha, deixa-o desbloqueado, dispara os ganchos de
// OnUnlock e devolve o código de recuperação (mostrado uma única vez, 32 bytes
// em base32 agrupado de 4 em 4). Falha se já existir.
func (v *Vault) Init(pass []byte) (recoveryCode string, err error) {
	if v == nil {
		return "", core.ErrLocked
	}
	if len(pass) == 0 {
		return "", fmt.Errorf("%w: senha vazia", core.ErrInvalid)
	}

	recoveryCode, hooks, err := v.initLocked(pass)
	if err != nil {
		return "", err
	}
	runUnlockHooks(hooks)
	return recoveryCode, nil
}

func (v *Vault) initLocked(pass []byte) (recoveryCode string, hooks []func(), err error) {
	v.opMu.Lock()
	defer v.opMu.Unlock()

	if v.Initialized() {
		return "", nil, ErrAlreadyInitialized
	}

	mk, err := randomBytes(masterKeySize)
	if err != nil {
		return "", nil, fmt.Errorf("secrets: gerar chave mestra: %w", err)
	}
	recKey, err := randomBytes(recoverySize)
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: gerar chave de recuperação: %w", err)
	}
	defer zeroBytes(recKey)

	salt, err := randomBytes(saltSize)
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: gerar sal: %w", err)
	}

	kdf := DefaultKDFParams()
	kdf.Salt = base64.StdEncoding.EncodeToString(salt)

	vf := vaultFile{
		Version:   vaultVersion,
		KDF:       kdf,
		CreatedAt: time.Now().UTC().Format(time.RFC3339Nano),
	}

	passKEK := argon2.IDKey(pass, salt, kdf.Time, kdf.MemoryKiB, kdf.Threads, masterKeySize)
	defer zeroBytes(passKEK)

	vf.WrappedMKPass, err = wrapKey(passKEK, mk, passAAD(vf))
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: envelopar MK (senha): %w", err)
	}
	vf.WrappedMKRecovery, err = wrapKey(recKey, mk, recoveryAAD(vf))
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: envelopar MK (recuperação): %w", err)
	}

	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: gerar identidade age: %w", err)
	}
	_, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		zeroBytes(mk)
		return "", nil, fmt.Errorf("secrets: gerar chave de assinatura: %w", err)
	}

	raw, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		zeroBytes(mk)
		zeroBytes(signPriv)
		return "", nil, fmt.Errorf("secrets: codificar vault.json: %w", err)
	}
	raw = append(raw, '\n')

	ageNonce, ageCT, err := sealSecret(mk, RefAgeIdentity, []byte(ageID.String()))
	if err != nil {
		zeroBytes(mk)
		zeroBytes(signPriv)
		return "", nil, err
	}
	signNonce, signCT, err := sealSecret(mk, RefSigningKey, []byte(signPriv))
	if err != nil {
		zeroBytes(mk)
		zeroBytes(signPriv)
		return "", nil, err
	}

	// Cria vault.json de forma exclusiva antes de gravar os segredos no banco,
	// impedindo que inicializações concorrentes sobrescrevam chaves.
	if err := atomicWriteExclusivePrivate(v.vaultPath(), raw); err != nil {
		zeroBytes(mk)
		zeroBytes(signPriv)
		if errors.Is(err, os.ErrExist) {
			return "", nil, ErrAlreadyInitialized
		}
		return "", nil, fmt.Errorf("secrets: gravar vault.json: %w", err)
	}

	ctx := context.Background()
	nowMS := time.Now().UnixMilli()
	if err := v.db.Tx(ctx, func(tx *store.Tx) error {
		if err := insertSecretTx(ctx, tx, RefAgeIdentity, ageNonce, ageCT, nowMS); err != nil {
			return err
		}
		return insertSecretTx(ctx, tx, RefSigningKey, signNonce, signCT, nowMS)
	}); err != nil {
		zeroBytes(mk)
		zeroBytes(signPriv)
		// Desfaz apenas o vault.json criado por esta chamada; a transação já
		// foi revertida pelo store.DB.Tx sem tocar em linhas pré-existentes.
		_ = os.Remove(v.vaultPath())
		return "", nil, fmt.Errorf("secrets: gravar chaves iniciais: %w", err)
	}

	hooks = v.setUnlockedState(mk, ageID, signPriv)
	return formatRecoveryCode(recKey), hooks, nil
}

// Unlock desbloqueia o cofre com a senha e dispara os ganchos de OnUnlock.
func (v *Vault) Unlock(pass []byte) error {
	if v == nil {
		return core.ErrLocked
	}
	hooks, err := v.unlockLocked(pass)
	if err != nil {
		return err
	}
	runUnlockHooks(hooks)
	return nil
}

func (v *Vault) unlockLocked(pass []byte) ([]func(), error) {
	v.opMu.Lock()
	defer v.opMu.Unlock()

	vf, salt, err := v.readVaultFile()
	if err != nil {
		return nil, err
	}
	kek := argon2.IDKey(pass, salt, vf.KDF.Time, vf.KDF.MemoryKiB, vf.KDF.Threads, masterKeySize)
	defer zeroBytes(kek)

	mk, err := unwrapKey(kek, vf.WrappedMKPass, passAAD(vf))
	if err != nil {
		return nil, ErrWrongPassphrase
	}
	return v.setUnlockedState(mk, nil, nil), nil
}

// CheckPassphrase verifica a senha sem alterar o estado do cofre (bloqueado ou
// desbloqueado) e sem executar ganchos de OnUnlock. Tem custo constante (sempre
// executa o Argon2id e a verificação autenticada do envelope).
func (v *Vault) CheckPassphrase(pass []byte) error {
	if v == nil {
		return ErrNotInitialized
	}
	vf, salt, err := v.readVaultFile()
	if err != nil {
		return err
	}
	kek := argon2.IDKey(pass, salt, vf.KDF.Time, vf.KDF.MemoryKiB, vf.KDF.Threads, masterKeySize)
	defer zeroBytes(kek)

	mk, err := unwrapKey(kek, vf.WrappedMKPass, passAAD(vf))
	if err != nil {
		return ErrWrongPassphrase
	}
	zeroBytes(mk)
	return nil
}

// UnlockRecovery desbloqueia o cofre com o código de recuperação.
func (v *Vault) UnlockRecovery(code string) error {
	if v == nil {
		return core.ErrLocked
	}
	hooks, err := v.unlockRecoveryLocked(code)
	if err != nil {
		return err
	}
	runUnlockHooks(hooks)
	return nil
}

func (v *Vault) unlockRecoveryLocked(code string) ([]func(), error) {
	v.opMu.Lock()
	defer v.opMu.Unlock()

	vf, _, err := v.readVaultFile()
	if err != nil {
		return nil, err
	}
	recKey, err := parseRecoveryCode(code)
	if err != nil {
		return nil, ErrInvalidRecoveryCode
	}
	defer zeroBytes(recKey)

	mk, err := unwrapKey(recKey, vf.WrappedMKRecovery, recoveryAAD(vf))
	if err != nil {
		return nil, ErrInvalidRecoveryCode
	}
	return v.setUnlockedState(mk, nil, nil), nil
}

func (v *Vault) setUnlockedState(mk []byte, ageID *age.X25519Identity, signPriv ed25519.PrivateKey) []func() {
	v.mu.Lock()
	zeroBytes(v.mk)
	zeroBytes(v.signingKey)
	v.mk = mk
	v.ageIdentity = ageID
	v.signingKey = signPriv
	hooks := append([]func(){}, v.onUnlock...)
	v.mu.Unlock()
	return hooks
}

func runUnlockHooks(hooks []func()) {
	for _, fn := range hooks {
		fn()
	}
}

// Lock bloqueia o cofre e zera as chaves em memória (melhor esforço).
func (v *Vault) Lock() {
	if v == nil {
		return
	}
	v.mu.Lock()
	zeroBytes(v.mk)
	v.mk = nil
	zeroBytes(v.signingKey)
	v.signingKey = nil
	v.ageIdentity = nil
	v.mu.Unlock()
}

// Locked informa se o cofre está bloqueado (nil conta como bloqueado).
func (v *Vault) Locked() bool {
	if v == nil {
		return true
	}
	v.mu.Lock()
	locked := len(v.mk) == 0
	v.mu.Unlock()
	return locked
}

// ResetPassphraseWithRecovery define uma nova senha mestra a partir do código
// de recuperação (a senha atual foi perdida). Contrato: só reenvelopa a chave
// mestra; não recifra segredos nem muda o código de recuperação.
func (v *Vault) ResetPassphraseWithRecovery(code string, newPass []byte) error {
	if v == nil {
		return ErrNotInitialized
	}
	if len(newPass) == 0 {
		return fmt.Errorf("%w: nova senha vazia", core.ErrInvalid)
	}

	v.opMu.Lock()
	defer v.opMu.Unlock()

	vf, _, err := v.readVaultFile()
	if err != nil {
		return err
	}
	recKey, err := parseRecoveryCode(code)
	if err != nil {
		return ErrInvalidRecoveryCode
	}
	defer zeroBytes(recKey)

	mk, err := unwrapKey(recKey, vf.WrappedMKRecovery, recoveryAAD(vf))
	if err != nil {
		return ErrInvalidRecoveryCode
	}
	defer zeroBytes(mk)

	return v.rewrapPassphraseLocked(vf, mk, newPass)
}

// ChangePassphrase troca a senha reenvelopando apenas a chave mestra (não
// recifra segredos nem altera o código de recuperação).
func (v *Vault) ChangePassphrase(oldPass, newPass []byte) error {
	if v == nil {
		return ErrNotInitialized
	}
	if len(newPass) == 0 {
		return fmt.Errorf("%w: nova senha vazia", core.ErrInvalid)
	}

	v.opMu.Lock()
	defer v.opMu.Unlock()

	vf, oldSalt, err := v.readVaultFile()
	if err != nil {
		return err
	}
	oldKEK := argon2.IDKey(oldPass, oldSalt, vf.KDF.Time, vf.KDF.MemoryKiB, vf.KDF.Threads, masterKeySize)
	defer zeroBytes(oldKEK)

	mk, err := unwrapKey(oldKEK, vf.WrappedMKPass, passAAD(vf))
	if err != nil {
		return ErrWrongPassphrase
	}
	defer zeroBytes(mk)

	return v.rewrapPassphraseLocked(vf, mk, newPass)
}

func (v *Vault) rewrapPassphraseLocked(vf vaultFile, mk, newPass []byte) error {
	newSalt, err := randomBytes(saltSize)
	if err != nil {
		return fmt.Errorf("secrets: gerar novo sal: %w", err)
	}
	newKDF := DefaultKDFParams()
	newKDF.Salt = base64.StdEncoding.EncodeToString(newSalt)
	vf.KDF = newKDF

	newKEK := argon2.IDKey(newPass, newSalt, newKDF.Time, newKDF.MemoryKiB, newKDF.Threads, masterKeySize)
	defer zeroBytes(newKEK)

	vf.WrappedMKPass, err = wrapKey(newKEK, mk, passAAD(vf))
	if err != nil {
		return fmt.Errorf("secrets: reenvelopar MK: %w", err)
	}
	raw, err := json.MarshalIndent(vf, "", "  ")
	if err != nil {
		return fmt.Errorf("secrets: codificar vault.json: %w", err)
	}
	raw = append(raw, '\n')
	if err := atomicWritePrivate(v.vaultPath(), raw); err != nil {
		return fmt.Errorf("secrets: gravar vault.json: %w", err)
	}
	return nil
}

// PutSecret grava um segredo cifrado pela referência na tabela secrets.
func (v *Vault) PutSecret(ctx context.Context, ref string, b []byte) error {
	if ref == "" {
		return fmt.Errorf("%w: referência de segredo vazia", core.ErrInvalid)
	}
	mk, err := v.copyMK()
	if err != nil {
		return err
	}
	defer zeroBytes(mk)

	nonce, ct, err := sealSecret(mk, ref, b)
	if err != nil {
		return err
	}
	_, err = v.db.ExecContext(ctx,
		`INSERT INTO secrets (ref, nonce, ciphertext, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(ref) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext, updated_at = excluded.updated_at`,
		ref, nonce, ct, time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("secrets: gravar segredo: %w", err)
	}
	return nil
}

// GetSecret lê e decifra um segredo pela referência (core.ErrNotFound se não existir).
func (v *Vault) GetSecret(ctx context.Context, ref string) ([]byte, error) {
	if ref == "" {
		return nil, fmt.Errorf("%w: referência de segredo vazia", core.ErrInvalid)
	}
	mk, err := v.copyMK()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(mk)

	var nonce, ct []byte
	err = v.db.Read.QueryRowContext(ctx,
		`SELECT nonce, ciphertext FROM secrets WHERE ref = ?`, ref,
	).Scan(&nonce, &ct)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("secrets: ler segredo: %w", err)
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, fmt.Errorf("%w: tamanho de nonce inválido", ErrCorrupt)
	}
	aead, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, nonce, ct, secretAAD(ref))
	if err != nil {
		return nil, fmt.Errorf("%w: falha na autenticação do segredo", ErrCorrupt)
	}
	if pt == nil {
		return []byte{}, nil
	}
	return pt, nil
}

// DeleteSecret apaga um segredo pela referência. Exige o cofre desbloqueado;
// apagar uma referência ausente não é erro.
func (v *Vault) DeleteSecret(ctx context.Context, ref string) error {
	if ref == "" {
		return fmt.Errorf("%w: referência de segredo vazia", core.ErrInvalid)
	}
	if v.Locked() {
		return core.ErrLocked
	}
	if _, err := v.db.ExecContext(ctx, `DELETE FROM secrets WHERE ref = ?`, ref); err != nil {
		return fmt.Errorf("secrets: apagar segredo: %w", err)
	}
	return nil
}

// LocalIdentity devolve a identidade age X25519 local (decifra os blobs).
func (v *Vault) LocalIdentity() (*age.X25519Identity, error) {
	if v == nil {
		return nil, core.ErrLocked
	}
	v.mu.Lock()
	if len(v.mk) == 0 {
		v.mu.Unlock()
		return nil, core.ErrLocked
	}
	if v.ageIdentity != nil {
		id := v.ageIdentity
		v.mu.Unlock()
		return id, nil
	}
	v.mu.Unlock()

	raw, err := v.GetSecret(context.Background(), RefAgeIdentity)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(raw)

	id, err := age.ParseX25519Identity(string(raw))
	if err != nil {
		return nil, fmt.Errorf("%w: identidade age inválida: %v", ErrCorrupt, err)
	}
	v.mu.Lock()
	if len(v.mk) > 0 {
		v.ageIdentity = id
	}
	v.mu.Unlock()
	return id, nil
}

// SigningKey devolve uma cópia da chave Ed25519 que assina manifestos de backup.
func (v *Vault) SigningKey() (ed25519.PrivateKey, error) {
	if v == nil {
		return nil, core.ErrLocked
	}
	v.mu.Lock()
	if len(v.mk) == 0 {
		v.mu.Unlock()
		return nil, core.ErrLocked
	}
	if len(v.signingKey) == ed25519.PrivateKeySize {
		cp := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(cp, v.signingKey)
		v.mu.Unlock()
		return cp, nil
	}
	v.mu.Unlock()

	raw, err := v.GetSecret(context.Background(), RefSigningKey)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PrivateKeySize {
		zeroBytes(raw)
		return nil, fmt.Errorf("%w: tamanho de chave Ed25519 inválido", ErrCorrupt)
	}
	priv := ed25519.PrivateKey(raw)

	v.mu.Lock()
	if len(v.mk) > 0 {
		cached := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(cached, priv)
		zeroBytes(v.signingKey)
		v.signingKey = cached
	}
	v.mu.Unlock()
	return priv, nil
}

// SigningPublicKey devolve a chave pública Ed25519 correspondente a SigningKey.
func (v *Vault) SigningPublicKey() (ed25519.PublicKey, error) {
	priv, err := v.SigningKey()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(priv)

	pub := priv.Public().(ed25519.PublicKey)
	out := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(out, pub)
	return out, nil
}

// DeriveKey deriva uma chave de 32 bytes via HKDF-SHA256(MK, info="carteiro/"+purpose+"/"+acct).
func (v *Vault) DeriveKey(purpose string, acct core.AccountID) ([]byte, error) {
	if purpose == "" {
		return nil, fmt.Errorf("%w: propósito de derivação vazio", core.ErrInvalid)
	}
	mk, err := v.copyMK()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(mk)

	info := fmt.Sprintf("carteiro/%s/%d", purpose, acct)
	key, err := hkdf.Key(sha256.New, mk, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("secrets: derivar chave: %w", err)
	}
	return key, nil
}

// OnUnlock registra fn para rodar após cada desbloqueio bem-sucedido (inclusive
// no Init).
func (v *Vault) OnUnlock(fn func()) {
	if v == nil || fn == nil {
		return
	}
	v.mu.Lock()
	v.onUnlock = append(v.onUnlock, fn)
	v.mu.Unlock()
}

// GenerateBackupKey gera um par age X25519 de backup. A identidade privada
// deve ser entregue apenas ao dono e nunca é armazenada no cofre.
func GenerateBackupKey() (recipient, identity string, err error) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return "", "", fmt.Errorf("secrets: gerar chave de backup: %w", err)
	}
	return id.Recipient().String(), id.String(), nil
}

// Migrations devolve as migrações do cofre (faixa 100–199).
func Migrations() []store.Migration {
	return []store.Migration{
		{
			Module:  "secrets",
			Version: 100,
			SQL: `CREATE TABLE secrets (
				ref        TEXT PRIMARY KEY,
				nonce      BLOB NOT NULL,
				ciphertext BLOB NOT NULL,
				updated_at INTEGER NOT NULL
			);`,
		},
	}
}

func (v *Vault) copyMK() ([]byte, error) {
	if v == nil {
		return nil, core.ErrLocked
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.mk) == 0 {
		return nil, core.ErrLocked
	}
	cp := make([]byte, len(v.mk))
	copy(cp, v.mk)
	return cp, nil
}

func (v *Vault) readVaultFile() (vaultFile, []byte, error) {
	raw, err := os.ReadFile(v.vaultPath())
	if errors.Is(err, os.ErrNotExist) {
		return vaultFile{}, nil, ErrNotInitialized
	}
	if err != nil {
		return vaultFile{}, nil, fmt.Errorf("secrets: ler vault.json: %w", err)
	}
	var vf vaultFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		return vaultFile{}, nil, fmt.Errorf("%w: json inválido", ErrCorrupt)
	}
	salt, err := validateVaultFile(vf)
	if err != nil {
		return vaultFile{}, nil, err
	}
	return vf, salt, nil
}

func validateVaultFile(vf vaultFile) ([]byte, error) {
	if vf.Version != vaultVersion {
		return nil, fmt.Errorf("%w: versão %d não suportada", ErrCorrupt, vf.Version)
	}
	if vf.KDF.Alg != kdfAlgArgon2 {
		return nil, fmt.Errorf("%w: KDF %q não suportado", ErrCorrupt, vf.KDF.Alg)
	}
	if vf.KDF.MemoryKiB < 8 || vf.KDF.MemoryKiB > 1024*1024 {
		return nil, fmt.Errorf("%w: parâmetro m_kib inválido", ErrCorrupt)
	}
	if vf.KDF.Time < 1 || vf.KDF.Time > 64 {
		return nil, fmt.Errorf("%w: parâmetro t inválido", ErrCorrupt)
	}
	if vf.KDF.Threads < 1 || vf.KDF.Threads > 16 {
		return nil, fmt.Errorf("%w: parâmetro p inválido", ErrCorrupt)
	}
	if vf.CreatedAt == "" {
		return nil, fmt.Errorf("%w: created_at ausente", ErrCorrupt)
	}
	salt, err := base64.StdEncoding.DecodeString(vf.KDF.Salt)
	if err != nil || len(salt) < saltSize || len(salt) > 64 {
		return nil, fmt.Errorf("%w: sal inválido", ErrCorrupt)
	}
	return salt, nil
}

func passAAD(vf vaultFile) []byte {
	return []byte(fmt.Sprintf("carteiro/vault/v1|pass|%d|%s|%d|%d|%d|%s|%s",
		vf.Version, vf.KDF.Alg, vf.KDF.MemoryKiB, vf.KDF.Time, vf.KDF.Threads, vf.KDF.Salt, vf.CreatedAt))
}

func recoveryAAD(vf vaultFile) []byte {
	return []byte(fmt.Sprintf("carteiro/vault/v1|recovery|%d|%s", vf.Version, vf.CreatedAt))
}

func secretAAD(ref string) []byte {
	return []byte(secretAADPref + ref)
}

func wrapKey(kek, mk, aad []byte) (wrappedKey, error) {
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return wrappedKey{}, err
	}
	nonce, err := randomBytes(chacha20poly1305.NonceSizeX)
	if err != nil {
		return wrappedKey{}, err
	}
	ct := aead.Seal(nil, nonce, mk, aad)
	return wrappedKey{
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ct),
	}, nil
}

func unwrapKey(kek []byte, wk wrappedKey, aad []byte) ([]byte, error) {
	nonce, err := base64.StdEncoding.DecodeString(wk.Nonce)
	if err != nil || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrCorrupt
	}
	ct, err := base64.StdEncoding.DecodeString(wk.Ciphertext)
	if err != nil || len(ct) < masterKeySize+chacha20poly1305.Overhead {
		return nil, ErrCorrupt
	}
	aead, err := chacha20poly1305.NewX(kek)
	if err != nil {
		return nil, err
	}
	mk, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, err
	}
	if len(mk) != masterKeySize {
		zeroBytes(mk)
		return nil, ErrCorrupt
	}
	return mk, nil
}

func sealSecret(mk []byte, ref string, plaintext []byte) (nonce, ct []byte, err error) {
	aead, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, nil, err
	}
	nonce, err = randomBytes(chacha20poly1305.NonceSizeX)
	if err != nil {
		return nil, nil, err
	}
	ct = aead.Seal(nil, nonce, plaintext, secretAAD(ref))
	return nonce, ct, nil
}

func insertSecretTx(ctx context.Context, tx *store.Tx, ref string, nonce, ct []byte, nowMS int64) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO secrets (ref, nonce, ciphertext, updated_at) VALUES (?, ?, ?, ?)`,
		ref, nonce, ct, nowMS,
	)
	return err
}

var recoveryBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// formatRecoveryCode codifica 32 bytes em base32 (52 caracteres) em 13 grupos de 4.
func formatRecoveryCode(key []byte) string {
	enc := recoveryBase32.EncodeToString(key)
	var b strings.Builder
	b.Grow(len(enc) + len(enc)/4)
	for i := 0; i < len(enc); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + 4
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
	}
	return b.String()
}

func parseRecoveryCode(code string) ([]byte, error) {
	var clean strings.Builder
	clean.Grow(recoveryBase32.EncodedLen(recoverySize))
	for _, r := range strings.TrimSpace(code) {
		if r == '-' || r == ' ' || r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r >= 'a' && r <= 'z' {
			r -= 'a' - 'A'
		}
		clean.WriteRune(r)
	}
	normalized := clean.String()
	if len(normalized) != recoveryBase32.EncodedLen(recoverySize) {
		return nil, ErrInvalidRecoveryCode
	}
	raw, err := recoveryBase32.DecodeString(normalized)
	if err != nil || len(raw) != recoverySize {
		zeroBytes(raw)
		return nil, ErrInvalidRecoveryCode
	}
	// Rejeita base32 não canônico (bits de preenchimento não nulos no 52º
	// caractere, RFC 4648 §3.5), garantindo que qualquer código distinto falhe.
	reenc := make([]byte, len(normalized))
	recoveryBase32.Encode(reenc, raw)
	canonical := string(reenc) == normalized
	zeroBytes(reenc)
	if !canonical {
		zeroBytes(raw)
		return nil, ErrInvalidRecoveryCode
	}
	return raw, nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func zeroBytes(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}

func atomicWritePrivate(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err = platform.EnsurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vault-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err = os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmpName, path); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

// atomicWriteExclusivePrivate grava data em path com modo 0600 sem sobrescrever
// um arquivo já existente. Cria um temporário exclusivo no mesmo diretório,
// grava e faz fsync antes de publicar via hard link; devolve os.ErrExist se
// path já existir.
func atomicWriteExclusivePrivate(path string, data []byte) (err error) {
	dir := filepath.Dir(path)
	if err = platform.EnsurePrivateDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".vault-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	closed := false
	removed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if !removed {
			_ = os.Remove(tmpName)
		}
	}()
	if err = os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if _, err = tmp.Write(data); err != nil {
		return err
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	err = tmp.Close()
	closed = true
	if err != nil {
		return err
	}
	if err = os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return err
		}
		// Android/Termux: o SELinux nega hard links no diretório de dados do
		// app (EACCES/EPERM). Cai para criação exclusiva com O_EXCL: continua
		// sem nunca sobrescrever um cofre existente; só a gravação do conteúdo
		// deixa de ser atômica (um arquivo parcial é removido em caso de erro).
		if werr := writeExclusiveDirect(path, data); werr != nil {
			return werr
		}
		err = nil
	}
	_ = os.Remove(tmpName)
	removed = true
	syncDir(dir)
	return nil
}

// writeExclusiveDirect cria path com O_EXCL (0600), grava data e faz fsync.
func writeExclusiveDirect(path string, data []byte) error {
	// #nosec G304 -- arquivo do cofre dentro do diretório privado do programa
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func syncDir(dir string) {
	// #nosec G304 -- arquivo do cofre dentro do diretório privado do programa
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
