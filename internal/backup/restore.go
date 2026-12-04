package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"os"
	"path"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"

	"github.com/carteiro-app/carteiro/internal/blob"
	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
)

// RestoreResult descreve o snapshot efetivamente restaurado.
type RestoreResult struct {
	// Snapshot é o identificador (nome sem extensão) do snapshot escolhido.
	Snapshot string
	// Seq e CreatedAt vêm do corpo assinado do manifesto.
	Seq       int64
	CreatedAt time.Time
	// Messages e Attachments contam os .eml e anexos gravados.
	Messages    int
	Attachments int
	// AttachmentFailures conta os .eml cujos anexos não puderam ser extraídos
	// (o e-mail completo foi gravado assim mesmo).
	AttachmentFailures int
	// MetaFile é o caminho relativo de meta.jsonl na restauração legível ("" se o
	// snapshot não tem metadados); MetaErr diz por que não foi gravado.
	MetaFile string
	MetaErr  error
	// Rejected conta os manifestos inválidos ignorados na escolha do mais recente.
	Rejected int
	// SigningKeyFingerprint identifica a chave Ed25519 que conferiu o manifesto.
	SigningKeyFingerprint string
}

// Restore restaura o snapshot da conta acct em dest; readable gera a árvore
// navegável <usuario>/<categoria>/<AAAA-MM>/<AAAA-MM-DD>-<assunto>-<id curto>.eml
// mais anexos/<mesma base>/<nome do anexo>. id pode ser a identidade offline de
// backup ou a local (se nil, tenta usar Keys.LocalIdentity). A chave que confere
// a assinatura segue resolveSigningPublicKey (cofre, Options.SigningPublicKey ou,
// só com Options.TrustRepoSigningKey, o repo.json).
func (r *Runner) Restore(ctx context.Context, t Target, acct, snapshot, dest string, readable bool, id age.Identity) error {
	_, err := r.RestoreWithResult(ctx, t, acct, snapshot, dest, readable, id)
	return err
}

// RestoreWithResult executa a restauração como Restore e devolve os dados do
// snapshot escolhido (identificador, Seq e CreatedAt assinados, contagens) para
// conferência pelo usuário. Com snapshot vazio ou "latest", escolhe o manifesto
// válido de maior Seq assinado (ver selectLatestManifest).
func (r *Runner) RestoreWithResult(ctx context.Context, t Target, acct, snapshot, dest string, readable bool, id age.Identity) (RestoreResult, error) {
	if err := ctx.Err(); err != nil {
		return RestoreResult{}, err
	}
	if t == nil {
		return RestoreResult{}, fmt.Errorf("%w: destino ausente", core.ErrInvalid)
	}
	if !core.ValidUsername(acct) {
		return RestoreResult{}, fmt.Errorf("%w: nome de usuário inválido", core.ErrInvalid)
	}
	if dest == "" {
		return RestoreResult{}, fmt.Errorf("%w: diretório de destino vazio", core.ErrInvalid)
	}
	if id == nil {
		if isNilKeys(r.keys) {
			return RestoreResult{}, core.ErrLocked
		}
		localID, err := r.keys.LocalIdentity()
		if err != nil {
			return RestoreResult{}, err
		}
		id = localID
	}
	if !isNilKeys(r.keys) && r.db == nil {
		return RestoreResult{}, fmt.Errorf("%w: banco de dados obrigatório para anti-rollback com o cofre aberto", core.ErrInvalid)
	}

	// Serializa com backup, GC e verificação do mesmo (destino, conta).
	unlock, err := r.lockTargetAccount(ctx, t.Name(), acct)
	if err != nil {
		return RestoreResult{}, err
	}
	defer unlock()

	signingPub, err := r.resolveSigningPublicKey(ctx, t)
	if err != nil {
		return RestoreResult{}, err
	}

	var sel selectedManifest
	if snapshot == "" || snapshot == "latest" {
		sel, err = r.selectLatestManifest(ctx, t, acct, id, signingPub)
		if err != nil {
			return RestoreResult{}, err
		}
		if sel.rejected > 0 {
			r.opt.Logger.Warn(fmt.Sprintf("%d manifesto(s) inválido(s) ignorado(s) na escolha do snapshot mais recente", sel.rejected),
				"target", t.Name(),
				"err", sel.rejectedErr,
			)
		}
	} else {
		snapKey, snapID, kerr := r.explicitSnapshotKey(acct, snapshot)
		if kerr != nil {
			return RestoreResult{}, kerr
		}
		rc, gerr := t.Get(ctx, snapKey)
		if gerr != nil {
			return RestoreResult{}, fmt.Errorf("backup: baixar manifesto: %w", gerr)
		}
		m, oerr := openManifest(ctx, rc, id, signingPub, acct)
		_ = rc.Close()
		if oerr == nil {
			oerr = validateSnapshotID(snapID, m)
		}
		if oerr != nil {
			return RestoreResult{}, oerr
		}
		sel = selectedManifest{key: snapKey, id: snapID, manifest: m}
	}
	manifest := sel.manifest

	var lastSeq int64
	if r.db != nil {
		lastSeq, err = r.lastSeenSeq(ctx, t.Name(), acct)
		if err != nil {
			return RestoreResult{}, err
		}
		if manifest.Seq < lastSeq {
			rb := fmt.Errorf("%w: recebido %d < visto %d", ErrRollback, manifest.Seq, lastSeq)
			if sel.rejectedErr != nil {
				// O mais novo foi rejeitado e o melhor válido é anterior ao já visto.
				return RestoreResult{}, errors.Join(sel.rejectedErr, rb)
			}
			return RestoreResult{}, rb
		}
	}

	res := RestoreResult{
		Snapshot:              sel.id,
		Seq:                   manifest.Seq,
		CreatedAt:             manifest.CreatedAt.UTC(),
		Rejected:              sel.rejected,
		SigningKeyFingerprint: SigningKeyFingerprint(signingPub),
	}
	r.opt.Logger.Info(fmt.Sprintf("restaurando snapshot seq=%d criado em %s (assinado por %s)",
		res.Seq, res.CreatedAt.Format(time.RFC3339), res.SigningKeyFingerprint),
		"target", t.Name(),
		"count", len(manifest.Entries),
	)
	if r.opt.OnSnapshotSelected != nil {
		r.opt.OnSnapshotSelected(res.Seq, res.CreatedAt)
	}

	if err := platform.EnsurePrivateDir(dest); err != nil {
		return RestoreResult{}, err
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return RestoreResult{}, err
	}
	defer root.Close()

	if !readable {
		res.Messages, err = r.restoreRaw(ctx, t, acct, manifest, root, id)
	} else {
		res.Messages, res.Attachments, res.AttachmentFailures, err = r.restoreReadable(ctx, t, acct, manifest, root, id)
		if err == nil && manifest.MetaObject != "" {
			res.MetaFile, res.MetaErr = r.restoreMeta(ctx, t, acct, manifest, root, id)
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		return RestoreResult{}, err
	}

	// O manifesto foi conferido: o seq avança mesmo que o meta seja recusado.
	if r.db != nil && manifest.Seq > lastSeq {
		_ = r.updateLastSeq(ctx, t.Name(), acct, manifest.Seq)
	}
	if res.MetaErr != nil {
		if errors.Is(res.MetaErr, ErrCorrupt) {
			// Adulteração não pode passar como aviso: os e-mails ficam (conferidos
			// um a um), mas a restauração falha.
			return res, fmt.Errorf("e-mails restaurados, mas os metadados foram recusados: %w", res.MetaErr)
		}
		// Falha passageira (rede): os e-mails já estão no disco, o meta vira aviso.
		r.opt.Logger.Warn("e-mails restaurados, mas os metadados (meta.jsonl) não",
			"target", t.Name(), "err", res.MetaErr)
	}
	return res, nil
}

func (r *Runner) restoreRaw(ctx context.Context, t Target, acct string, manifest Manifest, root *os.Root, id age.Identity) (int, error) {
	seen := make(map[string]bool, len(manifest.Entries))
	restored := 0
	for _, entry := range manifest.Entries {
		if err := ctx.Err(); err != nil {
			return restored, err
		}
		if !blob.ValidSHA(entry.HMAC) {
			return restored, fmt.Errorf("%w: hmac inválido no manifesto", ErrCorrupt)
		}
		if seen[entry.HMAC] {
			continue
		}
		seen[entry.HMAC] = true

		rel := joinKey(acct, "eml", entry.HMAC+".eml")
		if err := r.restoreObjectToRoot(ctx, t, acct, entry, root, rel, id); err != nil {
			return restored, err
		}
		restored++
	}
	return restored, nil
}

// restoreMeta grava em claro <conta>/meta.jsonl (classificações, resumos,
// prazos, regras), conferindo tamanho e SHA-256 assinados quando existem.
func (r *Runner) restoreMeta(ctx context.Context, t Target, acct string, manifest Manifest, root *os.Root, id age.Identity) (string, error) {
	if err := ValidateKey(manifest.MetaObject); err != nil {
		return "", fmt.Errorf("%w: caminho de meta inválido no manifesto", ErrCorrupt)
	}
	rc, err := t.Get(ctx, joinKey(r.accountPrefix(acct), manifest.MetaObject))
	if err != nil {
		return "", fmt.Errorf("backup: baixar meta: %w", err)
	}
	defer rc.Close()
	rel := joinKey(acct, "meta.jsonl")
	if err := ValidateKey(rel); err != nil {
		return "", err
	}
	// O arquivo só ganha o nome final depois que o hash conferir.
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, derr := decryptMetaStream(ctx, pw, rc, id, manifest.MetaSHA256, manifest.MetaSize)
		_ = pw.CloseWithError(derr)
	}()
	err = writeFileAtomicRoot(ctx, root, rel, pr)
	_ = pr.CloseWithError(err)
	if err != nil {
		// A gravação desistiu: fechar a origem solta a goroutine presa num Read
		// do corpo remoto, em vez de esperar o fim do download.
		_ = rc.Close()
	}
	<-done
	if err != nil {
		return "", fmt.Errorf("backup: gravar meta: %w", err)
	}
	return rel, nil
}

func (r *Runner) restoreReadable(ctx context.Context, t Target, acct string, manifest Manifest, root *os.Root, id age.Identity) (msgs, atts, attFailures int, err error) {
	usedBases := make(map[string]int)
	extract := r.opt.ExtractAttachments
	if extract == nil {
		extract = defaultExtractAttachments
	}

	for _, entry := range manifest.Entries {
		if err := ctx.Err(); err != nil {
			return msgs, atts, attFailures, err
		}
		if !blob.ValidSHA(entry.HMAC) {
			return msgs, atts, attFailures, fmt.Errorf("%w: hmac inválido no manifesto", ErrCorrupt)
		}

		cat := slugify(entry.Category, 40)
		if cat == "" {
			cat = "sem-categoria"
		}
		ym := "0000-00"
		ymd := "0000-00-00"
		if !entry.Date.IsZero() {
			u := entry.Date.UTC()
			ym = u.Format("2006-01")
			ymd = u.Format("2006-01-02")
		}
		subj := SubjectSlug(entry.Subject)
		shortID := entry.HMAC[:8]
		base := fmt.Sprintf("%s-%s-%s", ymd, subj, shortID)

		dirRel := joinKey(acct, cat, ym)
		dirKey := dirRel + "/" + base
		usedBases[dirKey]++
		if usedBases[dirKey] > 1 {
			base = fmt.Sprintf("%s-%d", base, usedBases[dirKey])
		}

		emlRel := dirRel + "/" + base + ".eml"
		if err := r.restoreObjectToRoot(ctx, t, acct, entry, root, emlRel, id); err != nil {
			return msgs, atts, attFailures, err
		}
		msgs++

		f, err := root.Open(emlRel)
		if err != nil {
			return msgs, atts, attFailures, err
		}
		extracted, attErr := extract(f)
		_ = f.Close()
		if attErr != nil {
			if ctx.Err() != nil {
				return msgs, atts, attFailures, ctx.Err()
			}
			// O .eml completo já está salvo: o anexo continua dentro dele.
			attFailures++
			r.opt.Logger.Warn("anexos não extraídos na restauração; continuam dentro do .eml",
				"target", t.Name(), "entry", shortID, "err", attErr)
		}
		if len(extracted) == 0 {
			continue
		}

		usedAttNames := make(map[string]int, len(extracted))
		for _, att := range extracted {
			safeName := safeAttachmentName(att.Filename, r.opt.SanitizeFilename)
			safeName = disambiguateFilename(safeName, usedAttNames)
			attRel := dirRel + "/anexos/" + base + "/" + safeName
			if err := writeFileAtomicRoot(ctx, root, attRel, bytes.NewReader(att.Data)); err != nil {
				return msgs, atts, attFailures, fmt.Errorf("backup: gravar anexo: %w", err)
			}
			atts++
		}
	}
	return msgs, atts, attFailures, nil
}

// restoreObjectToRoot baixa, decifra, descomprime e confere o SHA-256 do objeto
// antes de renomeá-lo atomicamente para relPath dentro de root (0600/0700).
func (r *Runner) restoreObjectToRoot(ctx context.Context, t Target, acct string, entry ManifestEntry, root *os.Root, relPath string, id age.Identity) error {
	if err := ValidateKey(relPath); err != nil {
		return err
	}
	objKey := r.objectKey(acct, entry.HMAC)
	rc, err := t.Get(ctx, objKey)
	if err != nil {
		return fmt.Errorf("backup: baixar objeto: %w", err)
	}
	defer rc.Close()

	dir := path.Dir(relPath)
	if err := mkdirAllRoot(root, dir); err != nil {
		return err
	}
	if fi, err := root.Lstat(relPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: destino é symlink", core.ErrInvalid)
		}
		if fi.IsDir() {
			return fmt.Errorf("%w: destino é diretório", core.ErrInvalid)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmpName := ".tmp-" + randHex(8)
	tmpRel := tmpName
	if dir != "." {
		tmpRel = dir + "/" + tmpName
	}
	f, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = root.Remove(tmpRel)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}

	// Saída limitada ao tamanho assinado (ou a Options.MaxMessageBytes quando
	// Size <= 0): uma bomba zstd falha com ErrCorrupt depois de limit+1 bytes,
	// sem encher o disco.
	gotSHA, _, err := decryptObjectStream(ctx, f, rc, id, r.objectPlainLimit(entry.Size))
	if err != nil {
		return err
	}
	if entry.SHA256 != "" && gotSHA != entry.SHA256 {
		return fmt.Errorf("%w: sha256 divergente na restauração", ErrCorrupt)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		return err
	}
	ok = true
	return nil
}

// SubjectSlug transforma o assunto num slug ASCII [a-z0-9-] de até 60 caracteres.
func SubjectSlug(subject string) string {
	s := slugify(subject, 60)
	if s == "" {
		return "sem-assunto"
	}
	return s
}

func slugify(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = 60
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLen))
	prevDash := true
	for _, r := range s {
		r = foldLatin(r)
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if b.Len() >= maxLen {
				break
			}
			// #nosec G115 -- r está no intervalo ASCII conferido no case
			b.WriteByte(byte(r))
			prevDash = false
		} else if !prevDash && b.Len() < maxLen {
			b.WriteByte('-')
			prevDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func foldLatin(r rune) rune {
	switch r {
	case 'á', 'à', 'â', 'ã', 'ä', 'å', 'Á', 'À', 'Â', 'Ã', 'Ä', 'Å':
		return 'a'
	case 'é', 'è', 'ê', 'ë', 'É', 'È', 'Ê', 'Ë':
		return 'e'
	case 'í', 'ì', 'î', 'ï', 'Í', 'Ì', 'Î', 'Ï':
		return 'i'
	case 'ó', 'ò', 'ô', 'õ', 'ö', 'Ó', 'Ò', 'Ô', 'Õ', 'Ö':
		return 'o'
	case 'ú', 'ù', 'û', 'ü', 'Ú', 'Ù', 'Û', 'Ü':
		return 'u'
	case 'ç', 'Ç':
		return 'c'
	case 'ñ', 'Ñ':
		return 'n'
	case 'ý', 'ÿ', 'Ý', 'Ÿ':
		return 'y'
	}
	return r
}

// StrictSanitizeFilename transforma qualquer nome de anexo num slug estrito
// seguro para gravação em disco (sem barras, sem "..", sem bidi/controles,
// sem nomes reservados do Windows, até 120 bytes).
func StrictSanitizeFilename(name string) string {
	cleaned := stripUnsafeRunes(name)
	// Extrai extensão segura (até 16 caracteres [a-z0-9]) se existir.
	stem := cleaned
	ext := ""
	if dot := strings.LastIndexByte(cleaned, '.'); dot > 0 && dot < len(cleaned)-1 {
		rawExt := cleaned[dot+1:]
		if !strings.ContainsAny(rawExt, "/\\") {
			candExt := slugAlphaNum(rawExt, 16)
			if candExt != "" && len(candExt) == len(strings.ToLower(rawExt)) {
				ext = candExt
				stem = cleaned[:dot]
			}
		}
	}
	maxStem := 120
	if ext != "" {
		maxStem -= len(ext) + 1
	}
	stemSlug := slugify(stem, maxStem)
	if stemSlug == "" {
		stemSlug = "anexo"
	}
	if isWindowsReserved(stemSlug) {
		stemSlug = "anexo-" + stemSlug
		if len(stemSlug) > maxStem {
			stemSlug = strings.TrimRight(stemSlug[:maxStem], "-")
		}
	}
	if ext != "" {
		return stemSlug + "." + ext
	}
	return stemSlug
}

func safeAttachmentName(name string, custom func(string) string) string {
	if custom != nil {
		cand := custom(name)
		if isSafeSingleFilename(cand) {
			return cand
		}
	}
	return StrictSanitizeFilename(name)
}

func isSafeSingleFilename(s string) bool {
	if s == "" || len(s) > 255 || s == "." || s == ".." {
		return false
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, " ") {
		return false
	}
	if strings.Contains(s, "..") || strings.ContainsAny(s, "/\\:") {
		return false
	}
	for _, r := range s {
		if isUnsafeFilenameRune(r) {
			return false
		}
	}
	stem := s
	if dot := strings.IndexByte(s, '.'); dot >= 0 {
		stem = s[:dot]
	}
	if isWindowsReserved(stem) {
		return false
	}
	return true
}

func stripUnsafeRunes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isUnsafeFilenameRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isUnsafeFilenameRune(r rune) bool {
	if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
		return true
	}
	// Controles bidi e zero-width (ex.: U+202E RLO).
	switch {
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r >= 0x200b && r <= 0x200f:
		return true
	case r == 0x061c || r == 0xfeff:
		return true
	}
	return false
}

func slugAlphaNum(s string, maxLen int) string {
	var b strings.Builder
	for _, r := range s {
		r = foldLatin(r)
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if b.Len() >= maxLen {
				break
			}
			// #nosec G115 -- r está no intervalo ASCII conferido no case
			b.WriteByte(byte(r))
		}
	}
	return b.String()
}

func isWindowsReserved(stem string) bool {
	switch strings.ToUpper(stem) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

func disambiguateFilename(name string, used map[string]int) string {
	key := strings.ToLower(name)
	used[key]++
	if used[key] == 1 {
		return name
	}
	n := used[key]
	if dot := strings.LastIndexByte(name, '.'); dot > 0 {
		return fmt.Sprintf("%s-%d%s", name[:dot], n, name[dot:])
	}
	return fmt.Sprintf("%s-%d", name, n)
}

// Limites do extrator MIME básico de reserva (usado quando Options.ExtractAttachments é nil).
const (
	fallbackMaxDepth     = 10
	fallbackMaxParts     = 500
	fallbackMaxPartBytes = 25 << 20
)

func defaultExtractAttachments(r io.Reader) ([]ExtractedAttachment, error) {
	msg, err := mail.ReadMessage(r)
	if err != nil {
		return nil, nil
	}
	ct := msg.Header.Get("Content-Type")
	if ct == "" {
		return nil, nil
	}
	mediaType, params, err := mime.ParseMediaType(ct)
	if err != nil || !strings.HasPrefix(strings.ToLower(mediaType), "multipart/") {
		return nil, nil
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, nil
	}
	var out []ExtractedAttachment
	partsCount := 0
	walkMultipart(msg.Body, boundary, "", 1, &partsCount, &out)
	return out, nil
}

func walkMultipart(r io.Reader, boundary, prefix string, depth int, partsCount *int, out *[]ExtractedAttachment) {
	if depth > fallbackMaxDepth || *partsCount >= fallbackMaxParts {
		return
	}
	mr := multipart.NewReader(r, boundary)
	idx := 0
	for {
		p, err := mr.NextPart()
		if err != nil {
			return
		}
		idx++
		*partsCount++
		if *partsCount > fallbackMaxParts {
			_ = p.Close()
			return
		}
		partPath := fmt.Sprintf("%d", idx)
		if prefix != "" {
			partPath = prefix + "." + partPath
		}
		ct := p.Header.Get("Content-Type")
		mediaType, ctParams, _ := mime.ParseMediaType(ct)
		mediaType = strings.ToLower(mediaType)
		if strings.HasPrefix(mediaType, "multipart/") && ctParams["boundary"] != "" {
			walkMultipart(p, ctParams["boundary"], partPath, depth+1, partsCount, out)
			_ = p.Close()
			continue
		}
		disp, dispParams, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		disp = strings.ToLower(disp)
		filename := dispParams["filename"]
		if filename == "" {
			filename = ctParams["name"]
		}
		if disp == "attachment" || filename != "" {
			dec := decodeTransfer(p, p.Header.Get("Content-Transfer-Encoding"))
			data, readErr := io.ReadAll(io.LimitReader(dec, fallbackMaxPartBytes+1))
			_ = p.Close()
			if readErr != nil || int64(len(data)) > fallbackMaxPartBytes {
				continue
			}
			if mediaType == "" {
				mediaType = "application/octet-stream"
			}
			*out = append(*out, ExtractedAttachment{
				Filename: filename,
				MIME:     mediaType,
				PartPath: partPath,
				Data:     data,
			})
			continue
		}
		_ = p.Close()
	}
}

func decodeTransfer(r io.Reader, enc string) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	default:
		return r
	}
}
