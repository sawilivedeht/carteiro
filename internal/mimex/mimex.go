package mimex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"net/textproto"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-message"
	_ "github.com/emersion/go-message/charset"
	gomail "github.com/emersion/go-message/mail"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Limite de armazenamento do HTML original em Parsed.HTML (§4/onda 2).
const maxHTMLBytes = 2 << 20

// Erros tipados devolvidos quando uma mensagem excede os limites de segurança.
var (
	ErrLimitExceeded   = errors.New("mimex: limite excedido")
	ErrMessageTooLarge = fmt.Errorf("%w: mensagem excede o tamanho máximo", ErrLimitExceeded)
	ErrPartTooLarge    = fmt.Errorf("%w: parte excede o tamanho máximo", ErrLimitExceeded)
	ErrMaxDepth        = fmt.Errorf("%w: profundidade máxima excedida", ErrLimitExceeded)
	ErrMaxParts        = fmt.Errorf("%w: número máximo de partes excedido", ErrLimitExceeded)
	ErrHeaderTooLarge  = fmt.Errorf("%w: cabeçalho excede o tamanho máximo", ErrLimitExceeded)
	ErrTimeout         = fmt.Errorf("%w: tempo limite excedido", ErrLimitExceeded)
)

// Limits são os limites de interpretação (ver DefaultLimits).
type Limits struct {
	MaxMessageBytes int64
	MaxPartBytes    int64
	MaxDepth        int
	MaxParts        int
	MaxHeaderBytes  int
	Timeout         time.Duration
}

// DefaultLimits devolve os limites de §7 do plano.
func DefaultLimits() Limits {
	return Limits{
		MaxMessageBytes: 50 << 20,
		MaxPartBytes:    25 << 20,
		MaxDepth:        10,
		MaxParts:        500,
		MaxHeaderBytes:  256 << 10,
		Timeout:         30 * time.Second,
	}
}

func (l Limits) withDefaults() Limits {
	def := DefaultLimits()
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = def.MaxMessageBytes
	}
	if l.MaxPartBytes <= 0 {
		l.MaxPartBytes = def.MaxPartBytes
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = def.MaxDepth
	}
	if l.MaxParts <= 0 {
		l.MaxParts = def.MaxParts
	}
	if l.MaxHeaderBytes <= 0 {
		l.MaxHeaderBytes = def.MaxHeaderBytes
	}
	if l.Timeout <= 0 {
		l.Timeout = def.Timeout
	}
	return l
}

// BulkHints são os cabeçalhos que indicam envio em massa.
type BulkHints struct {
	ListUnsubscribe string
	ListID          string
	Precedence      string
	AutoSubmitted   string
}

// IsBulk informa se algum cabeçalho indica envio em massa ou automático.
func (b BulkHints) IsBulk() bool {
	if b.ListUnsubscribe != "" || b.ListID != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(b.Precedence)) {
	case "bulk", "list", "junk":
		return true
	}
	auto := strings.ToLower(strings.TrimSpace(b.AutoSubmitted))
	return auto != "" && auto != "no"
}

// Attachment são os metadados de uma parte de anexo.
type Attachment struct {
	PartPath    string // ex.: "2", "1.3"
	Filename    string // já sanitizado; só para exibição
	RawFilename string // nome bruto decodificado do cabeçalho; nunca usar como caminho
	MIME        string
	Size        int64
	SHA256      string
	Inline      bool
	ContentID   string
}

// Parsed é o resultado de Parse.
type Parsed struct {
	Header      mail.Header
	From        core.Address
	To, Cc      []core.Address
	Subject     string
	Date        time.Time
	MessageID   string
	InReplyTo   string
	References  []string
	Text        string // texto limpo (CleanText), também do HTML
	HTML        string // HTML original (sanitizar antes de exibir; teto de 2 MiB)
	Attachments []Attachment
	Bulk        BulkHints
	Truncated   bool // algum limite cortou o conteúdo ou houve corrupção parcial
}

// Limites para imagens embutidas (cid: -> data:) na exibição do corpo HTML.
const (
	MaxInlineImageBytes = 2 << 20 // 2 MiB por imagem
	MaxInlineTotalBytes = 6 << 20 // 6 MiB no total por e-mail
)

// InlineImage guarda os bytes de uma imagem raster embutida (cid:) elegível
// para substituição por data: URI no corpo HTML.
type InlineImage struct {
	PartPath  string
	ContentID string
	MIME      string
	Data      []byte
}

// Parse interpreta a mensagem de r respeitando lim.
func Parse(r io.Reader, lim Limits) (*Parsed, error) {
	return ParseContext(context.Background(), r, lim)
}

// ParseContext interpreta a mensagem de r respeitando ctx e lim.
func ParseContext(ctx context.Context, r io.Reader, lim Limits) (*Parsed, error) {
	p, _, err := parseContext(ctx, r, lim, false)
	return p, err
}

// ParseWithInlineImages interpreta a mensagem como ParseContext e coleta, na
// mesma passagem, as imagens raster embutidas (png, jpeg, gif, webp) dentro
// dos tetos MaxInlineImageBytes e MaxInlineTotalBytes, indexadas pelo
// Content-ID normalizado (NormalizeCID).
func ParseWithInlineImages(ctx context.Context, r io.Reader, lim Limits) (*Parsed, map[string]InlineImage, error) {
	return parseContext(ctx, r, lim, true)
}

func parseContext(ctx context.Context, r io.Reader, lim Limits, collectInline bool) (*Parsed, map[string]InlineImage, error) {
	lim = lim.withDefaults()
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if lim.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, lim.Timeout)
		defer cancel()
	}
	if err := checkCtx(ctx); err != nil {
		return nil, nil, err
	}

	gr := &guardReader{ctx: ctx, r: r, max: lim.MaxMessageBytes}
	ent, err := message.ReadWithOptions(gr, &message.ReadOptions{MaxHeaderBytes: int64(lim.MaxHeaderBytes)})
	if err != nil {
		if normErr := classifyReadErr(ctx, err); normErr != nil {
			if !isRecoverableEntityErr(err) || ent == nil {
				return nil, nil, normErr
			}
		}
	}
	if ent == nil {
		return nil, nil, errors.New("mimex: mensagem vazia ou inválida")
	}

	p := &Parsed{
		Header: make(mail.Header),
	}
	if err := extractTopHeaders(ent.Header, lim.MaxHeaderBytes, p); err != nil {
		return nil, nil, err
	}

	w := &walker{
		ctx:           ctx,
		lim:           lim,
		out:           p,
		collectInline: collectInline,
	}
	if collectInline {
		w.inlineImgs = make(map[string]InlineImage)
	}
	if err := w.walk(ent, "", 0); err != nil {
		return nil, nil, err
	}

	plainJoined := strings.Join(w.plainParts, "\n\n")
	htmlJoined := strings.Join(w.htmlParts, "\n")

	if htmlJoined != "" {
		if len(htmlJoined) > maxHTMLBytes {
			p.HTML = truncateUTF8(htmlJoined, maxHTMLBytes)
			p.Truncated = true
		} else {
			p.HTML = htmlJoined
		}
	}

	if plainJoined != "" {
		p.Text = CleanText(plainJoined)
	}
	if p.Text == "" && htmlJoined != "" {
		p.Text = CleanText(HTMLToText(htmlJoined))
	}

	return p, w.inlineImgs, nil
}

// ExtractAttachments percorre o .eml bruto em r e entrega cada anexo em
// streaming para fn, respeitando DefaultLimits.
//
// Como a leitura é em uma única passada sem carregar o anexo na memória, Size
// e SHA256 ficam zero no momento da chamada de fn. Se fn não ler todo o
// io.Reader, o restante da parte é drenado para avançar para o próximo anexo.
func ExtractAttachments(r io.Reader, fn func(Attachment, io.Reader) error) error {
	return ExtractAttachmentsContext(context.Background(), r, DefaultLimits(), fn)
}

// ExtractAttachmentsContext é a versão de ExtractAttachments com contexto e
// limites explícitos.
func ExtractAttachmentsContext(ctx context.Context, r io.Reader, lim Limits, fn func(Attachment, io.Reader) error) error {
	lim = lim.withDefaults()
	if ctx == nil {
		ctx = context.Background()
	}
	var cancel context.CancelFunc
	if lim.Timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, lim.Timeout)
		defer cancel()
	}
	if err := checkCtx(ctx); err != nil {
		return err
	}

	gr := &guardReader{ctx: ctx, r: r, max: lim.MaxMessageBytes}
	ent, err := message.ReadWithOptions(gr, &message.ReadOptions{MaxHeaderBytes: int64(lim.MaxHeaderBytes)})
	if err != nil {
		if normErr := classifyReadErr(ctx, err); normErr != nil {
			if !isRecoverableEntityErr(err) || ent == nil {
				return normErr
			}
		}
	}
	if ent == nil {
		return errors.New("mimex: mensagem vazia ou inválida")
	}
	if err := checkHeaderSize(ent.Header, lim.MaxHeaderBytes); err != nil {
		return err
	}

	w := &walker{
		ctx:       ctx,
		lim:       lim,
		extractFn: fn,
	}
	return w.walk(ent, "", 0)
}

type walker struct {
	ctx           context.Context
	lim           Limits
	parts         int
	out           *Parsed
	plainParts    []string
	htmlParts     []string
	extractFn     func(Attachment, io.Reader) error
	collectInline bool
	inlineImgs    map[string]InlineImage
	inlineBytes   int64
}

func (w *walker) walk(ent *message.Entity, path string, depth int) error {
	if err := checkCtx(w.ctx); err != nil {
		return err
	}
	if depth > w.lim.MaxDepth {
		return ErrMaxDepth
	}
	w.parts++
	if w.parts > w.lim.MaxParts {
		return ErrMaxParts
	}
	if err := checkHeaderSize(ent.Header, w.lim.MaxHeaderBytes); err != nil {
		return err
	}

	mr := ent.MultipartReader()
	if mr != nil {
		if depth+1 > w.lim.MaxDepth {
			return ErrMaxDepth
		}
		idx := 0
		for {
			if err := checkCtx(w.ctx); err != nil {
				return err
			}
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				if normErr := classifyReadErr(w.ctx, err); normErr != nil {
					if isRecoverableEntityErr(err) && part != nil {
						// Segue com a parte mesmo com charset/encoding desconhecido.
					} else {
						return normErr
					}
				}
			}
			if part == nil {
				break
			}
			idx++
			childPath := strconv.Itoa(idx)
			if path != "" {
				childPath = path + "." + childPath
			}
			if err := w.walk(part, childPath, depth+1); err != nil {
				return err
			}
		}
		return nil
	}

	if path == "" {
		path = "1"
	}
	return w.handleLeaf(ent, path)
}

func (w *walker) handleLeaf(ent *message.Entity, path string) error {
	mediaType, ctParams, err := ent.Header.ContentType()
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
		ctParams = nil
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))

	disp, dispParams, dispErr := ent.Header.ContentDisposition()
	if dispErr != nil {
		disp = ""
		dispParams = nil
	}
	disp = strings.ToLower(strings.TrimSpace(disp))

	rawName := ""
	if dispParams != nil {
		rawName = dispParams["filename"]
	}
	if rawName == "" && ctParams != nil {
		rawName = ctParams["name"]
	}
	if rawName != "" {
		rawName = strings.TrimSpace(decodeHeaderValue(rawName))
	}

	contentID := strings.Trim(strings.TrimSpace(ent.Header.Get("Content-ID")), "<>")

	isTextBody := (mediaType == "text/plain" || mediaType == "text/html") &&
		disp != "attachment" &&
		rawName == ""

	pr := &partLimitReader{ctx: w.ctx, r: ent.Body, max: w.lim.MaxPartBytes}

	if w.extractFn != nil {
		if isTextBody {
			// Drena parte de texto sem alocar para avançar o multipart.
			_, err := io.CopyBuffer(io.Discard, pr, make([]byte, 16<<10))
			return filterCorruptBodyErr(w.ctx, err, nil)
		}
		att := Attachment{
			PartPath:    path,
			Filename:    SanitizeFilename(rawName),
			RawFilename: rawName,
			MIME:        mediaType,
			Inline:      disp == "inline" || (disp == "" && contentID != ""),
			ContentID:   contentID,
		}
		if err := w.extractFn(att, pr); err != nil {
			return err
		}
		_, err := io.CopyBuffer(io.Discard, pr, make([]byte, 16<<10))
		return filterCorruptBodyErr(w.ctx, err, nil)
	}

	if isTextBody {
		data, err := readAllPart(pr)
		if err != nil {
			if normErr := filterCorruptBodyErr(w.ctx, err, w.out); normErr != nil {
				return normErr
			}
		}
		text := strings.ToValidUTF8(string(data), "\uFFFD")
		if mediaType == "text/plain" {
			w.plainParts = append(w.plainParts, text)
		} else {
			w.htmlParts = append(w.htmlParts, text)
		}
		return nil
	}

	// Anexo: calcula tamanho e SHA-256 em streaming sem guardar o conteúdo,
	// exceto imagens raster inline dentro dos tetos quando solicitado.
	inline := disp == "inline" || (disp == "" && contentID != "")
	h := sha256.New()
	var imgBuf *bytes.Buffer
	normMIME := ""
	normCID := ""
	if w.collectInline && inline && contentID != "" {
		if m, ok := AllowedInlineImageMIME(mediaType); ok {
			cid := NormalizeCID(contentID)
			if cid != "" {
				if _, dup := w.inlineImgs[cid]; !dup && w.inlineBytes < MaxInlineTotalBytes {
					imgBuf = &bytes.Buffer{}
					normMIME = m
					normCID = cid
				}
			}
		}
	}

	buf := make([]byte, 32<<10)
	var n int64
	var copyErr error
	if imgBuf == nil {
		n, copyErr = io.CopyBuffer(h, pr, buf)
	} else {
		tooBig := false
		for {
			nr, rerr := pr.Read(buf)
			if nr > 0 {
				_, _ = h.Write(buf[:nr])
				n += int64(nr)
				if !tooBig {
					if int64(imgBuf.Len()+nr) > MaxInlineImageBytes || w.inlineBytes+int64(imgBuf.Len()+nr) > MaxInlineTotalBytes {
						tooBig = true
						imgBuf.Reset()
					} else {
						_, _ = imgBuf.Write(buf[:nr])
					}
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				copyErr = rerr
				break
			}
		}
		if copyErr == nil && !tooBig && imgBuf.Len() > 0 && !looksLikeSVGOrMarkup(imgBuf.Bytes()) {
			data := append([]byte(nil), imgBuf.Bytes()...)
			w.inlineImgs[normCID] = InlineImage{
				PartPath:  path,
				ContentID: contentID,
				MIME:      normMIME,
				Data:      data,
			}
			w.inlineBytes += int64(len(data))
		}
	}
	if copyErr != nil {
		if normErr := filterCorruptBodyErr(w.ctx, copyErr, w.out); normErr != nil {
			return normErr
		}
	}
	w.out.Attachments = append(w.out.Attachments, Attachment{
		PartPath:    path,
		Filename:    SanitizeFilename(rawName),
		RawFilename: rawName,
		MIME:        mediaType,
		Size:        n,
		SHA256:      hex.EncodeToString(h.Sum(nil)),
		Inline:      inline,
		ContentID:   contentID,
	})
	return nil
}

func extractTopHeaders(hdr message.Header, maxBytes int, p *Parsed) error {
	totalBytes := 0
	fields := hdr.Fields()
	for fields.Next() {
		k := fields.Key()
		v := fields.Value()
		totalBytes += len(k) + len(v) + 4
		if totalBytes > maxBytes {
			return ErrHeaderTooLarge
		}
		ck := textproto.CanonicalMIMEHeaderKey(k)
		p.Header[ck] = append(p.Header[ck], v)
	}

	mh := gomail.Header{Header: hdr}

	if subj, err := mh.Subject(); err == nil {
		p.Subject = cleanHeaderText(subj)
	} else if raw := hdr.Get("Subject"); raw != "" {
		p.Subject = cleanHeaderText(decodeHeaderValue(raw))
	}

	if fromList := parseAddresses(mh, hdr, "From"); len(fromList) > 0 {
		p.From = fromList[0]
	}
	p.To = parseAddresses(mh, hdr, "To")
	p.Cc = parseAddresses(mh, hdr, "Cc")

	if dt, err := mh.Date(); err == nil {
		p.Date = dt
	} else if raw := strings.TrimSpace(hdr.Get("Date")); raw != "" {
		if dt2, err2 := mail.ParseDate(raw); err2 == nil {
			p.Date = dt2
		}
	}

	p.MessageID = strings.TrimSpace(hdr.Get("Message-ID"))
	p.InReplyTo = strings.TrimSpace(hdr.Get("In-Reply-To"))
	if refs := strings.TrimSpace(hdr.Get("References")); refs != "" {
		p.References = strings.Fields(refs)
	}

	p.Bulk = BulkHints{
		ListUnsubscribe: strings.TrimSpace(hdr.Get("List-Unsubscribe")),
		ListID:          strings.TrimSpace(hdr.Get("List-Id")),
		Precedence:      strings.TrimSpace(hdr.Get("Precedence")),
		AutoSubmitted:   strings.TrimSpace(hdr.Get("Auto-Submitted")),
	}
	return nil
}

func checkHeaderSize(hdr message.Header, maxBytes int) error {
	total := 0
	fields := hdr.Fields()
	for fields.Next() {
		total += len(fields.Key()) + len(fields.Value()) + 4
		if total > maxBytes {
			return ErrHeaderTooLarge
		}
	}
	return nil
}

func parseAddresses(mh gomail.Header, hdr message.Header, key string) []core.Address {
	if list, err := mh.AddressList(key); err == nil && len(list) > 0 {
		out := make([]core.Address, 0, len(list))
		for _, a := range list {
			if a == nil {
				continue
			}
			out = append(out, core.Address{
				Name:  cleanHeaderText(a.Name),
				Email: strings.TrimSpace(a.Address),
			})
		}
		return out
	}
	raw := strings.TrimSpace(hdr.Get(key))
	if raw == "" {
		return nil
	}
	decoded := decodeHeaderValue(raw)
	if list, err := mail.ParseAddressList(decoded); err == nil && len(list) > 0 {
		out := make([]core.Address, 0, len(list))
		for _, a := range list {
			if a == nil {
				continue
			}
			out = append(out, core.Address{
				Name:  cleanHeaderText(a.Name),
				Email: strings.TrimSpace(a.Address),
			})
		}
		return out
	}
	if a, err := mail.ParseAddress(decoded); err == nil && a != nil {
		return []core.Address{{
			Name:  cleanHeaderText(a.Name),
			Email: strings.TrimSpace(a.Address),
		}}
	}
	return nil
}

func decodeHeaderValue(raw string) string {
	dec := mime.WordDecoder{
		CharsetReader: func(label string, input io.Reader) (io.Reader, error) {
			if message.CharsetReader != nil {
				if r, err := message.CharsetReader(label, input); err == nil {
					return r, nil
				}
			}
			// Charset desconhecido: devolve os bytes brutos para substituição UTF-8.
			return input, nil
		},
	}
	decoded, err := dec.DecodeHeader(raw)
	if err != nil {
		return strings.ToValidUTF8(raw, "\uFFFD")
	}
	return strings.ToValidUTF8(decoded, "\uFFFD")
}

func cleanHeaderText(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = stripInvisibleAndControl(s, false)
	return strings.TrimSpace(s)
}

func isRecoverableEntityErr(err error) bool {
	return message.IsUnknownCharset(err) || message.IsUnknownEncoding(err)
}

func classifyReadErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrLimitExceeded) {
		return err
	}
	if ctxErr := checkCtx(ctx); ctxErr != nil {
		return ctxErr
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "header") &&
		(strings.Contains(msg, "size") || strings.Contains(msg, "big") ||
			strings.Contains(msg, "large") || strings.Contains(msg, "limit") ||
			strings.Contains(msg, "exceed")) {
		return fmt.Errorf("%w: %v", ErrHeaderTooLarge, err)
	}
	return err
}

func filterCorruptBodyErr(ctx context.Context, err error, out *Parsed) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrLimitExceeded) {
		return err
	}
	if ctxErr := checkCtx(ctx); ctxErr != nil {
		return ctxErr
	}
	var b64Err base64.CorruptInputError
	if errors.As(err, &b64Err) || errors.Is(err, io.ErrUnexpectedEOF) {
		if out != nil {
			out.Truncated = true
		}
		return nil
	}
	// quoted-printable inválido (ex.: sequência =ZZ) não deve derrubar o parser.
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "quotedprintable") || strings.Contains(msg, "base64") {
		if out != nil {
			out.Truncated = true
		}
		return nil
	}
	return err
}

func checkCtx(ctx context.Context) error {
	err := ctx.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	return err
}

func readAllPart(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	tmp := make([]byte, 16<<10)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if errors.Is(err, io.EOF) {
			return buf.Bytes(), nil
		}
		if err != nil {
			return buf.Bytes(), err
		}
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	i := maxBytes
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}

// guardReader aplica MaxMessageBytes e cancelamento/timeout no stream bruto.
type guardReader struct {
	ctx  context.Context
	r    io.Reader
	max  int64
	read int64
}

func (g *guardReader) Read(p []byte) (int, error) {
	if err := checkCtx(g.ctx); err != nil {
		return 0, err
	}
	if g.read > g.max {
		return 0, ErrMessageTooLarge
	}
	rem := g.max - g.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := g.r.Read(p)
	g.read += int64(n)
	if g.read > g.max {
		return n, ErrMessageTooLarge
	}
	return n, err
}

// partLimitReader aplica MaxPartBytes e cancelamento/timeout por parte MIME.
type partLimitReader struct {
	ctx  context.Context
	r    io.Reader
	max  int64
	read int64
}

func (l *partLimitReader) Read(p []byte) (int, error) {
	if err := checkCtx(l.ctx); err != nil {
		return 0, err
	}
	if l.read > l.max {
		return 0, ErrPartTooLarge
	}
	rem := l.max - l.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.max {
		return n, ErrPartTooLarge
	}
	return n, err
}

// Migrations existe por uniformidade; mimex não tem tabelas.
func Migrations() []store.Migration { return nil }
