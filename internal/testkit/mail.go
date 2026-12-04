package testkit

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"sort"
	"strings"
	"time"
)

// MailBuilder gera mensagens RFC 822 sintéticas para testes.
//
//	raw := testkit.NewMail().
//		From("Banco", "cobranca@banco.example").
//		To("Eu", "eu@example.com").
//		Subject("Sua fatura vence amanhã").
//		Text("Olá! A fatura de R$ 123,45 vence em 26/11.").
//		HTML("<p>Olá!</p>").
//		Attach("boleto.pdf", "application/pdf", pdf).
//		ListUnsubscribe("<mailto:sair@banco.example>").
//		Latin1().QuotedPrintable().
//		Bytes()
type MailBuilder struct {
	from      mail.Address
	to, cc    []mail.Address
	subject   string
	date      time.Time
	messageID string
	headers   [][2]string
	text      string
	html      string
	atts      []mailAttachment
	latin1    bool
	qp        bool
	boundary  int
}

type mailAttachment struct {
	name, mime string
	data       []byte
	inline     bool
	contentID  string
}

// NewMail cria um construtor com remetente, destinatário, data e Message-ID
// padrão.
func NewMail() *MailBuilder {
	return &MailBuilder{
		from:      mail.Address{Name: "Remetente", Address: "remetente@example.com"},
		to:        []mail.Address{{Name: "Destinatário", Address: "eu@example.com"}},
		subject:   "Teste",
		date:      time.Date(2026, 11, 25, 9, 30, 0, 0, time.FixedZone("-0300", -3*3600)),
		messageID: "<teste-1@carteiro.test>",
		text:      "Olá.",
	}
}

// From define o remetente.
func (b *MailBuilder) From(name, addr string) *MailBuilder {
	b.from = mail.Address{Name: name, Address: addr}
	return b
}

// To substitui os destinatários por um.
func (b *MailBuilder) To(name, addr string) *MailBuilder {
	b.to = []mail.Address{{Name: name, Address: addr}}
	return b
}

// AddTo acrescenta um destinatário.
func (b *MailBuilder) AddTo(name, addr string) *MailBuilder {
	b.to = append(b.to, mail.Address{Name: name, Address: addr})
	return b
}

// Cc acrescenta um destinatário em cópia.
func (b *MailBuilder) Cc(name, addr string) *MailBuilder {
	b.cc = append(b.cc, mail.Address{Name: name, Address: addr})
	return b
}

// Subject define o assunto (não ASCII vira encoded-word).
func (b *MailBuilder) Subject(s string) *MailBuilder { b.subject = s; return b }

// Date define o cabeçalho Date.
func (b *MailBuilder) Date(t time.Time) *MailBuilder { b.date = t; return b }

// MessageID define o Message-ID (com ou sem <>).
func (b *MailBuilder) MessageID(id string) *MailBuilder {
	if !strings.HasPrefix(id, "<") {
		id = "<" + id + ">"
	}
	b.messageID = id
	return b
}

// Header acrescenta um cabeçalho qualquer.
func (b *MailBuilder) Header(key, value string) *MailBuilder {
	b.headers = append(b.headers, [2]string{key, value})
	return b
}

// ListUnsubscribe acrescenta List-Unsubscribe (sinal de envio em massa).
func (b *MailBuilder) ListUnsubscribe(v string) *MailBuilder { return b.Header("List-Unsubscribe", v) }

// Text define a parte text/plain ("" remove).
func (b *MailBuilder) Text(s string) *MailBuilder { b.text = s; return b }

// HTML define a parte text/html ("" remove).
func (b *MailBuilder) HTML(s string) *MailBuilder { b.html = s; return b }

// Attach acrescenta um anexo.
func (b *MailBuilder) Attach(name, mimeType string, data []byte) *MailBuilder {
	b.atts = append(b.atts, mailAttachment{name: name, mime: mimeType, data: data})
	return b
}

// Inline acrescenta uma parte inline com Content-ID.
func (b *MailBuilder) Inline(name, mimeType, contentID string, data []byte) *MailBuilder {
	b.atts = append(b.atts, mailAttachment{name: name, mime: mimeType, data: data, inline: true, contentID: contentID})
	return b
}

// Latin1 codifica as partes de texto (e o assunto) em ISO-8859-1. Caracteres
// fora do Latin-1 viram "?".
func (b *MailBuilder) Latin1() *MailBuilder { b.latin1 = true; return b }

// QuotedPrintable usa quoted-printable nas partes de texto (padrão: 8bit).
func (b *MailBuilder) QuotedPrintable() *MailBuilder { b.qp = true; return b }

// String devolve a mensagem como texto.
func (b *MailBuilder) String() string { return string(b.Bytes()) }

// Bytes gera a mensagem com quebras de linha CRLF.
func (b *MailBuilder) Bytes() []byte {
	b.boundary = 0
	var buf bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&buf, "%s: %s\r\n", k, v) }
	h("From", b.from.String())
	if len(b.to) > 0 {
		h("To", addrList(b.to))
	}
	if len(b.cc) > 0 {
		h("Cc", addrList(b.cc))
	}
	h("Subject", b.encodeHeader(b.subject))
	h("Date", b.date.Format(time.RFC1123Z))
	h("Message-ID", b.messageID)
	for _, kv := range b.headers {
		h(kv[0], kv[1])
	}
	h("MIME-Version", "1.0")

	switch {
	case len(b.atts) > 0:
		mw := b.newWriter(&buf)
		h2 := fmt.Sprintf("multipart/mixed; boundary=%q", mw.Boundary())
		buf.WriteString("Content-Type: " + h2 + "\r\n\r\n")
		b.writeBody(mw)
		for _, a := range b.atts {
			hdr := textproto.MIMEHeader{}
			hdr.Set("Content-Type", mime.FormatMediaType(a.mime, map[string]string{"name": a.name}))
			disp := "attachment"
			if a.inline {
				disp = "inline"
				hdr.Set("Content-ID", "<"+a.contentID+">")
			}
			hdr.Set("Content-Disposition", mime.FormatMediaType(disp, map[string]string{"filename": a.name}))
			hdr.Set("Content-Transfer-Encoding", "base64")
			pw, _ := mw.CreatePart(hdr)
			writeBase64(pw, a.data)
		}
		mw.Close()
	case b.text != "" && b.html != "":
		mw := b.newWriter(&buf)
		buf.WriteString(fmt.Sprintf("Content-Type: multipart/alternative; boundary=%q\r\n\r\n", mw.Boundary()))
		b.writeAlternativeParts(mw)
		mw.Close()
	case b.html != "":
		b.writeSingle(&buf, "text/html", b.html)
	default:
		b.writeSingle(&buf, "text/plain", b.text)
	}
	return buf.Bytes()
}

func (b *MailBuilder) newWriter(w *bytes.Buffer) *multipart.Writer {
	mw := multipart.NewWriter(w)
	b.boundary++
	_ = mw.SetBoundary(fmt.Sprintf("carteiro-teste-%d", b.boundary))
	return mw
}

// writeBody escreve o corpo de texto dentro de um multipart/mixed.
func (b *MailBuilder) writeBody(mw *multipart.Writer) {
	switch {
	case b.text != "" && b.html != "":
		var inner bytes.Buffer
		alt := b.newWriter(&inner)
		b.writeAlternativeParts(alt)
		alt.Close()
		hdr := textproto.MIMEHeader{}
		hdr.Set("Content-Type", fmt.Sprintf("multipart/alternative; boundary=%q", alt.Boundary()))
		pw, _ := mw.CreatePart(hdr)
		pw.Write(inner.Bytes())
	case b.html != "":
		b.writePart(mw, "text/html", b.html)
	case b.text != "":
		b.writePart(mw, "text/plain", b.text)
	}
}

func (b *MailBuilder) writeAlternativeParts(mw *multipart.Writer) {
	b.writePart(mw, "text/plain", b.text)
	b.writePart(mw, "text/html", b.html)
}

func (b *MailBuilder) charset() string {
	if b.latin1 {
		return "iso-8859-1"
	}
	return "utf-8"
}

func (b *MailBuilder) transferEncoding() string {
	if b.qp {
		return "quoted-printable"
	}
	return "8bit"
}

func (b *MailBuilder) encodeBody(s string) []byte {
	raw := []byte(s)
	if b.latin1 {
		raw = toLatin1(s)
	}
	raw = bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	if !b.qp {
		return raw
	}
	var out bytes.Buffer
	w := quotedprintable.NewWriter(&out)
	w.Write(raw)
	w.Close()
	return out.Bytes()
}

func (b *MailBuilder) writePart(mw *multipart.Writer, ctype, body string) {
	hdr := textproto.MIMEHeader{}
	hdr.Set("Content-Type", ctype+"; charset="+b.charset())
	hdr.Set("Content-Transfer-Encoding", b.transferEncoding())
	pw, _ := mw.CreatePart(hdr)
	pw.Write(b.encodeBody(body))
}

func (b *MailBuilder) writeSingle(buf *bytes.Buffer, ctype, body string) {
	buf.WriteString("Content-Type: " + ctype + "; charset=" + b.charset() + "\r\n")
	buf.WriteString("Content-Transfer-Encoding: " + b.transferEncoding() + "\r\n\r\n")
	buf.Write(b.encodeBody(body))
	buf.WriteString("\r\n")
}

func (b *MailBuilder) encodeHeader(s string) string {
	if isASCII(s) {
		return s
	}
	if b.latin1 {
		return mime.QEncoding.Encode("iso-8859-1", string(toLatin1(s)))
	}
	return mime.QEncoding.Encode("utf-8", s)
}

func addrList(list []mail.Address) string {
	parts := make([]string, len(list))
	for i := range list {
		parts[i] = list[i].String()
	}
	return strings.Join(parts, ", ")
}

func writeBase64(w interface{ Write([]byte) (int, error) }, data []byte) {
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		w.Write([]byte(enc[:76] + "\r\n"))
		enc = enc[76:]
	}
	w.Write([]byte(enc + "\r\n"))
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// toLatin1 converte UTF-8 em ISO-8859-1 ("?" para o que não couber).
func toLatin1(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		if r < 0x100 {
			out = append(out, byte(r))
		} else {
			out = append(out, '?')
		}
	}
	return out
}

// HeaderKeys devolve os nomes de cabeçalho de uma mensagem gerada, em ordem
// alfabética (ajuda em asserções).
func HeaderKeys(raw []byte) ([]string, error) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m.Header))
	for k := range m.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}
