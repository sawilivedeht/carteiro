package testkit

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

func TestTempDB(t *testing.T) {
	db := TempDB(t)
	var n int
	if err := db.Read.QueryRowContext(Context(t), `SELECT COUNT(*) FROM accounts`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("schema principal ausente: %v %d", err, n)
	}
}

func TestFakeClock(t *testing.T) {
	c := NewFakeClock(time.Time{})
	start := c.Now()
	a := c.After(time.Minute)
	b := c.After(time.Hour)
	if c.Waiters() != 2 {
		t.Fatalf("waiters = %d", c.Waiters())
	}
	c.Advance(30 * time.Second)
	select {
	case <-a:
		t.Fatal("disparou cedo")
	default:
	}
	c.Advance(30 * time.Second)
	select {
	case got := <-a:
		if !got.Equal(start.Add(time.Minute)) {
			t.Fatalf("instante %v", got)
		}
	default:
		t.Fatal("não disparou")
	}
	if c.Waiters() != 1 {
		t.Fatalf("waiters = %d", c.Waiters())
	}
	c.Set(start.Add(2 * time.Hour))
	<-b
	select {
	case <-c.After(0):
	default:
		t.Fatal("After(0) deveria disparar na hora")
	}
}

func TestMailPlainLatin1QP(t *testing.T) {
	raw := NewMail().
		Subject("Fatura de novembro: vence amanhã").
		Text("Olá, João! Pagamento até 26/11, à vista.").
		Latin1().QuotedPrintable().
		ListUnsubscribe("<mailto:sair@example.com>").
		Bytes()
	if !bytes.Contains(raw, []byte("\r\n")) {
		t.Fatal("sem CRLF")
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("List-Unsubscribe") != "<mailto:sair@example.com>" {
		t.Error("List-Unsubscribe ausente")
	}
	if _, err := m.Header.Date(); err != nil {
		t.Errorf("Date: %v", err)
	}
	if !strings.Contains(m.Header.Get("Content-Type"), "iso-8859-1") ||
		m.Header.Get("Content-Transfer-Encoding") != "quoted-printable" {
		t.Errorf("cabeçalhos: %v", m.Header)
	}
	dec := new(mime.WordDecoder)
	subj, err := dec.DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subj != "Fatura de novembro: vence amanhã" {
		t.Errorf("assunto %q %v", subj, err)
	}
	body, _ := io.ReadAll(quotedprintable.NewReader(m.Body))
	if !bytes.Contains(body, []byte{'J', 'o', 0xe3, 'o'}) {
		t.Errorf("corpo não está em Latin-1: %q", body)
	}
}

func TestMailMultipart(t *testing.T) {
	pdf := []byte("%PDF-1.4 falso")
	raw := NewMail().
		Text("texto").
		HTML("<p>html</p>").
		Attach("boleto.pdf", "application/pdf", pdf).
		Bytes()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("Content-Type %q %v", mt, err)
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var types []string
	var gotPDF []byte
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		ct, pp, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		types = append(types, ct)
		if ct == "multipart/alternative" {
			inner := multipart.NewReader(p, pp["boundary"])
			for {
				ip, err := inner.NextPart()
				if err != nil {
					break
				}
				ict, _, _ := mime.ParseMediaType(ip.Header.Get("Content-Type"))
				types = append(types, ict)
			}
		}
		if ct == "application/pdf" {
			if p.FileName() != "boleto.pdf" {
				t.Errorf("filename %q", p.FileName())
			}
			// O multipart.Reader não decodifica base64 de partes não-texto.
			b, _ := io.ReadAll(p)
			gotPDF = b
		}
	}
	want := "multipart/alternative,text/plain,text/html,application/pdf"
	if strings.Join(types, ",") != want {
		t.Fatalf("partes %v", types)
	}
	if len(gotPDF) == 0 {
		t.Fatal("anexo vazio")
	}
}

func TestReader(t *testing.T) {
	var calls int
	r := NewReader(100_000, 7)
	r.OnRead = func(int64) { calls++ }
	b, err := io.ReadAll(r)
	if err != nil || len(b) != 100_000 || calls == 0 {
		t.Fatalf("Reader: %d %v %d", len(b), err, calls)
	}
	b2, _ := io.ReadAll(NewReader(100_000, 7))
	if !bytes.Equal(b, b2) {
		t.Fatal("Reader não é determinístico")
	}
}
