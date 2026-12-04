package mimex_test

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/net/html"
	"golang.org/x/text/unicode/norm"

	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func FuzzParse(f *testing.F) {
	f.Add(testkit.NewMail().Bytes())
	f.Add(testkit.NewMail().HTML("<p>Oi</p>").Attach("a.pdf", "application/pdf", []byte("123")).Bytes())
	f.Add([]byte("From: a@b\r\nSubject: x\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\noi\r\n--b--"))
	f.Add([]byte("Content-Type: text/plain; charset=x-unknown\r\n\r\n\xff\xfe"))
	f.Add([]byte("Content-Transfer-Encoding: base64\r\n\r\n!!!invalid!!!"))
	f.Add([]byte(""))

	lim := mimex.DefaultLimits()
	lim.MaxMessageBytes = 1 << 20
	lim.MaxPartBytes = 256 << 10
	lim.MaxParts = 64

	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := mimex.Parse(bytes.NewReader(data), lim)
		if err != nil {
			return
		}
		if !utf8.ValidString(p.Text) {
			t.Fatalf("Text não é UTF-8 válido")
		}
		if !utf8.ValidString(p.Subject) {
			t.Fatalf("Subject não é UTF-8 válido")
		}
		for _, a := range p.Attachments {
			if a.Filename == "" || len(a.Filename) > 255 || !utf8.ValidString(a.Filename) {
				t.Fatalf("anexo com nome inválido: %q", a.Filename)
			}
		}
	})
}

func FuzzSanitizeFilename(f *testing.F) {
	for _, s := range []string{
		"", ".", "..", "../etc/passwd", `..\..\cmd.exe`, "CON.txt", "NUL",
		"fatura\u202efdp.exe", "a\x00b", "ação.pdf", norm.NFD.String("ação.pdf"),
		strings.Repeat("é", 200) + ".pdf", "   ...  ", "C:stream:data",
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := mimex.SanitizeFilename(in)
		if out == "" {
			t.Fatalf("saída vazia para %q", in)
		}
		if len(out) > 255 {
			t.Fatalf("len=%d > 255 para %q -> %q", len(out), in, out)
		}
		if !utf8.ValidString(out) {
			t.Fatalf("UTF-8 inválido para %q -> %q", in, out)
		}
		if !norm.NFC.IsNormalString(out) {
			t.Fatalf("não está em NFC para %q -> %q", in, out)
		}
		if strings.ContainsAny(out, `/\:`+"\x00") || strings.Contains(out, "..") {
			t.Fatalf("caractere proibido em %q -> %q", in, out)
		}
		if strings.HasSuffix(out, ".") || strings.HasSuffix(out, " ") {
			t.Fatalf("termina com ponto/espaço: %q -> %q", in, out)
		}
		if !filepath.IsLocal(out) {
			t.Fatalf("filepath.IsLocal falso para %q -> %q", in, out)
		}
	})
}

func FuzzSanitizeHTML(f *testing.F) {
	for _, s := range []string{
		"",
		`<p>Olá <b>mundo</b></p>`,
		`<script>alert(1)</script>`,
		`<img src="https://evil.example/px.gif" onerror="alert(1)">`,
		`<a href="javascript:alert(1)">x</a>`,
		`<svg onload="alert(1)"><script>x</script></svg>`,
		`<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">`,
		`<div style="background:url(https://evil.example/a)">oi</div>`,
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := mimex.SanitizeHTML(in)
		z := html.NewTokenizer(strings.NewReader(out))
		for {
			tt := z.Next()
			if tt == html.ErrorToken {
				break
			}
			if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
				continue
			}
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			switch tag {
			case "script", "style", "svg", "math", "form", "meta", "base", "iframe", "object", "embed":
				t.Fatalf("tag proibida <%s> sobreviveu em %q", tag, out)
			}
			for _, a := range tok.Attr {
				k := strings.ToLower(a.Key)
				v := strings.ToLower(strings.TrimSpace(a.Val))
				if strings.HasPrefix(k, "on") || k == "style" {
					t.Fatalf("atributo proibido %s sobreviveu em %q", k, out)
				}
				if (k == "href" || k == "src" || k == "data-remote-src") &&
					(strings.HasPrefix(v, "javascript:") || strings.HasPrefix(v, "vbscript:")) {
					t.Fatalf("esquema proibido em %s=%q", k, a.Val)
				}
				if tag == "img" && k == "src" && (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) {
					t.Fatalf("imagem remota manteve src=%q", a.Val)
				}
			}
		}
	})
}

func FuzzHTMLToText(f *testing.F) {
	for _, s := range []string{
		"",
		`<p>Olá</p>`,
		`<div style="display:none">oculto</div><p>visível</p>`,
		`<a href="https://example.com">link</a>`,
		`<script>alert(1)</script><style>a{color:red}</style><p>ok</p>`,
		`<table><tr><td>a</td><td>b</td></tr></table>`,
		`<div hidden><span>dentro</div>fora`,
	} {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, in string) {
		out := mimex.HTMLToText(in)
		_ = mimex.CleanText(out)
	})
}
