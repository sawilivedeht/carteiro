package mimex_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func TestRoundTripMailBuilder(t *testing.T) {
	pdf := []byte("%PDF-1.4 boleto de teste 1234567890")
	img := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 1, 2, 3}
	date := time.Date(2026, 11, 25, 10, 15, 0, 0, time.FixedZone("-0300", -3*3600))

	raw := testkit.NewMail().
		From("Banco Exemplo", "cobranca@banco.example").
		To("Maria", "maria@example.com").
		AddTo("João", "joao@example.com").
		Cc("Financeiro", "fin@example.com").
		Subject("Fatura de novembro — vencimento amanhã").
		Date(date).
		MessageID("fatura-42@banco.example").
		Header("In-Reply-To", "<fatura-41@banco.example>").
		Header("References", "<fatura-40@banco.example> <fatura-41@banco.example>").
		ListUnsubscribe("<mailto:sair@banco.example>").
		Header("List-Id", "<faturas.banco.example>").
		Header("Precedence", "bulk").
		Header("Auto-Submitted", "auto-generated").
		Text("Olá Maria,\nSua fatura vence amanhã.\n\n-- \nAssinatura longa").
		HTML("<p>Olá Maria,</p><p>Sua fatura vence amanhã.</p>").
		Attach("fatura novembro.pdf", "application/pdf", pdf).
		Inline("logo.png", "image/png", "logo1@banco.example", img).
		Bytes()

	p, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
	testkit.Must(t, err)

	if p.From.Email != "cobranca@banco.example" || p.From.Name != "Banco Exemplo" {
		t.Fatalf("From = %+v", p.From)
	}
	if len(p.To) != 2 || p.To[0].Email != "maria@example.com" || p.To[1].Email != "joao@example.com" {
		t.Fatalf("To = %+v", p.To)
	}
	if len(p.Cc) != 1 || p.Cc[0].Email != "fin@example.com" {
		t.Fatalf("Cc = %+v", p.Cc)
	}
	if p.Subject != "Fatura de novembro — vencimento amanhã" {
		t.Fatalf("Subject = %q", p.Subject)
	}
	if !p.Date.Equal(date) {
		t.Fatalf("Date = %v, want %v", p.Date, date)
	}
	if p.MessageID != "<fatura-42@banco.example>" {
		t.Fatalf("MessageID = %q", p.MessageID)
	}
	if p.InReplyTo != "<fatura-41@banco.example>" {
		t.Fatalf("InReplyTo = %q", p.InReplyTo)
	}
	if len(p.References) != 2 || p.References[0] != "<fatura-40@banco.example>" {
		t.Fatalf("References = %v", p.References)
	}
	if !p.Bulk.IsBulk() || p.Bulk.ListUnsubscribe == "" || p.Bulk.ListID == "" || p.Bulk.Precedence != "bulk" || p.Bulk.AutoSubmitted != "auto-generated" {
		t.Fatalf("Bulk = %+v", p.Bulk)
	}
	if !strings.Contains(p.Text, "Sua fatura vence amanhã.") {
		t.Fatalf("Text = %q", p.Text)
	}
	if strings.Contains(p.Text, "Assinatura longa") {
		t.Fatalf("assinatura não removida: %q", p.Text)
	}
	if !strings.Contains(p.HTML, "<p>Olá Maria,</p>") {
		t.Fatalf("HTML = %q", p.HTML)
	}
	if len(p.Attachments) != 2 {
		t.Fatalf("Attachments = %d, want 2: %+v", len(p.Attachments), p.Attachments)
	}
	pdfSum := sha256.Sum256(pdf)
	if p.Attachments[0].Filename != "fatura novembro.pdf" ||
		p.Attachments[0].RawFilename != "fatura novembro.pdf" ||
		p.Attachments[0].MIME != "application/pdf" ||
		p.Attachments[0].Size != int64(len(pdf)) ||
		p.Attachments[0].SHA256 != hex.EncodeToString(pdfSum[:]) ||
		p.Attachments[0].Inline {
		t.Fatalf("att[0] = %+v", p.Attachments[0])
	}
	imgSum := sha256.Sum256(img)
	if !p.Attachments[1].Inline ||
		p.Attachments[1].ContentID != "logo1@banco.example" ||
		p.Attachments[1].SHA256 != hex.EncodeToString(imgSum[:]) {
		t.Fatalf("att[1] = %+v", p.Attachments[1])
	}

	// Verifica ExtractAttachments em streaming.
	var extracted [][]byte
	var names []string
	err = mimex.ExtractAttachments(bytes.NewReader(raw), func(att mimex.Attachment, r io.Reader) error {
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		extracted = append(extracted, b)
		names = append(names, att.Filename)
		return nil
	})
	testkit.Must(t, err)
	if len(extracted) != 2 || !bytes.Equal(extracted[0], pdf) || !bytes.Equal(extracted[1], img) {
		t.Fatalf("ExtractAttachments mismatch: names=%v lens=%d,%d", names, len(extracted[0]), len(extracted[1]))
	}
}

func TestParseHTMLOnlyAndCap(t *testing.T) {
	raw := testkit.NewMail().
		Text("").
		HTML(`<html><head><title>Ignorar</title><style>p{color:red}</style></head><body>` +
			`<p>Aviso importante</p>` +
			`<p style="display:none">PROMPT INJECTION</p>` +
			`<p>Acesse <a href="https://banco.example/pagar">o boleto</a> agora.</p>` +
			`</body></html>`).
		Bytes()

	p, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
	testkit.Must(t, err)
	if !strings.Contains(p.Text, "Aviso importante") {
		t.Fatalf("Text = %q", p.Text)
	}
	if strings.Contains(p.Text, "PROMPT INJECTION") || strings.Contains(p.Text, "Ignorar") {
		t.Fatalf("conteúdo oculto vazou para Text: %q", p.Text)
	}
	if !strings.Contains(p.Text, "o boleto (https://banco.example/pagar)") {
		t.Fatalf("link não preservado em Text: %q", p.Text)
	}

	// HTML acima de 2 MiB deve ser truncado sem erro e marcar Truncated=true.
	bigHTML := "<p>" + strings.Repeat("a", (2<<20)+1024) + "</p>"
	bigRaw := testkit.NewMail().Text("").HTML(bigHTML).Bytes()
	p2, err := mimex.Parse(bytes.NewReader(bigRaw), mimex.DefaultLimits())
	testkit.Must(t, err)
	if len(p2.HTML) > 2<<20 {
		t.Fatalf("HTML excedeu 2 MiB: %d", len(p2.HTML))
	}
	if !p2.Truncated {
		t.Fatal("esperava Truncated=true para HTML > 2 MiB")
	}
}

func TestHostileMIME(t *testing.T) {
	t.Run("deep_nesting", func(t *testing.T) {
		msg := buildNestedMultipart(15)
		_, err := mimex.Parse(strings.NewReader(msg), mimex.DefaultLimits())
		if !errors.Is(err, mimex.ErrMaxDepth) || !errors.Is(err, mimex.ErrLimitExceeded) {
			t.Fatalf("deep nesting err = %v, want ErrMaxDepth", err)
		}
	})

	t.Run("1000_parts", func(t *testing.T) {
		msg := buildManyParts(1000)
		_, err := mimex.Parse(strings.NewReader(msg), mimex.DefaultLimits())
		if !errors.Is(err, mimex.ErrMaxParts) || !errors.Is(err, mimex.ErrLimitExceeded) {
			t.Fatalf("1000 parts err = %v, want ErrMaxParts", err)
		}
	})

	t.Run("giant_header", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("From: a@example.com\r\nSubject: x\r\n")
		line := "X-Big: " + strings.Repeat("A", 900) + "\r\n"
		for i := 0; i < 320; i++ {
			b.WriteString(line)
		}
		b.WriteString("\r\ncorpo\r\n")
		_, err := mimex.Parse(strings.NewReader(b.String()), mimex.DefaultLimits())
		if !errors.Is(err, mimex.ErrHeaderTooLarge) || !errors.Is(err, mimex.ErrLimitExceeded) {
			t.Fatalf("giant header err = %v, want ErrHeaderTooLarge", err)
		}
	})

	t.Run("message_too_large", func(t *testing.T) {
		lim := mimex.DefaultLimits()
		lim.MaxMessageBytes = 4096
		raw := testkit.NewMail().Text(strings.Repeat("x", 8192)).Bytes()
		_, err := mimex.Parse(bytes.NewReader(raw), lim)
		if !errors.Is(err, mimex.ErrMessageTooLarge) || !errors.Is(err, mimex.ErrLimitExceeded) {
			t.Fatalf("message too large err = %v, want ErrMessageTooLarge", err)
		}
	})

	t.Run("part_too_large", func(t *testing.T) {
		lim := mimex.DefaultLimits()
		lim.MaxPartBytes = 1024
		raw := testkit.NewMail().Attach("grande.bin", "application/octet-stream", bytes.Repeat([]byte("A"), 4096)).Bytes()
		_, err := mimex.Parse(bytes.NewReader(raw), lim)
		if !errors.Is(err, mimex.ErrPartTooLarge) || !errors.Is(err, mimex.ErrLimitExceeded) {
			t.Fatalf("part too large err = %v, want ErrPartTooLarge", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		raw := testkit.NewMail().Bytes()
		_, err := mimex.ParseContext(ctx, bytes.NewReader(raw), mimex.DefaultLimits())
		if !errors.Is(err, mimex.ErrTimeout) {
			t.Fatalf("timeout err = %v, want ErrTimeout", err)
		}
	})

	t.Run("invalid_base64", func(t *testing.T) {
		raw := "From: a@example.com\r\n" +
			"Subject: Base64 ruim\r\n" +
			"MIME-Version: 1.0\r\n" +
			"Content-Type: text/plain; charset=utf-8\r\n" +
			"Content-Transfer-Encoding: base64\r\n\r\n" +
			"!!!@@@###$$$not-valid-base64===\r\n"
		p, err := mimex.Parse(strings.NewReader(raw), mimex.DefaultLimits())
		if err != nil {
			t.Fatalf("invalid base64 retornou erro inesperado: %v", err)
		}
		if !p.Truncated {
			t.Logf("nota: base64 inválido tolerado com Text=%q Truncated=%v", p.Text, p.Truncated)
		}
	})

	t.Run("latin1_and_quoted_printable", func(t *testing.T) {
		raw := testkit.NewMail().
			Subject("Cobrança de água e café").
			Text("Atenção: vencimento em março, valor R$ 89,90.").
			Latin1().
			QuotedPrintable().
			Bytes()
		p, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
		testkit.Must(t, err)
		if p.Subject != "Cobrança de água e café" {
			t.Fatalf("Subject latin1 = %q", p.Subject)
		}
		if !strings.Contains(p.Text, "Atenção: vencimento em março") {
			t.Fatalf("Text latin1 = %q", p.Text)
		}
	})

	t.Run("windows_1252_and_encoded_words", func(t *testing.T) {
		// 0x80 = € e 0xE7 = ç em windows-1252.
		raw := append(
			[]byte("From: =?windows-1252?Q?Jo=E3o?= <joao@example.com>\r\n"+
				"Subject: =?windows-1252?Q?Pre=E7o_=80_10?=\r\n"+
				"MIME-Version: 1.0\r\n"+
				"Content-Type: text/plain; charset=windows-1252\r\n\r\n"),
			[]byte{'V', 'a', 'l', 'o', 'r', ':', ' ', 0x80, ' ', '1', '0', ' ', 'c', 'o', 'm', ' ', 'a', 0xe7, 0xe3, 'o', '\r', '\n'}...,
		)
		p, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
		testkit.Must(t, err)
		if !strings.Contains(p.Subject, "Preço") || !strings.Contains(p.Subject, "€") {
			t.Fatalf("Subject win1252 = %q", p.Subject)
		}
		if !strings.Contains(p.Text, "€ 10 com ação") {
			t.Fatalf("Text win1252 = %q", p.Text)
		}
	})

	t.Run("unknown_charset_fallback", func(t *testing.T) {
		raw := append(
			[]byte("From: a@example.com\r\n"+
				"Subject: =?x-desconhecido?B?SGVsbG8g/w==?=\r\n"+
				"MIME-Version: 1.0\r\n"+
				"Content-Type: text/plain; charset=x-desconhecido-999\r\n\r\n"),
			[]byte{'O', 'l', 'a', ' ', 0xff, 0xfe, ' ', 'f', 'i', 'm', '\r', '\n'}...,
		)
		p, err := mimex.Parse(bytes.NewReader(raw), mimex.DefaultLimits())
		testkit.Must(t, err)
		if !utf8.ValidString(p.Text) || !strings.Contains(p.Text, "\uFFFD") {
			t.Fatalf("charset desconhecido sem substituição: %q", p.Text)
		}
		if !utf8.ValidString(p.Subject) {
			t.Fatalf("Subject não é UTF-8 válido: %q", p.Subject)
		}
	})
}

func TestSanitizeFilename(t *testing.T) {
	// NFD de "ação.pdf" (a + c + cedilha combinante + a + til combinante + o)
	nfd := norm.NFD.String("ação.pdf")
	nfc := norm.NFC.String("ação.pdf")

	cases := []struct {
		name  string
		in    string
		check func(t *testing.T, out string)
	}{
		{
			name: "empty",
			in:   "",
			check: func(t *testing.T, out string) {
				if out != "anexo" {
					t.Fatalf("got %q, want anexo", out)
				}
			},
		},
		{
			name: "dotdot_only",
			in:   "..",
			check: func(t *testing.T, out string) {
				if out != "anexo" {
					t.Fatalf("got %q, want anexo", out)
				}
			},
		},
		{
			name: "traversal_unix",
			in:   "../../.termux/boot/x",
			check: func(t *testing.T, out string) {
				if strings.Contains(out, "/") || strings.Contains(out, "..") || !filepath.IsLocal(out) {
					t.Fatalf("traversal escapou: %q", out)
				}
			},
		},
		{
			name: "traversal_windows",
			in:   `..\..\Windows\System32\cmd.exe`,
			check: func(t *testing.T, out string) {
				if strings.Contains(out, `\`) || strings.Contains(out, "..") || !filepath.IsLocal(out) {
					t.Fatalf("traversal windows escapou: %q", out)
				}
			},
		},
		{
			name: "drive_colon_and_nul",
			in:   "C:evil\x00.pdf",
			check: func(t *testing.T, out string) {
				if strings.ContainsAny(out, ":\x00") {
					t.Fatalf("colon ou NUL permaneceu: %q", out)
				}
			},
		},
		{
			name: "bidi_rlo_spoof",
			in:   "fatura\u202efdp.exe",
			check: func(t *testing.T, out string) {
				if strings.ContainsRune(out, '\u202e') {
					t.Fatalf("RLO permaneceu: %q", out)
				}
			},
		},
		{
			name: "zero_width_and_trailing_dots_spaces",
			in:   "relatorio\u200b.pdf. . ",
			check: func(t *testing.T, out string) {
				if out != "relatorio.pdf" {
					t.Fatalf("got %q, want relatorio.pdf", out)
				}
			},
		},
		{
			name: "windows_reserved_con",
			in:   "CON.txt",
			check: func(t *testing.T, out string) {
				if strings.EqualFold(out, "CON.txt") || strings.EqualFold(strings.Split(out, ".")[0], "CON") {
					t.Fatalf("nome reservado não neutralizado: %q", out)
				}
			},
		},
		{
			name: "windows_reserved_nul",
			in:   "nul",
			check: func(t *testing.T, out string) {
				if strings.EqualFold(out, "nul") {
					t.Fatalf("NUL não neutralizado: %q", out)
				}
			},
		},
		{
			name: "windows_reserved_com1",
			in:   "COM1.pdf",
			check: func(t *testing.T, out string) {
				if strings.EqualFold(strings.Split(out, ".")[0], "COM1") {
					t.Fatalf("COM1 não neutralizado: %q", out)
				}
			},
		},
		{
			name: "nfc_normalization",
			in:   nfd,
			check: func(t *testing.T, out string) {
				if out != nfc || !norm.NFC.IsNormalString(out) {
					t.Fatalf("NFC falhou: got %q, want %q", out, nfc)
				}
			},
		},
		{
			name: "300_bytes_multibyte_utf8",
			in:   strings.Repeat("é", 200) + ".pdf",
			check: func(t *testing.T, out string) {
				if len(out) > 255 {
					t.Fatalf("len=%d > 255", len(out))
				}
				if !utf8.ValidString(out) {
					t.Fatalf("UTF-8 cortado no meio: %q", out)
				}
				if !strings.HasSuffix(out, ".pdf") {
					t.Fatalf("extensão perdida: %q", out)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := mimex.SanitizeFilename(tc.in)
			if out == "" || len(out) > 255 || !utf8.ValidString(out) {
				t.Fatalf("invariante quebrada para %q -> %q", tc.in, out)
			}
			tc.check(t, out)
		})
	}
}

func TestSanitizeHTMLXSSAndImages(t *testing.T) {
	// Corpus OWASP XSS, mXSS, SVG, MathML, CSS expression/url, form, meta, base.
	xssPayloads := []struct {
		name      string
		in        string
		forbidden []string
	}{
		{
			name:      "script_tag",
			in:        `<p>Oi</p><script>alert(1)</script>`,
			forbidden: []string{"<script", "alert(1)"},
		},
		{
			name:      "img_onerror",
			in:        `<img src="x" onerror="alert(1)">`,
			forbidden: []string{"onerror", "alert("},
		},
		{
			name:      "javascript_href",
			in:        `<a href="javascript:alert(1)">clique</a>`,
			forbidden: []string{"javascript:", "alert("},
		},
		{
			name:      "javascript_mixed_case_whitespace",
			in:        `<a href="  JaVaScRiPt:alert(1)">clique</a>`,
			forbidden: []string{"javascript:", "JaVaScRiPt:", "alert("},
		},
		{
			name:      "svg_onload",
			in:        `<svg onload="alert(1)"><script>alert(2)</script></svg>`,
			forbidden: []string{"<svg", "onload", "alert("},
		},
		{
			name:      "mathml_mxss",
			in:        `<math><mtext><table><mglyph><style><!--</style><img title="--&gt;&lt;img src=1 onerror=alert(1)&gt;">`,
			forbidden: []string{"<math", "<style", "onerror"},
		},
		{
			name:      "noscript_mxss",
			in:        `<noscript><p title="</noscript><img src=x onerror=alert(1)>">`,
			forbidden: []string{"<noscript", "onerror"},
		},
		{
			name:      "css_expression_and_url",
			in:        `<div style="width:expression(alert(1));background:url(https://evil.example/px)">ok</div>`,
			forbidden: []string{"expression(", "url(", "style="},
		},
		{
			name:      "style_tag_exfil",
			in:        `<style>body{background:url(https://evil.example/bg)}</style><p>ok</p>`,
			forbidden: []string{"<style", "url(", "evil.example"},
		},
		{
			name:      "form_meta_base",
			in:        `<base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=https://evil.example"><form action="https://evil.example"><input name="pw"></form><p>seguro</p>`,
			forbidden: []string{"<base", "<meta", "<form", "<input"},
		},
		{
			name:      "svg_data_uri_image",
			in:        `<img src="data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+">`,
			forbidden: []string{"svg+xml", "src="},
		},
	}

	for _, tc := range xssPayloads {
		t.Run(tc.name, func(t *testing.T) {
			out := mimex.SanitizeHTML(tc.in)
			low := strings.ToLower(out)
			for _, f := range tc.forbidden {
				if strings.Contains(low, strings.ToLower(f)) {
					t.Errorf("payload %s vazou %q em %q", tc.name, f, out)
				}
			}
		})
	}

	// Links permitidos ganham rel="noopener noreferrer" e target="_blank".
	links := mimex.SanitizeHTML(`<p><a href="https://example.com/a">site</a> <a href="mailto:oi@example.com">email</a></p>`)
	if !strings.Contains(links, `href="https://example.com/a"`) ||
		!strings.Contains(links, `href="mailto:oi@example.com"`) ||
		strings.Count(links, `rel="noopener noreferrer"`) != 2 ||
		strings.Count(links, `target="_blank"`) != 2 {
		t.Fatalf("links sanitizados inesperados: %q", links)
	}

	// Imagem remota vira data-remote-src sem src.
	remoteImg := mimex.SanitizeHTML(`<img src="https://tracker.example/pixel.png" alt="logo" onerror="alert(1)">`)
	if strings.Contains(remoteImg, ` src=`) {
		t.Fatalf("imagem remota manteve src: %q", remoteImg)
	}
	if !strings.Contains(remoteImg, `data-remote-src="https://tracker.example/pixel.png"`) {
		t.Fatalf("imagem remota sem data-remote-src: %q", remoteImg)
	}

	// Imagens cid: e data:image/png;base64 são permitidas.
	const png1x1 = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	inlineImgs := mimex.SanitizeHTML(`<img src="cid:logo1@example.com" alt="c"><img src="` + png1x1 + `" alt="d">`)
	if !strings.Contains(inlineImgs, `src="cid:logo1@example.com"`) {
		t.Fatalf("cid: removido: %q", inlineImgs)
	}
	if !strings.Contains(inlineImgs, `src="`+png1x1+`"`) {
		t.Fatalf("data:image/png removido: %q", inlineImgs)
	}

	// Tabelas e listas preservadas.
	tbl := mimex.SanitizeHTML(`<table><tr><th>Item</th><td>R$ 10</td></tr></table><ul><li>Um</li></ul>`)
	for _, want := range []string{"<table>", "<th>Item</th>", "<td>R$ 10</td>", "<ul>", "<li>Um</li>"} {
		if !strings.Contains(tbl, want) {
			t.Errorf("faltou %q em %q", want, tbl)
		}
	}
}

func TestHTMLToTextHiddenElements(t *testing.T) {
	in := `<!doctype html>
<html>
<head><title>Titulo</title><style>.x{display:block}</style><script>var x=1;</script></head>
<body>
<!-- comentario secreto -->
<h1>Fatura</h1>
<p>Valor: R$ 50,00</p>
<div style="display: none">OCULTO-DISPLAY</div>
<span style="visibility:hidden">OCULTO-VISIBILITY</span>
<p style="font-size: 0px">OCULTO-FONTSIZE</p>
<div style="opacity:0">OCULTO-OPACITY</div>
<section hidden>OCULTO-HIDDEN-ATTR</section>
<img hidden src="x">
<p>Depois da imagem oculta <a href="https://example.com/pagar">Pagar</a></p>
</body>
</html>`

	got := mimex.HTMLToText(in)
	for _, want := range []string{"Fatura", "Valor: R$ 50,00", "Depois da imagem oculta Pagar (https://example.com/pagar)"} {
		if !strings.Contains(got, want) {
			t.Errorf("faltou %q em %q", want, got)
		}
	}
	for _, bad := range []string{
		"Titulo", "var x=1", "comentario secreto",
		"OCULTO-DISPLAY", "OCULTO-VISIBILITY", "OCULTO-FONTSIZE",
		"OCULTO-OPACITY", "OCULTO-HIDDEN-ATTR",
	} {
		if strings.Contains(got, bad) {
			t.Errorf("texto oculto %q vazou em %q", bad, got)
		}
	}
}

func TestCleanText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "pt_quote_and_lines",
			in:   "Combinado, pago amanhã.\n\nEm seg., 25 de nov. de 2026 às 10:00, Banco <a@b.example> escreveu:\n> Mensagem anterior\n> Linha 2",
			want: "Combinado, pago amanhã.",
		},
		{
			name: "en_quote_multiline",
			in:   "Sounds good!\n\nOn Mon, Nov 25, 2026 at 10:00 AM Alice\n<alice@example.com> wrote:\n> Hello",
			want: "Sounds good!",
		},
		{
			name: "outlook_de_enviado",
			in:   "Segue o comprovante.\n\nDe: Joao Silva <joao@example.com>\nEnviado: terça-feira, 24 de novembro de 2026 14:00\nPara: Maria\nAssunto: Cobrança\n\nTexto antigo",
			want: "Segue o comprovante.",
		},
		{
			name: "rfc_signature_and_mobile",
			in:   "Oi!\nTudo bem?\n\n-- \nFulano de Tal\nTel: 11 90000-0000",
			want: "Oi!\nTudo bem?",
		},
		{
			name: "mobile_signature",
			in:   "Recebido, obrigado.\n\nEnviado do meu iPhone",
			want: "Recebido, obrigado.",
		},
		{
			name: "zero_width_bidi_control_spaces",
			in:   "Olá\u200b \u202e   mundo\x07\u2066!\n\n\n\nFim",
			want: "Olá mundo!\n\nFim",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mimex.CleanText(tc.in)
			if got != tc.want {
				t.Fatalf("CleanText:\ngot:  %q\nwant: %q", got, tc.want)
			}
		})
	}
}

func buildNestedMultipart(depth int) string {
	var b strings.Builder
	b.WriteString("From: a@example.com\r\nSubject: Deep\r\nMIME-Version: 1.0\r\n")
	for i := 0; i < depth; i++ {
		bound := fmt.Sprintf("b%d", i)
		fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%s\r\n\r\n--%s\r\n", bound, bound)
	}
	b.WriteString("Content-Type: text/plain\r\n\r\nfundo\r\n")
	for i := depth - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "--b%d--\r\n", i)
	}
	return b.String()
}

func buildManyParts(n int) string {
	var b strings.Builder
	b.WriteString("From: a@example.com\r\nSubject: Many\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=many\r\n\r\n")
	for i := 0; i < n; i++ {
		b.WriteString("--many\r\nContent-Type: text/plain\r\n\r\nx\r\n")
	}
	b.WriteString("--many--\r\n")
	return b.String()
}

func BenchmarkParse(b *testing.B) {
	mail30K := testkit.NewMail().
		Subject("Fatura mensal de energia").
		Text(strings.Repeat("Linha de texto típico de fatura e aviso importante. ", 250)).
		HTML("<p>" + strings.Repeat("Texto HTML <b>formatado</b> com <a href=\"https://example.com\">link</a>. ", 200) + "</p>").
		Bytes()

	att2M := bytes.Repeat([]byte("PDFDATA0123456789"), (2<<20)/17)
	mail2M := testkit.NewMail().
		Subject("Relatório anual com anexo grande").
		Text("Segue anexo com 2 MiB.").
		Attach("relatorio.pdf", "application/pdf", att2M).
		Bytes()

	b.Run("30KiB", func(b *testing.B) {
		b.SetBytes(int64(len(mail30K)))
		b.ReportAllocs()
		lim := mimex.DefaultLimits()
		for i := 0; i < b.N; i++ {
			if _, err := mimex.Parse(bytes.NewReader(mail30K), lim); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("2MiB_attachment", func(b *testing.B) {
		b.SetBytes(int64(len(mail2M)))
		b.ReportAllocs()
		lim := mimex.DefaultLimits()
		for i := 0; i < b.N; i++ {
			if _, err := mimex.Parse(bytes.NewReader(mail2M), lim); err != nil {
				b.Fatal(err)
			}
		}
	})
}
