package mimex_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

func TestResolveInlineImagesRasterLimitsAndSVG(t *testing.T) {
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 1, 2, 3, 4}
	jpegBytes := []byte{0xff, 0xd8, 0xff, 0xe0, 5, 6, 7, 8}
	gifBytes := []byte("GIF89a\x01\x00\x01\x00")
	webpBytes := []byte("RIFF\x10\x00\x00\x00WEBPVP8 ")
	svgBytes := []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`)
	disguisedSVG := []byte(`  <?xml version="1.0"?><svg onload="alert(1)"></svg>`)
	pdfBytes := []byte("%PDF-1.4 documento")

	raw := testkit.NewMail().
		From("Banco", "cobranca@banco.example").
		Subject("QR Code e banners").
		HTML(`<p>Pague:</p>`+
			`<img src="cid:qr@banco.example" alt="qr">`+
			`<img src="CID:FOTO%40BANCO.EXAMPLE" alt="foto">`+
			`<img src="cid:anim@banco.example" alt="anim">`+
			`<img src="cid:hero@banco.example" alt="hero">`+
			`<img src="cid:qr@banco.example" alt="qr-rep">`+
			`<img src="cid:vec@banco.example" alt="svg">`+
			`<img src="cid:fake@banco.example" alt="falso">`+
			`<img src="cid:ausente@banco.example" alt="ausente">`).
		Inline("qr.png", "image/png", "qr@banco.example", pngBytes).
		Inline("foto.jpg", "image/jpeg", "foto@banco.example", jpegBytes).
		Inline("anim.gif", "image/gif", "anim@banco.example", gifBytes).
		Inline("hero.webp", "image/webp", "hero@banco.example", webpBytes).
		Inline("vec.svg", "image/svg+xml", "vec@banco.example", svgBytes).
		Inline("fake.png", "image/png", "fake@banco.example", disguisedSVG).
		Inline("sobra.png", "image/png", "sobra@banco.example", pngBytes).
		Attach("fatura.pdf", "application/pdf", pdfBytes).
		Bytes()

	parsed, imgs, err := mimex.ParseWithInlineImages(context.Background(), bytes.NewReader(raw), mimex.DefaultLimits())
	testkit.Must(t, err)

	sanitized := mimex.SanitizeHTML(parsed.HTML)
	resolved, used := mimex.ResolveInlineImages(sanitized, imgs)

	wantPNG := "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes)
	wantJPEG := "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(jpegBytes)
	wantGIF := "data:image/gif;base64," + base64.StdEncoding.EncodeToString(gifBytes)
	wantWebP := "data:image/webp;base64," + base64.StdEncoding.EncodeToString(webpBytes)

	if strings.Count(resolved, wantPNG) != 2 {
		t.Errorf("PNG inline deveria aparecer 2 vezes: %s", resolved)
	}
	for _, want := range []string{wantJPEG, wantGIF, wantWebP} {
		if !strings.Contains(resolved, want) {
			t.Errorf("faltou imagem embutida %q em %s", want, resolved)
		}
	}
	if strings.Contains(strings.ToLower(resolved), "svg+xml") || strings.Contains(strings.ToLower(resolved), "<svg") || strings.Contains(strings.ToLower(resolved), "cid:") {
		t.Errorf("SVG ou cid: não resolvido vazou no HTML: %s", resolved)
	}

	for _, cid := range []string{"qr@banco.example", "foto@banco.example", "anim@banco.example", "hero@banco.example"} {
		if !used[cid] {
			t.Errorf("CID %q deveria estar marcado como usado", cid)
		}
	}
	for _, cid := range []string{"vec@banco.example", "fake@banco.example", "sobra@banco.example", "ausente@banco.example"} {
		if used[cid] {
			t.Errorf("CID %q não deveria estar marcado como usado", cid)
		}
	}
}

func TestResolveInlineImagesSizeCaps(t *testing.T) {
	// 1. Acima de 2 MiB por imagem é rejeitada, mas imagem válida seguinte passa.
	over2MiB := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte("A"), mimex.MaxInlineImageBytes)...)
	smallPNG := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 9, 9}

	rawOver := testkit.NewMail().
		HTML(`<img src="cid:grande@banco.example" alt="g"><img src="cid:peq@banco.example" alt="p">`).
		Inline("grande.png", "image/png", "grande@banco.example", over2MiB).
		Inline("peq.png", "image/png", "peq@banco.example", smallPNG).
		Bytes()

	p1, imgs1, err := mimex.ParseWithInlineImages(context.Background(), bytes.NewReader(rawOver), mimex.DefaultLimits())
	testkit.Must(t, err)
	out1, used1 := mimex.ResolveInlineImages(mimex.SanitizeHTML(p1.HTML), imgs1)
	if used1["grande@banco.example"] {
		t.Fatal("imagem > 2 MiB não poderia ser embutida")
	}
	if !used1["peq@banco.example"] || !strings.Contains(out1, "data:image/png;base64,") {
		t.Fatalf("imagem pequena após rejeitada deveria ser embutida: %v %s", used1, out1)
	}

	// 2. Teto total de 6 MiB por e-mail: 3 imagens de 2 MiB entram; a 4ª não.
	exact2MiB := make([]byte, mimex.MaxInlineImageBytes)
	copy(exact2MiB, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})

	rawTotal := testkit.NewMail().
		HTML(`<img src="cid:i1@e.example"><img src="cid:i2@e.example"><img src="cid:i3@e.example"><img src="cid:i4@e.example">`).
		Inline("i1.png", "image/png", "i1@e.example", exact2MiB).
		Inline("i2.png", "image/png", "i2@e.example", exact2MiB).
		Inline("i3.png", "image/png", "i3@e.example", exact2MiB).
		Inline("i4.png", "image/png", "i4@e.example", smallPNG).
		Bytes()

	p2, imgs2, err := mimex.ParseWithInlineImages(context.Background(), bytes.NewReader(rawTotal), mimex.DefaultLimits())
	testkit.Must(t, err)
	_, used2 := mimex.ResolveInlineImages(mimex.SanitizeHTML(p2.HTML), imgs2)
	if !used2["i1@e.example"] || !used2["i2@e.example"] || !used2["i3@e.example"] {
		t.Fatalf("3 imagens de 2 MiB (6 MiB total) deveriam ser aceitas: %v", used2)
	}
	if used2["i4@e.example"] {
		t.Fatalf("4ª imagem acima do teto de 6 MiB não deveria ser aceita: %v", used2)
	}
}
