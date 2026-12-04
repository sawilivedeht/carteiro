package mimex_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/carteiro-app/carteiro/internal/mimex"
	"github.com/carteiro-app/carteiro/internal/testkit"
)

// A mesma imagem citada centenas de vezes não pode multiplicar a saída: cada
// repetição conta no teto de 6 MiB por e-mail (antes, 400 cópias de 2 MiB
// davam mais de 1 GiB de HTML e derrubavam o daemon).
func TestResolveInlineImagesRepeatedCIDCountsTowardTotal(t *testing.T) {
	img := make([]byte, mimex.MaxInlineImageBytes)
	copy(img, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	raw := testkit.NewMail().
		HTML(strings.Repeat(`<img src="cid:a@e.example">`, 400)).
		Inline("a.png", "image/png", "a@e.example", img).
		Bytes()
	p, imgs, err := mimex.ParseWithInlineImages(context.Background(), bytes.NewReader(raw), mimex.DefaultLimits())
	testkit.Must(t, err)
	out, used := mimex.ResolveInlineImages(mimex.SanitizeHTML(p.HTML), imgs)
	if !used["a@e.example"] {
		t.Fatal("a imagem deveria ser embutida ao menos uma vez")
	}
	if n := strings.Count(out, "data:image/png;base64,"); n != int(mimex.MaxInlineTotalBytes/mimex.MaxInlineImageBytes) {
		t.Fatalf("cópias embutidas = %d, esperava %d", n, mimex.MaxInlineTotalBytes/mimex.MaxInlineImageBytes)
	}
	if len(out) > 9<<20 {
		t.Fatalf("saída com %d bytes passou do teto", len(out))
	}
}
