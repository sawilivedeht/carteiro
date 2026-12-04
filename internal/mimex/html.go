package mimex

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/microcosm-cc/bluemonday"
	"golang.org/x/net/html"
)

// Teto de entrada para funções HTML contra entradas hostis muito grandes.
const maxHTMLSanitizeInput = 4 << 20

var (
	htmlPolicyOnce sync.Once
	htmlPolicy     *bluemonday.Policy

	safeHrefRe      = regexp.MustCompile(`(?i)^(https?://|mailto:)`)
	safeImgSrcRe    = regexp.MustCompile(`(?i)^(data:image/(png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=\s]+|cid:[^\s"'<>]+)$`)
	safeRemoteSrcRe = regexp.MustCompile(`(?i)^https?://[^\s"'<>]+$`)
	safeAttrTextRe  = regexp.MustCompile("^[^<>\"`]*$")
	safeDimRe       = regexp.MustCompile(`^[0-9]{1,4}(px|%)?$`)
	safeSpanRe      = regexp.MustCompile(`^[0-9]{1,3}$`)
	safeAlignRe     = regexp.MustCompile(`(?i)^(left|right|center|justify)$`)
	safeValignRe    = regexp.MustCompile(`(?i)^(top|middle|bottom|baseline)$`)
	cssCommentRe    = regexp.MustCompile(`/\*[^*]*\*+(?:[^/*][^*]*\*+)*/`)
)

func getHTMLPolicy() *bluemonday.Policy {
	htmlPolicyOnce.Do(func() {
		p := bluemonday.NewPolicy()

		// Formatação básica e estrutura de texto.
		p.AllowElements(
			"p", "br", "hr", "div", "span", "blockquote", "pre", "code",
			"b", "strong", "i", "em", "u", "s", "del", "ins",
			"sub", "sup", "small", "mark", "abbr", "cite", "q",
			"h1", "h2", "h3", "h4", "h5", "h6",
		)

		// Listas.
		p.AllowElements("ul", "ol", "li", "dl", "dt", "dd")

		// Tabelas.
		p.AllowElements("table", "thead", "tbody", "tfoot", "tr", "th", "td", "caption", "colgroup", "col")
		p.AllowAttrs("colspan", "rowspan").Matching(safeSpanRe).OnElements("th", "td")
		p.AllowAttrs("align").Matching(safeAlignRe).OnElements("table", "tr", "th", "td", "p", "div")
		p.AllowAttrs("valign").Matching(safeValignRe).OnElements("tr", "th", "td")
		p.AllowAttrs("width", "height").Matching(safeDimRe).OnElements("table", "th", "td", "col", "img")

		// Links: apenas http, https e mailto.
		p.AllowElements("a")
		p.AllowAttrs("href").Matching(safeHrefRe).OnElements("a")
		p.AllowAttrs("title").Matching(safeAttrTextRe).OnElements("a", "abbr")
		p.AllowURLSchemes("http", "https", "mailto", "cid")
		p.AllowDataURIImages()
		p.RequireNoFollowOnLinks(false)
		p.RequireNoReferrerOnLinks(true)
		p.AddTargetBlankToFullyQualifiedLinks(true)

		// Imagens: apenas src data: (raster) ou cid:, ou data-remote-src http(s).
		p.AllowElements("img")
		p.AllowAttrs("alt").Matching(safeAttrTextRe).OnElements("img")
		p.AllowAttrs("src").Matching(safeImgSrcRe).OnElements("img")
		p.AllowAttrs("data-remote-src").Matching(safeRemoteSrcRe).OnElements("img")

		htmlPolicy = p
	})
	return htmlPolicy
}

// SanitizeHTML filtra o HTML por uma política estrita de lista permitida:
//   - formatação básica, tabelas, listas;
//   - a[href] (http, https e mailto) com rel="noopener noreferrer" e target="_blank";
//   - img apenas com src data: (PNG/JPEG/GIF/WebP) ou cid:; imagens remotas
//     (http/https) viram data-remote-src sem src;
//   - sem style, form, meta, base, SVG, MathML nem atributos on*.
func SanitizeHTML(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) > maxHTMLSanitizeInput {
		raw = truncateUTF8(raw, maxHTMLSanitizeInput)
	}
	rewritten := rewriteRemoteImages(raw)
	sanitized := getHTMLPolicy().Sanitize(rewritten)
	return enforceLinkAttrs(sanitized)
}

// rewriteRemoteImages move img[src] remoto (http/https) para data-remote-src
// e descarta esquemas não permitidos antes do bluemonday.
func rewriteRemoteImages(raw string) string {
	z := html.NewTokenizer(strings.NewReader(raw))
	var out strings.Builder
	out.Grow(len(raw))

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken {
			tok := z.Token()
			if strings.EqualFold(tok.Data, "img") {
				tok.Attr = rewriteImgAttrs(tok.Attr)
				out.WriteString(tok.String())
				continue
			}
		}
		out.Write(z.Raw())
	}
	return out.String()
}

func rewriteImgAttrs(attrs []html.Attribute) []html.Attribute {
	out := make([]html.Attribute, 0, len(attrs))
	var remoteSrc string
	for _, a := range attrs {
		key := strings.ToLower(a.Key)
		switch key {
		case "data-remote-src":
			// Descarta data-remote-src fornecido pelo atacante; só nós criamos.
			continue
		case "src":
			val := strings.TrimSpace(a.Val)
			if isRemoteHTTPURL(val) {
				remoteSrc = val
				continue
			}
			if isAllowedInlineImgSrc(val) {
				out = append(out, html.Attribute{Key: "src", Val: val})
			}
		default:
			out = append(out, a)
		}
	}
	if remoteSrc != "" {
		out = append(out, html.Attribute{Key: "data-remote-src", Val: remoteSrc})
	}
	return out
}

func isRemoteHTTPURL(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "http" || scheme == "https") && u.Host != ""
}

func isAllowedInlineImgSrc(raw string) bool {
	return safeImgSrcRe.MatchString(raw)
}

// enforceLinkAttrs garante que todo <a href="..."> já sanitizado pelo
// bluemonday tenha rel="noopener noreferrer" e target="_blank".
func enforceLinkAttrs(sanitized string) string {
	if !strings.Contains(sanitized, "<a") && !strings.Contains(sanitized, "<A") {
		return sanitized
	}
	z := html.NewTokenizer(strings.NewReader(sanitized))
	var out strings.Builder
	out.Grow(len(sanitized) + 64)

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.StartTagToken {
			tok := z.Token()
			if strings.EqualFold(tok.Data, "a") {
				tok.Attr = normalizeAnchorAttrs(tok.Attr)
				out.WriteString(tok.String())
				continue
			}
		}
		out.Write(z.Raw())
	}
	return out.String()
}

func normalizeAnchorAttrs(attrs []html.Attribute) []html.Attribute {
	out := make([]html.Attribute, 0, len(attrs)+2)
	hasHref := false
	for _, a := range attrs {
		key := strings.ToLower(a.Key)
		switch key {
		case "rel", "target":
			continue
		case "href":
			val := strings.TrimSpace(a.Val)
			if safeHrefRe.MatchString(val) {
				hasHref = true
				out = append(out, html.Attribute{Key: "href", Val: val})
			}
		default:
			out = append(out, a)
		}
	}
	if hasHref {
		out = append(out,
			html.Attribute{Key: "rel", Val: "noopener noreferrer"},
			html.Attribute{Key: "target", Val: "_blank"},
		)
	}
	return out
}

// AllowedInlineImageMIME devolve o MIME canônico para imagens raster aceitas
// em data: URI (png, jpeg, gif, webp). SVG e outros tipos são sempre recusados.
func AllowedInlineImageMIME(mediaType string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(mediaType)) {
	case "image/png":
		return "image/png", true
	case "image/jpeg", "image/jpg":
		return "image/jpeg", true
	case "image/gif":
		return "image/gif", true
	case "image/webp":
		return "image/webp", true
	default:
		return "", false
	}
}

// NormalizeCID normaliza um Content-ID (com ou sem prefixo "cid:", sinais "<>"
// ou escapes de URL) para comparação case-insensitive.
func NormalizeCID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 4 && strings.EqualFold(s[:4], "cid:") {
		s = s[4:]
	}
	if unesc, err := url.PathUnescape(s); err == nil {
		s = unesc
	}
	s = strings.Trim(strings.TrimSpace(s), "<>")
	return strings.ToLower(s)
}

func looksLikeSVGOrMarkup(data []byte) bool {
	b := bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	b = bytes.TrimSpace(b)
	if len(b) == 0 || b[0] != '<' {
		return false
	}
	if len(b) > 64 {
		b = b[:64]
	}
	low := strings.ToLower(string(b))
	return strings.HasPrefix(low, "<svg") ||
		strings.HasPrefix(low, "<?xml") ||
		strings.HasPrefix(low, "<!doctype") ||
		strings.HasPrefix(low, "<html") ||
		strings.HasPrefix(low, "<!--")
}

// ResolveInlineImages substitui referências <img src="cid:..."> em HTML já
// sanitizado por data: URI (png/jpeg/gif/webp), respeitando MaxInlineImageBytes
// por imagem e MaxInlineTotalBytes no total. SVG e partes fora do limite nunca
// são convertidos e têm o src removido. Devolve o HTML resultante e o conjunto
// de Content-IDs normalizados que foram efetivamente usados no corpo.
func ResolveInlineImages(sanitizedHTML string, imgs map[string]InlineImage) (string, map[string]bool) {
	if sanitizedHTML == "" || !strings.Contains(strings.ToLower(sanitizedHTML), "cid:") {
		return sanitizedHTML, nil
	}

	z := html.NewTokenizer(strings.NewReader(sanitizedHTML))
	var out strings.Builder
	out.Grow(len(sanitizedHTML))

	used := make(map[string]bool)
	encoded := make(map[string]string)
	var usedBytes int64

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken {
			tok := z.Token()
			if strings.EqualFold(tok.Data, "img") {
				tok.Attr = resolveImgCIDAttrs(tok.Attr, imgs, used, encoded, &usedBytes)
				out.WriteString(tok.String())
				continue
			}
		}
		out.Write(z.Raw())
	}
	if len(used) == 0 {
		return out.String(), nil
	}
	return out.String(), used
}

func resolveImgCIDAttrs(
	attrs []html.Attribute,
	imgs map[string]InlineImage,
	used map[string]bool,
	encoded map[string]string,
	usedBytes *int64,
) []html.Attribute {
	out := make([]html.Attribute, 0, len(attrs))
	for _, a := range attrs {
		if !strings.EqualFold(a.Key, "src") {
			out = append(out, a)
			continue
		}
		val := strings.TrimSpace(a.Val)
		if len(val) < 4 || !strings.EqualFold(val[:4], "cid:") {
			out = append(out, a)
			continue
		}
		cid := NormalizeCID(val)
		if cid == "" {
			continue
		}
		if dataURI, ok := encoded[cid]; ok {
			// Cada repetição ocupa a saída de novo: sem isto, um e-mail com a mesma
			// imagem de 2 MiB citada milhares de vezes estoura a memória do daemon.
			n := int64(len(imgs[cid].Data))
			if *usedBytes+n > MaxInlineTotalBytes {
				continue
			}
			*usedBytes += n
			out = append(out, html.Attribute{Key: "src", Val: dataURI})
			continue
		}
		img, ok := imgs[cid]
		if !ok || len(img.Data) == 0 || int64(len(img.Data)) > MaxInlineImageBytes {
			continue
		}
		normMIME, valid := AllowedInlineImageMIME(img.MIME)
		if !valid || looksLikeSVGOrMarkup(img.Data) {
			continue
		}
		if *usedBytes+int64(len(img.Data)) > MaxInlineTotalBytes {
			continue
		}
		*usedBytes += int64(len(img.Data))
		used[cid] = true
		dataURI := "data:" + normMIME + ";base64," + base64.StdEncoding.EncodeToString(img.Data)
		encoded[cid] = dataURI
		out = append(out, html.Attribute{Key: "src", Val: dataURI})
	}
	return out
}

// HTMLToText converte HTML em texto puro usando o tokenizer de x/net/html:
//   - ignora script, style, head, comentários e elementos ocultos
//     (display:none, visibility:hidden, font-size:0, opacity:0, hidden);
//   - insere quebras de linha em elementos de bloco;
//   - preserva links seguros no formato "texto (url)".
func HTMLToText(raw string) string {
	if raw == "" {
		return ""
	}
	if len(raw) > maxHTMLSanitizeInput {
		raw = truncateUTF8(raw, maxHTMLSanitizeInput)
	}

	z := html.NewTokenizer(strings.NewReader(raw))
	var out strings.Builder
	out.Grow(len(raw) / 2)

	var (
		skipStack []string // pilha de tags ignoradas (script, style, head, etc.)
		hideStack []string // pilha de tags ocultas por CSS ou atributo hidden
		linkHref  string
		linkDepth int
		linkBuf   strings.Builder
	)

	writeText := func(s string) {
		if linkDepth > 0 {
			linkBuf.WriteString(s)
		} else {
			out.WriteString(s)
		}
	}

	flushLink := func() {
		text := strings.TrimSpace(collapseSpacesLine(linkBuf.String()))
		linkBuf.Reset()
		href := linkHref
		linkHref = ""
		linkDepth = 0
		if text == "" {
			return
		}
		out.WriteString(text)
		if href != "" && !strings.Contains(strings.ToLower(text), strings.ToLower(href)) {
			out.WriteString(" (")
			out.WriteString(href)
			out.WriteByte(')')
		}
	}

	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}

		switch tt {
		case html.CommentToken, html.DoctypeToken:
			continue

		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)
			selfClosing := tt == html.SelfClosingTagToken || isVoidElement(tag)

			if len(skipStack) > 0 {
				if !selfClosing && isSkipElement(tag) {
					skipStack = append(skipStack, tag)
				}
				continue
			}

			if isSkipElement(tag) {
				if !selfClosing {
					skipStack = append(skipStack, tag)
				}
				continue
			}

			if len(hideStack) > 0 {
				if !selfClosing {
					hideStack = append(hideStack, tag)
				}
				continue
			}

			if isHiddenElement(tok.Attr) {
				if !selfClosing {
					hideStack = append(hideStack, tag)
				}
				continue
			}

			switch tag {
			case "br":
				writeText("\n")
			case "hr":
				writeText("\n")
			case "li":
				if linkDepth > 0 {
					flushLink()
				}
				out.WriteString("\n- ")
			case "td", "th":
				writeText(" ")
			case "a":
				if !selfClosing {
					if linkDepth == 0 {
						linkHref = extractSafeLinkHref(tok.Attr)
					}
					linkDepth++
				}
			default:
				if isBlockElement(tag) {
					if linkDepth > 0 {
						flushLink()
					}
					out.WriteByte('\n')
				}
			}

		case html.EndTagToken:
			tok := z.Token()
			tag := strings.ToLower(tok.Data)

			if len(skipStack) > 0 {
				if idx := lastIndex(skipStack, tag); idx >= 0 {
					skipStack = skipStack[:idx]
				}
				continue
			}

			if len(hideStack) > 0 {
				if idx := lastIndex(hideStack, tag); idx >= 0 {
					hideStack = hideStack[:idx]
				}
				continue
			}

			if tag == "a" && linkDepth > 0 {
				linkDepth--
				if linkDepth == 0 {
					flushLink()
				}
				continue
			}

			if isBlockElement(tag) {
				if linkDepth > 0 {
					flushLink()
				}
				out.WriteByte('\n')
			}

		case html.TextToken:
			if len(skipStack) > 0 || len(hideStack) > 0 {
				continue
			}
			txt := string(z.Text())
			if txt == "" {
				continue
			}
			// Substitui quebras internas de código-fonte HTML por espaço simples.
			txt = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(txt)
			writeText(txt)
		}
	}

	if linkDepth > 0 {
		flushLink()
	}

	return normalizeTextWhitespace(out.String())
}

func extractSafeLinkHref(attrs []html.Attribute) string {
	for _, a := range attrs {
		if strings.EqualFold(a.Key, "href") {
			val := strings.TrimSpace(a.Val)
			if safeHrefRe.MatchString(val) {
				return val
			}
		}
	}
	return ""
}

func isSkipElement(tag string) bool {
	switch tag {
	case "script", "style", "head", "noscript", "template", "svg", "math", "title", "iframe", "object", "embed":
		return true
	}
	return false
}

func isVoidElement(tag string) bool {
	switch tag {
	case "area", "base", "br", "col", "embed", "hr", "img", "input",
		"link", "meta", "param", "source", "track", "wbr":
		return true
	}
	return false
}

func isBlockElement(tag string) bool {
	switch tag {
	case "address", "article", "aside", "blockquote", "dd", "div", "dl", "dt",
		"fieldset", "figcaption", "figure", "footer", "form",
		"h1", "h2", "h3", "h4", "h5", "h6", "header", "hr",
		"li", "main", "nav", "ol", "p", "pre", "section", "table", "tr", "ul":
		return true
	}
	return false
}

func isHiddenElement(attrs []html.Attribute) bool {
	for _, a := range attrs {
		key := strings.ToLower(a.Key)
		if key == "hidden" {
			v := strings.ToLower(strings.TrimSpace(a.Val))
			if v != "false" {
				return true
			}
		}
		if key == "style" && isHiddenStyle(a.Val) {
			return true
		}
	}
	return false
}

func isHiddenStyle(style string) bool {
	if style == "" {
		return false
	}
	clean := cssCommentRe.ReplaceAllString(style, "")
	for _, decl := range strings.Split(clean, ";") {
		prop, val, ok := strings.Cut(decl, ":")
		if !ok {
			continue
		}
		prop = strings.ToLower(strings.TrimSpace(prop))
		val = strings.ToLower(strings.TrimSpace(val))
		val = strings.TrimSpace(strings.TrimSuffix(val, "!important"))

		switch prop {
		case "display":
			if val == "none" {
				return true
			}
		case "visibility":
			if val == "hidden" || val == "collapse" {
				return true
			}
		case "opacity":
			if isCSSZero(val) {
				return true
			}
		case "font-size":
			if isCSSZero(val) {
				return true
			}
		}
	}
	return false
}

func isCSSZero(val string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	// Retira sufixos de unidade conhecidos (px, pt, em, rem, %, vw, vh, cm, mm, in, pc, ex, ch).
	i := 0
	for i < len(val) && ((val[i] >= '0' && val[i] <= '9') || val[i] == '.' || val[i] == '+' || val[i] == '-') {
		i++
	}
	if i == 0 {
		return false
	}
	numStr := val[:i]
	unit := strings.TrimSpace(val[i:])
	if unit != "" {
		switch unit {
		case "px", "pt", "em", "rem", "%", "vw", "vh", "cm", "mm", "in", "pc", "ex", "ch":
		default:
			return false
		}
	}
	f, err := strconv.ParseFloat(numStr, 64)
	return err == nil && f == 0
}

func lastIndex(stack []string, tag string) int {
	for i := len(stack) - 1; i >= 0; i-- {
		if stack[i] == tag {
			return i
		}
	}
	return -1
}

func collapseSpacesLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for _, r := range s {
		if r == ' ' || r == '\t' || r == '\u00a0' {
			if !prevSpace {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		prevSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func normalizeTextWhitespace(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	var out []string
	blankRun := 0
	for _, line := range lines {
		line = strings.TrimSpace(collapseSpacesLine(line))
		if line == "" {
			if len(out) > 0 && blankRun < 1 {
				out = append(out, "")
				blankRun++
			}
			continue
		}
		blankRun = 0
		out = append(out, line)
	}
	return strings.TrimSpace(strings.Join(out, "\n"))
}
