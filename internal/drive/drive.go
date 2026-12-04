// Package drive implementa um cliente REST mínimo da Google Drive API v3
// (escopo drive.file, upload resumível em pedaços de 8 MiB e retry com backoff)
// e um backup.Target que mapeia chaves hierárquicas em pastas do Drive.
package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/carteiro-app/carteiro/internal/core"
	"github.com/carteiro-app/carteiro/internal/platform"
	"github.com/carteiro-app/carteiro/internal/scheduler"
	"github.com/carteiro-app/carteiro/internal/store"
)

// Endpoints e constantes padrão da API do Drive v3.
const (
	DefaultBaseURL   = "https://www.googleapis.com/drive/v3"
	DefaultUploadURL = "https://www.googleapis.com/upload/drive/v3"
	ScopeDriveFile   = "https://www.googleapis.com/auth/drive.file"
	FolderMIME       = "application/vnd.google-apps.folder"

	defaultChunkSize  = 8 << 20 // 8 MiB (múltiplo de 256 KiB)
	defaultMaxRetries = 7       // somam ~1 min: o limite de taxa do Google é por minuto
	defaultBaseDelay  = 500 * time.Millisecond

	// DefaultParallel e MaxParallel são os envios simultâneos ao Drive.
	DefaultParallel = 4
	MaxParallel     = 8

	defaultMaxDelay = 30 * time.Second
)

// Options configura o Client.
type Options struct {
	BaseURL     string             // padrão DefaultBaseURL (testes apontam para httptest)
	UploadURL   string             // padrão DefaultUploadURL
	ChunkSize   int                // múltiplo de 256 KiB; padrão 8 MiB
	TokenSource oauth2.TokenSource // opcional; envolve httpc com Authorization Bearer
	DB          *store.DB          // opcional; usado por NewTarget para cache drive_ids
	MaxRetries  int                // padrão 7
	Parallel    int                // envios simultâneos; padrão 4, máximo 8
	BaseBackoff time.Duration      // padrão 500ms
	MaxBackoff  time.Duration      // padrão 30s
	Clock       scheduler.Clock    // padrão scheduler.RealClock{}
}

// File representa os metadados de um arquivo ou pasta na Drive API v3.
type File struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	MimeType      string            `json:"mimeType"`
	Size          int64             `json:"size,string,omitempty"`
	Parents       []string          `json:"parents,omitempty"`
	AppProperties map[string]string `json:"appProperties,omitempty"`
	Trashed       bool              `json:"trashed,omitempty"`
}

// APIError representa uma resposta HTTP de erro devolvida pela Drive API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("drive: HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("drive: HTTP %d", e.StatusCode)
}

// Client fala com a API do Drive v3. Se httpc for nil, usa platform.HTTPClient(0).
// Se Options.TokenSource for informado, envolve o transporte com oauth2.Transport.
type Client struct {
	httpc *http.Client
	opt   Options
}

// NewClient cria o cliente REST mínimo da Drive API v3.
func NewClient(httpc *http.Client, opt Options) *Client {
	if opt.BaseURL == "" {
		opt.BaseURL = DefaultBaseURL
	}
	opt.BaseURL = strings.TrimRight(opt.BaseURL, "/")
	if opt.UploadURL == "" {
		opt.UploadURL = DefaultUploadURL
	}
	opt.UploadURL = strings.TrimRight(opt.UploadURL, "/")
	if opt.ChunkSize <= 0 {
		opt.ChunkSize = defaultChunkSize
	}
	if opt.MaxRetries <= 0 {
		opt.MaxRetries = defaultMaxRetries
	}
	if opt.Parallel <= 0 {
		opt.Parallel = DefaultParallel
	}
	opt.Parallel = min(opt.Parallel, MaxParallel)
	if opt.BaseBackoff <= 0 {
		opt.BaseBackoff = defaultBaseDelay
	}
	if opt.MaxBackoff <= 0 {
		opt.MaxBackoff = defaultMaxDelay
	}
	if opt.Clock == nil {
		opt.Clock = scheduler.RealClock{}
	}
	if httpc == nil {
		httpc = platform.HTTPClient(0)
	}
	if opt.TokenSource != nil {
		hc := *httpc
		base := hc.Transport
		if base == nil {
			base = http.DefaultTransport
		}
		hc.Transport = &oauth2.Transport{
			Source: opt.TokenSource,
			Base:   base,
		}
		httpc = &hc
	}
	return &Client{httpc: httpc, opt: opt}
}

// EscapeQuery escapa barras invertidas e aspas simples para uso dentro de
// literais entre aspas simples no parâmetro q da Drive API v3.
func EscapeQuery(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

const fileFields = "id,name,mimeType,size,parents,appProperties,trashed"

// GetFile lê os metadados de um arquivo ou pasta pelo ID (incluindo trashed).
// Devolve core.ErrNotFound se o ID não existir (HTTP 404).
func (c *Client) GetFile(ctx context.Context, fileID string) (File, error) {
	fullURL := c.opt.BaseURL + "/files/" + url.PathEscape(fileID) + "?fields=" + url.QueryEscape(fileFields)
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	})
	if err != nil {
		return File{}, err
	}
	if resp.StatusCode == http.StatusNotFound {
		drainAndClose(resp.Body)
		return File{}, core.ErrNotFound
	}
	var out File
	if err := decodeJSONResponse(resp, &out); err != nil {
		return File{}, err
	}
	return out, nil
}

// ListChildren lista todos os arquivos e pastas diretamente sob parentID
// ("" equivale a "root"), seguindo todas as páginas via nextPageToken.
func (c *Client) ListChildren(ctx context.Context, parentID string) ([]File, error) {
	if parentID == "" {
		parentID = "root"
	}
	q := fmt.Sprintf("'%s' in parents and trashed = false", EscapeQuery(parentID))
	return c.listByQuery(ctx, q, 1000)
}

// FindByName procura um arquivo ou pasta pelo nome exato dentro de parentID.
func (c *Client) FindByName(ctx context.Context, parentID, name string, onlyFolder bool) (File, bool, error) {
	if parentID == "" {
		parentID = "root"
	}
	q := fmt.Sprintf("name = '%s' and '%s' in parents and trashed = false",
		EscapeQuery(name), EscapeQuery(parentID))
	if onlyFolder {
		q += fmt.Sprintf(" and mimeType = '%s'", FolderMIME)
	}
	files, err := c.listByQuery(ctx, q, 10)
	if err != nil {
		return File{}, false, err
	}
	if len(files) == 0 {
		return File{}, false, nil
	}
	return files[0], true, nil
}

func (c *Client) listByQuery(ctx context.Context, query string, pageSize int) ([]File, error) {
	var all []File
	pageToken := ""
	for {
		u := c.opt.BaseURL + "/files"
		params := url.Values{}
		params.Set("q", query)
		params.Set("fields", "nextPageToken,files("+fileFields+")")
		params.Set("spaces", "drive")
		params.Set("pageSize", strconv.Itoa(pageSize))
		if pageToken != "" {
			params.Set("pageToken", pageToken)
		}
		fullURL := u + "?" + params.Encode()

		resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
			return http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		})
		if err != nil {
			return nil, err
		}
		var body struct {
			NextPageToken string `json:"nextPageToken"`
			Files         []File `json:"files"`
		}
		decErr := decodeJSONResponse(resp, &body)
		if decErr != nil {
			return nil, decErr
		}
		all = append(all, body.Files...)
		if body.NextPageToken == "" {
			break
		}
		pageToken = body.NextPageToken
	}
	return all, nil
}

// CreateFolder cria uma pasta sob parentID marcada com appProperties.carteiro=1.
// Antes de repetir o POST após erro transitório (rede, 429 ou 5xx), procura a
// pasta pelo nome para evitar duplicatas caso a tentativa anterior tenha sido
// concluída no servidor.
func (c *Client) CreateFolder(ctx context.Context, parentID, name string) (File, error) {
	meta := struct {
		Name          string            `json:"name"`
		MimeType      string            `json:"mimeType"`
		Parents       []string          `json:"parents,omitempty"`
		AppProperties map[string]string `json:"appProperties"`
	}{
		Name:          name,
		MimeType:      FolderMIME,
		AppProperties: map[string]string{"carteiro": "1"},
	}
	if parentID != "" && parentID != "root" {
		meta.Parents = []string{parentID}
	}
	payload, err := json.Marshal(meta)
	if err != nil {
		return File{}, err
	}
	fullURL := c.opt.BaseURL + "/files?fields=" + url.QueryEscape(fileFields)

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}
		if attempt > 0 {
			existing, ok, findErr := c.FindByName(ctx, parentID, name, true)
			if findErr != nil && ctx.Err() != nil {
				return File{}, ctx.Err()
			}
			if findErr == nil && ok {
				return existing, nil
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(payload))
		if err != nil {
			return File{}, err
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		resp, err := c.httpc.Do(req)
		if err != nil {
			if ctx.Err() != nil || attempt >= c.opt.MaxRetries {
				return File{}, err
			}
			if sErr := c.sleep(ctx, c.backoff(attempt)); sErr != nil {
				return File{}, sErr
			}
			continue
		}
		if !isRetryableResponse(resp) {
			var out File
			if err := decodeJSONResponse(resp, &out); err != nil {
				return File{}, err
			}
			return out, nil
		}
		retryAfter, hasRetryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), c.opt.Clock.Now())
		if attempt >= c.opt.MaxRetries {
			return File{}, readAPIError(resp)
		}
		drainAndClose(resp.Body)
		delay := c.backoff(attempt)
		if hasRetryAfter {
			delay = retryAfter
		}
		if sErr := c.sleep(ctx, delay); sErr != nil {
			return File{}, sErr
		}
	}
}

// UploadResumable envia um arquivo pelo protocolo resumível da Drive API v3,
// em pedaços de Options.ChunkSize (padrão 8 MiB) com appProperties.carteiro=1.
// Em caso de falha transitória, consulta o offset recebido no servidor com
// "Content-Range: bytes */<total>" e retoma exatamente do ponto aceito.
func (c *Client) UploadResumable(ctx context.Context, parentID, name, existingID string, r io.Reader, size int64) (File, error) {
	if size < 0 {
		data, err := io.ReadAll(r)
		if err != nil {
			return File{}, err
		}
		r = bytes.NewReader(data)
		size = int64(len(data))
	}

	sessionURL, err := c.initiateResumable(ctx, parentID, name, existingID, size)
	if err != nil {
		return File{}, err
	}

	if size == 0 {
		resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, sessionURL, http.NoBody)
			if err != nil {
				return nil, err
			}
			req.ContentLength = 0
			req.Header.Set("Content-Range", "bytes */0")
			return req, nil
		})
		if err != nil {
			return File{}, err
		}
		var out File
		if err := decodeJSONResponse(resp, &out); err != nil {
			return File{}, err
		}
		return out, nil
	}

	bufSize := int64(c.opt.ChunkSize)
	if size < bufSize {
		bufSize = size
	}
	buf := make([]byte, bufSize)

	var (
		offset   int64
		bufStart int64
		bufLen   int
		retries  int
	)

	applyServerOffset := func(serverOffset int64) error {
		switch {
		case serverOffset < 0 || serverOffset > size:
			return fmt.Errorf("drive: offset inválido devolvido pelo servidor (%d fora de [0, %d])", serverOffset, size)
		case serverOffset >= bufStart && serverOffset <= bufStart+int64(bufLen):
			offset = serverOffset
			return nil
		case serverOffset < bufStart:
			seeker, ok := r.(io.Seeker)
			if !ok {
				return fmt.Errorf("drive: offset do servidor (%d) anterior ao buffer (%d) em leitor não reposicionável", serverOffset, bufStart)
			}
			if _, err := seeker.Seek(serverOffset, io.SeekStart); err != nil {
				return err
			}
			bufStart = serverOffset
			bufLen = 0
			offset = serverOffset
			return nil
		default:
			return fmt.Errorf("drive: offset inválido devolvido pelo servidor (%d > %d)", serverOffset, bufStart+int64(bufLen))
		}
	}

	for offset < size {
		if err := ctx.Err(); err != nil {
			return File{}, err
		}
		if offset == bufStart+int64(bufLen) {
			toRead := int64(len(buf))
			if rem := size - offset; rem < toRead {
				toRead = rem
			}
			n, readErr := io.ReadFull(r, buf[:toRead])
			if readErr != nil {
				return File{}, fmt.Errorf("drive: ler entrada para upload: %w", readErr)
			}
			bufStart = offset
			bufLen = n
		}

		chunk := buf[offset-bufStart : bufLen]
		end := offset + int64(len(chunk)) - 1
		contentRange := fmt.Sprintf("bytes %d-%d/%d", offset, end, size)

		req, err := http.NewRequestWithContext(ctx, http.MethodPut, sessionURL, bytes.NewReader(chunk))
		if err != nil {
			return File{}, err
		}
		req.ContentLength = int64(len(chunk))
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Content-Range", contentRange)

		resp, doErr := c.httpc.Do(req)
		if doErr == nil {
			switch {
			case resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated:
				var out File
				if err := decodeJSONResponse(resp, &out); err != nil {
					return File{}, err
				}
				return out, nil
			case resp.StatusCode == http.StatusPermanentRedirect: // 308 Resume Incomplete
				rangeHdr := resp.Header.Get("Range")
				drainAndClose(resp.Body)
				prevOffset := offset
				next := offset
				if rangeEnd, ok := parseRangeEnd(rangeHdr); ok {
					next = rangeEnd + 1
				}
				if err := applyServerOffset(next); err != nil {
					return File{}, err
				}
				if offset > prevOffset {
					retries = 0
					continue
				}
				retries++
				if retries > c.opt.MaxRetries {
					return File{}, &APIError{StatusCode: http.StatusPermanentRedirect, Message: "upload resumível sem progresso"}
				}
				if err := c.sleep(ctx, c.backoff(retries-1)); err != nil {
					return File{}, err
				}
				continue
			case !isRetryableResponse(resp):
				return File{}, readAPIError(resp)
			}
		} else if ctx.Err() != nil {
			return File{}, ctx.Err()
		}

		// Falha transitória (429/5xx ou erro de rede): aplica backoff e consulta offset no servidor.
		var retryAfter time.Duration
		var hasRetryAfter bool
		var lastStatus int
		if resp != nil {
			lastStatus = resp.StatusCode
			retryAfter, hasRetryAfter = parseRetryAfter(resp.Header.Get("Retry-After"), c.opt.Clock.Now())
			drainAndClose(resp.Body)
		}

		retries++
		if retries > c.opt.MaxRetries {
			if doErr != nil {
				return File{}, fmt.Errorf("drive: upload falhou após tentativas: %w", doErr)
			}
			return File{}, &APIError{StatusCode: lastStatus, Message: "limite de tentativas excedido no upload"}
		}

		delay := c.backoff(retries - 1)
		if hasRetryAfter {
			delay = retryAfter
		}
		if err := c.sleep(ctx, delay); err != nil {
			return File{}, err
		}

		doneFile, done, serverOffset, qErr := c.queryUploadOffset(ctx, sessionURL, size)
		if qErr != nil {
			return File{}, qErr
		}
		if done {
			return doneFile, nil
		}
		prevOffset := offset
		if err := applyServerOffset(serverOffset); err != nil {
			return File{}, err
		}
		if offset > prevOffset {
			retries = 0
		}
	}

	return File{}, errors.New("drive: upload resumível terminou sem resposta final do servidor")
}

func (c *Client) initiateResumable(ctx context.Context, parentID, name, existingID string, size int64) (string, error) {
	var method, fullURL string
	var payload []byte
	var err error

	if existingID == "" {
		method = http.MethodPost
		fullURL = c.opt.UploadURL + "/files?uploadType=resumable&fields=" + url.QueryEscape(fileFields)
		meta := struct {
			Name          string            `json:"name"`
			Parents       []string          `json:"parents,omitempty"`
			AppProperties map[string]string `json:"appProperties"`
		}{
			Name:          name,
			AppProperties: map[string]string{"carteiro": "1"},
		}
		if parentID != "" && parentID != "root" {
			meta.Parents = []string{parentID}
		}
		payload, err = json.Marshal(meta)
	} else {
		method = http.MethodPatch
		fullURL = c.opt.UploadURL + "/files/" + url.PathEscape(existingID) + "?uploadType=resumable&fields=" + url.QueryEscape(fileFields)
		meta := struct {
			AppProperties map[string]string `json:"appProperties"`
		}{
			AppProperties: map[string]string{"carteiro": "1"},
		}
		payload, err = json.Marshal(meta)
	}
	if err != nil {
		return "", err
	}

	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("X-Upload-Content-Type", "application/octet-stream")
		req.Header.Set("X-Upload-Content-Length", strconv.FormatInt(size, 10))
		return req, nil
	})
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", readAPIError(resp)
	}
	loc := resp.Header.Get("Location")
	drainAndClose(resp.Body)
	if loc == "" {
		return "", errors.New("drive: resposta resumível sem cabeçalho Location")
	}
	return loc, nil
}

func (c *Client) queryUploadOffset(ctx context.Context, sessionURL string, total int64) (file File, done bool, offset int64, err error) {
	rangeHdr := fmt.Sprintf("bytes */%d", total)
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, sessionURL, http.NoBody)
		if err != nil {
			return nil, err
		}
		req.ContentLength = 0
		req.Header.Set("Content-Range", rangeHdr)
		return req, nil
	})
	if err != nil {
		return File{}, false, 0, err
	}
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated:
		var out File
		if err := decodeJSONResponse(resp, &out); err != nil {
			return File{}, false, 0, err
		}
		return out, true, total, nil
	case http.StatusPermanentRedirect:
		hdr := resp.Header.Get("Range")
		drainAndClose(resp.Body)
		if rangeEnd, ok := parseRangeEnd(hdr); ok {
			return File{}, false, rangeEnd + 1, nil
		}
		return File{}, false, 0, nil
	default:
		return File{}, false, 0, readAPIError(resp)
	}
}

// Download baixa o conteúdo bruto de um arquivo (alt=media).
func (c *Client) Download(ctx context.Context, fileID string) (io.ReadCloser, error) {
	fullURL := c.opt.BaseURL + "/files/" + url.PathEscape(fileID) + "?alt=media"
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		drainAndClose(resp.Body)
		return nil, core.ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, readAPIError(resp)
	}
	return resp.Body, nil
}

// Delete apaga um arquivo ou pasta pelo ID (404 é tratado como já ausente).
func (c *Client) Delete(ctx context.Context, fileID string) error {
	fullURL := c.opt.BaseURL + "/files/" + url.PathEscape(fileID)
	resp, err := c.doWithRetry(ctx, func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodDelete, fullURL, nil)
	})
	if err != nil {
		return err
	}
	switch resp.StatusCode {
	case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		drainAndClose(resp.Body)
		return nil
	default:
		return readAPIError(resp)
	}
}

func (c *Client) doWithRetry(ctx context.Context, build func() (*http.Request, error)) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req, err := build()
		if err != nil {
			return nil, err
		}
		resp, err := c.httpc.Do(req)
		if err != nil {
			if ctx.Err() != nil || attempt >= c.opt.MaxRetries {
				return nil, err
			}
			if sErr := c.sleep(ctx, c.backoff(attempt)); sErr != nil {
				return nil, sErr
			}
			continue
		}
		if !isRetryableResponse(resp) {
			return resp, nil
		}
		retryAfter, hasRetryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), c.opt.Clock.Now())
		if attempt >= c.opt.MaxRetries {
			return nil, readAPIError(resp)
		}
		drainAndClose(resp.Body)
		delay := c.backoff(attempt)
		if hasRetryAfter {
			delay = retryAfter
		}
		if sErr := c.sleep(ctx, delay); sErr != nil {
			return nil, sErr
		}
	}
}

func (c *Client) backoff(attempt int) time.Duration {
	d := c.opt.BaseBackoff
	for i := 0; i < attempt && d < c.opt.MaxBackoff; i++ {
		d *= 2
	}
	if d > c.opt.MaxBackoff {
		d = c.opt.MaxBackoff
	}
	// Até 25% a mais, ao acaso: os envios paralelos não voltam todos juntos.
	// #nosec G404 -- jitter de nova tentativa, sem uso criptográfico
	return d + rand.N(d/4+1)
}

func (c *Client) sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.opt.Clock.After(d):
		return nil
	}
}

// isRetryableResponse diz se vale tentar de novo: 429, 5xx e o 403 que a Drive
// API usa para limite de taxa. Um 403 de outro motivo (cota de armazenamento,
// permissão) não é repetido, e o corpo fica disponível para quem chamou.
func isRetryableResponse(resp *http.Response) bool {
	if resp.StatusCode != http.StatusForbidden {
		return isRetryableStatus(resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	drainAndClose(resp.Body)
	resp.Body = io.NopCloser(bytes.NewReader(b))
	var body struct {
		Error struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &body) != nil {
		return false
	}
	for _, e := range body.Error.Errors {
		if e.Reason == "userRateLimitExceeded" || e.Reason == "rateLimitExceeded" {
			return true
		}
	}
	return false
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || (code >= 500 && code <= 599)
}

func parseRetryAfter(h string, now time.Time) (time.Duration, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(h, 10, 64); err == nil {
		if secs < 0 {
			secs = 0
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(h); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

func parseRangeEnd(h string) (int64, bool) {
	h = strings.TrimSpace(h)
	rest, ok := strings.CutPrefix(h, "bytes=")
	if !ok {
		return 0, false
	}
	_, endStr, ok := strings.Cut(rest, "-")
	if !ok || endStr == "" {
		return 0, false
	}
	end, err := strconv.ParseInt(endStr, 10, 64)
	if err != nil || end < 0 {
		return 0, false
	}
	return end, true
}

func decodeJSONResponse(resp *http.Response, dst any) error {
	defer drainAndClose(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return readAPIErrorFromBody(resp.StatusCode, resp.Body)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(dst); err != nil {
		return fmt.Errorf("drive: decodificar resposta JSON: %w", err)
	}
	return nil
}

func readAPIError(resp *http.Response) error {
	defer drainAndClose(resp.Body)
	return readAPIErrorFromBody(resp.StatusCode, resp.Body)
}

func readAPIErrorFromBody(status int, r io.Reader) error {
	b, _ := io.ReadAll(io.LimitReader(r, 8<<10))
	msg := strings.TrimSpace(string(b))
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return &APIError{StatusCode: status, Message: msg}
}

func drainAndClose(rc io.ReadCloser) {
	if rc == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(rc, 64<<10))
	_ = rc.Close()
}
