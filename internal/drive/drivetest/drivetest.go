// Package drivetest fornece um servidor HTTP falso da Google Drive API v3
// em processo (httptest) para testes sem internet, incluindo upload resumível
// com falha injetável no meio, 429 com Retry-After e erros 5xx.
package drivetest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// StoredFile é um arquivo ou pasta guardado em memória pelo servidor falso.
type StoredFile struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	MimeType      string            `json:"mimeType"`
	Size          int64             `json:"size,string,omitempty"`
	Parents       []string          `json:"parents,omitempty"`
	AppProperties map[string]string `json:"appProperties,omitempty"`
	Trashed       bool              `json:"trashed,omitempty"`
	Data          []byte            `json:"-"`
}

type uploadSession struct {
	id            string
	existingID    string
	name          string
	parents       []string
	mimeType      string
	appProperties map[string]string
	buf           bytes.Buffer
	done          bool
	finalFile     StoredFile
}

type injectedError struct {
	status     int
	retryAfter string
}

type uploadFault struct {
	afterBytes    int64
	status        int
	retryAfter    string
	rangeHeader   string
	partialAccept int64
	remaining     int
}

// Server é o servidor Drive API v3 falso em processo.
type Server struct {
	srv *httptest.Server

	mu            sync.Mutex
	nextID        int
	nextSession   int
	files         map[string]*StoredFile
	sessions      map[string]*uploadSession
	requireToken  string
	pageSizeLimit int
	requests      int
	queries       []string
	errQueue      []injectedError
	uploadFaults  []uploadFault
}

// New cria o servidor falso e registra s.Close em t.Cleanup.
func New(t testing.TB) *Server {
	t.Helper()
	s := NewServer()
	t.Cleanup(s.Close)
	return s
}

// NewServer cria o servidor falso (chame Close ao terminar).
func NewServer() *Server {
	s := &Server{
		files:    make(map[string]*StoredFile),
		sessions: make(map[string]*uploadSession),
	}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serveHTTP))
	return s
}

// Close encerra o servidor httptest.
func (s *Server) Close() { s.srv.Close() }

// URL devolve a URL base do httptest.Server.
func (s *Server) URL() string { return s.srv.URL }

// BaseURL devolve o endpoint /drive/v3.
func (s *Server) BaseURL() string { return s.srv.URL + "/drive/v3" }

// UploadURL devolve o endpoint /upload/drive/v3.
func (s *Server) UploadURL() string { return s.srv.URL + "/upload/drive/v3" }

// Client devolve o *http.Client configurado para o servidor falso.
func (s *Server) Client() *http.Client { return s.srv.Client() }

// SetRequireToken exige "Authorization: Bearer <token>" em todas as requisições.
func (s *Server) SetRequireToken(token string) {
	s.mu.Lock()
	s.requireToken = token
	s.mu.Unlock()
}

// SetPageSizeLimit limita o número máximo de itens por página em List (para testar paginação).
func (s *Server) SetPageSizeLimit(n int) {
	s.mu.Lock()
	s.pageSizeLimit = n
	s.mu.Unlock()
}

// InjectStatus enfileira count respostas de erro com status e Retry-After opcional.
func (s *Server) InjectStatus(status int, retryAfter string, count int) {
	s.mu.Lock()
	for i := 0; i < count; i++ {
		s.errQueue = append(s.errQueue, injectedError{status: status, retryAfter: retryAfter})
	}
	s.mu.Unlock()
}

// InjectUploadFailure injeta uma falha no meio de um PUT de upload resumível
// assim que o offset alcançar afterBytes. Se partialAccept > 0, o servidor
// persiste partialAccept bytes do chunk antes de responder com status, forçando
// o cliente a consultar o offset via "Content-Range: bytes */<total>" e retomar.
func (s *Server) InjectUploadFailure(afterBytes int64, status int, retryAfter string, partialAccept int64, count int) {
	if count <= 0 {
		count = 1
	}
	s.mu.Lock()
	s.uploadFaults = append(s.uploadFaults, uploadFault{
		afterBytes:    afterBytes,
		status:        status,
		retryAfter:    retryAfter,
		partialAccept: partialAccept,
		remaining:     count,
	})
	s.mu.Unlock()
}

// InjectUpload308 injeta uma resposta HTTP 308 (Resume Incomplete) no meio de
// um PUT de upload resumível assim que o offset alcançar afterBytes, sem
// persistir bytes do chunk. Se rangeHeader for vazio, omite o cabeçalho Range.
func (s *Server) InjectUpload308(afterBytes int64, rangeHeader string, count int) {
	if count <= 0 {
		count = 1
	}
	s.mu.Lock()
	s.uploadFaults = append(s.uploadFaults, uploadFault{
		afterBytes:  afterBytes,
		status:      http.StatusPermanentRedirect,
		rangeHeader: rangeHeader,
		remaining:   count,
	})
	s.mu.Unlock()
}

// Requests devolve o total de requisições recebidas.
func (s *Server) Requests() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requests
}

// Queries devolve todas as strings q recebidas em GET /drive/v3/files.
func (s *Server) Queries() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.queries...)
}

// AllFiles devolve uma cópia de todos os arquivos e pastas armazenados.
func (s *Server) AllFiles() []StoredFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]StoredFile, 0, len(s.files))
	for _, f := range s.files {
		cp := *f
		cp.Data = bytes.Clone(f.Data)
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// FileByID devolve um arquivo pelo ID.
func (s *Server) FileByID(id string) (StoredFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[id]
	if !ok {
		return StoredFile{}, false
	}
	cp := *f
	cp.Data = bytes.Clone(f.Data)
	return cp, true
}

// SetTrashed marca ou desmarca um arquivo ou pasta na lixeira (trashed).
func (s *Server) SetTrashed(id string, trashed bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[id]
	if !ok {
		return false
	}
	f.Trashed = trashed
	return true
}

// Remove apaga definitivamente um arquivo ou pasta (e seus descendentes) fora
// da API HTTP, simulando exclusão direta no Google Drive.
func (s *Server) Remove(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.files[id]; !ok {
		return false
	}
	removed := map[string]bool{id: true}
	delete(s.files, id)
	for {
		changed := false
		for fid, f := range s.files {
			for _, p := range f.Parents {
				if removed[p] {
					removed[fid] = true
					delete(s.files, fid)
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return true
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests++
	reqTok := s.requireToken
	var queuedErr *injectedError
	if len(s.errQueue) > 0 {
		e := s.errQueue[0]
		s.errQueue = s.errQueue[1:]
		queuedErr = &e
	}
	s.mu.Unlock()

	if reqTok != "" && r.Header.Get("Authorization") != "Bearer "+reqTok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if queuedErr != nil {
		if queuedErr.retryAfter != "" {
			w.Header().Set("Retry-After", queuedErr.retryAfter)
		}
		http.Error(w, "injected error", queuedErr.status)
		return
	}

	p := r.URL.Path
	switch {
	case p == "/drive/v3/files" && r.Method == http.MethodGet:
		s.handleList(w, r)
	case p == "/drive/v3/files" && r.Method == http.MethodPost:
		s.handleCreateMeta(w, r)
	case strings.HasPrefix(p, "/drive/v3/files/") && r.Method == http.MethodGet:
		s.handleGetFile(w, r, strings.TrimPrefix(p, "/drive/v3/files/"))
	case strings.HasPrefix(p, "/drive/v3/files/") && r.Method == http.MethodDelete:
		s.handleDeleteFile(w, r, strings.TrimPrefix(p, "/drive/v3/files/"))
	case p == "/upload/drive/v3/files" && r.Method == http.MethodPost:
		s.handleStartUpload(w, r, "")
	case strings.HasPrefix(p, "/upload/drive/v3/files/") && r.Method == http.MethodPatch:
		s.handleStartUpload(w, r, strings.TrimPrefix(p, "/upload/drive/v3/files/"))
	case strings.HasPrefix(p, "/upload/drive/v3/sessions/") && r.Method == http.MethodPut:
		s.handleUploadChunk(w, r, strings.TrimPrefix(p, "/upload/drive/v3/sessions/"))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
	if pageSize <= 0 {
		pageSize = 100
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("pageToken"))

	pred, err := parseQuery(q)
	if err != nil {
		http.Error(w, "invalid query: "+err.Error(), http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	s.queries = append(s.queries, q)
	if s.pageSizeLimit > 0 && pageSize > s.pageSizeLimit {
		pageSize = s.pageSizeLimit
	}
	var matched []StoredFile
	for _, f := range s.files {
		if pred(f) {
			matched = append(matched, *f)
		}
	}
	s.mu.Unlock()

	sort.Slice(matched, func(i, j int) bool { return matched[i].ID < matched[j].ID })
	if offset > len(matched) {
		offset = len(matched)
	}
	end := offset + pageSize
	nextToken := ""
	if end < len(matched) {
		nextToken = strconv.Itoa(end)
	} else {
		end = len(matched)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"nextPageToken": nextToken,
		"files":         matched[offset:end],
	})
}

func (s *Server) handleCreateMeta(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name          string            `json:"name"`
		MimeType      string            `json:"mimeType"`
		Parents       []string          `json:"parents"`
		AppProperties map[string]string `json:"appProperties"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(in.Parents) == 0 {
		in.Parents = []string{"root"}
	}
	if in.MimeType == "" {
		in.MimeType = "application/octet-stream"
	}

	s.mu.Lock()
	for _, p := range in.Parents {
		if p != "" && p != "root" {
			if _, ok := s.files[p]; !ok {
				s.mu.Unlock()
				http.Error(w, "parent not found", http.StatusNotFound)
				return
			}
		}
	}
	s.nextID++
	id := fmt.Sprintf("f-%06d", s.nextID)
	f := &StoredFile{
		ID:            id,
		Name:          in.Name,
		MimeType:      in.MimeType,
		Parents:       append([]string(nil), in.Parents...),
		AppProperties: cloneMap(in.AppProperties),
	}
	s.files[id] = f
	out := *f
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetFile(w http.ResponseWriter, r *http.Request, id string) {
	s.mu.Lock()
	f, ok := s.files[id]
	var cp StoredFile
	if ok {
		cp = *f
		cp.Data = bytes.Clone(f.Data)
	}
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.URL.Query().Get("alt") == "media" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(cp.Data)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleDeleteFile(w http.ResponseWriter, _ *http.Request, id string) {
	s.mu.Lock()
	_, ok := s.files[id]
	delete(s.files, id)
	s.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleStartUpload(w http.ResponseWriter, r *http.Request, existingID string) {
	if r.URL.Query().Get("uploadType") != "resumable" {
		http.Error(w, "uploadType must be resumable", http.StatusBadRequest)
		return
	}
	var in struct {
		Name          string            `json:"name"`
		MimeType      string            `json:"mimeType"`
		Parents       []string          `json:"parents"`
		AppProperties map[string]string `json:"appProperties"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}

	s.mu.Lock()
	if existingID != "" {
		if _, ok := s.files[existingID]; !ok {
			s.mu.Unlock()
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
	} else {
		for _, p := range in.Parents {
			if p != "" && p != "root" {
				if _, ok := s.files[p]; !ok {
					s.mu.Unlock()
					http.Error(w, "parent not found", http.StatusNotFound)
					return
				}
			}
		}
	}
	if len(in.Parents) == 0 {
		in.Parents = []string{"root"}
	}
	if in.MimeType == "" {
		in.MimeType = "application/octet-stream"
	}
	s.nextSession++
	sid := fmt.Sprintf("sess-%06d", s.nextSession)
	s.sessions[sid] = &uploadSession{
		id:            sid,
		existingID:    existingID,
		name:          in.Name,
		parents:       append([]string(nil), in.Parents...),
		mimeType:      in.MimeType,
		appProperties: cloneMap(in.AppProperties),
	}
	s.mu.Unlock()

	w.Header().Set("Location", s.srv.URL+"/upload/drive/v3/sessions/"+sid)
	w.WriteHeader(http.StatusOK)
}

func (s *Server) handleUploadChunk(w http.ResponseWriter, r *http.Request, sid string) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	cr := r.Header.Get("Content-Range")

	s.mu.Lock()
	sess, ok := s.sessions[sid]
	if !ok {
		s.mu.Unlock()
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if sess.done {
		out := sess.finalFile
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
		return
	}

	// Consulta de offset ou arquivo vazio: "bytes */<total>".
	if rest, isQuery := strings.CutPrefix(cr, "bytes */"); isQuery {
		total, parseErr := strconv.ParseInt(rest, 10, 64)
		if parseErr != nil {
			s.mu.Unlock()
			http.Error(w, "invalid Content-Range", http.StatusBadRequest)
			return
		}
		if total == 0 && len(body) == 0 {
			out := s.finalizeSessionLocked(sess)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, out)
			return
		}
		received := int64(sess.buf.Len())
		s.mu.Unlock()
		if received > 0 {
			w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", received-1))
		}
		w.WriteHeader(http.StatusPermanentRedirect)
		return
	}

	start, end, total, parseErr := parseContentRange(cr)
	if parseErr != nil {
		s.mu.Unlock()
		http.Error(w, "invalid Content-Range: "+parseErr.Error(), http.StatusBadRequest)
		return
	}
	if end-start+1 != int64(len(body)) {
		s.mu.Unlock()
		http.Error(w, "content length mismatch", http.StatusBadRequest)
		return
	}

	received := int64(sess.buf.Len())
	if start != received {
		s.mu.Unlock()
		if received > 0 {
			w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", received-1))
		}
		w.WriteHeader(http.StatusPermanentRedirect)
		return
	}

	// Verifica falha injetada para upload resumível.
	for i := range s.uploadFaults {
		f := &s.uploadFaults[i]
		if f.remaining > 0 && start >= f.afterBytes {
			f.remaining--
			if f.partialAccept > 0 {
				n := f.partialAccept
				if n > int64(len(body)) {
					n = int64(len(body))
				}
				sess.buf.Write(body[:n])
			}
			status := f.status
			retryAfter := f.retryAfter
			rangeHeader := f.rangeHeader
			s.mu.Unlock()
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			if status == http.StatusPermanentRedirect {
				// 308 injetado: Range só é enviado se informado (sem Range = nada recebido).
				if rangeHeader != "" {
					w.Header().Set("Range", rangeHeader)
				}
				w.WriteHeader(http.StatusPermanentRedirect)
				return
			}
			http.Error(w, "injected upload failure", status)
			return
		}
	}

	sess.buf.Write(body)
	received = int64(sess.buf.Len())
	if received >= total {
		out := s.finalizeSessionLocked(sess)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, out)
		return
	}
	s.mu.Unlock()

	w.Header().Set("Range", fmt.Sprintf("bytes=0-%d", received-1))
	w.WriteHeader(http.StatusPermanentRedirect)
}

func (s *Server) finalizeSessionLocked(sess *uploadSession) StoredFile {
	data := bytes.Clone(sess.buf.Bytes())
	var f *StoredFile
	if sess.existingID != "" {
		if existing, ok := s.files[sess.existingID]; ok {
			f = existing
			f.Data = data
			f.Size = int64(len(data))
			if len(sess.appProperties) > 0 {
				f.AppProperties = cloneMap(sess.appProperties)
			}
		}
	}
	if f == nil {
		s.nextID++
		id := fmt.Sprintf("f-%06d", s.nextID)
		f = &StoredFile{
			ID:            id,
			Name:          sess.name,
			MimeType:      sess.mimeType,
			Size:          int64(len(data)),
			Parents:       append([]string(nil), sess.parents...),
			AppProperties: cloneMap(sess.appProperties),
			Data:          data,
		}
		s.files[id] = f
	}
	sess.done = true
	sess.finalFile = *f
	return *f
}

func parseContentRange(cr string) (start, end, total int64, err error) {
	rest, ok := strings.CutPrefix(cr, "bytes ")
	if !ok {
		return 0, 0, 0, fmt.Errorf("missing bytes prefix")
	}
	rangePart, totalStr, ok := strings.Cut(rest, "/")
	if !ok {
		return 0, 0, 0, fmt.Errorf("missing total")
	}
	startStr, endStr, ok := strings.Cut(rangePart, "-")
	if !ok {
		return 0, 0, 0, fmt.Errorf("missing range dash")
	}
	start, err = strconv.ParseInt(startStr, 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	end, err = strconv.ParseInt(endStr, 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	total, err = strconv.ParseInt(totalStr, 10, 64)
	if err != nil {
		return 0, 0, 0, err
	}
	if start < 0 || end < start || total <= end {
		return 0, 0, 0, fmt.Errorf("out of bounds")
	}
	return start, end, total, nil
}

// --- Parser simples do parâmetro q da Drive API v3 (suporta escapes \' e \\) ---

type queryToken struct {
	quoted bool
	val    string
}

func tokenizeQuery(q string) ([]queryToken, error) {
	var toks []queryToken
	i := 0
	for i < len(q) {
		for i < len(q) && (q[i] == ' ' || q[i] == '\t' || q[i] == '\n' || q[i] == '\r') {
			i++
		}
		if i >= len(q) {
			break
		}
		if q[i] == '\'' {
			i++
			var b strings.Builder
			closed := false
			for i < len(q) {
				if q[i] == '\\' && i+1 < len(q) {
					i++
					b.WriteByte(q[i])
					i++
					continue
				}
				if q[i] == '\'' {
					i++
					closed = true
					break
				}
				b.WriteByte(q[i])
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string literal")
			}
			toks = append(toks, queryToken{quoted: true, val: b.String()})
			continue
		}
		if q[i] == '=' {
			toks = append(toks, queryToken{val: "="})
			i++
			continue
		}
		start := i
		for i < len(q) && q[i] != ' ' && q[i] != '\t' && q[i] != '=' && q[i] != '\'' {
			i++
		}
		toks = append(toks, queryToken{val: q[start:i]})
	}
	return toks, nil
}

func parseQuery(q string) (func(*StoredFile) bool, error) {
	if strings.TrimSpace(q) == "" {
		return func(*StoredFile) bool { return true }, nil
	}
	toks, err := tokenizeQuery(q)
	if err != nil {
		return nil, err
	}
	var checks []func(*StoredFile) bool
	i := 0
	for i < len(toks) {
		if i+2 >= len(toks) {
			return nil, fmt.Errorf("incomplete clause at token %d", i)
		}
		t0, t1, t2 := toks[i], toks[i+1], toks[i+2]
		switch {
		case !t0.quoted && t0.val == "name" && t1.val == "=" && t2.quoted:
			want := t2.val
			checks = append(checks, func(f *StoredFile) bool { return f.Name == want })
		case !t0.quoted && t0.val == "mimeType" && t1.val == "=" && t2.quoted:
			want := t2.val
			checks = append(checks, func(f *StoredFile) bool { return f.MimeType == want })
		case t0.quoted && !t1.quoted && t1.val == "in" && !t2.quoted && t2.val == "parents":
			wantParent := t0.val
			checks = append(checks, func(f *StoredFile) bool {
				for _, p := range f.Parents {
					if p == wantParent {
						return true
					}
				}
				return false
			})
		case !t0.quoted && t0.val == "trashed" && t1.val == "=" && !t2.quoted:
			wantTrashed := t2.val == "true"
			checks = append(checks, func(f *StoredFile) bool { return f.Trashed == wantTrashed })
		default:
			return nil, fmt.Errorf("unsupported clause: %q %q %q", t0.val, t1.val, t2.val)
		}
		i += 3
		if i < len(toks) {
			if toks[i].quoted || strings.ToLower(toks[i].val) != "and" {
				return nil, fmt.Errorf("expected 'and', got %q", toks[i].val)
			}
			i++
		}
	}
	return func(f *StoredFile) bool {
		for _, fn := range checks {
			if !fn(f) {
				return false
			}
		}
		return true
	}, nil
}

func cloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
