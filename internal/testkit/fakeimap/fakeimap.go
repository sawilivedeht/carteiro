// Package fakeimap sobe um servidor IMAP falso em processo sobre
// github.com/emersion/go-imap/v2/imapserver/imapmemserver, escutando em
// loopback com certificado TLS efêmero, para testes sem rede.
package fakeimap

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-imap/v2/imapserver/imapmemserver"
	"github.com/emersion/go-sasl"
)

type userMailbox struct {
	user    string
	mailbox string
}

type failRule struct {
	remaining int
	err       error
}

type folderMeta struct {
	specialUse []imap.MailboxAttr
	subscribed bool
}

type folderEntry struct {
	name       string
	specialUse []imap.MailboxAttr
	subscribed bool
}

// Server é um servidor IMAP/TLS em memória para testes.
type Server struct {
	mem       *imapmemserver.Server
	srv       *imapserver.Server
	ln        net.Listener
	addr      string
	host      string
	port      int
	clientTLS *tls.Config

	mu         sync.Mutex
	users      map[string]*imapmemserver.User
	passwords  map[string]string
	folders    map[string]map[string]*folderMeta
	uidOffsets map[userMailbox]uint32
	uidForced  map[userMailbox]uint32
	authErr    error
	failRules  map[string]*failRule
	conns      map[net.Conn]struct{}
	closed     bool

	dialCount atomic.Int64
	done      chan struct{}
}

// Start cria e inicia um servidor IMAP/TLS efêmero e agenda Close em t.Cleanup.
func Start(t testing.TB) *Server {
	t.Helper()
	s, err := New()
	if err != nil {
		t.Fatalf("fakeimap.Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// New cria e inicia um servidor IMAP/TLS em 127.0.0.1:0 com certificado efêmero.
func New() (*Server, error) {
	serverTLS, clientTLS, err := ephemeralTLS()
	if err != nil {
		return nil, fmt.Errorf("fakeimap: tls: %w", err)
	}
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("fakeimap: listen: %w", err)
	}
	host, portStr, err := net.SplitHostPort(tcpLn.Addr().String())
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, err
	}

	s := &Server{
		mem:        imapmemserver.New(),
		addr:       tcpLn.Addr().String(),
		host:       host,
		port:       port,
		clientTLS:  clientTLS,
		users:      make(map[string]*imapmemserver.User),
		passwords:  make(map[string]string),
		folders:    make(map[string]map[string]*folderMeta),
		uidOffsets: make(map[userMailbox]uint32),
		uidForced:  make(map[userMailbox]uint32),
		failRules:  make(map[string]*failRule),
		conns:      make(map[net.Conn]struct{}),
		done:       make(chan struct{}),
	}

	tlsLn := tls.NewListener(tcpLn, serverTLS)
	s.ln = &trackingListener{Listener: tlsLn, srv: s}

	s.srv = imapserver.New(&imapserver.Options{
		NewSession: s.newSession,
		Caps: imap.CapSet{
			imap.CapIMAP4rev1:  {},
			imap.CapIdle:       {},
			imap.CapUIDPlus:    {},
			imap.CapSpecialUse: {},
		},
		Logger: log.New(io.Discard, "", 0),
	})

	go func() {
		defer close(s.done)
		_ = s.srv.Serve(s.ln)
	}()

	return s, nil
}

// Addr devolve "127.0.0.1:<porta>".
func (s *Server) Addr() string { return s.addr }

// Host devolve "127.0.0.1".
func (s *Server) Host() string { return s.host }

// Port devolve a porta TCP escutada.
func (s *Server) Port() int { return s.port }

// TLSConfig devolve um *tls.Config cliente que confia no certificado efêmero.
func (s *Server) TLSConfig() *tls.Config { return s.clientTLS.Clone() }

// DialCount devolve quantas conexões o servidor aceitou.
func (s *Server) DialCount() int { return int(s.dialCount.Load()) }

// Close encerra o servidor e fecha todas as conexões ativas.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	errLn := s.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
	errSrv := s.srv.Close()
	<-s.done
	if errSrv != nil && !errors.Is(errSrv, net.ErrClosed) {
		return errSrv
	}
	if errLn != nil && !errors.Is(errLn, net.ErrClosed) {
		return errLn
	}
	return nil
}

// AddUser cria um usuário com caixa INBOX padrão.
func (s *Server) AddUser(username, password string) error {
	u := imapmemserver.NewUser(username, password)
	if err := u.Create("INBOX", nil); err != nil {
		return err
	}
	s.mem.AddUser(u)

	s.mu.Lock()
	s.users[username] = u
	s.passwords[username] = password
	s.folders[username] = map[string]*folderMeta{
		"INBOX": {},
	}
	s.mu.Unlock()
	return nil
}

// AddFolder cria uma pasta para username, com atributos special-use opcionais.
func (s *Server) AddFolder(username, name string, specialUse ...imap.MailboxAttr) error {
	u, err := s.user(username)
	if err != nil {
		return err
	}
	var opts *imap.CreateOptions
	if len(specialUse) > 0 {
		opts = &imap.CreateOptions{SpecialUse: specialUse}
	}
	if err := u.Create(name, opts); err != nil {
		return err
	}
	s.setFolderMeta(username, name, specialUse)
	return nil
}

// DeleteFolder remove uma pasta do usuário.
func (s *Server) DeleteFolder(username, name string) error {
	u, err := s.user(username)
	if err != nil {
		return err
	}
	if err := u.Delete(name); err != nil {
		return err
	}
	s.deleteFolderMeta(username, name)
	return nil
}

// Inject acrescenta uma mensagem RFC 822 diretamente na pasta e devolve o UID.
func (s *Server) Inject(username, mailbox string, raw []byte, date time.Time, flags ...imap.Flag) (imap.UID, error) {
	u, err := s.user(username)
	if err != nil {
		return 0, err
	}
	if date.IsZero() {
		date = time.Now().UTC()
	}
	lit := &bytesLiteral{Reader: bytes.NewReader(raw), size: int64(len(raw))}
	data, err := u.Append(mailbox, lit, &imap.AppendOptions{
		Flags: flags,
		Time:  date,
	})
	if err != nil {
		return 0, err
	}
	if data == nil {
		return 0, nil
	}
	return data.UID, nil
}

// DeleteMessage marca uma mensagem com \Deleted e faz EXPUNGE.
func (s *Server) DeleteMessage(username, mailbox string, uid imap.UID) error {
	return s.withAdminClient(username, func(c *imapclient.Client) error {
		if _, err := c.Select(mailbox, nil).Wait(); err != nil {
			return err
		}
		if err := c.Store(imap.UIDSetNum(uid), &imap.StoreFlags{
			Op:     imap.StoreFlagsAdd,
			Silent: true,
			Flags:  []imap.Flag{imap.FlagDeleted},
		}, nil).Close(); err != nil {
			return err
		}
		return c.Expunge().Close()
	})
}

// SetFlags substitui as flags de uma mensagem por UID.
func (s *Server) SetFlags(username, mailbox string, uid imap.UID, flags ...imap.Flag) error {
	return s.withAdminClient(username, func(c *imapclient.Client) error {
		if _, err := c.Select(mailbox, nil).Wait(); err != nil {
			return err
		}
		return c.Store(imap.UIDSetNum(uid), &imap.StoreFlags{
			Op:     imap.StoreFlagsSet,
			Silent: true,
			Flags:  flags,
		}, nil).Close()
	})
}

// Flags consulta as flags atuais de uma mensagem sem marcá-la como lida.
func (s *Server) Flags(username, mailbox string, uid imap.UID) ([]imap.Flag, error) {
	var out []imap.Flag
	err := s.withAdminClient(username, func(c *imapclient.Client) error {
		if _, err := c.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
			return err
		}
		msgs, err := c.Fetch(imap.UIDSetNum(uid), &imap.FetchOptions{Flags: true}).Collect()
		if err != nil {
			return err
		}
		if len(msgs) == 0 {
			return errors.New("fakeimap: mensagem não encontrada")
		}
		out = append([]imap.Flag(nil), msgs[0].Flags...)
		return nil
	})
	return out, err
}

// BumpUIDValidity incrementa o deslocamento de UIDVALIDITY da pasta e devolve o novo deslocamento.
func (s *Server) BumpUIDValidity(username, mailbox string) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := userMailbox{user: username, mailbox: mailbox}
	s.uidOffsets[k]++
	return s.uidOffsets[k]
}

// ForceUIDValidity faz SELECT/STATUS da pasta anunciarem exatamente v como
// UIDVALIDITY (inclusive 0, inválido pela RFC 9051), simulando um servidor
// hostil ou defeituoso. Use ClearUIDValidity para voltar ao valor real.
func (s *Server) ForceUIDValidity(username, mailbox string, v uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uidForced[userMailbox{user: username, mailbox: canonicalMailbox(mailbox)}] = v
}

// ClearUIDValidity remove o valor forçado por ForceUIDValidity.
func (s *Server) ClearUIDValidity(username, mailbox string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.uidForced, userMailbox{user: username, mailbox: canonicalMailbox(mailbox)})
}

// applyUIDValidity devolve a UIDVALIDITY anunciada para a pasta: o valor
// forçado, se houver, ou o real somado ao deslocamento de BumpUIDValidity.
func (s *Server) applyUIDValidity(user, mailbox string, actual uint32) uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.uidForced[userMailbox{user: user, mailbox: canonicalMailbox(mailbox)}]; ok {
		return v
	}
	return actual + s.uidOffsets[userMailbox{user: user, mailbox: mailbox}]
}

// SetAuthError força falha de autenticação (NO [AUTHENTICATIONFAILED]) enquanto err != nil.
func (s *Server) SetAuthError(err error) {
	s.mu.Lock()
	s.authErr = err
	s.mu.Unlock()
}

// SetFailNext faz as próximas n chamadas da operação op falharem com err.
// Operações suportadas: "connect", "list", "select", "search", "fetch", "any".
func (s *Server) SetFailNext(op string, n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n <= 0 || err == nil {
		delete(s.failRules, op)
		return
	}
	s.failRules[op] = &failRule{remaining: n, err: err}
}

// DropConnections derruba todas as conexões de clientes abertas.
func (s *Server) DropConnections() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) user(username string) (*imapmemserver.User, error) {
	s.mu.Lock()
	u, ok := s.users[username]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("fakeimap: usuário %q não cadastrado", username)
	}
	return u, nil
}

func (s *Server) withAdminClient(username string, fn func(*imapclient.Client) error) error {
	s.mu.Lock()
	pass, ok := s.passwords[username]
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("fakeimap: usuário %q não cadastrado", username)
	}
	c, err := imapclient.DialTLS(s.addr, &imapclient.Options{TLSConfig: s.TLSConfig()})
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Login(username, pass).Wait(); err != nil {
		return err
	}
	err = fn(c)
	_ = c.Logout().Wait()
	return err
}

func (s *Server) trackConn(c net.Conn) {
	s.dialCount.Add(1)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = c.Close()
		return
	}
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) consumeFail(op string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{op, "any"} {
		r, ok := s.failRules[k]
		if ok && r.remaining > 0 {
			r.remaining--
			err := r.err
			if r.remaining == 0 {
				delete(s.failRules, k)
			}
			return err
		}
	}
	return nil
}

func (s *Server) currentAuthErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authErr
}

func canonicalMailbox(name string) string {
	if strings.EqualFold(name, "INBOX") {
		return "INBOX"
	}
	return name
}

func (s *Server) setFolderMeta(username, name string, specialUse []imap.MailboxAttr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.folders[username]
	if m == nil {
		m = make(map[string]*folderMeta)
		s.folders[username] = m
	}
	key := canonicalMailbox(name)
	var attrs []imap.MailboxAttr
	if len(specialUse) > 0 {
		attrs = append([]imap.MailboxAttr(nil), specialUse...)
	}
	if cur, ok := m[key]; ok {
		cur.specialUse = attrs
	} else {
		m[key] = &folderMeta{specialUse: attrs}
	}
}

func (s *Server) deleteFolderMeta(username, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.folders[username]; m != nil {
		delete(m, canonicalMailbox(name))
	}
}

func (s *Server) renameFolderMeta(username, oldName, newName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.folders[username]
	if m == nil {
		return
	}
	oldKey := canonicalMailbox(oldName)
	newKey := canonicalMailbox(newName)
	meta := m[oldKey]
	if meta == nil {
		meta = &folderMeta{}
	}
	if oldKey == "INBOX" {
		m[newKey] = &folderMeta{
			specialUse: append([]imap.MailboxAttr(nil), meta.specialUse...),
			subscribed: meta.subscribed,
		}
		return
	}
	delete(m, oldKey)
	m[newKey] = meta
}

func (s *Server) setSubscribed(username, name string, subscribed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.folders[username]; m != nil {
		if meta, ok := m[canonicalMailbox(name)]; ok {
			meta.subscribed = subscribed
		}
	}
}

func (s *Server) folderSnapshot(username string) []folderEntry {
	s.mu.Lock()
	m := s.folders[username]
	out := make([]folderEntry, 0, len(m))
	for name, meta := range m {
		var attrs []imap.MailboxAttr
		if len(meta.specialUse) > 0 {
			attrs = append([]imap.MailboxAttr(nil), meta.specialUse...)
		}
		out = append(out, folderEntry{
			name:       name,
			specialUse: attrs,
			subscribed: meta.subscribed,
		})
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

func (s *Server) newSession(_ *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
	if err := s.consumeFail("connect"); err != nil {
		return nil, nil, err
	}
	return &wrappedSession{
		Session: s.mem.NewSession(),
		srv:     s,
	}, nil, nil
}

type trackingListener struct {
	net.Listener
	srv *Server
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.srv.trackConn(c)
	}
	return c, err
}

type bytesLiteral struct {
	*bytes.Reader
	size int64
}

func (l *bytesLiteral) Size() int64 { return l.size }

// wrappedSession envolve a sessão do imapmemserver para adicionar SASL PLAIN/XOAUTH2,
// deslocamento de UIDVALIDITY e injeção de falhas.
type wrappedSession struct {
	imapserver.Session
	srv      *Server
	username string
}

var _ imapserver.SessionSASL = (*wrappedSession)(nil)

func (w *wrappedSession) AuthenticateMechanisms() []string {
	return []string{sasl.Plain, "XOAUTH2"}
}

func (w *wrappedSession) Authenticate(mech string) (sasl.Server, error) {
	switch strings.ToUpper(mech) {
	case sasl.Plain:
		return sasl.NewPlainServer(func(_, username, password string) error {
			return w.Login(username, password)
		}), nil
	case "XOAUTH2":
		return &xoauth2Server{auth: func(username, token string) error {
			return w.Login(username, token)
		}}, nil
	default:
		return nil, &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Text: "unsupported authentication mechanism",
		}
	}
}

func (w *wrappedSession) Login(username, password string) error {
	if err := w.srv.currentAuthErr(); err != nil {
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeAuthenticationFailed,
			Text: err.Error(),
		}
	}
	if err := w.Session.Login(username, password); err != nil {
		var imapErr *imap.Error
		if errors.As(err, &imapErr) {
			return err
		}
		return &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeAuthenticationFailed,
			Text: err.Error(),
		}
	}
	w.username = username
	return nil
}

func (w *wrappedSession) Create(mailbox string, options *imap.CreateOptions) error {
	if err := w.Session.Create(mailbox, options); err != nil {
		return err
	}
	var specialUse []imap.MailboxAttr
	if options != nil {
		specialUse = options.SpecialUse
	}
	w.srv.setFolderMeta(w.username, mailbox, specialUse)
	return nil
}

func (w *wrappedSession) Delete(mailbox string) error {
	if err := w.Session.Delete(mailbox); err != nil {
		return err
	}
	w.srv.deleteFolderMeta(w.username, mailbox)
	return nil
}

func (w *wrappedSession) Rename(mailbox, newName string, options *imap.RenameOptions) error {
	if err := w.Session.Rename(mailbox, newName, options); err != nil {
		return err
	}
	w.srv.renameFolderMeta(w.username, mailbox, newName)
	return nil
}

func (w *wrappedSession) Subscribe(mailbox string) error {
	if err := w.Session.Subscribe(mailbox); err != nil {
		return err
	}
	w.srv.setSubscribed(w.username, mailbox, true)
	return nil
}

func (w *wrappedSession) Unsubscribe(mailbox string) error {
	if err := w.Session.Unsubscribe(mailbox); err != nil {
		return err
	}
	w.srv.setSubscribed(w.username, mailbox, false)
	return nil
}

func (w *wrappedSession) List(lw *imapserver.ListWriter, ref string, patterns []string, options *imap.ListOptions) error {
	if err := w.srv.consumeFail("list"); err != nil {
		return err
	}
	if w.username == "" || (len(patterns) == 1 && patterns[0] == "") {
		return w.Session.List(lw, ref, patterns, options)
	}

	delim := '/'
	if u, err := w.srv.user(w.username); err == nil {
		if ns, err := u.Namespace(); err == nil && ns != nil && len(ns.Personal) > 0 && ns.Personal[0].Delim != 0 {
			delim = ns.Personal[0].Delim
		}
	}

	entries := w.srv.folderSnapshot(w.username)
	delimStr := string(delim)
	for _, entry := range entries {
		matched := false
		for _, pat := range patterns {
			if imapserver.MatchList(entry.name, delim, ref, pat) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if options != nil {
			if options.SelectSubscribed && !entry.subscribed {
				continue
			}
			if options.SelectSpecialUse && len(entry.specialUse) == 0 {
				continue
			}
		}

		attrs := make([]imap.MailboxAttr, 0, len(entry.specialUse)+2)
		attrs = append(attrs, entry.specialUse...)
		if options != nil && options.ReturnSubscribed && entry.subscribed {
			attrs = append(attrs, imap.MailboxAttrSubscribed)
		}
		if options != nil && options.ReturnChildren {
			prefix := entry.name + delimStr
			hasChildren := false
			for _, other := range entries {
				if strings.HasPrefix(other.name, prefix) {
					hasChildren = true
					break
				}
			}
			if hasChildren {
				attrs = append(attrs, imap.MailboxAttrHasChildren)
			} else {
				attrs = append(attrs, imap.MailboxAttrHasNoChildren)
			}
		}

		data := &imap.ListData{
			Attrs:   attrs,
			Delim:   delim,
			Mailbox: entry.name,
		}
		if options != nil && options.ReturnStatus != nil {
			st, err := w.Status(entry.name, options.ReturnStatus)
			if err != nil {
				return err
			}
			data.Status = st
		}
		if err := lw.WriteList(data); err != nil {
			return err
		}
	}
	return nil
}

func (w *wrappedSession) Select(mailbox string, options *imap.SelectOptions) (*imap.SelectData, error) {
	if err := w.srv.consumeFail("select"); err != nil {
		return nil, err
	}
	data, err := w.Session.Select(mailbox, options)
	if err != nil {
		return nil, err
	}
	if data != nil {
		data.UIDValidity = w.srv.applyUIDValidity(w.username, mailbox, data.UIDValidity)
	}
	return data, nil
}

func (w *wrappedSession) Status(mailbox string, options *imap.StatusOptions) (*imap.StatusData, error) {
	data, err := w.Session.Status(mailbox, options)
	if err != nil {
		return nil, err
	}
	if data != nil && data.UIDValidity != 0 {
		data.UIDValidity = w.srv.applyUIDValidity(w.username, mailbox, data.UIDValidity)
	}
	return data, nil
}

func (w *wrappedSession) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, options *imap.SearchOptions) (*imap.SearchData, error) {
	if err := w.srv.consumeFail("search"); err != nil {
		return nil, err
	}
	return w.Session.Search(kind, criteria, options)
}

func (w *wrappedSession) Fetch(fw *imapserver.FetchWriter, numSet imap.NumSet, options *imap.FetchOptions) error {
	if err := w.srv.consumeFail("fetch"); err != nil {
		return err
	}
	return w.Session.Fetch(fw, numSet, options)
}

type xoauth2Server struct {
	auth func(user, token string) error
	done bool
}

func (x *xoauth2Server) Next(response []byte) ([]byte, bool, error) {
	if x.done {
		return nil, true, errors.New("xoauth2: troca já finalizada")
	}
	x.done = true
	var user, token string
	for _, part := range strings.Split(string(response), "\x01") {
		if v, ok := strings.CutPrefix(part, "user="); ok {
			user = v
		} else if v, ok := strings.CutPrefix(part, "auth=Bearer "); ok {
			token = v
		}
	}
	if user == "" || token == "" {
		return nil, true, &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeAuthenticationFailed,
			Text: "invalid xoauth2 payload",
		}
	}
	if err := x.auth(user, token); err != nil {
		return nil, true, err
	}
	return nil, true, nil
}

// EphemeralTLS gera um par de configurações TLS com certificado efêmero para
// 127.0.0.1 (o mesmo esquema do Server): serverCfg para tls.NewListener e
// clientCfg, que confia nele. Serve para servidores IMAP brutos de teste
// (respostas fora de ordem, gotejamento) sem mexer no Server.
func EphemeralTLS() (serverCfg, clientCfg *tls.Config, err error) {
	return ephemeralTLS()
}

func ephemeralTLS() (serverCfg, clientCfg *tls.Config, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        cert,
	}
	serverCfg = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	}
	clientCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: "127.0.0.1",
	}
	return serverCfg, clientCfg, nil
}
