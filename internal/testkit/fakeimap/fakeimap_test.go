package fakeimap_test

import (
	"errors"
	"testing"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"

	"github.com/carteiro-app/carteiro/internal/testkit"
	"github.com/carteiro-app/carteiro/internal/testkit/fakeimap"
)

func TestFakeIMAPBasicAndExtensions(t *testing.T) {
	srv := fakeimap.Start(t)
	testkit.Must(t, srv.AddUser("alice@example.com", "FAKE-PASS-1"))
	testkit.Must(t, srv.AddFolder("alice@example.com", "[Gmail]/Todos os e-mails", imap.MailboxAttrAll))

	raw := testkit.NewMail().Subject("Bem-vinda").Text("Conteúdo de teste").Bytes()
	uid, err := srv.Inject("alice@example.com", "INBOX", raw, time.Date(2026, 11, 25, 10, 0, 0, 0, time.UTC))
	testkit.Must(t, err)
	if uid == 0 {
		t.Fatal("esperava UID > 0")
	}

	existsCh := make(chan uint32, 4)
	c, err := imapclient.DialTLS(srv.Addr(), &imapclient.Options{
		TLSConfig: srv.TLSConfig(),
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(data *imapclient.UnilateralDataMailbox) {
				if data.NumMessages != nil {
					select {
					case existsCh <- *data.NumMessages:
					default:
					}
				}
			},
		},
	})
	testkit.Must(t, err)
	defer c.Close()

	// Autentica via SASL PLAIN.
	testkit.Must(t, c.Authenticate(sasl.NewPlainClient("", "alice@example.com", "FAKE-PASS-1")))

	// Verifica LIST com special-use \All.
	boxes, err := c.List("", "*", &imap.ListOptions{ReturnSpecialUse: true}).Collect()
	testkit.Must(t, err)
	foundAll := false
	for _, b := range boxes {
		for _, a := range b.Attrs {
			if a == imap.MailboxAttrAll && b.Mailbox == "[Gmail]/Todos os e-mails" {
				foundAll = true
			}
		}
	}
	if !foundAll {
		t.Fatalf("pasta \\All não encontrada em LIST: %+v", boxes)
	}

	// SELECT e BumpUIDValidity.
	sel1, err := c.Select("INBOX", nil).Wait()
	testkit.Must(t, err)
	srv.BumpUIDValidity("alice@example.com", "INBOX")
	sel2, err := c.Select("INBOX", nil).Wait()
	testkit.Must(t, err)
	if sel2.UIDValidity <= sel1.UIDValidity {
		t.Fatalf("UIDValidity não mudou: %d -> %d", sel1.UIDValidity, sel2.UIDValidity)
	}

	// IDLE recebe EXISTS ao injetar nova mensagem.
	idleCmd, err := c.Idle()
	testkit.Must(t, err)
	_, err = srv.Inject("alice@example.com", "INBOX", testkit.NewMail().Subject("Nova").Bytes(), time.Now().UTC())
	testkit.Must(t, err)

	select {
	case n := <-existsCh:
		if n < 2 {
			t.Fatalf("EXISTS inesperado: %d", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout esperando EXISTS em IDLE")
	}

	testkit.Must(t, idleCmd.Close())
	testkit.Must(t, idleCmd.Wait())
	testkit.Must(t, c.Logout().Wait())
}

func TestFakeIMAPAuthFailure(t *testing.T) {
	srv := fakeimap.Start(t)
	testkit.Must(t, srv.AddUser("bob@example.com", "FAKE-PASS-2"))

	c, err := imapclient.DialTLS(srv.Addr(), &imapclient.Options{TLSConfig: srv.TLSConfig()})
	testkit.Must(t, err)
	defer c.Close()

	err = c.Authenticate(sasl.NewPlainClient("", "bob@example.com", "SENHA-ERRADA"))
	if err == nil {
		t.Fatal("esperava erro de autenticação")
	}
	var imapErr *imap.Error
	if !errors.As(err, &imapErr) || imapErr.Type != imap.StatusResponseTypeNo {
		t.Fatalf("erro inesperado: %v", err)
	}
}
