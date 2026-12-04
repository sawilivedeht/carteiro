package accounts

import (
	"fmt"

	"github.com/emersion/go-sasl"

	"github.com/carteiro-app/carteiro/internal/core"
)

// XOAuth2 é o nome do mecanismo SASL usado por Gmail e Outlook com OAuth2.
const XOAuth2 = "XOAUTH2"

type xoauth2Client struct {
	username string
	token    string
	failed   bool
}

// NewXOAuth2Client cria um cliente SASL XOAUTH2 conforme a especificação do
// Google/Microsoft: resposta inicial "user=<addr>\x01auth=Bearer <token>\x01\x01".
func NewXOAuth2Client(username, token string) sasl.Client {
	return &xoauth2Client{
		username: username,
		token:    token,
	}
}

func (c *xoauth2Client) Start() (mech string, ir []byte, err error) {
	if c.username == "" || c.token == "" {
		return "", nil, fmt.Errorf("%w: usuário ou token XOAUTH2 vazio", core.ErrInvalid)
	}
	ir = []byte("user=" + c.username + "\x01auth=Bearer " + c.token + "\x01\x01")
	return XOAuth2, ir, nil
}

// Next responde ao desafio de erro do servidor com payload vazio para concluir
// a troca SASL e receber o erro final do servidor IMAP.
func (c *xoauth2Client) Next(challenge []byte) ([]byte, error) {
	if c.failed {
		return nil, sasl.ErrUnexpectedServerChallenge
	}
	c.failed = true
	return []byte{}, nil
}
