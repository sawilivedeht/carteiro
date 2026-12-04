//go:build !linux

package secrets

import (
	"errors"
	"net"
)

func checkPeerUID(_ net.Conn) error {
	return errors.New("SO_PEERCRED não suportado nesta plataforma")
}
