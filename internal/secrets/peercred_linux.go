//go:build linux

package secrets

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// checkPeerUID verifica via SO_PEERCRED se o processo conectado ao socket Unix
// tem o mesmo UID efetivo do daemon (vale para Linux e Android).
func checkPeerUID(conn net.Conn) error {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("conexão não é socket Unix")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return fmt.Errorf("syscall conn: %w", err)
	}
	var ucred *syscall.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		ucred, credErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return fmt.Errorf("control: %w", err)
	}
	if credErr != nil {
		return fmt.Errorf("SO_PEERCRED: %w", credErr)
	}
	if int64(ucred.Uid) != int64(os.Geteuid()) {
		return fmt.Errorf("uid %d não autorizado", ucred.Uid)
	}
	return nil
}
