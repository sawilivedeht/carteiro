//go:build unix

package platform

import "syscall"

// SetUmask077 define o umask do processo como 077: tudo o que o Carteiro
// criar nasce acessível só pelo dono (arquivos 0600, diretórios 0700).
func SetUmask077() { syscall.Umask(0o077) }
