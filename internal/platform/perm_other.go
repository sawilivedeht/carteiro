//go:build !unix

package platform

import "io/fs"

func checkOwner(string, fs.FileInfo) error { return nil }

// SetUmask077 não tem efeito fora de sistemas unix.
func SetUmask077() {}
