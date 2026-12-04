//go:build unix

package platform

import (
	"fmt"
	"io/fs"
	"os"
	"syscall"
)

func checkOwner(path string, fi fs.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	if uid := os.Geteuid(); uid >= 0 && int64(st.Uid) != int64(uid) {
		return fmt.Errorf("%w em %s: pertence ao uid %d, não ao uid %d", ErrInsecurePerm, path, st.Uid, uid)
	}
	return nil
}
