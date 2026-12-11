//go:build unix

package token

import (
	"os"
	"syscall"
)

// preserveOwner chowns dst to the owner of the existing file at path.
// No-op when path does not exist yet (first write takes the caller's uid —
// install.sh runs the bootstrap `token create` as the bbkr user, so the
// initial store file is owned correctly).
func preserveOwner(dst, path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return nil
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	return os.Chown(dst, int(sys.Uid), int(sys.Gid))
}
