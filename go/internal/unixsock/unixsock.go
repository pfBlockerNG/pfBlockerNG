// Package unixsock makes the private folder and the 0600 Unix socket that Core and the Outpost listen on (#4303).
// Standard library only: the Outpost links it.
package unixsock

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
)

// Listen listens on socket, its directory private and the socket 0600, replacing one an earlier server left.
func Listen(socket string) (*net.UnixListener, error) {
	if err := PrivateDir(filepath.Dir(socket), 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", socket)
		}
		if err := os.Remove(socket); err != nil {
			return nil, fmt.Errorf("cannot replace the old socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("cannot set the socket's mode: %w", err)
	}
	return ln, nil
}

// PrivateDir creates dir with mode, or takes the one there only while it is a real directory of the server's user that is
// already private (0700 or 0750, no other bit) and sets it to mode: a shared directory such as /tmp is refused, never chmod'ed.
func PrivateDir(dir string, mode os.FileMode) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is not owned by the user running the server", dir)
	}
	if have := info.Mode() &^ fs.ModeDir; have != 0o700 && have != 0o750 {
		return fmt.Errorf("%s is not a private directory (mode %v)", dir, info.Mode())
	}
	if info.Mode().Perm() != mode {
		return os.Chmod(dir, mode)
	}
	return nil
}
