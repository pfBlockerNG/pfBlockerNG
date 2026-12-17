// Package unixsock makes the private folder and the Unix socket that Core and the Outpost listen on (#4303): the socket 0600,
// or 0660 and its folder 0750 when Core is given a group (#4797).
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

// Listen listens on socket in a private directory (0700) with the socket 0600, replacing one an earlier server left. With
// a group (gid; -1 for none) the socket is 0660 and the directory 0750, both the group's, so its members can connect (#4797).
func Listen(socket string, gid int) (*net.UnixListener, error) {
	dir := filepath.Dir(socket)
	if err := PrivateDir(dir, 0o700); err != nil {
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
	mode := os.FileMode(0o600)
	if gid >= 0 {
		mode = 0o660
	}
	// The directory opens to the group last, once the socket has its final mode; a failed start leaves it 0700
	err = setGroup(socket, gid, mode)
	if err == nil && gid >= 0 {
		err = setGroup(dir, gid, 0o750)
	}
	if err != nil {
		_ = ln.Close() // unlinks the socket
		return nil, err
	}
	return ln, nil
}

// setGroup gives path to group (none when -1), then sets its mode. On Linux that needs root, CAP_CHOWN or membership of the
// group.
func setGroup(path string, group int, mode os.FileMode) error {
	if group >= 0 {
		if err := os.Lchown(path, -1, group); err != nil {
			return fmt.Errorf("cannot give %s to group %d (the server needs root, CAP_CHOWN or membership of the group): %w", path, group, err)
		}
	}
	if err := os.Chmod(path, mode); err != nil {
		return fmt.Errorf("cannot set the mode of %s: %w", path, err)
	}
	return nil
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
