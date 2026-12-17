// Package unixsock makes the private folder and the 0600 Unix socket that Core and the Outpost listen on (#4303).
package unixsock

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

// Listen listens on socket, its directory private and the socket 0600, replacing one an earlier server left. With a group
// (gid, a number; "" for none) the directory is 0750 and the socket 0660, both the group's, so its members can connect (#4797).
func Listen(socket, gid string) (*net.UnixListener, error) {
	mode, group := os.FileMode(0o600), -1
	if gid != "" {
		g, err := strconv.Atoi(gid)
		if err != nil {
			return nil, fmt.Errorf("group %q is not a number", gid)
		}
		mode, group = 0o660, g
	}
	// The folder is private before it is given the group, and given the group before the group may read it
	if err := PrivateDir(filepath.Dir(socket), 0o700); err != nil {
		return nil, err
	}
	if group >= 0 {
		if err := setGroup(filepath.Dir(socket), group, 0o750); err != nil {
			return nil, err
		}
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
	if err := setGroup(socket, group, mode); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// setGroup gives path to group (none when -1), then sets its mode. A user that is not root can only give a file to a group
// it is a member of.
func setGroup(path string, group int, mode os.FileMode) error {
	if group >= 0 {
		if err := os.Lchown(path, -1, group); err != nil {
			return fmt.Errorf("cannot give %s to group %d (the server's user must be root or a member): %w", path, group, err)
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
