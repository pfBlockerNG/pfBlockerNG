package main

import (
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// coreUser is the account Core runs as (#4229) and the folders that are Core's alone. Every folder above them is root's, so
// Core's user cannot swap one of them for a link.
type coreUser struct {
	name    string
	state   string   // Core's state folder (0700): handed over last, so while root owns it Core has never run as its user
	folders []string // Core's other folders (0755)
}

// prepare runs before each Core start, with no Core running, and returns the credential to start Core with, the account's ids
// looked up by name. It makes Core's folders (their parents root's, 0755) and hands them to Core's user. A folder of a uid no
// account has is taken as root's: an account lost and made again with other ids left it. While the state folder is still root's, only root has
// written Core's trees: moveEarlier then moves an earlier install's data, as root, and every tree is handed over whole,
// without following a link or giving away a file with a name outside them (a hard link), the state folder itself last (an interrupted
// hand-over is redone in full). After that only the top folders are: a recursive chown over trees Core's user has written
// could follow a hard link it planted to a file of root's.
func (u *coreUser) prepare(moveEarlier func() error) (*syscall.Credential, error) {
	acct, err := user.Lookup(u.name)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(acct.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(acct.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil || uid == 0 || gid == 0 || uid > math.MaxInt32 || gid > math.MaxInt32 {
		return nil, fmt.Errorf("the account %s (uid %s, gid %s) is not an unprivileged one", u.name, acct.Uid, acct.Gid)
	}
	cred := &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}
	uidInt, gidInt := int(uid), int(gid) // bounded above, for Lchown
	all := append(append([]string{}, u.folders...), u.state)
	handed := false
	for _, dir := range all {
		mode := fs.FileMode(0o755)
		if dir == u.state {
			mode = 0o700
		}
		owner, err := ensureFolder(dir, mode, cred.Uid)
		if err != nil {
			return nil, err
		}
		if dir == u.state {
			handed = owner == cred.Uid
		}
	}
	if handed {
		for _, dir := range all {
			if err := os.Lchown(dir, uidInt, gidInt); err != nil {
				return nil, err
			}
		}
		return cred, nil
	}
	if err := moveEarlier(); err != nil {
		return nil, fmt.Errorf("an earlier install's data was not moved: %w", err)
	}
	// A file with more names (hard links) is handed over only when every name is in Core's trees: another may be a file of
	// root's anywhere. The walk counts each one's names and hands it over at the end.
	type linked struct {
		path  string
		nlink uint64
	}
	names := map[[2]uint64]uint64{}
	var links []linked
	for _, dir := range all {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == u.state { // the state folder itself goes last, once all it holds is Core user's
				return err
			}
			if !d.IsDir() {
				st, err := statOf(p, d)
				if err != nil {
					return err
				}
				if st.Nlink > 1 {
					key := [2]uint64{uint64(st.Dev), uint64(st.Ino)}
					names[key]++
					links = append(links, linked{p, uint64(st.Nlink)})
					return nil
				}
			}
			return os.Lchown(p, uidInt, gidInt)
		})
		if err != nil {
			return nil, err
		}
	}
	for _, l := range links {
		info, err := os.Lstat(l.path)
		if err != nil {
			return nil, err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, fmt.Errorf("%s has no owner to read", l.path)
		}
		if names[[2]uint64{uint64(st.Dev), uint64(st.Ino)}] != l.nlink {
			continue // a name of it is outside Core's trees: it stays its owner's
		}
		if err := os.Lchown(l.path, uidInt, gidInt); err != nil {
			return nil, err
		}
	}
	if err := os.Lchown(u.state, uidInt, gidInt); err != nil {
		return nil, err
	}
	return cred, nil
}

// statOf is the stat of the entry at p itself (WalkDir's Info does not follow a link).
func statOf(p string, d fs.DirEntry) (*syscall.Stat_t, error) {
	info, err := d.Info()
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%s has no owner to read", p)
	}
	return st, nil
}

// ensureFolder makes dir with mode, its parents root's (0755), unless it exists, and returns its owner. A link, anything but a
// folder, and a folder another account owns are refused: none is Core's to be given.
func ensureFolder(dir string, mode fs.FileMode, uid uint32) (uint32, error) {
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return 0, err
	}
	if err := os.Mkdir(dir, mode); err != nil && !errors.Is(err, fs.ErrExist) {
		return 0, err
	} else if err == nil {
		if err := os.Chmod(dir, mode); err != nil { // the umask's bits back
			return 0, err
		}
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return 0, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || (st.Uid != 0 && st.Uid != uid && !lost(st.Uid)) {
		return 0, fmt.Errorf("%s is not a folder of root's or of Core's user (%v)", dir, info.Mode())
	}
	return st.Uid, nil
}

// lost is whether no account has uid.
func lost(uid uint32) bool {
	_, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	var unknown user.UnknownUserIdError
	return errors.As(err, &unknown)
}
