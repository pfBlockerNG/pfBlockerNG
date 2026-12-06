//go:build freebsd

package peercred

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

const xucredVersion = 0 // XUCRED_VERSION of <sys/ucred.h>

// UID is the user id the kernel recorded for the process that connected c: LOCAL_PEERCRED.
func UID(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	if cred.Version != xucredVersion {
		return 0, fmt.Errorf("credential of version %d, want %d", cred.Version, xucredVersion)
	}
	return cred.Uid, nil
}
