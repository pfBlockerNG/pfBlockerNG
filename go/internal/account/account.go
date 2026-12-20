// Package account is how root starts a program as one of the host's unprivileged accounts: Core itself, by the Outpost (#4229),
// and a Starlark hook, by `pfb-core --run-hooks` (#5107).
package account

import (
	"errors"
	"fmt"
	"math"
	"os/user"
	"strconv"
	"syscall"
)

// Credential is the ids of the account name, with its own group as the only one; an account with root's user or group id is refused.
func Credential(name string) (*syscall.Credential, error) {
	acct, err := user.Lookup(name)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(acct.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(acct.Gid, 10, 32)
	if err := errors.Join(err1, err2); err != nil || uid == 0 || gid == 0 || uid > math.MaxInt32 || gid > math.MaxInt32 {
		return nil, fmt.Errorf("the account %s (uid %s, gid %s) is not an unprivileged one", name, acct.Uid, acct.Gid)
	}
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: []uint32{uint32(gid)}}, nil
}
