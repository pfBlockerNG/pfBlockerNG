//go:build !linux && !freebsd

package peercred

import (
	"errors"
	"net"
)

// UID has no kernel credential to read here, so no caller is authenticated: every request is refused.
func UID(*net.UnixConn) (uint32, error) {
	return 0, errors.New("no peer credential on this platform")
}
