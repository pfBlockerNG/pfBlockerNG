//go:build !freebsd

package pfread

import (
	"context"
	"errors"
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// Lookup knows FreeBSD's routing table alone.
func Lookup(netip.Addr) []fwsim.Route { return []fwsim.Route{{Why: "route_socket"}} }

// Interfaces knows FreeBSD's alone.
func Interfaces(context.Context) (map[string][]string, map[string][]netip.Prefix, error) {
	return nil, nil, errors.ErrUnsupported
}

// IPsec knows FreeBSD's alone.
func IPsec(context.Context, []string) ([]Policy, map[string]fwsim.Under, error) {
	return nil, nil, errors.ErrUnsupported
}
