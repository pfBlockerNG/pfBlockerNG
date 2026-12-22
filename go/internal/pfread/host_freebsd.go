package pfread

import (
	"context"
	"errors"
	"fmt"
	gonet "net" // the tests name a helper net
	"net/netip"
	"os/exec"
	"syscall"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Lookup asks the routing table for its route to the address.
func Lookup(a netip.Addr) []fwsim.Route {
	unread := []fwsim.Route{{Why: "route_socket"}}
	c, err := pfnl.DialRoutes()
	if err != nil {
		return unread
	}
	defer c.Close()
	dst, hops, err := c.Route(a)
	if errors.Is(err, syscall.ESRCH) {
		return noRoute
	}
	if err != nil {
		return unread
	}
	return routesOf(dst, hops, func(index uint32) string {
		ifc, err := gonet.InterfaceByIndex(int(index))
		if err != nil {
			return ""
		}
		return ifc.Name
	})
}

// Interfaces are the interfaces' groups and addresses, in their networks.
func Interfaces(ctx context.Context) (groups map[string][]string, addrs map[string][]netip.Prefix, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	listing, err := exec.CommandContext(ctx, "/sbin/ifconfig", "-a").Output()
	if err != nil {
		return nil, nil, fmt.Errorf("ifconfig: %w", err)
	}
	ifaces, err := gonet.Interfaces()
	if err != nil {
		return nil, nil, err
	}
	addrs = map[string][]netip.Prefix{}
	for _, ifc := range ifaces {
		as, err := ifc.Addrs()
		if err != nil {
			return nil, nil, err
		}
		for _, a := range as {
			if n, ok := a.(*gonet.IPNet); ok {
				ip, _ := netip.AddrFromSlice(n.IP)
				ones, _ := n.Mask.Size()
				addrs[ifc.Name] = append(addrs[ifc.Name], netip.PrefixFrom(ip.Unmap(), ones))
			}
		}
	}
	return groupsOf(string(listing)), addrs, nil
}

// IPsec is the outbound IPsec policies, from setkey -DP.
func IPsec(ctx context.Context) ([]Policy, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/sbin/setkey", "-DP").Output()
	if err != nil {
		return nil, fmt.Errorf("setkey: %w", err)
	}
	return policiesOf(string(out)), nil
}
