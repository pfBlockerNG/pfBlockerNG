package pfread

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	gonet "net" // the tests name a helper net
	"net/netip"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Lookup asks the routing table for its route to the address.
func Lookup(a netip.Addr) []fwsim.Route {
	c, err := pfnl.DialRoutes()
	if err != nil {
		return routeUnread
	}
	defer c.Close()
	dst, hops, err := c.Route(a)
	if errors.Is(err, syscall.ESRCH) {
		return noRoute
	}
	if err != nil {
		return routeUnread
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

// IPsec is the IPsec policies, from setkey -DP, and whether their tunnels are up, from setkey -D, which lists their keys too; and what is
// under each of vtis, the interfaces of route-based tunnels.
func IPsec(ctx context.Context, vtis []string) ([]Policy, map[string]fwsim.Under) {
	read := func(name string) uint32 {
		v, err := unix.SysctlUint32(name)
		if err != nil {
			return ^uint32(0) // as no mode has it
		}
		return v
	}
	pf := seen{encIn: read("net.enc.in.ipsec_filter_mask"), encOut: read("net.enc.out.ipsec_filter_mask"),
		tunnel4: read("net.inet.ipsec.filtertunnel"), tunnel6: read("net.inet6.ipsec6.filtertunnel")}
	if enc, err := gonet.InterfaceByName(encOut); err != nil || enc.Flags&gonet.FlagUp == 0 {
		pf.encIn, pf.encOut = 0, 0
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	policies := []Policy{unreadPolicies}
	if list, err := exec.CommandContext(ctx, "/sbin/setkey", "-DP").Output(); err == nil {
		if sas, err := exec.CommandContext(ctx, "/sbin/setkey", "-D").Output(); err == nil {
			policies = policiesOf(string(list), string(sas))
		}
	}
	for i, pol := range policies {
		if pf.encOut != 1 && pol.Iface == "" { // pf sees what a policy takes when the mask is 1, before the encryption alone
			policies[i].Why = cmp.Or(pol.Why, "ipsec") // which says nothing of an inbound one
		}
	}
	return policies, undersOf(vtis, policies, pf)
}
