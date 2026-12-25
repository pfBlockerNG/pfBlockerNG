package neighbours

import (
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

// table reads the kernel's ARP and NDP tables, as arp -an and ndp -an do; only a test replaces it.
var table = func() ([]neighbour, error) {
	var out []neighbour
	for _, family := range []int{syscall.AF_INET, syscall.AF_INET6} {
		rib, err := route.FetchRIB(family, syscall.NET_RT_FLAGS, syscall.RTF_LLINFO)
		if err != nil {
			return nil, err
		}
		messages, err := route.ParseRIB(syscall.NET_RT_FLAGS, rib)
		if err != nil {
			return nil, err
		}
		for _, m := range messages {
			r, ok := m.(*route.RouteMessage)
			if !ok || len(r.Addrs) <= syscall.RTAX_GATEWAY {
				continue
			}
			mac, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
			if !ok {
				continue
			}
			switch a := r.Addrs[syscall.RTAX_DST].(type) {
			case *route.Inet4Addr:
				out = append(out, neighbour{netip.AddrFrom4(a.IP), net.HardwareAddr(mac.Addr), r.Index})
			case *route.Inet6Addr:
				out = append(out, neighbour{netip.AddrFrom16(a.IP), net.HardwareAddr(mac.Addr), r.Index})
			}
		}
	}
	return out, nil
}
