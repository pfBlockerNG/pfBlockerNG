package pfread

import (
	"context"
	"fmt"
	"math/bits"
	gonet "net" // the tests name a helper net
	"net/netip"
	"os"
	"os/exec"
	"sync/atomic"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

var seq atomic.Int32

// Lookup asks the routing table for its route to the address, as route(8) get does.
func Lookup(a netip.Addr) fwsim.Route {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.AF_UNSPEC)
	if err != nil {
		return fwsim.Route{Why: "route_socket"}
	}
	defer unix.Close(fd)
	deadline := time.Now().Add(2 * time.Second) // the socket also hears the other changes of the routing table
	var dst route.Addr = &route.Inet6Addr{IP: a.As16()}
	if a.Is4() {
		dst = &route.Inet4Addr{IP: a.As4()}
	}
	q := route.RouteMessage{Version: unix.RTM_VERSION, Type: unix.RTM_GET, ID: uintptr(os.Getpid()), Seq: int(seq.Add(1)),
		Addrs: []route.Addr{unix.RTAX_DST: dst}}
	b, err := q.Marshal()
	if err != nil {
		return fwsim.Route{Why: "route_socket"}
	}
	if _, err := unix.Write(fd, b); err == unix.ESRCH {
		return noRoute
	} else if err != nil {
		return fwsim.Route{Why: "route_socket"}
	}
	buf := make([]byte, 2048)
	for {
		wait := unix.NsecToTimeval(int64(time.Until(deadline)))
		if wait.Nano() <= 0 || unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &wait) != nil {
			return fwsim.Route{Why: "route_socket"}
		}
		n, err := unix.Read(fd, buf)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fwsim.Route{Why: "route_socket"}
		}
		msgs, _ := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		for _, m := range msgs {
			if r, ok := m.(*route.RouteMessage); ok && r.ID == q.ID && r.Seq == q.Seq {
				return reply(r)
			}
		}
	}
}

func reply(m *route.RouteMessage) fwsim.Route {
	addr := func(i int) (netip.Addr, []byte) {
		if i >= len(m.Addrs) {
			return netip.Addr{}, nil
		}
		switch a := m.Addrs[i].(type) {
		case *route.Inet4Addr:
			return netip.AddrFrom4(a.IP), a.IP[:]
		case *route.Inet6Addr:
			return netip.AddrFrom16(a.IP), a.IP[:]
		}
		return netip.Addr{}, nil
	}
	dst, _ := addr(unix.RTAX_DST)
	_, mask := addr(unix.RTAX_NETMASK)
	length := dst.BitLen()
	if mask != nil {
		length = 0
		for _, x := range mask {
			length += bits.OnesCount8(x)
		}
	}
	gw, _ := addr(unix.RTAX_GATEWAY)
	var out string
	if ifc, err := gonet.InterfaceByIndex(m.Index); err == nil {
		out = ifc.Name
	}
	return routeOf(m.Flags, netip.PrefixFrom(dst, length), out, gw)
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
