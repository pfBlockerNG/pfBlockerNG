package pfread

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// Env answers the firewall simulator from what pf and the routing table hold now.
type Env struct {
	*Loaded
	Table  func(table string, a netip.Addr) (entry netip.Prefix, held bool, err error) // pfnl.Conn.InTable
	Lookup func(a netip.Addr) fwsim.Route                                              // the routing table's route to the address
}

// Holds answers for the sets that Convert names.
func (e Env) Holds(set string, a netip.Addr, in string) fwsim.Holding {
	switch {
	case strings.HasPrefix(set, "<"):
		entry, held, err := e.Table(strings.Trim(set, "<>"), a)
		switch {
		case errors.Is(err, syscall.ESRCH): // a table that no rule loaded: pf matches nothing with it
		case err != nil:
			return fwsim.Holding{Why: "table"}
		case held:
			return fwsim.Holding{Is: fwsim.Yes, Entry: entry}
		}
		return fwsim.Holding{Is: fwsim.No}
	case strings.HasPrefix(set, "("):
		return e.dynamic(strings.Split(strings.Trim(set, "()"), ":"), a)
	case set == "no-route":
		return truth(e.Lookup(a), func(r fwsim.Route) bool { return r.Kind == fwsim.RouteNone })
	case set == "urpf-failed": // the route back to the source does not leave by the interface the packet came in on
		return truth(e.Lookup(a), func(r fwsim.Route) bool { return r.Kind == fwsim.RouteNone || r.Out != in })
	}
	return fwsim.Holding{Why: "set_name"}
}

func truth(r fwsim.Route, yes func(fwsim.Route) bool) fwsim.Holding {
	switch {
	case r.Kind == fwsim.RouteUnknown:
		return fwsim.Holding{Why: r.Why}
	case yes(r):
		return fwsim.Holding{Is: fwsim.Yes}
	}
	return fwsim.Holding{Is: fwsim.No}
}

// dynamic is an interface's addresses, as pf's dynamic addresses take them: its own, or with :network their networks; :0 leaves out the
// aliases, keeping the first address of each family. self is every interface's.
func (e Env) dynamic(parts []string, a netip.Addr) fwsim.Holding {
	names := e.members(parts[0])
	if parts[0] == "self" {
		names = nil
		for n := range e.Addrs {
			names = append(names, n)
		}
	}
	network, primary := slices.Contains(parts, "network"), slices.Contains(parts, "0")
	for _, f := range []string{"broadcast", "peer"} {
		if slices.Contains(parts, f) {
			// shortcut: neither address is read from the interfaces; read them if pfSense's rules come to use them
			return fwsim.Holding{Why: "iface_" + f}
		}
	}
	for _, n := range names {
		var seen4, seen6 bool
		for _, p := range e.Addrs[n] {
			if primary {
				seen := &seen6
				if p.Addr().Is4() {
					seen = &seen4
				}
				if *seen {
					continue
				}
				*seen = true
			}
			if network && p.Masked().Contains(a) || p.Addr() == a {
				return fwsim.Holding{Is: fwsim.Yes}
			}
		}
	}
	return fwsim.Holding{Is: fwsim.No}
}

// Route is to the firewall for one of its addresses, else the routing table's.
func (e Env) Route(p fwsim.Packet) fwsim.Route {
	for n, ps := range e.Addrs {
		for _, x := range ps {
			if x.Addr() == p.Dst.Addr {
				return fwsim.Route{ID: "local", Kind: fwsim.RouteLocal, Out: n}
			}
		}
	}
	return e.Lookup(p.Dst.Addr)
}

// The flags of a route, as FreeBSD's net/route.h numbers them.
const rtfUp, rtfGateway, rtfReject, rtfBlackhole = 0x1, 0x2, 0x8, 0x1000

// routeOf is the route that the routing table answered: its destination, flags, interface and gateway.
func routeOf(flags int, dst netip.Prefix, out string, gw netip.Addr) fwsim.Route {
	r := fwsim.Route{ID: "route/" + dst.String(), Kind: fwsim.RouteForward, Out: out}
	switch {
	case flags&rtfUp == 0 || flags&(rtfReject|rtfBlackhole) != 0:
		return fwsim.Route{ID: r.ID, Kind: fwsim.RouteNone}
	case out == "":
		return fwsim.Route{ID: r.ID, Why: "route_interface"}
	case flags&rtfGateway != 0:
		r.NextHop = gw
	}
	return r
}

// groupsOf is the interface groups and their members, from ifconfig's listing of all interfaces.
func groupsOf(ifconfig string) map[string][]string {
	groups := map[string][]string{}
	var iface string
	for _, line := range strings.Split(ifconfig, "\n") {
		if name, _, ok := strings.Cut(line, ": flags="); ok && !strings.HasPrefix(line, "\t") {
			iface = name
		} else if g, ok := strings.CutPrefix(line, "\tgroups: "); ok && iface != "" {
			for _, name := range strings.Fields(g) {
				groups[name] = append(groups[name], iface)
			}
		}
	}
	return groups
}
