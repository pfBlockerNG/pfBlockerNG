package pfread

import (
	"cmp"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// inTable is what holds the address in the table, and whether something does.
type inTable func(table string, a netip.Addr) (entry netip.Prefix, held bool, err error)

// Env answers the firewall simulator from what pf and the routing table hold now.
type Env struct {
	*Loaded
	Table  inTable                          // pfnl.Conn.InTable
	Lookup func(a netip.Addr) []fwsim.Route // the routing table's route to the address, by each of its next hops
	IPsec  []Policy                         // the IPsec policies, in order
}

// Holds answers for the sets that Convert names.
func (e Env) Holds(set string, a netip.Addr, iface string) fwsim.Holding {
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
	case strings.HasSuffix(set, ">"): // of an anchor, or else of the main ruleset: which one is not read
		return fwsim.Holding{Why: "anchor_table"}
	case strings.HasPrefix(set, "("):
		return e.dynamic(strings.Split(strings.Trim(set, "()"), ":"), a)
	case (set == setNoRoute || set == setURPFFailed) && a.Is6() && (a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast()): // pf_routable takes an address with a scope as routable
		return fwsim.Holding{Is: fwsim.No}
	case set == setNoRoute: // pf_routable without an interface takes any route, a reject or blackhole one too
		switch r := e.Lookup(a)[0]; {
		case r.ID == idNoRoute:
			return fwsim.Holding{Is: fwsim.Yes}
		case r.ID != "" || r.Kind != fwsim.RouteUnknown: // a route, though perhaps one whose interface is not known
			return fwsim.Holding{Is: fwsim.No}
		default:
			return fwsim.Holding{Why: r.Why}
		}
	case set == setURPFFailed: // no next hop of the route back to the source is of the interface that the rule is for
		if slices.Contains(e.Groups["enc"], iface) { // pf_routable skips the check on IPsec's interfaces
			return fwsim.Holding{Is: fwsim.No}
		}
		hops := e.Lookup(a)
		if own := e.ifacesOf(a); len(own) > 0 && hops[0].Out == "lo0" { // pf compares the interface that has the address, not lo0
			switch {
			case !slices.Contains(own, iface):
				return fwsim.Holding{Is: fwsim.Yes}
			case len(own) > 1: // of which one the route is, is not read
				return fwsim.Holding{Why: whyRouteIface}
			}
			return fwsim.Holding{Is: fwsim.No}
		}
		failed := fwsim.Holding{Is: fwsim.Yes}
		for _, r := range hops {
			switch {
			case r.Kind == fwsim.RouteUnknown:
				failed = fwsim.Holding{Why: r.Why}
			case r.Kind != fwsim.RouteNone && r.Out == iface:
				return fwsim.Holding{Is: fwsim.No}
			}
		}
		return failed
	}
	return fwsim.Holding{Why: "set_name"}
}

// Codes for why something is not known.
const (
	whyRouteUnread = "route_socket"
	whyRouteIface  = "route_interface"
	whyIPsec       = "ipsec" // what IPsec does with the packet
	whyIPsecMaybe  = "ipsec_maybe"
)

const idNoRoute = "route/none"

// noRoute is the routing table's answer for an address that no route holds.
var noRoute = []fwsim.Route{{ID: idNoRoute, Kind: fwsim.RouteNone}}

// routeUnread is for a route that the kernel cannot give.
var routeUnread = []fwsim.Route{{Why: whyRouteUnread}}

// once is the Env that gives each question of a table or of the routing table the answer it first got, as the simulator wants answers
// from one moment: two rules asking the same see the same.
func (e Env) once() Env {
	type question struct {
		table string
		a     netip.Addr
	}
	type answer struct {
		entry netip.Prefix
		held  bool
		err   error
	}
	tables, routes := map[question]answer{}, map[netip.Addr][]fwsim.Route{}
	table, lookup := e.Table, e.Lookup
	e.Table = func(t string, a netip.Addr) (netip.Prefix, bool, error) {
		x, ok := tables[question{t, a}]
		if !ok {
			x.entry, x.held, x.err = table(t, a)
			tables[question{t, a}] = x
		}
		return x.entry, x.held, x.err
	}
	e.Lookup = func(a netip.Addr) []fwsim.Route {
		r, ok := routes[a]
		if !ok {
			r = lookup(a)
			routes[a] = r
		}
		return r
	}
	return e
}

// dynamic is whether pf's dynamic address of an interface, a group or self holds the address.
func (e Env) dynamic(parts []string, a netip.Addr) fwsim.Holding {
	var flags uint8
	for _, f := range parts[1:] {
		switch f {
		case "network":
			flags |= ifNetwork
		case "0":
			flags |= ifNoAlias
		default:
			// shortcut: broadcast and peer addresses are not read from the interfaces; read them if pfSense's rules come to use them
			return fwsim.Holding{Why: "iface_" + f}
		}
	}
	for _, p := range e.ifaceAddrs(parts[0], flags) {
		if p.Contains(a) {
			return fwsim.Holding{Is: fwsim.Yes}
		}
	}
	return fwsim.Holding{Is: fwsim.No}
}

// ifacesOf is the interfaces that have the address, by name; none for an address that is not the firewall's.
func (e Env) ifacesOf(a netip.Addr) (out []string) {
	for _, n := range slices.Sorted(maps.Keys(e.Addrs)) {
		if slices.ContainsFunc(e.Addrs[n], func(x netip.Prefix) bool { return x.Addr() == a }) {
			out = append(out, n)
		}
	}
	return out
}

// Route is to the firewall for one of its addresses, else an IPsec policy's or the routing table's, in the kernel's order.
func (e Env) Route(p fwsim.Packet) []fwsim.Route {
	if own := e.ifacesOf(p.Dst.Addr); len(own) > 0 {
		return []fwsim.Route{{ID: "local", Kind: fwsim.RouteLocal, Out: own[0]}}
	}
	routes := e.Lookup(p.Dst.Addr)
	// ip_forward asks for a route first, and drops for a blackhole or reject one, but goes on without any; ip6_forward and ip_output ask IPsec first
	routeFirst := !p.FromFirewall && p.Dst.Addr.Is4()
	if routeFirst && routes[0].Kind == fwsim.RouteNone && routes[0].ID != idNoRoute {
		return routes
	}
	// for the firewall's own over IPv6, ip6_output wants a route, if only a blackhole one, before it asks IPsec
	if p.FromFirewall && p.Dst.Addr.Is6() && (routes[0].ID == idNoRoute || routes[0].Why == whyRouteUnread) {
		return routes
	}
	if !p.FromFirewall && !slices.Contains(e.Groups["enc"], p.In) && !slices.Contains(e.Groups["ipsec"], p.In) { // so not out of a tunnel
		switch pol := e.policy(true, p); pol.Action {
		case ipsecProtect:
			return []fwsim.Route{{ID: "ipsec/cleartext", Kind: fwsim.RouteNone}}
		case ipsecDiscard:
			return ipsecDiscards
		case ipsecMaybe:
			return []fwsim.Route{{Why: whyIPsecMaybe}}
		}
	}
	switch pol := e.policy(false, p); {
	case pol.Action == "":
		return routes
	case pol.Action == ipsecDiscard:
		return ipsecDiscards
	case pol.Action == ipsecMaybe:
		return []fwsim.Route{{Why: whyIPsecMaybe}}
	case routeFirst && routes[0].Why == whyRouteUnread:
		return routes
	case pol.Why != "":
		return []fwsim.Route{{Why: pol.Why}}
	default:
		return []fwsim.Route{{ID: "ipsec/" + pol.Dst.String(), Kind: fwsim.RouteForward, Out: encOut, NextHop: pol.Peer}}
	}
}

// policy is the first policy of that way that holds the packet: its Action is "" when none does or IPsec leaves the packet alone, and
// ipsecMaybe when that depends on a partial one.
func (e Env) policy(inbound bool, p fwsim.Packet) Policy {
	in := func(n netip.Prefix, a netip.Addr) bool { return !n.IsValid() || n.Contains(a) }
	var maybe, bypassed bool // a partial policy that takes it, or leaves it alone, may hold it
	for _, pol := range e.IPsec {
		switch {
		case pol.Iface != "" || pol.In != inbound || !in(pol.Src, p.Src.Addr) || !in(pol.Dst, p.Dst.Addr):
		case pol.Partial && pol.Action == ipsecNone:
			bypassed = true
		case pol.Partial:
			maybe = true
		case pol.Action == ipsecNone && !maybe:
			return Policy{}
		case maybe || bypassed:
			return Policy{Action: ipsecMaybe}
		default:
			return pol
		}
	}
	if maybe {
		return Policy{Action: ipsecMaybe}
	}
	return Policy{}
}

// The flags of a route that drops its packets, as FreeBSD's net/route.h numbers them.
const rtfReject, rtfBlackhole = 0x8, 0x1000

// routesOf is the route to dst that the routing table answered, by each of its next hops. name is the name of an interface, "" for none.
func routesOf(dst netip.Prefix, hops []pfnl.Hop, name func(index uint32) string) (out []fwsim.Route) {
	for _, h := range hops {
		r := fwsim.Route{ID: "route/" + dst.String()}
		if h.Flags&(rtfReject|rtfBlackhole) != 0 {
			r.Kind = fwsim.RouteNone
		} else if r.Out = name(h.Iface); r.Out == "" {
			r.Why = whyRouteIface
		} else {
			r.Kind, r.NextHop = fwsim.RouteForward, h.Gateway
		}
		out = append(out, r)
	}
	return out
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

// ipsecAction is what a policy does with its packets: the first three in setkey's words.
type ipsecAction string

const (
	ipsecProtect ipsecAction = "ipsec"
	ipsecDiscard ipsecAction = "discard"
	ipsecNone    ipsecAction = "none"
	ipsecMaybe   ipsecAction = "maybe" // it depends on a policy that is Partial
)

// Policy is an IPsec policy: what goes from Src to Dst, and what IPsec does with it, its Action. One for what comes in takes only
// what came out of a tunnel, and drops the rest (ipsec_in_reject). Partial: it names a protocol or a port, or an address that cannot be
// read, so it may not hold what its addresses hold. An invalid prefix is any address. Peer is the far end of a tunnel.
type Policy struct {
	In       bool // for what comes in, else for what goes out
	Src, Dst netip.Prefix
	Action   ipsecAction
	Partial  bool
	Peer     netip.Addr
	Iface    string // of a route-based tunnel: the policy holds only what is routed into it
	Why      string // when IPsec takes it, a code for why pf's part in that is not known; "": pf sees it leave by enc0, or for one with an Iface, by that and as undersOf says
}

// encOut is the interface that shows pf what IPsec takes, before it encrypts it (FreeBSD's enc(4) and ipsec4_perform_request), and what
// comes out of a tunnel, after it decrypted it.
const encOut = "enc0"

var ipsecDiscards = []fwsim.Route{{ID: "ipsec/discard", Kind: fwsim.RouteNone}}

// unreadPolicies stands for policies that setkey could not list: any packet may be IPsec's.
var unreadPolicies = Policy{Action: ipsecProtect, Why: "ipsec_unread"}

// required is a transform of an inbound policy that a packet must have come through.
var required = regexp.MustCompile(`^(esp|ah)/.*/(require|unique)`)

// policiesOf is the policies that setkey -DP lists, in its order. A policy that names a protocol or a port, or an address that cannot
// be read, is Partial: it may not hold the packet while a later policy does. sas is what setkey -D lists.
func policiesOf(setkey, sas string) (out []Policy) {
	lines := strings.Split(setkey, "\n")
	for i, line := range lines {
		f := strings.Fields(line)
		if strings.HasPrefix(line, "\t") || len(f) < 3 || i+1 == len(lines) {
			continue
		}
		dir := strings.Fields(lines[i+1])
		if len(dir) < 2 || dir[0] != "out" && dir[0] != "in" {
			continue
		}
		var scoped bool
		var iface string // of a scoped policy
		var transforms []string
		for _, l := range lines[i+1:] {
			if !strings.HasPrefix(l, "\t") {
				break
			}
			l = strings.TrimSpace(l)
			if strings.Contains(l, "scope=ifnet") {
				scoped = true
				_, iface, _ = strings.Cut(l, "ifname=")
			}
			if strings.Count(l, "/") >= 3 {
				transforms = append(transforms, l)
			}
		}
		if scoped && iface == "" { // the interface is gone
			continue
		}
		pol := Policy{Iface: iface, In: dir[0] == "in", Src: prefixOf(f[0]), Dst: prefixOf(f[1]), Action: ipsecAction(dir[len(dir)-1])}
		whole := pol.Src.IsValid() && pol.Dst.IsValid() && f[2] == "any" && strings.HasSuffix(f[0], "[any]") && strings.HasSuffix(f[1], "[any]")
		pol.Partial = !whole
		switch {
		case pol.Action != ipsecProtect:
		case !pol.In:
			pol.Peer, pol.Why = tunnelOf(transforms, sas)
		case !slices.ContainsFunc(transforms, required.MatchString):
			pol.Action = ipsecNone
		}
		out = append(out, pol)
	}
	return out
}

// tunnelOf is the far end of the one tunnel that the transforms of a policy, such as esp/tunnel/192.0.2.1-198.51.100.2/unique:1, are, or
// why it is not known what the kernel does. Like key_allocsa_policy it needs an SA: without one the kernel drops the packet before pf
// sees it on enc0, and asks for one. The request ID, which strongSwan gives every policy, says which SA is the policy's.
func tunnelOf(transforms []string, sas string) (peer netip.Addr, why string) {
	if len(transforms) != 1 {
		return peer, whyIPsec
	}
	// shortcut: transport mode takes its addresses from the packet; read them when a rule of a user is found to need it
	f := strings.Split(transforms[0], "/")
	src, dst, _ := strings.Cut(f[2], "-")
	level, reqid, _ := strings.Cut(f[3], ":")
	peer, err := netip.ParseAddr(dst)
	if err != nil || f[1] != "tunnel" || level != "unique" {
		return netip.Addr{}, whyIPsec
	}
	var ends bool // the lines are of an SA between the two ends
	var kind []string
	for line := range strings.Lines(sas) {
		w := strings.Fields(line)
		switch {
		case !strings.HasPrefix(line, "\t"):
			ends = len(w) == 2 && withoutPort(w[0]) == src && withoutPort(w[1]) == dst
		case ends && len(w) > 3 && strings.HasPrefix(w[1], "mode="):
			kind = w
		case ends && slices.ContainsFunc(w, func(s string) bool { return s == "state=mature" || s == "state=dying" }):
			if kind != nil && strings.TrimSuffix(kind[0], "-udp") == f[0] && // esp-udp is ESP behind NAT
				kind[1] == "mode=tunnel" && strings.HasPrefix(kind[3], "reqid="+reqid+"(") {
				return peer, ""
			}
		}
	}
	return netip.Addr{}, "ipsec_no_sa"
}

// withoutPort is setkey's address without its port.
func withoutPort(s string) string {
	s, _, _ = strings.Cut(s, "[")
	return s
}

// prefixOf reads setkey's address, as 10.0.0.0/8[any] or 10.0.0.1[500]; one it cannot read is invalid, so any address.
func prefixOf(s string) netip.Prefix {
	s = withoutPort(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.PrefixFrom(a.WithZone(""), a.BitLen())
	}
	return netip.Prefix{}
}

// seen is where pf sees IPsec's packets without the tunnel's own addresses: on enc0, by the filter masks of what comes in and
// goes out, and for what comes in, on the interface of its tunnel, by filtertunnel of each family.
type seen struct{ encIn, encOut, tunnel4, tunnel6 uint32 }

// When enc0 shows a packet to pf, as a filter mask (enc(4)): before or after the outer header is taken off or put on.
const maskBeforeIPsec, maskAfterIPsec = 1, 2

// undersOf is what is under each of ifaces, those of route-based tunnels, in the two modes that pfSense has.
func undersOf(ifaces []string, policies []Policy, pf seen) map[string]fwsim.Under {
	var all fwsim.Under
	switch pf {
	case seen{encIn: maskAfterIPsec, encOut: maskBeforeIPsec}:
		all.In, all.Out = encOut, encOut
	case seen{tunnel4: 1, tunnel6: 1}:
	default: // by a tunable of the user
		all.WhyIn, all.WhyOut = whyIPsec, whyIPsec
	}
	unders := map[string]fwsim.Under{}
	for _, name := range ifaces {
		u, why := all, whyIPsec // without a policy the tunnel has no ends yet
		for _, pol := range policies {
			if !pol.In && (pol.Iface == name || pol == unreadPolicies) {
				why = pol.Why
				break
			}
		}
		u.WhyOut = cmp.Or(why, u.WhyOut)
		unders[name] = u
	}
	return unders
}
