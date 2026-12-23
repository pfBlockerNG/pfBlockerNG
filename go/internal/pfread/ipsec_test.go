package pfread

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

// setkey -DP lists the policies of each way in order. A route-based tunnel's (scope=ifnet) hold only what the routing table sends into its
// ipsec interface, so they are left out. A policy that names a protocol or a port, or whose address cannot be read, is partial: it may
// not hold a packet that its addresses hold.
func TestPoliciesOfSetkey(t *testing.T) {
	out := "192.168.1.0/24[any] 192.168.1.1[any] any\n\tout none\n\tspid=1 seq=3 pid=99 scope=global\n\trefcnt=1\n" +
		"192.168.1.0/24[any] 10.20.0.0/16[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:1\n\tspid=2 seq=2 pid=99\n" +
		"10.20.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tesp/tunnel/198.51.100.2-203.0.113.1/unique:1\n" +
		"10.21.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tesp/tunnel/198.51.100.2-203.0.113.1/use\n" +
		"10.22.0.0/16[any] 192.168.1.0/24[any] any\n\tin discard\n" +
		"10.23.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tah/transport//require\n" +
		"10.24.0.0/16[any] 192.168.1.0/24[any] any\n\tin ipsec\n\tipcomp/tunnel/198.51.100.2-203.0.113.1/require\n" +
		"0.0.0.0/0[any] 0.0.0.0/0[any] any\n\tout ipsec\n\tesp/tunnel/203.0.113.1-198.51.100.2/unique:5\n" +
		"\tspid=7 seq=1 pid=0 scope=ifnet ifname=ipsec1\n\trefcnt=1\n" +
		"fd00::/64[any] fd20::5[500] udp\n\tout discard\n" +
		"fe80::1%igb0[any] fe80::2%igb0[any] any\n\tout none\n" +
		"what[any] 10.0.0.0/8[any] any\n\tout ipsec\n"
	want := []Policy{
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("192.168.1.1/32"), Action: "none"},
		{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.0.0/16"), Action: "ipsec", Why: "ipsec_no_sa"},
		{In: true, Src: netip.MustParsePrefix("10.20.0.0/16"), Dst: netip.MustParsePrefix("192.168.1.0/24"), Action: "ipsec"},
		{In: true, Src: netip.MustParsePrefix("10.21.0.0/16"), Dst: netip.MustParsePrefix("192.168.1.0/24"), Action: "none"}, // takes cleartext too
		{In: true, Src: netip.MustParsePrefix("10.22.0.0/16"), Dst: netip.MustParsePrefix("192.168.1.0/24"), Action: "discard"},
		{In: true, Src: netip.MustParsePrefix("10.23.0.0/16"), Dst: netip.MustParsePrefix("192.168.1.0/24"), Action: "ipsec"},
		{In: true, Src: netip.MustParsePrefix("10.24.0.0/16"), Dst: netip.MustParsePrefix("192.168.1.0/24"), Action: "none"}, // ipsec_in_reject skips IPComp
		{Src: netip.MustParsePrefix("fd00::/64"), Dst: netip.MustParsePrefix("fd20::5/128"), Action: "discard", Partial: true},
		{Src: netip.MustParsePrefix("fe80::1/128"), Dst: netip.MustParsePrefix("fe80::2/128"), Action: "none"},
		{Dst: netip.MustParsePrefix("10.0.0.0/8"), Action: "ipsec", Partial: true, Why: "ipsec"},
	}
	if got := policiesOf(out, "No SAD entries.\n"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if got := policiesOf("No SPD entries.\n", "No SAD entries.\n"); got != nil {
		t.Errorf("no entries: got %+v", got)
	}
}

// key_allocsa_policy (FreeBSD's netipsec/key.c) takes a mature or dying SA of the policy's protocol, addresses, mode and request ID.
// Without one the kernel drops the packet. strongSwan gives every policy the level unique and an ID. Of other policies, which may take
// the SAs of several requests, the answer stays unknown. setkey names the protocol of an SA behind NAT esp-udp (libipsec's pfkey_dump.c).
func TestATunnelIsUpWithAnSAOfItsPolicy(t *testing.T) {
	const sa = "203.0.113.1 198.51.100.2\n\tesp mode=tunnel spi=1(0x00000001) reqid=1(0x00000001)\n" +
		"\tE: aes-cbc  00010203\n\tseq=0x00000000 replay=0 flags=0x00000040 state=mature \n\tsadb_seq=0 pid=1 refcnt=1\n"
	const up, down = "", "ipsec_no_sa"
	swap := func(old, new string) string { return strings.Replace(sa, old, new, 1) }
	for _, c := range []struct {
		name, request, sas, why string
	}{
		{"its own", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", sa, up},
		{"one behind NAT", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", "203.0.113.1[4500] 198.51.100.2[4500]\n\tesp-udp mode=" + strings.SplitN(sa, "mode=", 2)[1], up},
		{"a dying one", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("state=mature", "state=dying"), up},
		{"a second one", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("reqid=1(", "reqid=2(") + sa, up},
		{"none", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", "No SAD entries.\n", down},
		{"one that is not ready", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("state=mature", "state=larval"), down},
		{"another request's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("reqid=1(", "reqid=11("), down},
		{"the way back's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("203.0.113.1 198.51.100.2", "198.51.100.2 203.0.113.1"), down},
		{"another source's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("203.0.113.1", "203.0.113.9"), down},
		{"another peer's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("198.51.100.2", "198.51.100.9"), down},
		{"another protocol's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("\tesp mode", "\tah mode"), down},
		{"another mode's", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1", swap("mode=tunnel", "mode=transport"), down},
		{"without a request ID", "esp/tunnel/203.0.113.1-198.51.100.2/require", sa, "ipsec"},
		{"a level that takes none", "esp/tunnel/203.0.113.1-198.51.100.2/use", sa, "ipsec"},
		{"two transforms", "esp/tunnel/203.0.113.1-198.51.100.2/unique:1\n\tah/tunnel/203.0.113.1-198.51.100.2/unique:1", sa, "ipsec"},
		{"transport", "esp/transport//unique:1", sa, "ipsec"},
		{"transport between two addresses", "esp/transport/203.0.113.1-198.51.100.2/unique:1", sa, "ipsec"},
	} {
		got := policiesOf("192.168.1.0/24[any] 10.20.0.0/16[any] any\n\tout ipsec\n\t"+c.request+"\n\tspid=2 seq=2 pid=99 scope=global \n\trefcnt=1\n", c.sas)
		want := Policy{Src: netip.MustParsePrefix("192.168.1.0/24"), Dst: netip.MustParsePrefix("10.20.0.0/16"), Action: "ipsec", Why: c.why}
		if c.why == up {
			want.Peer = netip.MustParseAddr("198.51.100.2")
		}
		if !reflect.DeepEqual(got, []Policy{want}) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, want)
		}
	}
}

func TestAnIPsecPolicyGoesBeforeTheRoutingTable(t *testing.T) {
	lan, tun, far := netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("10.30.0.0/16")
	e := testEnv()
	e.IPsec = []Policy{
		{Src: lan, Dst: netip.MustParsePrefix("10.20.5.0/24"), Action: "none"}, // a bypass before the tunnel's
		{Src: lan, Dst: netip.MustParsePrefix("10.20.6.0/24"), Action: "none", Partial: true},
		{Src: lan, Dst: netip.MustParsePrefix("10.20.7.0/24"), Action: "ipsec", Why: "ipsec_no_sa"},
		{Src: lan, Dst: tun, Action: "ipsec", Peer: netip.MustParseAddr("198.51.100.2")},
		{Src: lan, Dst: far, Action: "ipsec", Partial: true},
		{Src: lan, Dst: netip.MustParsePrefix("10.40.0.0/16"), Action: "discard"},
		{Src: lan, Dst: netip.MustParsePrefix("10.50.0.0/16"), Action: "none", Partial: true}, // nothing after it
	}
	routed := func(dst string) fwsim.Route { return e.Lookup(netip.MustParseAddr(dst))[0] }
	for _, c := range []struct {
		src, dst string
		want     fwsim.Route
	}{
		{"192.168.1.5", "10.20.1.1", fwsim.Route{ID: "ipsec/10.20.0.0/16", Kind: fwsim.RouteForward, Out: "enc0", NextHop: netip.MustParseAddr("198.51.100.2")}},
		{"192.168.1.5", "10.20.7.1", fwsim.Route{Why: "ipsec_no_sa"}},
		{"192.168.1.5", "10.20.5.1", routed("10.20.5.1")},
		{"192.168.1.5", "10.20.6.1", fwsim.Route{Why: "ipsec_maybe"}}, // the bypass may not hold it, and the tunnel's does
		{"192.168.1.5", "10.30.1.1", fwsim.Route{Why: "ipsec_maybe"}},
		{"192.168.1.5", "10.40.1.1", fwsim.Route{ID: "ipsec/discard", Kind: fwsim.RouteNone}},
		{"192.168.1.5", "10.50.1.1", routed("10.50.1.1")}, // held or not, it bypasses IPsec
		{"192.168.2.5", "10.20.1.1", routed("10.20.1.1")},
		{"192.168.1.5", "192.168.1.1", fwsim.Route{ID: "local", Kind: fwsim.RouteLocal, Out: "igb1"}},
	} {
		p := fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr(c.src)}, Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(c.dst)}}
		if got := e.Route(p); !slices.Equal(got, []fwsim.Route{c.want}) {
			t.Errorf("%s to %s: got %+v, want %+v", c.src, c.dst, got, c.want)
		}
	}
	e.IPsec = []Policy{unreadPolicies}
	if got := e.Route(fwsim.Packet{In: "igb1", Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr("192.168.2.5")},
		Dst: fwsim.Endpoint{Addr: netip.MustParseAddr("8.8.8.8")}}); !slices.Equal(got, []fwsim.Route{{Why: "ipsec_unread"}}) {
		t.Errorf("unread policies: got %+v, want ipsec_unread", got)
	}
}

// For what it forwards, the kernel asks for a blackhole or reject route first, over IPv4 alone (ip_forward; ip6_forward asks IPsec first),
// then whether an inbound policy wants the packet out of a tunnel (ipsec4_forward), and then the outbound policies.
func TestWhatTheKernelDropsBeforeIPsecTakesIt(t *testing.T) {
	e := testEnv()
	e.Groups = map[string][]string{"enc": {"enc0"}, "ipsec": {"ipsec1"}}
	none, hole, unread := noRoute[0], fwsim.Route{ID: "route/hole", Kind: fwsim.RouteNone}, fwsim.Route{Why: "route_socket"}
	e.Lookup = func(a netip.Addr) []fwsim.Route {
		if a.Is4() {
			return []fwsim.Route{map[byte]fwsim.Route{1: none, 2: hole, 3: unread}[a.As4()[2]]}
		}
		return []fwsim.Route{map[byte]fwsim.Route{1: hole, 2: none, 3: unread}[a.As16()[15]]}
	}
	peer := netip.MustParseAddr("198.51.100.2")
	v4, v6 := netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("fd20::/64")
	e.IPsec = []Policy{
		{In: true, Src: netip.MustParsePrefix("10.9.1.0/24"), Action: "none"},
		{In: true, Src: netip.MustParsePrefix("10.9.2.0/24"), Action: "ipsec", Partial: true},
		{In: true, Src: netip.MustParsePrefix("10.9.3.0/24"), Action: "discard"},
		{In: true, Src: netip.MustParsePrefix("10.9.0.0/16"), Action: "ipsec"},
		{In: true, Src: netip.MustParsePrefix("fd09::/64"), Action: "ipsec"},
		{Dst: v4, Action: "ipsec", Peer: peer},
		{Dst: v6, Action: "ipsec", Peer: peer},
	}
	tunnel := func(n netip.Prefix) fwsim.Route {
		return fwsim.Route{ID: "ipsec/" + n.String(), Kind: fwsim.RouteForward, Out: "enc0", NextHop: peer}
	}
	clear := fwsim.Route{ID: "ipsec/cleartext", Kind: fwsim.RouteNone}
	for _, c := range []struct {
		in, src, dst string
		want         fwsim.Route
	}{
		{"igb1", "192.168.1.5", "10.20.1.1", tunnel(v4)}, // no route is none that drops it
		{"igb1", "192.168.1.5", "10.20.2.1", hole},
		{"igb1", "10.9.0.5", "10.20.2.1", hole},
		{"igb1", "192.168.1.5", "10.20.3.1", unread},
		{"", "192.168.1.1", "10.20.2.1", tunnel(v4)}, // the firewall's own goes through ip_output
		{"igb1", "fd00::5", "fd20::1", tunnel(v6)},
		{"igb1", "fd00::5", "fd20::2", tunnel(v6)},
		{"", "fd00::1", "fd20::1", tunnel(v6)},
		{"", "fd00::1", "fd20::2", none}, // ip6_output needs a route before it asks IPsec
		{"", "fd00::1", "fd20::3", unread},
		{"igb1", "10.9.0.5", "10.20.1.1", clear},
		{"igb1", "fd09::5", "fd20::1", clear},
		{"enc0", "10.9.0.5", "10.20.1.1", tunnel(v4)}, // it came out of a tunnel
		{"ipsec1", "10.9.0.5", "10.20.1.1", tunnel(v4)},
		{"", "10.9.0.5", "10.20.1.1", tunnel(v4)},
		{"igb1", "10.9.1.5", "10.20.1.1", tunnel(v4)},
		{"igb1", "10.9.2.5", "10.20.1.1", fwsim.Route{Why: "ipsec_maybe"}},
		{"igb1", "10.9.3.5", "10.20.1.1", fwsim.Route{ID: "ipsec/discard", Kind: fwsim.RouteNone}},
	} {
		p := fwsim.Packet{FromFirewall: c.in == "", In: c.in, Proto: 6, Src: fwsim.Endpoint{Addr: netip.MustParseAddr(c.src)}, Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(c.dst)}}
		if got := e.Route(p); !slices.Equal(got, []fwsim.Route{c.want}) {
			t.Errorf("%q, %s to %s: got %+v, want %+v", c.in, c.src, c.dst, got, c.want)
		}
	}
}
