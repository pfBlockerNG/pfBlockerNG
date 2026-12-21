package pfread

import (
	"errors"
	"net/netip"
	"reflect"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
)

func testEnv() Env {
	return Env{
		Loaded: &Loaded{
			Groups: map[string][]string{"LANS": {"igb1", "igb2"}},
			Addrs: map[string][]netip.Prefix{
				"igb0": pfx("203.0.113.1/24", "198.51.100.1/24"),
				"igb1": pfx("192.168.1.1/24", "2001:db8::1/64"),
				"igb2": pfx("192.168.2.1/24"),
			},
		},
		Table: func(table string, a netip.Addr) (netip.Prefix, bool, error) {
			switch {
			case table == "gone":
				return netip.Prefix{}, false, syscall.ESRCH
			case table == "broken":
				return netip.Prefix{}, false, errors.New("boom")
			case a == netip.MustParseAddr("10.0.0.7"):
				return netip.MustParsePrefix("10.0.0.0/8"), true, nil
			case a == netip.MustParseAddr("10.9.9.9"):
				return netip.MustParsePrefix("10.9.9.0/24"), false, nil // a negated entry
			}
			return netip.Prefix{}, false, nil
		},
		Lookup: func(a netip.Addr) fwsim.Route {
			switch {
			case netip.MustParsePrefix("192.168.1.0/24").Contains(a):
				return fwsim.Route{ID: "route/192.168.1.0/24", Kind: fwsim.RouteForward, Out: "igb1"}
			case a == netip.MustParseAddr("198.18.0.1"):
				return fwsim.Route{ID: "route/198.18.0.0/15", Kind: fwsim.RouteNone}
			case a == netip.MustParseAddr("198.18.0.2"):
				return fwsim.Route{Kind: fwsim.RouteUnknown, Why: "route_socket"}
			}
			return fwsim.Route{ID: "route/default", Kind: fwsim.RouteForward, Out: "igb0", NextHop: netip.MustParseAddr("203.0.113.254")}
		},
	}
}

func TestEnvSaysWhetherASetHoldsAnAddress(t *testing.T) {
	e := testEnv()
	yes := fwsim.Holding{Is: fwsim.Yes}
	no := fwsim.Holding{Is: fwsim.No}
	for _, c := range []struct {
		set, addr, in string
		want          fwsim.Holding
	}{
		{"<bl>", "10.0.0.7", "", fwsim.Holding{Is: fwsim.Yes, Entry: netip.MustParsePrefix("10.0.0.0/8")}},
		{"<bl>", "10.9.9.9", "", no},
		{"<bl>", "10.1.1.1", "", no},
		{"<gone>", "10.0.0.7", "", no}, // pf matches nothing with a table it was never given
		{"<broken>", "10.0.0.7", "", fwsim.Holding{Why: "table"}},
		{"(igb0)", "198.51.100.1", "", yes},
		{"(igb0)", "198.51.100.2", "", no},
		{"(igb0:0)", "203.0.113.1", "", yes},
		{"(igb0:0)", "198.51.100.1", "", no}, // :0 leaves out the aliases
		{"(igb1:0)", "2001:db8::1", "", yes}, // the first of each family
		{"(igb0:network)", "198.51.100.77", "", yes},
		{"(igb0:network)", "192.168.1.77", "", no},
		{"(igb0:network:0)", "198.51.100.77", "", no},
		{"(LANS)", "192.168.2.1", "", yes},
		{"(LANS:network)", "192.168.1.9", "", yes},
		{"(self)", "203.0.113.1", "", yes},
		{"(self)", "203.0.113.2", "", no},
		{"(igb9)", "203.0.113.1", "", no}, // an interface without addresses
		{"(igb0:broadcast)", "203.0.113.255", "", fwsim.Holding{Why: "iface_broadcast"}},
		{"(igb0:peer)", "203.0.113.2", "", fwsim.Holding{Why: "iface_peer"}},
		{"no-route", "198.18.0.1", "", no}, // a blackhole route is a route
		{"no-route", "8.8.8.8", "", no},
		{"no-route", "198.18.0.2", "", fwsim.Holding{Why: "route_socket"}},
		{"urpf-failed", "192.168.1.5", "igb1", no},
		{"urpf-failed", "192.168.1.5", "igb0", yes},
		{"urpf-failed", "198.18.0.1", "igb0", yes},
		{"urpf-failed", "198.18.0.2", "igb0", fwsim.Holding{Why: "route_socket"}},
		{"what", "10.0.0.7", "", fwsim.Holding{Why: "set_name"}},
	} {
		if got := e.Holds(c.set, netip.MustParseAddr(c.addr), c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s holds %s (in %q): got %+v, want %+v", c.set, c.addr, c.in, got, c.want)
		}
	}
}

func TestEnvRoutesToTheFirewallOrByTheRoutingTable(t *testing.T) {
	e := testEnv()
	p := func(dst string) fwsim.Packet {
		return fwsim.Packet{In: "igb1", Proto: 6, Dst: fwsim.Endpoint{Addr: netip.MustParseAddr(dst)}}
	}
	if got, want := e.Route(p("198.51.100.1")), (fwsim.Route{ID: "local", Kind: fwsim.RouteLocal, Out: "igb0"}); got != want {
		t.Errorf("own address: got %+v, want %+v", got, want)
	}
	if got := e.Route(p("8.8.8.8")); got.ID != "route/default" || got.Out != "igb0" {
		t.Errorf("elsewhere: got %+v, want the default route", got)
	}
}

func TestRouteOfTheRoutingTablesAnswer(t *testing.T) {
	gw := netip.MustParseAddr("203.0.113.254")
	dst := netip.MustParsePrefix("0.0.0.0/0")
	for name, c := range map[string]struct {
		flags int
		out   string
		gw    netip.Addr
		want  fwsim.Route
	}{
		"through a gateway":    {rtfUp | rtfGateway, "igb0", gw, fwsim.Route{ID: "route/0.0.0.0/0", Kind: fwsim.RouteForward, Out: "igb0", NextHop: gw}},
		"on the link":          {rtfUp, "igb0", netip.Addr{}, fwsim.Route{ID: "route/0.0.0.0/0", Kind: fwsim.RouteForward, Out: "igb0"}},
		"a reject route":       {rtfUp | rtfReject, "lo0", netip.Addr{}, fwsim.Route{ID: "route/0.0.0.0/0", Kind: fwsim.RouteNone}},
		"a blackhole":          {rtfUp | rtfBlackhole, "lo0", netip.Addr{}, fwsim.Route{ID: "route/0.0.0.0/0", Kind: fwsim.RouteNone}},
		"a route that is down": {0, "igb0", gw, fwsim.Route{ID: "route/0.0.0.0/0", Kind: fwsim.RouteNone}},
		"no interface":         {rtfUp | rtfGateway, "", gw, fwsim.Route{ID: "route/0.0.0.0/0", Why: "route_interface"}},
	} {
		if got := routeOf(c.flags, dst, c.out, c.gw); got != c.want {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}

func TestGroupsOfIfconfig(t *testing.T) {
	out := "igb0: flags=1008843<UP,BROADCAST> metric 0 mtu 1500\n\tdescription: WAN\n\tgroups: WANS all\n" +
		"igb1: flags=1008843<UP> metric 0 mtu 1500\n\tgroups: LANS\n" +
		"lo0: flags=1008049<UP,LOOPBACK> metric 0 mtu 16384\n\tgroups: lo\n" +
		"igb2: flags=8843<UP> metric 0 mtu 1500\n\tgroups: LANS WANS\n"
	want := map[string][]string{"WANS": {"igb0", "igb2"}, "all": {"igb0"}, "LANS": {"igb1", "igb2"}, "lo": {"lo0"}}
	if got := groupsOf(out); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
