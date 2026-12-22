package fwsim

import (
	"cmp"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/boundary"
	"go4.org/netipx"
)

// fakeEnv answers from tables: sets by name, and the longest route that holds the destination.
type fakeEnv struct {
	sets    map[string][]string
	unknown map[string]string // sets that cannot say, with their code
	routes  map[string]Route
	hops    []Route // instead of routes: a route with several next hops
}

func (e fakeEnv) Holds(set string, a netip.Addr, in string) Holding {
	if why, ok := e.unknown[set]; ok {
		return Holding{Why: why}
	}
	entries := e.sets[set]
	if at, ok := e.sets[set+"@"+in]; ok {
		entries = at
	}
	for _, s := range entries {
		if p := netip.MustParsePrefix(s); p.Contains(a) {
			return Holding{Is: Yes, Entry: p}
		}
	}
	return Holding{Is: No}
}

func (e fakeEnv) Route(p Packet) []Route {
	if e.hops != nil {
		return e.hops
	}
	best, found := -1, Route{ID: "none", Kind: RouteNone}
	for s, r := range e.routes {
		if n := netip.MustParsePrefix(s); n.Contains(p.Dst.Addr) && n.Bits() > best {
			best, found = n.Bits(), r
		}
	}
	return []Route{found}
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func pfx(s ...string) (out []netip.Prefix) {
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}

// at is one condition on an address: literals, or sets as "<name>"; a first "!" negates it.
func at(s ...string) Addrs {
	var out Addrs
	for i, x := range s {
		if i == 0 && strings.HasPrefix(x, "!") {
			out.Not, x = true, x[1:]
		}
		if strings.HasPrefix(x, "<") {
			out.Any = append(out.Any, Addr{Set: strings.Trim(x, "<>")})
			continue
		}
		p := netip.MustParsePrefix(x).Masked()
		out.Any = append(out.Any, Addr{First: p.Addr(), Last: netipx.PrefixLastIP(p)})
	}
	return out
}

func on(names ...string) []Names { return []Names{{Any: names}} }
func port(p ...uint16) (o []Ports) {
	for _, x := range p {
		o = append(o, Ports{x, x})
	}
	return o
}

func end(s string) Endpoint {
	if a, err := netip.ParseAddrPort(s); err == nil {
		return Endpoint{Addr: a.Addr(), Port: Ports{a.Port(), a.Port()}}
	}
	return Endpoint{Addr: addr(s)}
}

func pkt(in, proto, src, dst string) Packet {
	p := Packet{In: in, FromFirewall: in == "", Src: end(src), Dst: end(dst)}
	switch proto {
	case "tcp":
		p.Proto = 6
	case "udp":
		p.Proto = 17
	case "icmp":
		p.Proto, p.ICMPType = 1, 8
	case "icmp6":
		p.Proto, p.ICMPType = 58, 128
	case "esp":
		p.Proto = 50
	}
	return p
}

func (e Endpoint) show() string {
	s := "?"
	if e.Addr.IsValid() {
		s = e.Addr.String()
	} else if e.Among != nil {
		s = fmt.Sprint(e.Among)
	}
	switch {
	case e.Port == Ports{}:
		return s
	case e.Port.First == e.Port.Last:
		return fmt.Sprintf("%s#%d", s, e.Port.First)
	}
	return fmt.Sprintf("%s#%d-%d", s, e.Port.First, e.Port.Last)
}

// show is a result as one line for each step: what decided, then why not; and the verdict with the packet that came out.
func show(r Result) string {
	var b strings.Builder
	for _, s := range r.Steps {
		fmt.Fprintf(&b, "%s %s %s %s", [...]string{"ingress", "routing", "local", "forward", "output", "egress"}[s.Point],
			[...]string{"filter", "translation", "route"}[s.Kind], [...]string{"none", "pass", "drop", "reject"}[s.Action], s.Rule)
		if s.Default {
			b.WriteString(" default")
		}
		if s.Reset {
			b.WriteString(" reset")
		}
		for _, g := range s.Routes {
			b.WriteString(" via")
			if g.Out != "" {
				b.WriteString(" " + g.Out)
			}
			if g.NextHop.IsValid() {
				b.WriteString("@" + g.NextHop.String())
			}
		}
		if s.Why != "" {
			b.WriteString(" why=" + s.Why)
		}
		if s.Also != nil {
			fmt.Fprintf(&b, " also=%v", s.Also)
		}
		if s.Assumes != nil {
			fmt.Fprintf(&b, " assumes=%v", s.Assumes)
		}
		if s.Kind == StepTranslation && s.Rule != "" && s.Why == "" {
			fmt.Fprintf(&b, " = %s > %s", s.After.Src.show(), s.After.Dst.show())
		}
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "%s: %s > %s", [...]string{"unknown", "passed", "blocked", "rejected", "no route"}[r.Verdict], r.After.Src.show(), r.After.Dst.show())
	return b.String()
}

func check(t *testing.T, rs *Ruleset, env Env, p Packet, want string) Result {
	t.Helper()
	got, err := Simulate(rs, env, p)
	if err != nil {
		t.Fatalf("Simulate: %v", err)
	}
	want = strings.ReplaceAll(strings.TrimSpace(want), "\t", "")
	if g := show(got); g != want {
		t.Errorf("got:\n%s\nwant:\n%s", g, want)
	}
	for i, s := range got.Steps {
		if s.Kind != StepTranslation && !reflect.DeepEqual(s.After, p) {
			t.Errorf("step %d: only a translation changes the packet, but it is\n%+v\nafter\n%+v", i, s.After, p)
		}
		p = s.After
	}
	if !reflect.DeepEqual(got.After, p) {
		t.Errorf("the packet that came out is\n%+v\nnot that of the last step\n%+v", got.After, p)
	}
	return got
}

// andaru is the configuration of Andaru's own simulator tests (web/src/trafficFlow.test.ts) as its engine would give it: one filter
// point for each way, every rule final, a policy of drop, and source translation after the filter.
func andaru() (*Ruleset, fakeEnv) {
	https := Rewrite{To: pfx("10.20.0.15/32"), Port: Ports{8443, 8443}}
	dmzOut, dmzIn := Rewrite{To: pfx("203.0.113.64/28"), KeepHost: true}, Rewrite{To: pfx("10.20.0.48/28"), KeepHost: true}
	blocked := []Addrs{at("198.51.100.0/24")}
	tcp, udp := []uint8{6}, []uint8{17}
	rs := &Ruleset{
		Ingress: []List{{Kind: Translation, Rules: []Rule{
			{ID: "pfw_https", Final: true, SetTag: "pfw_https", Translate: &https,
				Match: Match{In: on("wan"), Proto: tcp, DstPort: port(443), Dst: []Addrs{at("<self>")}}},
			{ID: "pfw_https", Final: true, SetTag: "pfw_https", Translate: &https,
				Match: Match{In: on("lan", "dmz"), Proto: tcp, DstPort: port(443), Dst: []Addrs{at("<self>"), at("!<internal>")}}},
			{ID: "pfw_bypass", Final: true, Match: Match{In: on("lan"), Proto: udp, DstPort: port(53), Src: []Addrs{at("192.168.1.10/32")}, Dst: []Addrs{at("!<self>")}}},
			{ID: "pfw_dns_redir", Final: true, Translate: &Rewrite{To: pfx("192.168.1.1/32")},
				Match: Match{In: on("lan"), Family: 4, Proto: udp, DstPort: port(53), Dst: []Addrs{at("!<self>")}}},
			{ID: "pfw_dns_redir", Action: Drop, Final: true, Match: Match{In: on("dmz"), Family: 6, Proto: udp, DstPort: port(53)}}, // a redirect where the interface has no address
			{ID: "oto_dmz", Final: true, Translate: &dmzIn,
				Match: Match{In: on("wan"), Dst: []Addrs{at("203.0.113.64/28"), at("!203.0.113.66/32")}}},
		}}},
		Local: []List{{Default: Drop, DefaultID: "policy:input", Rules: []Rule{
			{ID: "recovery", Action: Pass, Final: true, Match: Match{In: []Names{{}}, Proto: tcp, DstPort: port(22)}}, // an empty set
			{ID: "management", Action: Pass, Final: true, Match: Match{In: on("lan"), Proto: tcp, DstPort: port(22, 8443), Src: []Addrs{at("192.168.1.10/32")}}},
			{ID: "management", Action: Drop, Final: true, Match: Match{Proto: tcp, DstPort: port(22, 8443), Src: []Addrs{at("!192.168.1.10/32")}}},
			{ID: "rul_dns_vip", Action: Pass, Final: true, Match: Match{In: on("lan"), Proto: udp, DstPort: port(53)}},
		}}},
		Forward: []List{{Default: Drop, DefaultID: "policy:forward", Rules: []Rule{
			{ID: "pfw_https", Action: Pass, Final: true, Match: Match{In: on("wan"), Tag: on("pfw_https"), Dst: []Addrs{at("10.20.0.15/32")}, Proto: tcp, DstPort: port(8443)}},
			{ID: "rul_block_tcp_https", Action: Reject, Reset: true, Final: true, Match: Match{In: on("lan"), Out: on("wan"), Dst: blocked, Proto: tcp, DstPort: port(443)}},
			{ID: "rul_block_bad", Action: Reject, Final: true, Match: Match{In: on("lan"), Out: on("wan"), Dst: blocked}},
			{ID: "rul_lan_out", Action: Pass, Final: true, Match: Match{In: on("lan"), Out: on("wan"), Proto: tcp, DstPort: port(443)}},
			{ID: "rul_lan_dmz", Action: Pass, Final: true, Match: Match{In: on("lan"), Out: on("dmz"), Dst: []Addrs{{Any: []Addr{{First: addr("10.20.0.10"), Last: addr("10.20.0.20")}}}}}},
			{ID: "rul_dmz", Action: Pass, Final: true, Match: Match{In: on("dmz"), Out: on("dmz", "wan")}},
			{ID: "rul_wan_dmz", Action: Pass, Final: true, Match: Match{In: on("wan"), Out: on("dmz"), Proto: tcp, DstPort: port(80)}},
		}}},
		Output: []List{{Default: Pass, DefaultID: "policy:output"}},
		Egress: []List{{Kind: Translation, Rules: []Rule{
			{ID: "oto_dmz", Final: true, Translate: &dmzOut, Match: Match{Out: on("wan"), Src: []Addrs{at("10.20.0.48/28"), at("!10.20.0.50/32")}}},
			{ID: "reflection", Final: true, Translate: &Rewrite{Masquerade: true}, Match: Match{Out: on("dmz"), DNAT: true, Src: []Addrs{at("10.20.0.0/24")}}},
			{ID: "outbound", Final: true, Translate: &Rewrite{Masquerade: true}, Match: Match{Out: on("wan"), Family: 4, Src: []Addrs{at("!<self>")}}},
		}}},
	}
	return rs, fakeEnv{
		sets: map[string][]string{
			"self":     {"203.0.113.2/32", "192.168.1.1/32", "10.20.0.1/32", "172.16.53.53/32"},
			"internal": {"192.168.1.1/32", "10.20.0.1/32", "172.16.53.53/32"},
		},
		routes: map[string]Route{
			"0.0.0.0/0":       {ID: "default", Kind: RouteForward, Out: "wan", NextHop: addr("203.0.113.1"), Source: addr("203.0.113.2")},
			"203.0.113.0/24":  {ID: "wan", Kind: RouteForward, Out: "wan", Source: addr("203.0.113.2")},
			"192.168.1.0/24":  {ID: "lan", Kind: RouteForward, Out: "lan", Source: addr("192.168.1.1")},
			"10.20.0.0/24":    {ID: "dmz", Kind: RouteForward, Out: "dmz", Source: addr("10.20.0.1")},
			"203.0.113.2/32":  {ID: "self", Kind: RouteLocal},
			"192.168.1.1/32":  {ID: "self", Kind: RouteLocal},
			"10.20.0.1/32":    {ID: "self", Kind: RouteLocal},
			"172.16.53.53/32": {ID: "vip_dns", Kind: RouteLocal},
		},
	}
}

func TestAndaru(t *testing.T) {
	for _, c := range []struct {
		name string
		p    Packet
		want string
	}{
		{"out with a masquerade", pkt("lan", "tcp", "192.168.1.50:54321", "1.1.1.1:443"), `
			ingress translation none  default
			routing route none default via wan@203.0.113.1
			forward filter pass rul_lan_out
			egress translation none outbound = 203.0.113.2#54321 > 1.1.1.1#443
			passed: 203.0.113.2#54321 > 1.1.1.1#443`},
		{"rejected with a reset", pkt("lan", "tcp", "192.168.1.50", "198.51.100.25:443"), `
			ingress translation none  default
			routing route none default via wan@203.0.113.1
			forward filter reject rul_block_tcp_https reset
			rejected: 192.168.1.50 > 198.51.100.25#443`},
		{"rejected without one", pkt("lan", "tcp", "192.168.1.50", "198.51.100.25:80"), `
			ingress translation none  default
			routing route none default via wan@203.0.113.1
			forward filter reject rul_block_bad
			rejected: 192.168.1.50 > 198.51.100.25#80`},
		{"a port forward and the rule it brings", pkt("wan", "tcp", "198.51.100.9:40000", "203.0.113.2:443"), `
			ingress translation none pfw_https = 198.51.100.9#40000 > 10.20.0.15#8443
			routing route none dmz via dmz
			forward filter pass pfw_https
			egress translation none  default
			passed: 198.51.100.9#40000 > 10.20.0.15#8443`},
		{"a reflected port forward needs the LAN's own rule", pkt("lan", "tcp", "192.168.1.50", "203.0.113.2:443"), `
			ingress translation none pfw_https = 192.168.1.50 > 10.20.0.15#8443
			routing route none dmz via dmz
			forward filter pass rul_lan_dmz
			egress translation none  default
			passed: 192.168.1.50 > 10.20.0.15#8443`},
		{"a reflected port forward into its own network", pkt("dmz", "tcp", "10.20.0.99", "203.0.113.2:443"), `
			ingress translation none pfw_https = 10.20.0.99 > 10.20.0.15#8443
			routing route none dmz via dmz
			forward filter pass rul_dmz
			egress translation none reflection = 10.20.0.1 > 10.20.0.15#8443
			passed: 10.20.0.1 > 10.20.0.15#8443`},
		{"1:1 inbound", pkt("wan", "tcp", "1.1.1.1", "203.0.113.68:80"), `
			ingress translation none oto_dmz = 1.1.1.1 > 10.20.0.52#80
			routing route none dmz via dmz
			forward filter pass rul_wan_dmz
			egress translation none  default
			passed: 1.1.1.1 > 10.20.0.52#80`},
		{"1:1 outbound", pkt("dmz", "tcp", "10.20.0.52", "1.1.1.1:80"), `
			ingress translation none  default
			routing route none default via wan@203.0.113.1
			forward filter pass rul_dmz
			egress translation none oto_dmz = 203.0.113.68 > 1.1.1.1#80
			passed: 203.0.113.68 > 1.1.1.1#80`},
		{"1:1 leaves one host out", pkt("dmz", "tcp", "10.20.0.50", "1.1.1.1:80"), `
			ingress translation none  default
			routing route none default via wan@203.0.113.1
			forward filter pass rul_dmz
			egress translation none outbound = 203.0.113.2 > 1.1.1.1#80
			passed: 203.0.113.2 > 1.1.1.1#80`},
		{"1:1 inbound leaves one host out", pkt("wan", "tcp", "1.1.1.1", "203.0.113.66:80"), `
			ingress translation none  default
			routing route none wan via wan
			forward filter drop policy:forward default
			blocked: 1.1.1.1 > 203.0.113.66#80`},
		{"an exception to a redirect", pkt("lan", "udp", "192.168.1.10", "8.8.8.8:53"), `
			ingress translation none pfw_bypass = 192.168.1.10 > 8.8.8.8#53
			routing route none default via wan@203.0.113.1
			forward filter drop policy:forward default
			blocked: 192.168.1.10 > 8.8.8.8#53`},
		{"a redirect to the firewall", pkt("lan", "udp", "192.168.1.50", "8.8.8.8:53"), `
			ingress translation none pfw_dns_redir = 192.168.1.50 > 192.168.1.1#53
			routing route none self via
			local filter pass rul_dns_vip
			passed: 192.168.1.50 > 192.168.1.1#53`},
		{"a redirect where the interface has no address", pkt("dmz", "udp", "fd00:2::9", "[2001:db8::1]:53"), `
			ingress translation drop pfw_dns_redir = fd00:2::9 > 2001:db8::1#53
			blocked: fd00:2::9 > 2001:db8::1#53`},
		{"a virtual address is the firewall", pkt("lan", "udp", "192.168.1.50", "172.16.53.53:53"), `
			ingress translation none  default
			routing route none vip_dns via
			local filter pass rul_dns_vip
			passed: 192.168.1.50 > 172.16.53.53#53`},
		{"management from an allowed source", pkt("lan", "tcp", "192.168.1.10", "192.168.1.1:22"), `
			ingress translation none  default
			routing route none self via
			local filter pass management
			passed: 192.168.1.10 > 192.168.1.1#22`},
		{"the web interface from an allowed source", pkt("lan", "tcp", "192.168.1.10", "192.168.1.1:8443"), `
			ingress translation none  default
			routing route none self via
			local filter pass management
			passed: 192.168.1.10 > 192.168.1.1#8443`},
		{"the web interface from another", pkt("lan", "tcp", "192.168.1.50", "192.168.1.1:8443"), `
			ingress translation none  default
			routing route none self via
			local filter drop management
			blocked: 192.168.1.50 > 192.168.1.1#8443`},
		{"management from another, with no recovery interface", pkt("lan", "tcp", "192.168.1.50", "192.168.1.1:22"), `
			ingress translation none  default
			routing route none self via
			local filter drop management
			blocked: 192.168.1.50 > 192.168.1.1#22`},
		{"the policy", pkt("wan", "icmp", "1.1.1.1", "203.0.113.2"), `
			ingress translation none  default
			routing route none self via
			local filter drop policy:input default
			blocked: 1.1.1.1 > 203.0.113.2`},
		{"from the firewall", pkt("", "udp", "203.0.113.2", "9.9.9.9:53"), `
			routing route none default via wan@203.0.113.1
			output filter pass policy:output default
			egress translation none  default
			passed: 203.0.113.2 > 9.9.9.9#53`},
		{"no route", pkt("lan", "tcp", "fd00:1::50", "[2001:db8::1]:443"), `
			ingress translation none  default
			routing route none none via
			no route: fd00:1::50 > 2001:db8::1#443`},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := andaru()
			check(t, rs, env, c.p, c.want)
		})
	}
}

// pfSense is a ruleset in the order pf evaluates: at each point translation, then filter, the last match deciding unless it is quick.
func pfSense() (*Ruleset, fakeEnv) {
	tcpudp := []uint8{6, 17}
	portZero := []Rule{
		{ID: "port0src", Action: Drop, Final: true, Match: Match{Proto: tcpudp, SrcPort: port(0)}},
		{ID: "port0dst", Action: Drop, Final: true, Match: Match{Proto: tcpudp, DstPort: port(0)}},
	}
	common := append([]Rule{{ID: "deny", Action: Drop}}, portZero...)
	in := append(common[:len(common):len(common)],
		Rule{ID: "pfB_Deny", Action: Drop, Final: true, Match: Match{In: on("lan"), Dst: []Addrs{at("<pfB_Deny_v4>")}}},
		Rule{ID: "web", Action: Pass, Final: true, Match: Match{In: on("wan"), Proto: []uint8{6}, Dst: []Addrs{at("10.0.0.5/32")}, DstPort: port(80)}},
		Rule{ID: "vpn", Action: Pass, Final: true, SetTag: "NOWAN", Match: Match{In: on("lan"), Src: []Addrs{at("10.0.0.66/32")}}},
		Rule{ID: "wan2", Action: Pass, Final: true, Match: Match{In: on("lan"), Src: []Addrs{at("10.0.0.77/32")}},
			Gateways: []Route{{ID: "WAN2GW", Kind: RouteForward, Out: "wan2", NextHop: addr("198.51.100.1")}}},
		Rule{ID: "both", Action: Pass, Final: true, Match: Match{In: on("lan"), Src: []Addrs{at("10.0.0.88/32")}},
			Gateways: []Route{{ID: "WANGW", Kind: RouteForward, Out: "wan"}, {ID: "WAN2GW", Kind: RouteForward, Out: "wan2"}}},
		Rule{ID: "lan", Action: Pass, Final: true, Assumes: "source_limit", Match: Match{In: on("lan"), Family: 4}},
	)
	out := append(common[:len(common):len(common)],
		Rule{ID: "let out", Action: Pass},
		Rule{ID: "nowan", Action: Drop, Final: true, Match: Match{Out: on("wan"), Tag: on("NOWAN")}},
	)
	one := func(to string) *Rewrite { return &Rewrite{To: pfx(to), KeepHost: true} }
	rs := &Ruleset{
		Ingress: []List{
			{Kind: Translation, Rules: []Rule{
				{ID: "no rdr", Final: true, Match: Match{In: on("wan"), Dst: []Addrs{at("203.0.113.9/32")}, Proto: []uint8{6}, DstPort: port(80)}},
				{ID: "rdr", Final: true, Match: Match{In: on("wan"), Dst: []Addrs{at("203.0.113.0/24")}, Proto: []uint8{6}, DstPort: port(80)},
					Translate: &Rewrite{To: pfx("10.0.0.5/32")}},
				{ID: "rdr pass", Final: true, SkipFilter: true, Match: Match{In: on("wan"), Dst: []Addrs{at("203.0.113.2/32")}, Proto: []uint8{17}, DstPort: []Ports{{2000, 2009}}},
					Translate: &Rewrite{To: pfx("10.0.0.6/32"), Port: Ports{3000, 3009}, PortFrom: 2000}},
			}},
			{Kind: Translation, Rules: []Rule{
				{ID: "binat", Final: true, Match: Match{In: on("wan"), Dst: []Addrs{at("203.0.113.9/32")}}, Translate: one("10.0.0.9/32")},
				{ID: "npt", Final: true, Match: Match{In: on("wan"), Dst: []Addrs{at("2001:db8:1::/48")}}, Translate: one("fd00:1::/48")},
			}},
			{Default: Pass, DefaultID: "pf", Rules: in},
		},
		Egress: []List{
			{Kind: Translation, Rules: []Rule{
				{ID: "no binat", Final: true, Match: Match{Out: on("wan"), Src: []Addrs{at("10.0.0.9/32")}, Dst: []Addrs{at("9.9.9.9/32")}}},
				{ID: "binat", Final: true, Match: Match{Out: on("wan"), Src: []Addrs{at("10.0.0.9/32")}}, Translate: one("203.0.113.9/32")},
			}},
			{Kind: Translation, Rules: []Rule{
				{ID: "nat", Final: true, Match: Match{Out: on("wan", "wan2"), Src: []Addrs{at("10.0.0.0/24")}},
					Translate: &Rewrite{To: pfx("203.0.113.2/32"), Port: Ports{1024, 65535}}},
			}},
			{Default: Pass, DefaultID: "pf", Rules: out},
		},
	}
	return rs, fakeEnv{
		sets: map[string][]string{"pfB_Deny_v4": {"192.0.2.0/24"}},
		routes: map[string]Route{
			"0.0.0.0/0":      {ID: "default", Kind: RouteForward, Out: "wan", NextHop: addr("203.0.113.1")},
			"10.0.0.0/24":    {ID: "lan", Kind: RouteForward, Out: "lan"},
			"10.0.0.1/32":    {ID: "self", Kind: RouteLocal},
			"203.0.113.2/32": {ID: "self", Kind: RouteLocal},
			"fd00:1::/64":    {ID: "lan6", Kind: RouteForward, Out: "lan"},
		},
	}
}

func TestPfSense(t *testing.T) {
	for _, c := range []struct {
		name string
		p    Packet
		want string
	}{
		{"out, without a source port, which no rule on port 0 makes unknown", pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass lan assumes=[source_limit]
			routing route none default via wan@203.0.113.1
			egress translation none  default
			egress translation none nat = 203.0.113.2#1024-65535 > 9.9.9.9#443
			egress filter pass let out
			passed: 203.0.113.2#1024-65535 > 9.9.9.9#443`},
		{"a list blocks", pkt("lan", "tcp", "10.0.0.20", "192.0.2.7:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter drop pfB_Deny
			blocked: 10.0.0.20 > 192.0.2.7#443`},
		{"the last match decides when none is quick", pkt("wan", "tcp", "9.9.9.9", "203.0.113.2:22"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter drop deny
			blocked: 9.9.9.9 > 203.0.113.2#22`},
		{"a port forward: the filter sees the new address, and binat is not tried", pkt("wan", "tcp", "9.9.9.9", "203.0.113.7:80"), `
			ingress translation none rdr = 9.9.9.9 > 10.0.0.5#80
			ingress filter pass web
			routing route none lan via lan
			egress translation none  default
			egress translation none  default
			egress filter pass let out
			passed: 9.9.9.9 > 10.0.0.5#80`},
		{"after no rdr binat is still tried", pkt("wan", "tcp", "9.9.9.9", "203.0.113.9:80"), `
			ingress translation none no rdr = 9.9.9.9 > 203.0.113.9#80
			ingress translation none binat = 9.9.9.9 > 10.0.0.9#80
			ingress filter drop deny
			blocked: 9.9.9.9 > 10.0.0.9#80`},
		{"rdr pass skips the filter of its point, and the port keeps its place", pkt("wan", "udp", "9.9.9.9", "203.0.113.2:2003"), `
			ingress translation none rdr pass = 9.9.9.9 > 10.0.0.6#3003
			routing route none lan via lan
			egress translation none  default
			egress translation none  default
			egress filter pass let out
			passed: 9.9.9.9 > 10.0.0.6#3003`},
		{"binat outbound, and nat is not tried", pkt("lan", "tcp", "10.0.0.9:5000", "8.8.8.8:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass lan assumes=[source_limit]
			routing route none default via wan@203.0.113.1
			egress translation none binat = 203.0.113.9#5000 > 8.8.8.8#443
			egress filter pass let out
			passed: 203.0.113.9#5000 > 8.8.8.8#443`},
		{"after no binat nat is still tried", pkt("lan", "tcp", "10.0.0.9:5000", "9.9.9.9:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass lan assumes=[source_limit]
			routing route none default via wan@203.0.113.1
			egress translation none no binat = 10.0.0.9#5000 > 9.9.9.9#443
			egress translation none nat = 203.0.113.2#1024-65535 > 9.9.9.9#443
			egress filter pass let out
			passed: 203.0.113.2#1024-65535 > 9.9.9.9#443`},
		{"a tag of one point blocks at another", pkt("lan", "tcp", "10.0.0.66", "9.9.9.9:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass vpn
			routing route none default via wan@203.0.113.1
			egress translation none  default
			egress translation none nat = 203.0.113.2#1024-65535 > 9.9.9.9#443
			egress filter drop nowan
			blocked: 203.0.113.2#1024-65535 > 9.9.9.9#443`},
		{"a rule's gateway", pkt("lan", "tcp", "10.0.0.77", "9.9.9.9:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass wan2
			routing route none wan2 via wan2@198.51.100.1
			egress translation none  default
			egress translation none nat = 203.0.113.2#1024-65535 > 9.9.9.9#443
			egress filter pass let out
			passed: 203.0.113.2#1024-65535 > 9.9.9.9#443`},
		{"a rule's gateway goes before the firewall's own address", pkt("lan", "tcp", "10.0.0.77", "10.0.0.1:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass wan2
			routing route none wan2 via wan2@198.51.100.1
			egress translation none  default
			egress translation none nat = 203.0.113.2#1024-65535 > 10.0.0.1#443
			egress filter pass let out
			passed: 203.0.113.2#1024-65535 > 10.0.0.1#443`},
		{"one of two gateways", pkt("lan", "tcp", "10.0.0.88", "9.9.9.9:443"), `
			ingress translation none  default
			ingress translation none  default
			ingress filter pass both
			routing route none both via wan via wan2 why=one_of_routes
			unknown: 10.0.0.88 > 9.9.9.9#443`},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := pfSense()
			check(t, rs, env, c.p, c.want)
		})
	}
	t.Run("NPt", func(t *testing.T) {
		rs, env := pfSense()
		p := pkt("wan", "icmp6", "2001:db8:9::1", "2001:db8:1::53")
		check(t, rs, env, p, `
			ingress translation none  default
			ingress translation none npt = 2001:db8:9::1 > fd00:1::53
			ingress filter drop deny
			blocked: 2001:db8:9::1 > fd00:1::53`)
	})
}

// filter is a ruleset with one filter list at Ingress; everything routes out of wan.
func filter(rules ...Rule) (*Ruleset, fakeEnv) {
	return &Ruleset{Ingress: []List{{Default: Pass, DefaultID: "policy", Rules: rules}}},
		fakeEnv{sets: map[string][]string{"held": {"10.0.0.0/8"}}, unknown: map[string]string{"loading": "not_loaded", "mute": ""},
			routes: map[string]Route{"0.0.0.0/0": {ID: "gw", Kind: RouteForward, Out: "wan"}, "::/0": {ID: "gw", Kind: RouteForward, Out: "wan"}}}
}

// Each condition alone: a rule that drops, which matches, does not, or cannot tell.
func TestMatch(t *testing.T) {
	const yes, no = "blocked", "passed"
	four := pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")
	six := pkt("lan", "icmp6", "fd00::20", "2001:db8::1")
	given := pkt("lan", "udp", "10.0.0.20:68", "9.9.9.9:67")
	sctp := four
	sctp.Proto = 132
	for _, c := range []struct {
		name string
		p    Packet
		m    Match
		want string // yes, no, or the code of unknown
	}{
		{"nothing", four, Match{}, yes},
		{"interface", four, Match{In: on("wan", "lan")}, yes},
		{"other interface", four, Match{In: on("wan")}, no},
		{"negated interface", four, Match{In: []Names{{Not: true, Any: []string{"wan"}}}}, yes},
		{"no interface at all", four, Match{In: []Names{{}}}, no},
		{"all but no interface", four, Match{In: []Names{{Not: true}}}, yes},
		{"protocol", four, Match{Proto: []uint8{17, 6}}, yes},
		{"other protocol", four, Match{Proto: []uint8{17}}, no},
		{"an empty list of protocols", four, Match{Proto: []uint8{}}, no},
		{"family", four, Match{Family: 4}, yes},
		{"other family", four, Match{Family: 6}, no},
		{"family 6", six, Match{Family: 6}, yes},
		{"network", four, Match{Src: []Addrs{at("10.0.0.0/24")}}, yes},
		{"other network", four, Match{Src: []Addrs{at("10.0.1.0/24")}}, no},
		{"in one and not in the other", four, Match{Src: []Addrs{at("10.0.0.0/24"), at("!10.0.0.20/32")}}, no},
		{"a network of the other family", six, Match{Src: []Addrs{at("0.0.0.0/0")}}, no},
		{"not a network of the other family", six, Match{Src: []Addrs{at("!0.0.0.0/0")}}, yes},
		{"no address at all", four, Match{Dst: []Addrs{{}}}, no},
		{"set", four, Match{Src: []Addrs{at("<held>")}}, yes},
		{"negated set", four, Match{Src: []Addrs{at("!<held>")}}, no},
		{"not in the set", four, Match{Dst: []Addrs{at("<held>")}}, no},
		{"a set that cannot tell", four, Match{Dst: []Addrs{at("<loading>")}}, "not_loaded"},
		{"a negated set that cannot tell", four, Match{Dst: []Addrs{at("!<loading>")}}, "not_loaded"},
		{"a set that cannot tell and gives no code", four, Match{Dst: []Addrs{at("<mute>")}}, "set"},
		{"a set that cannot tell beside one that holds it", four, Match{Src: []Addrs{at("<loading>", "<held>")}}, yes},
		{"a set that cannot tell, and another condition fails", four, Match{Dst: []Addrs{at("<loading>")}, DstPort: port(80)}, no},
		{"port", four, Match{DstPort: []Ports{{80, 80}, {400, 500}}}, yes},
		{"other port", four, Match{DstPort: []Ports{{444, 65535}}}, no},
		{"a source port that was not given", four, Match{SrcPort: port(68)}, "source_port"},
		{"a source port that was not given is not 0", four, Match{SrcPort: port(0)}, no},
		{"any source port but 0", four, Match{SrcPort: []Ports{{1, 65535}}}, yes},
		{"a source port that was given", given, Match{SrcPort: port(68)}, yes},
		{"a port of a protocol without ports", six, Match{DstPort: []Ports{{0, 65535}}}, no},
		{"ICMP type", six, Match{ICMPType: []uint8{1, 128}}, yes},
		{"other ICMP type", six, Match{ICMPType: []uint8{129}}, no},
		{"ICMP type of another protocol", four, Match{ICMPType: []uint8{0}}, no},
		{"tag", four, Match{Tag: on("x")}, no},
		{"not a tag", four, Match{Tag: []Names{{Not: true, Any: []string{"x"}}}}, yes},
		{"two that cannot tell: the first is told", four, Match{SrcPort: port(68), Dst: []Addrs{at("<loading>")}}, "source_port"},
		{"SCTP has ports", sctp, Match{DstPort: port(443)}, yes},
		{"translated destination", four, Match{DNAT: true}, no},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := filter(Rule{ID: "r", Action: Drop, Match: c.m})
			got, err := Simulate(rs, env, c.p)
			if err != nil {
				t.Fatal(err)
			}
			have := map[Verdict]string{Blocked: yes, Passed: no}[got.Verdict]
			if got.Verdict == VerdictUnknown && len(got.Steps) > 0 {
				have = got.Steps[0].Why
			}
			if have != c.want {
				t.Errorf("got %q, want %q\n%s", have, c.want, show(got))
			}
		})
	}
}

func TestLists(t *testing.T) {
	p := pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")
	no := Match{In: on("wan")}
	maybe := Match{Dst: []Addrs{at("<loading>")}}
	for _, c := range []struct {
		name  string
		rules []Rule
		want  string // the first step
	}{
		{"the last match decides", []Rule{{ID: "a", Action: Drop}, {ID: "b", Action: Pass}, {ID: "c", Action: Drop, Match: no}}, "ingress filter pass b"},
		{"a final one ends the list", []Rule{{ID: "a", Action: Drop, Final: true}, {ID: "b", Action: Pass}}, "ingress filter drop a"},
		{"the default", []Rule{{ID: "a", Action: Drop, Match: no}}, "ingress filter pass policy default"},
		{"a rule without action decides nothing", []Rule{{ID: "a", Action: Drop}, {ID: "b"}}, "ingress filter drop a"},
		{"a final one without action leaves what was decided", []Rule{{ID: "a", Action: Drop}, {ID: "b", Final: true}, {ID: "c", Action: Pass}}, "ingress filter drop a also=[b]"},
		{"a final one without action first skips the list", []Rule{{ID: "skip", Final: true}, {ID: "b", Action: Drop}}, "ingress filter none skip"},
		{"a tag of a rule that does not decide", []Rule{{ID: "a", Action: Pass, SetTag: "x"}, {ID: "b", Action: Drop, Match: Match{Tag: on("x")}}}, "ingress filter drop b also=[a]"},
		{"the later tag counts", []Rule{{ID: "a", SetTag: "x"}, {ID: "b", SetTag: "y"}, {ID: "c", Action: Drop, Match: Match{Tag: on("x")}}}, "ingress filter pass policy default also=[a b]"},
		{"a tag of the rule that stands before the policy", []Rule{{ID: "a", Action: Pass, SetTag: "x", Assumes: "m"}, {ID: "b", SetTag: "y"}, {ID: "c", Action: Drop, Match: Match{Tag: on("y")}}}, "ingress filter drop c also=[a b] assumes=[m]"},
		{"a rule that cannot be told, after one that set a tag", []Rule{{ID: "a", Action: Pass, SetTag: "x"}, {ID: "b", Action: Pass, Unknown: "af_to"}}, "ingress filter none b why=af_to also=[a]"},
		{"one that may match and whose effect is unknown", []Rule{{ID: "a", Unknown: "af_to", Match: maybe}}, "ingress filter none a why=not_loaded"},
		{"assumptions of a rule whose tag counts", []Rule{{ID: "a", SetTag: "x", Assumes: "m"}, {ID: "b", Action: Drop, Assumes: "n", Match: Match{Tag: on("x")}}}, "ingress filter drop b also=[a] assumes=[m n]"},
		{"a rule that cannot be told", []Rule{{ID: "a", Action: Pass}, {ID: "b", Action: Pass, Unknown: "af_to"}, {ID: "c", Action: Drop, Final: true}}, "ingress filter none b why=af_to"},
		{"one that does not match is no matter", []Rule{{ID: "a", Action: Drop, Unknown: "af_to", Match: no}}, "ingress filter pass policy default"},
		{"one after the end is no matter", []Rule{{ID: "a", Action: Pass, Final: true}, {ID: "b", Unknown: "af_to"}}, "ingress filter pass a"},
		{"a rule that may match", []Rule{{ID: "a", Action: Drop, Match: maybe}}, "ingress filter none a why=not_loaded"},
		{"one that may match and does nothing", []Rule{{ID: "log", Match: maybe}}, "ingress filter pass policy default"},
		{"one that may match and only sets a tag", []Rule{{ID: "a", SetTag: "x", Match: maybe}}, "ingress filter none a why=not_loaded"},
		{"assumptions of rules without effect are not told", []Rule{{ID: "a", Action: Drop, Assumes: "x"}, {ID: "b", Action: Pass, Assumes: "y"}}, "ingress filter pass b assumes=[y]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := filter(c.rules...)
			got, err := Simulate(rs, env, p)
			if err != nil {
				t.Fatal(err)
			}
			if first, _, _ := strings.Cut(show(got), "\n"); first != c.want {
				t.Errorf("got  %s\nwant %s", first, c.want)
			}
			if unknown := strings.Contains(c.want, "why="); unknown != (got.Verdict == VerdictUnknown) || unknown && len(got.Steps) != 1 {
				t.Errorf("an unknown step, and only that, ends the evaluation with an unknown verdict:\n%s", show(got))
			}
		})
	}
}

// The sets of the rule that decided, with the entry that holds the address; not those of other rules.
func TestSetsOfTheDecidingRule(t *testing.T) {
	rs, env := filter(Rule{ID: "a", Action: Drop, Match: Match{Dst: []Addrs{at("<held>")}}},
		Rule{ID: "b", Action: Drop, Match: Match{Src: []Addrs{at("<held>")}, Dst: []Addrs{at("!<held>")}}})
	got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
	if err != nil || len(got.Steps) == 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
	want := []InSet{{"held", addr("10.0.0.20"), Holding{Is: Yes, Entry: netip.MustParsePrefix("10.0.0.0/8")}}, {"held", addr("9.9.9.9"), Holding{Is: No}}}
	if !reflect.DeepEqual(got.Steps[0].Sets, want) {
		t.Errorf("got  %+v\nwant %+v", got.Steps[0].Sets, want)
	}
}

// The page says which list has to be loaded first.
func TestSetsOfARuleThatCannotBeTold(t *testing.T) {
	rs, env := filter(Rule{ID: "a", Action: Drop, Match: Match{Src: []Addrs{at("<held>")}, Dst: []Addrs{at("<loading>")}}})
	got := check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), "ingress filter none a why=not_loaded\nunknown: 10.0.0.20 > 9.9.9.9#443")
	if sets := got.Steps[0].Sets; len(sets) != 2 || sets[1] != (InSet{"loading", addr("9.9.9.9"), Holding{Why: "not_loaded"}}) {
		t.Errorf("got %+v\nwant two, the last %+v", sets, InSet{"loading", addr("9.9.9.9"), Holding{Why: "not_loaded"}})
	}
}

// A set can depend on the ingress interface: nftables' `fib daddr . iif type local`.
func TestASetCanDependOnTheInterface(t *testing.T) {
	rs, env := filter(Rule{ID: "a", Action: Drop, Match: Match{Dst: []Addrs{at("<local>")}}})
	env.sets["local@lan"] = []string{"9.9.9.9/32"}
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), "ingress filter drop a\nblocked: 10.0.0.20 > 9.9.9.9#443")
	check(t, rs, env, pkt("dmz", "tcp", "10.0.0.20", "9.9.9.9:443"),
		"ingress filter pass policy default\nrouting route none gw via wan\npassed: 10.0.0.20 > 9.9.9.9#443")
}

func TestTranslate(t *testing.T) {
	tcp := pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:2025")
	with := func(p Packet, port uint16) Packet { p.Src.Port = Ports{port, port}; return p }
	for _, c := range []struct {
		name  string
		p     Packet
		at    Point
		rw    Rewrite
		after string
		why   string
	}{
		{"address", tcp, Ingress, Rewrite{To: pfx("1.2.3.4/32")}, "10.0.0.20 > 1.2.3.4#2025", ""},
		{"port only", tcp, Ingress, Rewrite{Port: Ports{22, 22}}, "10.0.0.20 > 9.9.9.9#22", ""},
		{"network, the host stays", tcp, Egress, Rewrite{To: pfx("172.16.0.0/12"), KeepHost: true}, "172.16.0.20 > 9.9.9.9#2025", ""},
		{"network, a host in its upper half", pkt("lan", "tcp", "10.20.0.60", "9.9.9.9:2025"), Egress, Rewrite{To: pfx("203.0.113.64/28"), KeepHost: true}, "203.0.113.76 > 9.9.9.9#2025", ""},
		{"the first port of a range", tcp, Ingress, Rewrite{Port: Ports{3000, 3009}, PortFrom: 2025}, "10.0.0.20 > 9.9.9.9#3000", ""},
		{"one of some addresses", tcp, Egress, Rewrite{To: pfx("1.0.0.1/32", "1.0.0.2/32")}, "[1.0.0.1/32 1.0.0.2/32] > 9.9.9.9#2025", ""},
		{"one of a network", tcp, Egress, Rewrite{To: pfx("1.0.0.0/30")}, "[1.0.0.0/30] > 9.9.9.9#2025", ""},
		{"some port of a range", with(tcp, 5000), Egress, Rewrite{Port: Ports{1024, 65535}}, "10.0.0.20#1024-65535 > 9.9.9.9#2025", ""},
		{"a range of ports starts again at its end", tcp, Ingress, Rewrite{Port: Ports{3000, 3009}, PortFrom: 2000}, "10.0.0.20 > 9.9.9.9#3005", ""},
		{"a port stays away from a protocol without ports", pkt("lan", "icmp", "10.0.0.20", "9.9.9.9"), Egress, Rewrite{To: pfx("1.0.0.1/32"), Port: Ports{1024, 65535}}, "1.0.0.1 > 9.9.9.9", ""},
		{"an address of the other family", tcp, Ingress, Rewrite{To: pfx("fd00::1/128")}, "10.0.0.20 > 9.9.9.9#2025", "translation"},
		{"no address", tcp, Ingress, Rewrite{To: pfx()[:0:0]}, "10.0.0.20 > 9.9.9.9#2025", ""},
		{"an empty pool", tcp, Ingress, Rewrite{To: []netip.Prefix{}}, "10.0.0.20 > 9.9.9.9#2025", "translation"},
		{"a port before the range", tcp, Ingress, Rewrite{Port: Ports{3000, 3009}, PortFrom: 2030}, "10.0.0.20 > 9.9.9.9#2025", "translation"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := filter()
			lists := []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &c.rw}}}}
			if rs.Egress = lists; c.at == Ingress {
				rs.Ingress, rs.Egress = lists, nil
			}
			got, err := Simulate(rs, env, c.p)
			if err != nil || len(got.Steps) == 0 {
				t.Fatalf("got %+v, %v", got, err)
			}
			why := got.Steps[len(got.Steps)-1].Why
			if after := got.After.Src.show() + " > " + got.After.Dst.show(); after != c.after || why != c.why {
				t.Errorf("got  %s %q\nwant %s %q", after, why, c.after, c.why)
			}
		})
	}
}

// What a translation leaves open is judged by its bounds: sure when all of them agree, else unknown.
func TestAfterAnOpenTranslation(t *testing.T) {
	for _, c := range []struct {
		name string
		m    Match
		want string
	}{
		{"all of the pool", Match{Src: []Addrs{at("1.0.0.0/24")}}, "egress filter drop r"},
		{"none of it", Match{Src: []Addrs{at("2.0.0.0/24")}}, "egress filter pass  default"},
		{"not any of it", Match{Src: []Addrs{at("!2.0.0.0/24")}}, "egress filter drop r"},
		{"some of it", Match{Src: []Addrs{at("1.0.0.1/32")}}, "egress filter none r why=address"},
		{"the last of it", Match{Src: []Addrs{at("1.0.0.2/32")}}, "egress filter none r why=address"},
		{"a set", Match{Src: []Addrs{at("<held>")}}, "egress filter none r why=address"},
		{"the first port that may be", Match{SrcPort: []Ports{{1, 1024}}}, "egress filter none r why=source_port"},
		{"the last port that may be", Match{SrcPort: port(65535)}, "egress filter none r why=source_port"},
		{"ports that cannot be", Match{SrcPort: port(0)}, "egress filter pass  default"},
		{"ports that may be", Match{SrcPort: port(2000)}, "egress filter none r why=source_port"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := filter()
			rs.Egress = []List{
				{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{To: pfx("1.0.0.1/32", "1.0.0.2/32"), Port: Ports{1024, 65535}}}}},
				{Default: Pass, Rules: []Rule{{ID: "r", Action: Drop, Match: c.m}}},
			}
			got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
			if err != nil {
				t.Fatal(err)
			}
			if lines := strings.Split(show(got), "\n"); len(lines) < 2 || lines[len(lines)-2] != c.want {
				t.Errorf("got\n%s\nwant the last step\n%s", show(got), c.want)
			}
		})
	}
	t.Run("a destination that is open cannot be routed", func(t *testing.T) {
		rs, env := filter()
		rs.Ingress = append([]List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{To: pfx("1.0.0.0/30")}}}}}, rs.Ingress...)
		check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
			ingress translation none t = 10.0.0.20 > [1.0.0.0/30]#443
			ingress filter pass policy default
			routing route none  why=address
			unknown: 10.0.0.20 > [1.0.0.0/30]#443`)
	})
	t.Run("a masquerade whose address is not known", func(t *testing.T) {
		rs, env := filter()
		rs.Egress = []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{Masquerade: true}}}}}
		check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
			ingress filter pass policy default
			routing route none gw via wan
			egress translation none t assumes=[source_address] = [0.0.0.0/0] > 9.9.9.9#443
			passed: [0.0.0.0/0] > 9.9.9.9#443`)
		check(t, &Ruleset{Egress: rs.Egress}, env, pkt("lan", "tcp", "fd00::20", "[2001:db8::1]:443"), `
			routing route none gw via wan
			egress translation none t assumes=[source_address] = [::/0] > 2001:db8::1#443
			passed: [::/0] > 2001:db8::1#443`)
		for m, want := range map[string]string{"1.0.0.0/24": "none r why=address", "2001:db8::/32": "pass  default", "0.0.0.0/0": "drop r"} {
			rs.Egress = append(rs.Egress[:1], List{Default: Pass, Rules: []Rule{{ID: "r", Action: Drop, Match: Match{Src: []Addrs{at(m)}}}}})
			got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(show(got), "\negress filter "+want+"\n") {
				t.Errorf("%s: got\n%s\nwant %s", m, show(got), want)
			}
		}
	})
}

// A translation that leaves the packet as it is has been chosen, so no other is tried, but it skips no filter and is no DNAT.
func TestATranslationThatChangesNothing(t *testing.T) {
	rs, env := filter(Rule{ID: "dnat", Action: Pass, Final: true, Match: Match{DNAT: true}}, Rule{ID: "deny", Action: Drop})
	same := Rule{ID: "same", Final: true, SkipFilter: true, Translate: &Rewrite{To: pfx("9.9.9.9/32")}}
	other := Rule{ID: "other", Final: true, Translate: &Rewrite{To: pfx("1.1.1.1/32")}}
	rs.Ingress = append([]List{{Kind: Translation, Rules: []Rule{same}}, {Kind: Translation, Rules: []Rule{other}}}, rs.Ingress...)
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
		ingress translation none same = 10.0.0.20 > 9.9.9.9#443
		ingress filter drop deny
		blocked: 10.0.0.20 > 9.9.9.9#443`)
}

// Where the platform may pick what the packet already has, whether the packet was translated is not known.
func TestATranslationThatMayChangeNothing(t *testing.T) {
	given, open := pkt("lan", "tcp", "10.0.0.20:5000", "9.9.9.9:443"), pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")
	for _, c := range []struct {
		name string
		at   Point
		p    Packet
		rw   Rewrite
		want Verdict // passed: changed, so the filter is skipped; blocked: not changed
	}{
		{"another address", Egress, given, Rewrite{To: pfx("1.0.0.1/32")}, Passed},
		{"its own address", Egress, given, Rewrite{To: pfx("10.0.0.20/32")}, Blocked},
		{"a pool with its own address", Egress, given, Rewrite{To: pfx("10.0.0.20/32", "10.0.0.21/32")}, VerdictUnknown},
		{"a network with its own address", Egress, given, Rewrite{To: pfx("10.0.0.0/24")}, VerdictUnknown},
		{"a pool without it", Egress, given, Rewrite{To: pfx("1.0.0.0/24")}, Passed},
		{"a masquerade that is not known", Egress, given, Rewrite{Masquerade: true}, VerdictUnknown},
		{"its own network", Egress, given, Rewrite{To: pfx("10.0.0.0/24"), KeepHost: true}, Blocked},
		{"its own port", Egress, given, Rewrite{Port: Ports{5000, 5000}}, Blocked},
		{"another port", Egress, given, Rewrite{Port: Ports{5001, 5001}}, Passed},
		{"ports with its own", Egress, given, Rewrite{Port: Ports{1024, 65535}}, VerdictUnknown},
		{"ports without it", Egress, given, Rewrite{Port: Ports{6000, 65535}}, Passed},
		{"a port, and its own was not given", Egress, open, Rewrite{Port: Ports{5000, 5000}}, VerdictUnknown},
		{"another address, and ports with its own", Egress, given, Rewrite{To: pfx("1.0.0.1/32"), Port: Ports{1024, 65535}}, Passed},
		{"a pool with its own address, and another port", Egress, given, Rewrite{To: pfx("10.0.0.0/24"), Port: Ports{5001, 5001}}, Passed},
		{"a destination pool with its own address", Ingress, given, Rewrite{To: pfx("9.9.9.8/31")}, VerdictUnknown},
		{"only the destination port", Ingress, given, Rewrite{Port: Ports{444, 444}}, Passed},
	} {
		t.Run(c.name, func(t *testing.T) {
			lists := []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, SkipFilter: true, Translate: &c.rw}}}, {Default: Drop}}
			rs := &Ruleset{Egress: lists}
			if c.at == Ingress {
				rs = &Ruleset{Ingress: lists}
			}
			_, env := filter()
			got, err := Simulate(rs, env, c.p)
			if err != nil {
				t.Fatal(err)
			}
			if last := got.Steps[len(got.Steps)-1]; got.Verdict != c.want || c.want == VerdictUnknown && last.Why != WhyMayNotChange {
				t.Errorf("got\n%s\nwant verdict %d", show(got), c.want)
			}
			if c.at == Egress {
				return
			}
			// The same question asked by a later rule.
			lists[0].Rules[0].SkipFilter = false
			lists[1].Rules = []Rule{{ID: "dnat", Action: Pass, Match: Match{DNAT: true}, Gateways: []Route{{Kind: RouteForward, Out: "wan2"}}}}
			if got, err = Simulate(rs, env, c.p); err != nil || got.Verdict != c.want {
				t.Errorf("a rule for translated connections: got %v\n%s\nwant verdict %d", err, show(got), c.want)
			}
		})
	}
}

func TestRoutes(t *testing.T) {
	p := pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")
	for _, c := range []struct {
		name  string
		route Route
		p     Packet
		want  string
	}{
		{"not known", Route{ID: "r", Why: "ipsec"}, p, "routing route none r via why=ipsec\nunknown: 10.0.0.20 > 9.9.9.9#443"},
		{"not known, without a code", Route{}, p, "routing route none  via why=route\nunknown: 10.0.0.20 > 9.9.9.9#443"},
		{"out of no interface", Route{ID: "r", Kind: RouteForward}, p, "routing route none r via why=route\nunknown: 10.0.0.20 > 9.9.9.9#443"},
		{"to the firewall, from the firewall", Route{ID: "r", Kind: RouteLocal}, pkt("", "tcp", "10.0.0.20", "9.9.9.9:443"), "routing route none r via why=to_itself\nunknown: 10.0.0.20 > 9.9.9.9#443"},
	} {
		t.Run(c.name, func(t *testing.T) {
			check(t, &Ruleset{}, fakeEnv{routes: map[string]Route{"0.0.0.0/0": c.route}}, c.p, c.want)
		})
	}
	t.Run("gateways at the ingress that all have no route", func(t *testing.T) {
		rs, env := filter(Rule{ID: "out", Action: Pass, Gateways: []Route{{Kind: RouteNone}, {Kind: RouteNone}}}, Rule{ID: "log", Gateways: []Route{}})
		check(t, rs, env, p, "ingress filter pass out\nrouting route none out via via\nno route: 10.0.0.20 > 9.9.9.9#443")
	})
	// pf_route() moves a packet that is already outbound to the rule's interface and does not filter it there.
	t.Run("a gateway at the egress", func(t *testing.T) {
		rs, env := filter()
		rs.Egress = []List{{Default: Pass, Rules: []Rule{{ID: "out", Action: Pass, Gateways: []Route{{ID: "gw2", Kind: RouteForward, Out: "wan2"}}}}}}
		check(t, rs, env, p, `
			ingress filter pass policy default
			routing route none gw via wan
			egress filter pass out via wan2
			passed: 10.0.0.20 > 9.9.9.9#443`)
	})
}

// A set that depends on the interface is asked for the one the packet comes in on, and once it goes out for the one it leaves by.
func TestASetIsAskedForTheInterfaceOfTheRules(t *testing.T) {
	list := func(id string) []List {
		return []List{{Default: Pass, Rules: []Rule{{ID: id, Action: Drop, Match: Match{Src: []Addrs{at("<s>")}}}}}}
	}
	rs := &Ruleset{Ingress: list("ingress"), Local: list("local"), Forward: list("forward"), Output: list("output"), Egress: list("egress")}
	forward, local := Route{Kind: RouteForward, Out: "wan"}, Route{Kind: RouteLocal, Out: "wan"}
	for name, c := range map[string]struct {
		in    string
		route Route
		holds string // the interface that the set holds the source for
		rule  string // what drops it, "" for nothing
	}{
		"in":                {"lan", forward, "lan", "ingress"},
		"out":               {"lan", forward, "wan", "egress"},
		"to the firewall":   {"lan", local, "wan", ""},
		"from the firewall": {"", forward, "wan", "output"},
	} {
		env := fakeEnv{sets: map[string][]string{"s@" + c.holds: {"10.0.0.0/8"}}, hops: []Route{c.route}}
		got, err := Simulate(rs, env, pkt(c.in, "tcp", "10.0.0.20", "9.9.9.9:443"))
		if dropped := got.Verdict == Blocked; err != nil || dropped != (c.rule != "") || dropped && got.Steps[len(got.Steps)-1].Rule != c.rule {
			t.Errorf("%s: got %v\n%s\nwant dropped by %q", name, err, show(got), c.rule)
		}
	}
}

// A route with several next hops: the platform picks one, which matters unless all leave by one interface, with one source.
func TestARouteWithSeveralNextHops(t *testing.T) {
	hop := func(out, via string) Route { return Route{ID: "r", Kind: RouteForward, Out: out, NextHop: addr(via)} }
	from := func(r Route, src string) Route { r.Source = addr(src); return r }
	const last = "\nunknown: 10.0.0.20 > 9.9.9.9#443"
	const passed = "routing route none r via wan@192.0.2.1 via wan@192.0.2.2\negress filter pass policy default\npassed: 10.0.0.20 > 9.9.9.9#443"
	for name, c := range map[string]struct {
		hops []Route
		want string
	}{
		"on one interface":     {[]Route{hop("wan", "192.0.2.1"), hop("wan", "192.0.2.2")}, passed},
		"on two interfaces":    {[]Route{hop("wan", "192.0.2.1"), hop("wan2", "198.51.100.1")}, "routing route none r via wan@192.0.2.1 via wan2@198.51.100.1 why=one_of_routes" + last},
		"with two sources":     {[]Route{from(hop("wan", "192.0.2.1"), "192.0.2.8"), from(hop("wan", "192.0.2.2"), "192.0.2.9")}, "routing route none r via wan@192.0.2.1 via wan@192.0.2.2 why=one_of_routes" + last},
		"one of them unusable": {[]Route{hop("wan", "192.0.2.1"), {ID: "r", Kind: RouteNone}}, "routing route none r via wan@192.0.2.1 via why=one_of_routes" + last},
		"none usable":          {[]Route{{ID: "r", Kind: RouteNone, Out: "a"}, {ID: "r", Kind: RouteNone, Out: "b"}}, "routing route none r via a via b\nno route: 10.0.0.20 > 9.9.9.9#443"},
		"one of them unknown":  {[]Route{{ID: "r", Kind: RouteNone}, {ID: "r", Why: "x"}}, "routing route none r via via why=one_of_routes" + last},
		"none at all":          {[]Route{}, "routing route none  via why=route" + last},
	} {
		t.Run(name, func(t *testing.T) {
			rs := &Ruleset{Egress: []List{{Default: Pass, DefaultID: "policy"}}}
			check(t, rs, fakeEnv{hops: c.hops}, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), c.want)
		})
	}
	t.Run("the gateways of a rule", func(t *testing.T) {
		rs, env := filter(Rule{ID: "in", Action: Pass, Gateways: []Route{hop("wan", "192.0.2.1"), hop("wan", "192.0.2.2")}})
		check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
			ingress filter pass in
			routing route none in via wan@192.0.2.1 via wan@192.0.2.2
			passed: 10.0.0.20 > 9.9.9.9#443`)
	})
}

func TestErrors(t *testing.T) {
	good := pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")
	with := func(f func(*Packet)) Packet { p := good; f(&p); return p }
	gateway := []Rule{{ID: "g", Action: Pass, Gateways: []Route{{Kind: RouteForward, Out: "wan"}}}}
	to := &Rewrite{To: pfx("1.1.1.1/32")}
	in := func(k Kind, rules ...Rule) *Ruleset {
		l := List{Kind: k, Rules: rules}
		if k == Filter {
			l.Default = Pass
		}
		return &Ruleset{Ingress: []List{l}}
	}
	for _, c := range []struct {
		name string
		rs   *Ruleset
		p    Packet
	}{
		{"no interface", nil, with(func(p *Packet) { p.In = "" })},
		{"an interface, from the firewall", nil, with(func(p *Packet) { p.FromFirewall = true })},
		{"no source", nil, with(func(p *Packet) { p.Src = Endpoint{} })},
		{"no destination", nil, with(func(p *Packet) { p.Dst.Addr = netip.Addr{} })},
		{"an open address", nil, with(func(p *Packet) { p.Src.Among = pfx("10.0.0.0/8") })},
		{"two families", nil, with(func(p *Packet) { p.Src.Addr = addr("fd00::1") })},
		{"IPv4 in IPv6", nil, with(func(p *Packet) { p.Src.Addr, p.Dst.Addr = addr("::ffff:1.2.3.4"), addr("::ffff:1.2.3.5") })},
		{"a zone", nil, with(func(p *Packet) { p.Src.Addr, p.Dst.Addr = addr("fe80::1%lan"), addr("fe80::2") })},
		{"no protocol", nil, with(func(p *Packet) { p.Proto = 0 })},
		{"no destination port", nil, with(func(p *Packet) { p.Dst.Port = Ports{} })},
		{"a range of ports", nil, with(func(p *Packet) { p.Src.Port = Ports{1, 2} })},
		{"ports without a protocol that has them", nil, with(func(p *Packet) { p.Proto = 50 })},
		{"ICMP without a type", nil, with(func(p *Packet) { p.Proto, p.Dst.Port = 1, Ports{} })},
		{"ICMPv6 over IPv4", nil, with(func(p *Packet) { p.Proto, p.Dst.Port, p.ICMPType = 58, Ports{}, 128 })},
		{"ICMP over IPv6", nil, with(func(p *Packet) {
			p.Proto, p.ICMPType, p.Src, p.Dst = 1, 8, Endpoint{Addr: addr("fd00::1")}, Endpoint{Addr: addr("fd00::2")}
		})},
		{"an ICMP type for TCP", nil, with(func(p *Packet) { p.ICMPType = 8 })},
		{"a filter without a default", &Ruleset{Local: []List{{}}}, good},
		{"a gateway at a point without one", &Ruleset{Forward: []List{{Default: Pass, Rules: gateway}}}, good},
		{"a gateway of a rule that does not pass", in(Filter, Rule{Action: Drop, Gateways: gateway[0].Gateways}), good},
		{"a gateway in a translation list", in(Translation, Rule{Action: Pass, Final: true, Gateways: gateway[0].Gateways}), good},
		{"a gateway that is the firewall", in(Filter, Rule{Action: Pass, Gateways: []Route{{Kind: RouteLocal}}}), good},
		{"a translation in a filter list", in(Filter, Rule{Final: true, Translate: to}), good},
		{"a translation at another point", &Ruleset{Output: []List{{Kind: Translation, Rules: []Rule{{Final: true, Translate: to}}}}}, good},
		{"a translation that does not end the list", in(Translation, Rule{Translate: to}), good},
		{"a translation of a rule with an action", in(Translation, Rule{Action: Drop, Final: true, Translate: to}), good},
		{"a translation list with a default", &Ruleset{Ingress: []List{{Kind: Translation, Default: Drop}}}, good},
		{"a masquerade of the destination", in(Translation, Rule{Final: true, Translate: &Rewrite{Masquerade: true}}), good},
		{"a network that cannot be", in(Translation, Rule{Final: true, Translate: &Rewrite{To: []netip.Prefix{netip.PrefixFrom(addr("1.0.0.1"), 33)}}}), good},
		{"two networks that keep the host", in(Translation, Rule{Final: true, Translate: &Rewrite{To: pfx("1.0.0.0/8", "2.0.0.0/8"), KeepHost: true}}), good},
		{"no network that keeps the host", in(Translation, Rule{Final: true, Translate: &Rewrite{KeepHost: true}}), good},
		{"a range of ports that ends before it starts", in(Translation, Rule{Final: true, Translate: &Rewrite{Port: Ports{2000, 1000}}}), good},
		{"a source port that keeps its distance", &Ruleset{Egress: []List{{Kind: Translation, Rules: []Rule{{Final: true, Translate: &Rewrite{Port: Ports{1, 2}, PortFrom: 1}}}}}}, good},
		{"a distance without a range of ports", in(Translation, Rule{Final: true, Translate: &Rewrite{To: pfx("1.0.0.1/32"), PortFrom: 1}}), good},
		{"a rule with an action that does not end a translation list", in(Translation, Rule{Action: Pass}), good},
		{"a range from one family to the other", in(Filter, Rule{Action: Drop, Match: Match{Src: []Addrs{{Any: []Addr{{First: addr("9.0.0.0"), Last: addr("fd00::")}}}}}}), good},
		{"a family that is none", in(Filter, Rule{Action: Drop, Match: Match{Family: 2}}), good},
		{"a range without its end", in(Filter, Rule{Action: Drop, Match: Match{Src: []Addrs{{Any: []Addr{{First: addr("10.0.0.0")}}}}}}), good},
		{"a range without its start", in(Filter, Rule{Action: Drop, Match: Match{Dst: []Addrs{{Any: []Addr{{Last: addr("fd00::")}}}}}}), good},
	} {
		t.Run(c.name, func(t *testing.T) {
			rs, env := filter()
			if c.rs != nil {
				rs = c.rs
			}
			if got, err := Simulate(rs, env, c.p); err == nil {
				t.Errorf("no error, but:\n%s", show(got))
			}
		})
	}
}

// pure is the standard library that the package may link: none of it reads a file, the network or the clock.
var pure = map[string]bool{"cmp": true, "errors": true, "iter": true, "math": true, "math/bits": true, "net/netip": true, "runtime": true,
	"slices": true, "strconv": true, "sync": true, "sync/atomic": true, "unicode/utf8": true, "unique": true, "unsafe": true, "weak": true}

// Andaru imports the package, and it reads nothing by itself: it links the standard library only, and no package of ours.
func TestLinksOnlyTheStandardLibrary(t *testing.T) {
	for goos, deps := range boundary.ListDeps(t, false) {
		for _, v := range boundary.Violations("fwsim", deps, []string{boundary.OwnModule + "/fwsim"}, nil) {
			t.Errorf("GOOS=%q: %s", goos, v)
		}
		for _, d := range deps {
			if d := strings.TrimSpace(d); !pure[d] && !strings.HasPrefix(d, "internal/") && !strings.Contains(d, ".") && !strings.Contains(d, "/internal/") {
				t.Errorf("GOOS=%q: links %s", goos, d)
			}
		}
	}
}

// A rule's gateway is judged as the routing table's answer is.
func TestAnEgressGatewayThatIsNotKnown(t *testing.T) {
	for _, g := range []Route{{ID: "gw", Why: "gateway_down"}, {ID: "gw", Kind: RouteForward}} {
		rs, env := filter()
		rs.Egress = []List{{Default: Pass, Rules: []Rule{{ID: "out", Action: Pass, Gateways: []Route{g}}}}}
		got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
		if err != nil {
			t.Fatal(err)
		}
		if last := got.Steps[len(got.Steps)-1]; got.Verdict != VerdictUnknown || last.Rule != "out" || last.Why != cmp.Or(g.Why, WhyRoute) {
			t.Errorf("%+v: the route is not known, but got\n%s", g, show(got))
		}
	}
}

func TestEgressGatewaysWithoutARoute(t *testing.T) {
	up, none, unknown := Route{ID: "up", Kind: RouteForward, Out: "wan2"}, Route{ID: "none", Kind: RouteNone}, Route{ID: "down", Why: "gateway_down"}
	for _, c := range []struct {
		gateways []Route
		want     string
	}{
		{[]Route{none}, "pass out via\nno route"},
		{[]Route{none, none}, "pass out via via\nno route"},
		{[]Route{none, up}, "pass out via via wan2 why=one_of_routes\nunknown"},
		{[]Route{unknown, up}, "pass out via via wan2 why=gateway_down\nunknown"},
	} {
		rs, env := filter()
		rs.Egress = []List{{Default: Pass, Rules: []Rule{{ID: "out", Action: Pass, Gateways: c.gateways}}}}
		check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"),
			"ingress filter pass policy default\nrouting route none gw via wan\negress filter "+c.want+": 10.0.0.20 > 9.9.9.9#443")
	}
}

// No list can follow a choice of routes: which interface it would be for is not known.
func TestAnEgressGatewayIsForTheLastList(t *testing.T) {
	rs, env := filter()
	gateway := List{Default: Pass, Rules: []Rule{{ID: "out", Action: Pass, Gateways: []Route{{ID: "a", Kind: RouteForward, Out: "a"}, {ID: "b", Kind: RouteForward, Out: "b"}}}}}
	rs.Egress = []List{gateway, {Default: Pass}}
	if got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443")); err == nil {
		t.Errorf("no error, but:\n%s", show(got))
	}
	rs.Egress = []List{{Kind: Translation}, gateway}
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
		ingress filter pass policy default
		routing route none gw via wan
		egress translation none  default
		egress filter pass out via a via b
		passed: 10.0.0.20 > 9.9.9.9#443`)
}

func TestAMasqueradeOfTheOtherFamily(t *testing.T) {
	rs, env := filter()
	env.routes["0.0.0.0/0"] = Route{ID: "gw", Kind: RouteForward, Out: "wan", Source: addr("fd00::1")}
	rs.Egress = []List{{Kind: Translation, Rules: []Rule{{ID: "m", Final: true, Translate: &Rewrite{Masquerade: true}}}}}
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
		ingress filter pass policy default
		routing route none gw via wan
		egress translation none m why=translation
		unknown: 10.0.0.20 > 9.9.9.9#443`)
}

// pf's `block return` resets TCP and answers UDP with an ICMP error; the policy decides where a rule only ended the list.
func TestResetAndPolicy(t *testing.T) {
	rs, env := filter(Rule{ID: "r", Action: Reject, Reset: true})
	check(t, rs, env, pkt("lan", "udp", "10.0.0.20", "9.9.9.9:53"), "ingress filter reject r\nrejected: 10.0.0.20 > 9.9.9.9#53")
	rs, env = filter(Rule{ID: "end", Final: true, Assumes: "limit"}, Rule{ID: "never", Action: Pass})
	for _, c := range []struct {
		action Action
		want   string
	}{{Reject, "reject policy default also=[end] assumes=[limit]\nrejected"}, {Drop, "drop policy default also=[end] assumes=[limit]\nblocked"}} {
		rs.Ingress[0].Default = c.action
		check(t, rs, env, pkt("lan", "udp", "10.0.0.20", "9.9.9.9:53"), "ingress filter "+c.want+": 10.0.0.20 > 9.9.9.9#53")
	}
	rs.Ingress[0].Rules[0].Match.Src = []Addrs{at("<held>")}
	if got := check(t, rs, env, pkt("lan", "udp", "10.0.0.20", "9.9.9.9:53"), "ingress filter drop policy default also=[end] assumes=[limit]\nblocked: 10.0.0.20 > 9.9.9.9#53"); got.Steps[0].Sets != nil {
		t.Errorf("the policy asked no set, but got %+v", got.Steps[0].Sets)
	}
	rs.Ingress[0].Default, rs.Ingress[0].Rules[0].SetTag = Reject, "x"
	check(t, rs, env, pkt("lan", "udp", "10.0.0.20", "9.9.9.9:53"), "ingress filter reject policy default also=[end] assumes=[limit]\nrejected: 10.0.0.20 > 9.9.9.9#53")
}

func TestARuleThatMayEndTheList(t *testing.T) {
	rs, env := filter(Rule{ID: "end", Final: true, Match: Match{Dst: []Addrs{at("<loading>")}}}, Rule{ID: "deny", Action: Drop})
	check(t, rs, env, pkt("lan", "udp", "10.0.0.20", "9.9.9.9:53"), "ingress filter none end why=not_loaded\nunknown: 10.0.0.20 > 9.9.9.9#53")
}

// The bounds of a pool that is a network are its first and last address.
func TestAPoolThatIsANetwork(t *testing.T) {
	for _, c := range []struct {
		first, last string
		want        Verdict
	}{{"1.0.0.0", "1.0.0.3", Blocked}, {"1.0.0.0", "1.0.0.2", VerdictUnknown}, {"1.0.0.1", "1.0.0.3", VerdictUnknown}} {
		rs, env := filter()
		rs.Egress = []List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{To: pfx("1.0.0.1/30")}}}},
			{Default: Pass, Rules: []Rule{{ID: "r", Action: Drop, Match: Match{Src: []Addrs{{Any: []Addr{{First: addr(c.first), Last: addr(c.last)}}}}}}}}}
		got, err := Simulate(rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"))
		if err != nil || got.Verdict != c.want {
			t.Errorf("%s-%s: got %v\n%s\nwant verdict %d", c.first, c.last, err, show(got), c.want)
		}
	}
}

func TestADestinationPortThatIsOpen(t *testing.T) {
	rs, env := filter(Rule{ID: "r", Action: Drop, Match: Match{DstPort: port(3001)}})
	rs.Ingress = append([]List{{Kind: Translation, Rules: []Rule{{ID: "t", Final: true, Translate: &Rewrite{Port: Ports{3000, 3009}}}}}}, rs.Ingress...)
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
		ingress translation none t = 10.0.0.20 > 9.9.9.9#3000-3009
		ingress filter none r why=port
		unknown: 10.0.0.20 > 9.9.9.9#3000-3009`)
}

// DNAT is about the destination: a source translation does not count.
func TestASourceTranslationIsNoDNAT(t *testing.T) {
	rs, env := filter()
	rs.Egress = []List{{Kind: Translation, Rules: []Rule{{ID: "snat", Final: true, Translate: &Rewrite{To: pfx("1.1.1.1/32")}}}},
		{Default: Pass, Rules: []Rule{{ID: "dnat", Action: Drop, Match: Match{DNAT: true}}}}}
	check(t, rs, env, pkt("lan", "tcp", "10.0.0.20", "9.9.9.9:443"), `
		ingress filter pass policy default
		routing route none gw via wan
		egress translation none snat = 1.1.1.1 > 9.9.9.9#443
		egress filter pass  default
		passed: 1.1.1.1 > 9.9.9.9#443`)
}
