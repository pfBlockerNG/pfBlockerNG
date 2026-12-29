// Package pfread turns what pf has loaded into the firewall simulator's ruleset (#5138). The numbers in pf's rules are those of
// sys/netpfil/pf/pf.h, and the order of the lists that of pf_test_rule and pf_get_translation.
package pfread

import (
	"cmp"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"path"
	"reflect"
	"slices"
	"strings"

	"go4.org/netipx"

	"github.com/pfBlockerNG/pfBlockerNG/go/fwsim"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/pfnl"
)

// Loaded is pf's main ruleset, the anchors that it steps into, and what the rules depend on.
type Loaded struct {
	Rules   map[uint8][]pfnl.Rule      // by kind: pfnl.Filter, NAT, Binat, RDR
	Anchors map[Anchor][]*pfnl.Ruleset // those of each call that hold rules, in pf's order
	Groups  map[string][]string        // the interface groups and their members
	Addrs   map[string][]netip.Prefix  // the addresses of each interface, in their networks
	Under   map[string]fwsim.Under     // the interface under each of those of route-based IPsec tunnels
	// Stopped: pf filters nothing, as after pfSense's setting that disables all packet filtering (pfctl -d), which keeps the rules.
	Stopped bool
	read    []*pfnl.Ruleset // every ruleset, to tell whether they are still loaded
}

// Anchor is an anchor as a rule of one kind steps into it.
type Anchor struct {
	Kind uint8
	Call string
}

const (
	actPass, actDrop, actNoNAT, actNoBinat, actNoRDR, actMatch = 0, 1, 5, 7, 9, 12
	dirIn, dirOut                                              = 1, 2
	afInet, afInet6                                            = 2, 28
	protoICMP, protoTCP, protoUDP, protoICMP6, protoSCTP       = 1, 6, 17, 58, 132
	synFlag                                                    = 0x02
	routeTo, replyTo                                           = 2, 4
	stateSynproxy                                              = 3
	ifNetwork, ifBroadcast, ifPeer, ifNoAlias                  = 1, 2, 4, 8 // pf's PFI_AFLAG_*
)

// pf's rule_flag.
const (
	returnRST, fragment, returnICMP, returnBoth = 0x1, 0x2, 0x4, 0x8
	ifBound, afTo, once, expired                = 0x10000, 0x200000, 0x400000, 0x800000
)

// A pool's options: its type in the bits of poolTypeMask, and PF_POOL_ENDPI.
const (
	poolNone, poolBitmask, poolRandom, poolSrcHash, poolRoundRobin = 0, 1, 2, 3, 4
	poolTypeMask                                                   = 0x0f
	poolEndpointIndependent                                        = 0x40
)

// How a rule compares a port with its one or two, as pf numbers it (PF_OP_*).
const (
	portAny            = 0
	portStrictlyInside = 1 // without the two
	portEqual          = 2
	portNotEqual       = 3
	portLess           = 4
	portLessOrEqual    = 5
	portGreater        = 6
	portGreaterOrEqual = 7
	portOutside        = 8
	portRange          = 9 // with the two
)

// The sets that Convert names and Holds answers for, beside those of tables and interfaces.
const setNoRoute, setURPFFailed = "no-route", "urpf-failed"

const tftpProxyPort = 6969

// allButICMP is every protocol but ICMP and ICMPv6.
var allButICMP = func() (out []uint8) {
	for p := 1; p <= 255; p++ {
		if p != protoICMP && p != protoICMP6 {
			out = append(out, uint8(p))
		}
	}
	return out
}()

// limits are the fields that limit how many connections a rule takes: the answer assumes that none is reached.
var limits = map[uint16]bool{
	pfnl.FieldMaxStates:          true,
	pfnl.FieldMaxSrcNodes:        true,
	pfnl.FieldMaxSrcStates:       true,
	pfnl.FieldMaxSrcConnRate:     true,
	pfnl.FieldMaxSrcConnRateSecs: true,
	pfnl.FieldMaxSrcConn:         true,
}

// Convert lists pf's rules where pf evaluates them: translation and then filter rules on the way in, and on the way out.
func Convert(l *Loaded) *fwsim.Ruleset {
	if l.Stopped {
		return &fwsim.Ruleset{Under: l.Under}
	}
	c := converter{l, map[string]bool{}}
	for kind := range kinds {
		for _, s := range c.steps(kind) {
			c.tags[s.Tag] = true
		}
	}
	return &fwsim.Ruleset{
		Ingress: []fwsim.List{c.translations(pfnl.RDR, fwsim.Ingress), c.translations(pfnl.Binat, fwsim.Ingress), c.filters(fwsim.Ingress)},
		Egress:  []fwsim.List{c.translations(pfnl.Binat, fwsim.Egress), c.translations(pfnl.NAT, fwsim.Egress), c.filters(fwsim.Egress)},
		Under:   l.Under,
	}
}

type converter struct {
	*Loaded
	tags map[string]bool // that the loaded rules set
}

var kinds = map[uint8]string{pfnl.Filter: "filter", pfnl.NAT: "nat", pfnl.Binat: "binat", pfnl.RDR: "rdr"}

// step is a rule where pf evaluates it.
type step struct {
	*pfnl.Rule
	anchor string // that holds the rule, "" for the main ruleset
	group  string // the anchor, once for each rule that steps into it
}

// id is the rule's kind and number, with the path of its anchor between them: filter/85, rdr/miniupnpd/0.
func (s step) id(kind uint8) string {
	return fmt.Sprintf("%s/%d", path.Join(kinds[kind], s.anchor), s.Nr)
}

// ruleLabel extracts pfSense's human-readable rule description from pf's rule labels, preferring descr= and ignoring metadata labels.
func ruleLabel(labels []string) string {
	first := ""
	for _, l := range labels {
		if l == "" || l == "USER_RULE" {
			continue
		}
		if v, ok := strings.CutPrefix(l, "descr="); ok {
			if v != "" {
				return v
			}
			continue
		}
		if strings.HasPrefix(l, "id:") || strings.HasPrefix(l, "id=") ||
			strings.HasPrefix(l, "s:") || strings.HasPrefix(l, "s=") ||
			strings.HasPrefix(l, "gw:") || strings.HasPrefix(l, "gw=") ||
			strings.HasPrefix(l, "tags:") || strings.HasPrefix(l, "tags=") {
			continue
		}
		if first == "" {
			first = strings.TrimPrefix(l, "USER_RULE: ")
		}
	}
	return first
}

// steps lists the rules of the kind with those of an anchor in the place of the rule that steps into it. One with a condition
// or an effect of its own stays instead, as unknown.
func (c converter) steps(kind uint8) (out []step) {
	for i := range c.Rules[kind] {
		r := &c.Rules[kind][i]
		bare := pfnl.Rule{Nr: r.Nr, Tracker: r.Tracker, Labels: r.Labels, Action: r.Action, AnchorCall: r.AnchorCall}
		if r.AnchorCall == "" || !reflect.DeepEqual(*r, bare) {
			out = append(out, step{Rule: r})
			continue
		}
		for _, rs := range c.Anchors[Anchor{kind, r.AnchorCall}] {
			for j := range rs.Rules {
				out = append(out, step{&rs.Rules[j], rs.Anchor, fmt.Sprintf("%d %s", r.Nr, rs.Anchor)})
			}
		}
	}
	return out
}

func (c converter) filters(at fwsim.Point) fwsim.List {
	l := fwsim.List{Kind: fwsim.Filter, Default: fwsim.Pass, DefaultID: "filter/default"}
	for _, r := range c.steps(pfnl.Filter) {
		rule, ok := c.filter(r, at)
		if !ok {
			continue
		}
		if rule.Action == fwsim.Reject && (r.Proto == 0 || r.Proto == protoICMP || r.Proto == protoICMP6) {
			quiet := rule // pf_return answers ICMP with nothing
			quiet.Action, quiet.Reset = fwsim.Drop, false
			if r.Proto == 0 { // two rules of disjoint protocols, so that a packet matches one, and takes its tag once
				quiet.Match.Proto, rule.Match.Proto = []uint8{protoICMP, protoICMP6}, allButICMP
				l.Rules = append(l.Rules, quiet)
			} else {
				rule = quiet
			}
		}
		l.Rules = append(l.Rules, rule)
	}
	return l
}

// filter is the rule as pf_match_rule sees it at that end, if it can match a new connection there.
func (c converter) filter(r step, at fwsim.Point) (fwsim.Rule, bool) {
	rule, ok := c.common(pfnl.Filter, r, at)
	if !ok {
		return rule, false
	}
	rule.Final, rule.SetTag = r.Quick, r.Tag
	if r.State == stateSynproxy { // the firewall answers the SYN itself
		rule.Unknown = cmp.Or(rule.Unknown, "synproxy")
	}
	if r.TCPFlagOf&synFlag != r.TCPFlags {
		switch r.Proto {
		case protoTCP:
			return rule, false
		case 0: // all but TCP, which a condition cannot say
			rule.Unknown = cmp.Or(rule.Unknown, "tcp_flags")
		}
	}
	switch r.Action {
	case actPass:
		rule.Action = fwsim.Pass
		switch { // pf looks for a state before it asks the rules, and BOUND_IFACE says on which interfaces it finds that
		case r.State == 0:
		case r.Flags&ifBound != 0 && r.RouteKind != replyTo:
			rule.Keeps = fwsim.KeepsHere
		default:
			rule.Keeps = fwsim.KeepsEverywhere
		}
	case actDrop:
		rule.Action = fwsim.Drop
		if r.Flags&(returnRST|returnICMP|returnBoth) != 0 {
			rule.Action, rule.Reset = fwsim.Reject, r.Flags&(returnRST|returnBoth) != 0
		}
	case actMatch:
	default:
		rule.Unknown = cmp.Or(rule.Unknown, "action")
	}
	if len(r.NAT.Targets) > 0 || len(r.RDR.Targets) > 0 {
		rule.Unknown = cmp.Or(rule.Unknown, "pool")
	}
	switch {
	case r.RouteKind == 0 || r.RouteKind == replyTo || r.Action == actDrop: // reply-to is for the answers only
	case r.RouteKind != routeTo || r.Action != actPass:
		rule.Unknown = cmp.Or(rule.Unknown, "route")
	default:
		gw, ok := gateways(r.Rule)
		if !ok {
			rule.Unknown = cmp.Or(rule.Unknown, "route")
		}
		rule.Gateways = gw
	}
	return rule, true
}

// common is what filter and translation rules share: whether the rule applies at that end, its conditions, and why it cannot be told.
func (c converter) common(kind uint8, r step, at fwsim.Point) (rule fwsim.Rule, ok bool) {
	if r.Dir == dirIn && at == fwsim.Egress || r.Dir == dirOut && at == fwsim.Ingress || r.Flags&(fragment|expired) != 0 {
		return rule, false
	}
	rule.ID = r.id(kind)
	rule.Label = ruleLabel(r.Labels)
	m := &rule.Match
	if r.Iface != "" {
		ends := &m.In
		if at == fwsim.Egress {
			ends = &m.Out
		}
		*ends = append(*ends, fwsim.Names{Not: r.IfaceNot, Any: c.members(r.Iface)})
	}
	if r.ReceivedOn != "" {
		m.In = append(m.In, fwsim.Names{Not: r.ReceivedOnNot, Any: c.members(r.ReceivedOn)})
	}
	if r.Tagged != "" {
		// pf's ether rules may set a tag that no rule here sets, as Captive Portal's do, and netlink does not list them: such a rule
		// matches while no rule here has tagged the packet, which replaces the ether rule's tag, to stop the answer as unknown.
		m.Tag = []fwsim.Names{{Not: r.TaggedNot, Any: []string{r.Tagged}}}
		if !r.TaggedNot && !c.tags[r.Tagged] {
			m.Tag = []fwsim.Names{{Any: []string{""}}}
		}
		if !c.tags[r.Tagged] {
			rule.Unknown = "tag"
		}
	}
	m.Family = map[uint8]uint8{afInet: 4, afInet6: 6}[r.Family]
	if r.Proto != 0 {
		m.Proto = []uint8{r.Proto}
	}
	if r.ICMPType != 0 {
		m.ICMPType = []uint8{uint8(r.ICMPType - 1)}
	}
	if r.ICMPCode > 1 { // a message that opens a connection has code 0
		rule.Unknown = cmp.Or(rule.Unknown, "icmp_code")
	}
	src, dst := r.Src, r.Dst
	if r.Action == pfnl.Binat && at == fwsim.Ingress {
		src, dst = r.Dst, pfnl.Endpoint{}
		if len(r.RDR.Targets) > 0 {
			dst.Addr = r.RDR.Targets[0].Addr
		}
	}
	var whySrc, whyDst string
	m.Src, m.SrcPort, whySrc = endpoint(src, r.Family)
	m.Dst, m.DstPort, whyDst = endpoint(dst, r.Family)
	rule.Unknown = cmp.Or(rule.Unknown, whySrc, whyDst)
	if r.AnchorCall != "" {
		rule.Unknown = cmp.Or(rule.Unknown, "anchor")
	}
	if r.anchor != "" { // it may have a table of that name of its own
		for _, side := range slices.Concat(m.Src, m.Dst) {
			for i, a := range side.Any {
				if strings.HasPrefix(a.Set, "<") {
					side.Any[i].Set = r.anchor + a.Set
				}
			}
		}
	}
	if r.Flags&afTo != 0 {
		rule.Unknown = cmp.Or(rule.Unknown, "af_to")
	}
	for _, f := range r.Others {
		if !limits[f] {
			rule.Unknown = cmp.Or(rule.Unknown, fmt.Sprintf("pf_field_%d", f))
		} else {
			rule.Assumes = "pf_limit"
		}
	}
	if r.Flags&once != 0 {
		rule.Assumes = cmp.Or(rule.Assumes, "once") // that the rule has not matched yet
	}
	return rule, true
}

// ifaceAddrs is what pf's dynamic address of an interface or group holds, as pfi_instance_add takes it for each interface: with :network
// the networks, else the addresses as hosts; with :network or :0 no IPv6 link-local address, and with :0 the first of each family. self
// is every interface.
func (l *Loaded) ifaceAddrs(name string, flags uint8) (out []netip.Prefix) {
	names := l.members(name)
	if name == "self" {
		names = slices.Sorted(maps.Keys(l.Addrs))
	}
	for _, n := range names {
		var got4, got6 bool
		for _, p := range l.Addrs[n] {
			a := p.Addr()
			if flags&(ifNetwork|ifNoAlias) != 0 && a.Is6() && a.IsLinkLocalUnicast() {
				continue
			}
			got := &got6
			if a.Is4() {
				got = &got4
			}
			if flags&ifNoAlias != 0 && *got {
				continue
			}
			*got = true
			if flags&ifNetwork == 0 {
				p = netip.PrefixFrom(a, a.BitLen())
			}
			out = append(out, p.Masked())
		}
	}
	return out
}

// members are the interfaces that a name stands for: the interface itself, or those of its group.
func (l *Loaded) members(name string) []string {
	if m, ok := l.Groups[name]; ok {
		return m
	}
	return []string{name}
}

func endpoint(e pfnl.Endpoint, family uint8) (addrs []fwsim.Addrs, p []fwsim.Ports, why string) {
	p, ok := ports(e.PortOp, e.Ports)
	if !ok {
		why = "port"
	}
	a, any, ok := address(e.Addr, family)
	switch {
	case !ok:
		why = cmp.Or(why, "address")
	case any && !e.Not:
	case any:
		addrs = []fwsim.Addrs{{}}
	default:
		addrs = []fwsim.Addrs{{Not: e.Not, Any: a}}
	}
	return addrs, p, why
}

// address is what an address of a rule holds; any is for all addresses.
func address(a pfnl.Addr, family uint8) (out []fwsim.Addr, any bool, ok bool) {
	switch a.Type {
	case pfnl.AddrWithMask:
		if a.Mask == ([16]byte{}) {
			return nil, true, true
		}
		p, ok := a.Prefix(family)
		if !ok || family != afInet && family != afInet6 {
			return nil, false, false
		}
		return []fwsim.Addr{{First: p.Masked().Addr(), Last: netipx.PrefixLastIP(p)}}, false, true
	case pfnl.AddrNoRoute:
		return []fwsim.Addr{{Set: setNoRoute}}, false, true
	case pfnl.AddrIface:
		name := "(" + a.Name
		for _, f := range []struct {
			flag uint8
			name string
		}{{ifNetwork, ":network"}, {ifBroadcast, ":broadcast"}, {ifPeer, ":peer"}, {ifNoAlias, ":0"}} {
			if a.IfaceFlags&f.flag != 0 {
				name += f.name
			}
		}
		return []fwsim.Addr{{Set: name + ")"}}, false, true
	case pfnl.AddrTable:
		return []fwsim.Addr{{Set: "<" + a.Name + ">"}}, false, true
	case pfnl.AddrURPFFailed:
		return []fwsim.Addr{{Set: setURPFFailed}}, false, true
	case pfnl.AddrRange:
		first, ok1 := addrOf(a.Addr, family)
		lastA, ok2 := addrOf(a.Mask, family)
		return []fwsim.Addr{{First: first, Last: lastA}}, false, ok1 && ok2
	case pfnl.AddrNone:
		return nil, false, true
	}
	return nil, false, false
}

func addrOf(b [16]byte, family uint8) (netip.Addr, bool) {
	switch family {
	case afInet:
		return netip.AddrFrom4([4]byte(b[:4])), true
	case afInet6:
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// ports is the ports that pf_match_port takes for the operator. pf has no port 0 in a connection, so the ranges start at 1.
func ports(op uint8, p pfnl.PortPair) ([]fwsim.Ports, bool) {
	const maxPort = math.MaxUint16
	a, b := int(p.First), int(p.Last)
	type span struct{ first, last int }
	var spans []span
	switch op {
	case portAny:
		return nil, true
	case portStrictlyInside:
		spans = []span{{a + 1, b - 1}}
	case portEqual:
		spans = []span{{a, a}}
	case portNotEqual:
		spans = []span{{0, a - 1}, {a + 1, maxPort}}
	case portLess:
		spans = []span{{0, a - 1}}
	case portLessOrEqual:
		spans = []span{{0, a}}
	case portGreater:
		spans = []span{{a + 1, maxPort}}
	case portGreaterOrEqual:
		spans = []span{{a, maxPort}}
	case portOutside:
		spans = []span{{0, a - 1}, {b + 1, maxPort}}
	case portRange:
		spans = []span{{a, b}}
	default:
		return nil, false
	}
	out := []fwsim.Ports{}
	for _, s := range spans {
		if first, last := max(s.first, 1), min(s.last, maxPort); first <= last {
			out = append(out, fwsim.Ports{First: uint16(first), Last: uint16(last)})
		}
	}
	return out, true
}

// gateways are the targets of a route-to, of which pf picks one: the first, or with a pool type any.
func gateways(r *pfnl.Rule) (out []fwsim.Route, ok bool) {
	targets := r.Route.Targets
	if r.Route.Opts&poolTypeMask == poolNone && len(targets) > 0 {
		targets = targets[:1]
	}
	for _, t := range targets {
		p, isNet := t.Addr.Prefix(r.Family)
		if t.Addr.Type != pfnl.AddrWithMask || !isNet || p.Bits() != p.Addr().BitLen() || r.Family != afInet && r.Family != afInet6 {
			return nil, false
		}
		out = append(out, fwsim.Route{ID: p.Addr().String(), Kind: fwsim.RouteForward, Out: t.Iface, NextHop: p.Addr()})
	}
	return out, len(out) > 0
}

func (c converter) translations(kind uint8, at fwsim.Point) fwsim.List {
	l := fwsim.List{Kind: fwsim.Translation}
	for _, r := range c.steps(kind) {
		l.Rules = append(l.Rules, c.translation(kind, r, at)...)
	}
	return l
}

// translation is the rule as pf_match_translation sees it, and what pf_get_transaddr makes of the packet. pf keeps SCTP's ports, so a
// rule that changes the port of all protocols becomes two.
func (c converter) translation(kind uint8, r step, at fwsim.Point) []fwsim.Rule {
	rule, ok := c.common(kind, r, at)
	if !ok {
		return nil
	}
	rule.Final, rule.SetTag = true, r.Tag // pf_match_translation_rule tags at the match, a no rule's too
	// Until FreeBSD fe96610ba943 the first match decided, then the last, and since b5219c068fbc none after the anchors of that call.
	rule.Group = r.group
	switch {
	case r.Action == actNoNAT || r.Action == actNoBinat || r.Action == actNoRDR:
		return []fwsim.Rule{rule}
	case r.Action != kind:
		rule.Unknown = cmp.Or(rule.Unknown, "action")
	case len(r.NAT.Targets) > 0 || len(r.Route.Targets) > 0:
		rule.Unknown = cmp.Or(rule.Unknown, "pool")
	case r.RDR.MapE:
		rule.Unknown = cmp.Or(rule.Unknown, "map_e")
	}
	if rule.Unknown != "" {
		return []fwsim.Rule{rule}
	}
	rw, why := c.rewrite(kind, r.Rule, at)
	if rule.Unknown = why; why != "" {
		return []fwsim.Rule{rule}
	}
	rule.Translate, rule.SkipFilter = rw, r.NatPass
	var first []fwsim.Rule
	if kind == pfnl.NAT && r.RDR.Opts&poolEndpointIndependent != 0 && (r.Proto == 0 || r.Proto == protoUDP) {
		udp := rule // pf reuses a UDP mapping of the source, which the answer assumes it has not
		udp.Match.Proto, udp.Assumes = []uint8{protoUDP}, cmp.Or(rule.Assumes, "endpoint_independent")
		if r.Proto == protoUDP {
			return []fwsim.Rule{udp}
		}
		first = []fwsim.Rule{udp}
	}
	if rw.Port == (fwsim.Ports{}) || r.Proto != 0 && r.Proto != protoSCTP {
		return append(first, rule)
	}
	sctp := rule
	sctp.Match.Proto = []uint8{protoSCTP}
	kept := *rw
	kept.Port, kept.PortFrom = fwsim.Ports{}, 0
	sctp.Translate = &kept
	if r.Proto == protoSCTP {
		return []fwsim.Rule{sctp}
	}
	return append(first, sctp, rule)
}

func (c converter) rewrite(kind uint8, r *pfnl.Rule, at fwsim.Point) (*fwsim.Rewrite, string) {
	pool := r.RDR
	rw := &fwsim.Rewrite{}
	if kind == pfnl.Binat {
		// Both ways only the network changes: to the target on the way out, back to the source on the way in.
		target, ok := c.network(pool.Targets, r.Family)
		source, ok2 := c.network([]pfnl.Target{{Addr: r.Src.Addr, Family: r.Family}}, r.Family)
		if !ok || !ok2 {
			return nil, "pool"
		}
		rw.To, rw.KeepHost = []netip.Prefix{target}, true
		if at == fwsim.Ingress {
			rw.To = []netip.Prefix{source}
		}
		return rw, ""
	}
	to, keepHost, ok := c.targets(pool, r.Family)
	if !ok {
		return nil, "pool"
	}
	lo, hi := pool.Ports.First, pool.Ports.Last
	// pfSense's proxies on the loopback open another connection: its reflection's, tagged PFREFLECT, and tftp-proxy.
	if kind == pfnl.RDR && (r.Tag == "PFREFLECT" || lo == tftpProxyPort) &&
		slices.ContainsFunc(to, func(n netip.Prefix) bool { return n.Addr().IsLoopback() }) {
		return nil, "proxy"
	}
	rw.To, rw.KeepHost = to, keepHost
	switch {
	case kind == pfnl.NAT && lo == 0 && hi != 0:
		return nil, "port"
	case kind == pfnl.NAT && (lo != 0 || hi != 0):
		if hi == 0 {
			hi = lo
		}
		rw.Port = fwsim.Ports{First: min(lo, hi), Last: max(lo, hi)}
	case kind == pfnl.RDR && hi != 0:
		if r.Dst.Ports.First == 0 {
			return nil, "port"
		}
		rw.Port, rw.PortFrom = fwsim.Ports{First: lo, Last: hi}, r.Dst.Ports.First
	case kind == pfnl.RDR && lo != 0:
		rw.Port = fwsim.Ports{First: lo, Last: lo}
	}
	return rw, ""
}

// targets is what pf_map_addr picks from: the address of the first target, with the bitmask type its network keeping the host, with
// the random and hash types any address of the first target's network, and round robin all targets.
func (c converter) targets(pool pfnl.Pool, family uint8) (to []netip.Prefix, keepHost bool, ok bool) {
	kind, targets := pool.Opts&poolTypeMask, pool.Targets
	if kind != poolRoundRobin && len(targets) > 0 {
		targets = targets[:1]
	}
	for _, t := range targets {
		nets, ok := c.target(t, family)
		if !ok {
			return nil, false, false
		}
		switch kind {
		case poolNone:
			for i, n := range nets {
				nets[i] = netip.PrefixFrom(n.Addr(), n.Addr().BitLen())
			}
		case poolBitmask:
			if len(nets) != 1 {
				return nil, false, false
			}
			keepHost = true
		case poolRandom, poolSrcHash, poolRoundRobin:
		default:
			return nil, false, false
		}
		to = append(to, nets...)
	}
	return to, keepHost, len(to) > 0
}

// target is the networks of one target. An interface's are its addresses, as hosts: pf_map_addr takes them from the interface's
// table, which holds the networks only with :network.
//
// shortcut: of an interface with several addresses, a pool without a type takes the first that pf knows, which may not be the first
// here; all are listed, as if pf picked one. Upgrade when pf tells which is first.
func (c converter) target(t pfnl.Target, family uint8) ([]netip.Prefix, bool) {
	if t.Family != 0 && t.Family != family || family != afInet && family != afInet6 {
		return nil, false
	}
	switch t.Addr.Type {
	case pfnl.AddrWithMask:
		p, ok := t.Addr.Prefix(family)
		return []netip.Prefix{p}, ok
	case pfnl.AddrIface:
		if t.Addr.IfaceFlags&(ifBroadcast|ifPeer) != 0 { // not read from the interfaces
			return nil, false
		}
		var out []netip.Prefix
		for _, p := range c.ifaceAddrs(t.Addr.Name, t.Addr.IfaceFlags) {
			if p.Addr().Is4() == (family == afInet) {
				out = append(out, p)
			}
		}
		return out, len(out) > 0
	}
	return nil, false
}

// network is the one network of a binat's side: an address with its mask, or an interface's one address, which pf takes with its mask
// (pfid_mask4), a host's unless :network.
func (c converter) network(targets []pfnl.Target, family uint8) (netip.Prefix, bool) {
	if len(targets) == 0 {
		return netip.Prefix{}, false
	}
	nets, ok := c.target(targets[0], family)
	if !ok || len(nets) != 1 {
		return netip.Prefix{}, false
	}
	return nets[0], true
}
