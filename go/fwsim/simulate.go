package fwsim

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"
)

const tcp, icmp, icmp6 = 6, 1, 58

func hasPorts(proto uint8) bool { return proto == tcp || proto == 17 || proto == 132 }

// Simulate says what the ruleset does with the packet. A packet to the firewall passes Ingress, the routing and Local; one through it
// Ingress, the routing, Forward and Egress; its own the routing, Output and Egress. The error is for a packet or a ruleset that cannot be.
func Simulate(rs *Ruleset, env Env, p Packet) (Result, error) {
	if err := cmp.Or(checkPacket(p), checkRuleset(rs)); err != nil {
		return Result{}, err
	}
	r := &run{env: env, p: p, is4: p.Src.Addr.Is4()}
	done := !p.FromFirewall && r.point(Ingress, rs.Ingress) || r.routing()
	switch {
	case done:
	case r.route.Kind == RouteLocal:
		done = r.point(Local, rs.Local)
	case p.FromFirewall:
		done = r.point(Output, rs.Output) || r.point(Egress, rs.Egress)
	default:
		done = r.point(Forward, rs.Forward) || r.point(Egress, rs.Egress)
	}
	if !done {
		r.verdict = Passed
	}
	return Result{Verdict: r.verdict, Steps: r.steps, After: r.p}, nil
}

func checkPacket(p Packet) error {
	src, dst := p.Src.Addr, p.Dst.Addr
	one := func(p Ports) bool { return p.First != 0 && p.First == p.Last }
	switch {
	case p.FromFirewall != (p.In == ""):
		return errors.New("fwsim: a packet comes from an interface or from the firewall")
	case !src.IsValid() || !dst.IsValid() || p.Src.Among != nil || p.Dst.Among != nil:
		return errors.New("fwsim: a packet has a source and a destination address")
	case src.Is4() != dst.Is4() || src.Is4In6() || dst.Is4In6() || src.Zone() != "" || dst.Zone() != "":
		return errors.New("fwsim: the addresses are of one family, not mapped and without a zone")
	case p.Proto == 0:
		return errors.New("fwsim: a packet has a protocol")
	case hasPorts(p.Proto) && (!one(p.Dst.Port) || p.Src.Port != Ports{} && !one(p.Src.Port)):
		return errors.New("fwsim: the protocol needs one destination port, and takes one source port")
	case !hasPorts(p.Proto) && (p.Src.Port != Ports{} || p.Dst.Port != Ports{}):
		return errors.New("fwsim: the protocol has no ports")
	case (p.Proto == icmp || p.Proto == icmp6) != (p.ICMP != nil):
		return errors.New("fwsim: ICMP has a type, and other protocols have none")
	case p.Proto == icmp && !src.Is4() || p.Proto == icmp6 && src.Is4():
		return errors.New("fwsim: ICMP is for IPv4 and ICMPv6 for IPv6")
	}
	return nil
}

func checkRuleset(rs *Ruleset) error {
	for i, lists := range [][]List{rs.Ingress, rs.Egress, rs.Local, rs.Forward, rs.Output} {
		for j, l := range lists {
			if l.Kind == Filter && l.Default == None {
				return errors.New("fwsim: a filter list has a default")
			}
			if (i == 1 && j < len(lists)-1 || i > 1) && slices.ContainsFunc(l.Rules, func(r Rule) bool { return len(r.Gateways) > 0 }) {
				return errors.New("fwsim: only rules at Ingress and in the last list of Egress have gateways")
			}
		}
	}
	return nil
}

// run is one simulation: the packet as it is now, what later steps need of earlier ones, and the steps so far.
type run struct {
	env      Env
	p        Packet
	is4      bool // the family, which no translation changes
	tag      string
	dnat     bool
	route    Route
	gateways []Route // of the rule gateway, for the routing
	gateway  string
	steps    []Step
	verdict  Verdict
}

// step adds the step and says whether it ends the path.
func (r *run) step(s Step) (done bool) {
	s.After = r.p
	r.steps = append(r.steps, s)
	switch {
	case s.Why != "":
		r.verdict = VerdictUnknown
	case s.Action == Drop:
		r.verdict = Blocked
	case s.Action == Reject:
		r.verdict = Rejected
	default:
		return false
	}
	return true
}

func (r *run) point(at Point, lists []List) (done bool) {
	var translated, skipFilter bool
	for i := range lists {
		l := &lists[i]
		if l.Kind == Translation && translated || l.Kind == Filter && skipFilter {
			continue
		}
		if r.list(at, l, &translated, &skipFilter) {
			return true
		}
	}
	return false
}

func (r *run) list(at Point, l *List, translated, skipFilter *bool) (done bool) {
	s := Step{Point: at, Kind: StepFilter}
	if l.Kind == Translation {
		s.Kind = StepTranslation
	}
	unknown := func(rule *Rule, why string) bool {
		return r.step(Step{Point: at, Kind: s.Kind, Rule: rule.ID, Why: why, Also: s.Also})
	}
	apply := func(rule *Rule) (why string) {
		if rule.Translate == nil {
			return ""
		}
		changed, why := r.translate(rule.Translate)
		if why == "" && l.Kind == Translation {
			*translated = true
		}
		*skipFilter = *skipFilter || rule.SkipFilter && changed
		return why
	}

	var by *Rule // what decided; or, without an action, what ended the list or translated
	var sets []InSet
	for i := range l.Rules {
		rule := &l.Rules[i]
		is, why, asked := r.match(&rule.Match)
		if is == No {
			continue
		}
		if is == Yes {
			why = rule.Unknown
		} else if rule.Action == None && !rule.Final && rule.SetTag == "" && rule.Translate == nil && rule.Unknown == "" {
			continue
		}
		if why != "" {
			return unknown(rule, why)
		}
		if rule.SetTag != "" {
			r.tag = rule.SetTag
		}
		if rule.Action == None {
			if why := apply(rule); why != "" {
				return unknown(rule, why)
			}
		}
		effect := rule.SetTag != "" || rule.Action == None && rule.Translate != nil
		switch {
		case rule.Action != None, by == nil && (rule.Final || rule.Translate != nil):
			if by != nil && (by.SetTag != "" || by.Action == None && by.Translate != nil) {
				s.Also = append(s.Also, by.ID)
			}
			by, sets = rule, asked
		case effect:
			s.Also = append(s.Also, rule.ID)
		}
		if rule.Final {
			break
		}
	}

	// A rule that only ended the list does not stand in for a policy that blocks.
	if by == nil || by.Action == None && l.Default != None && l.Default != Pass {
		s.Action, s.Rule, s.Default = l.Default, l.DefaultID, true
		return r.step(s)
	}
	s.Action, s.Rule, s.Sets = by.Action, by.ID, sets
	s.Reset = by.Action == Reject && by.Reset && r.p.Proto == tcp
	if by.Assumes != "" {
		s.Assumes = []string{by.Assumes}
	}
	if by.Action == Pass {
		if why := apply(by); why != "" {
			return unknown(by, why)
		}
		if len(by.Gateways) > 0 && at == Ingress {
			r.gateways, r.gateway = by.Gateways, by.ID
		} else if len(by.Gateways) > 0 {
			s.Routes = by.Gateways
			for _, g := range by.Gateways {
				s.Why = cmp.Or(s.Why, whyNot(g))
			}
		}
	}
	return r.step(s)
}

// routing sets the route: that of a rule at Ingress, also for the firewall's own address, else the platform's.
func (r *run) routing() (done bool) {
	s := Step{Point: Routing, Kind: StepRoute}
	switch {
	case len(r.gateways) > 0:
		s.Rule, s.Routes = r.gateway, r.gateways
		if len(r.gateways) > 1 {
			s.Why = WhyOneOf
			return r.step(s)
		}
	case !r.p.Dst.Addr.IsValid():
		s.Why = WhyAddress
		return r.step(s)
	default:
		route := r.env.Route(r.p)
		s.Rule, s.Routes = route.ID, []Route{route}
	}
	r.route = s.Routes[0]
	switch {
	case r.route.Kind == RouteNone:
		r.step(s)
		r.verdict = NoRoute
		return true
	case r.route.Kind == RouteLocal && r.p.FromFirewall:
		s.Why = WhyToItself
	default:
		s.Why = whyNot(r.route)
	}
	return r.step(s)
}

// whyNot is why a route does not say where the packet goes, "" when it does.
func whyNot(g Route) string {
	if g.Kind == RouteUnknown || g.Kind == RouteForward && g.Out == "" {
		return cmp.Or(g.Why, WhyRoute)
	}
	return ""
}

// match is whether all conditions hold. One that does not settles it; else one that cannot tell makes the answer Maybe, with its code.
func (r *run) match(m *Match) (is Truth, why string, asked []InSet) {
	is = Yes
	and := func(t Truth, w string) bool {
		if t == Maybe && is == Yes {
			is, why = Maybe, w
		} else if t == No {
			is = No
		}
		return is != No
	}
	p := &r.p
	ported := hasPorts(p.Proto)
	ok := (m.Family == 0 || (m.Family == 4) == r.is4) &&
		(m.Proto == nil || slices.Contains(m.Proto, p.Proto)) &&
		(m.ICMP == nil || p.ICMP != nil && slices.ContainsFunc(m.ICMP, func(i ICMPMatch) bool {
			return i.Type == p.ICMP.Type && (!i.HasCode || i.Code == p.ICMP.Code)
		})) &&
		(!m.DNAT || r.dnat) &&
		named(m.In, p.In) && named(m.Out, r.route.Out) && named(m.Tag, r.tag) &&
		(m.SrcPort == nil || ported && and(inPorts(m.SrcPort, p.Src.Port), WhySourcePort)) &&
		(m.DstPort == nil || ported && and(inPorts(m.DstPort, p.Dst.Port), WhyPort))
	if !ok {
		return No, "", nil
	}
	for _, side := range []struct {
		conds []Addrs
		e     Endpoint
	}{{m.Src, p.Src}, {m.Dst, p.Dst}} {
		for _, c := range side.conds {
			t, w, sets := r.inAddrs(c, side.e)
			if asked = append(asked, sets...); !and(t, w) {
				return No, "", nil
			}
		}
	}
	return is, why, asked
}

func named(conds []Names, name string) bool {
	return !slices.ContainsFunc(conds, func(c Names) bool { return slices.Contains(c.Any, name) == c.Not })
}

// inPorts is whether the port, or every port it may be, is one of them.
func inPorts(list []Ports, p Ports) Truth {
	if p == (Ports{}) {
		p = Ports{1, 65535}
	}
	is := No
	for _, x := range list {
		if x.First <= p.First && p.Last <= x.Last {
			return Yes
		}
		if x.First <= p.Last && p.First <= x.Last {
			is = Maybe
		}
	}
	return is
}

func (r *run) inAddrs(c Addrs, e Endpoint) (is Truth, why string, asked []InSet) {
	is = No
	for _, a := range c.Any {
		t, w := inRange(a, e), WhyAddress
		if a.Set != "" {
			t = Maybe
			if e.Addr.IsValid() {
				h := r.env.Holds(a.Set, e.Addr, r.p.In)
				asked = append(asked, InSet{a.Set, e.Addr, h})
				t, w = h.Is, cmp.Or(h.Why, WhySet)
			}
		}
		if t == Yes {
			is = Yes
			break
		}
		if t == Maybe && is == No {
			is, why = Maybe, w
		}
	}
	if c.Not && is != Maybe {
		is = No + Yes - is
	}
	return is, why, asked
}

// inRange is whether the address, or every address it may be, is in the range. Compare puts every IPv4 address before the IPv6 ones.
func inRange(a Addr, e Endpoint) Truth {
	if e.Addr.IsValid() {
		if a.First.Compare(e.Addr) <= 0 && e.Addr.Compare(a.Last) <= 0 {
			return Yes
		}
		return No
	}
	var all, some = len(e.Among) > 0, len(e.Among) == 0
	for _, n := range e.Among {
		first, last := n.Masked().Addr(), lastAddr(n)
		all = all && a.First.Compare(first) <= 0 && last.Compare(a.Last) <= 0
		some = some || a.First.Compare(last) <= 0 && first.Compare(a.Last) <= 0
	}
	switch {
	case all:
		return Yes
	case some:
		return Maybe
	}
	return No
}

func lastAddr(n netip.Prefix) netip.Addr {
	b := n.Addr().AsSlice()
	for i := n.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// translate changes both sides or, when it gives a code, none.
func (r *run) translate(t *Translate) (changed bool, why string) {
	p := r.p
	for _, side := range []struct {
		rw *Rewrite
		e  *Endpoint
	}{{t.Src, &p.Src}, {t.Dst, &p.Dst}} {
		if side.rw != nil && !r.rewrite(side.rw, side.e) {
			return false, WhyTranslation
		}
	}
	same := func(a, b Endpoint) bool {
		return a.Addr == b.Addr && slices.Equal(a.Among, b.Among) && a.Port == b.Port
	}
	dst := !same(p.Dst, r.p.Dst)
	changed = dst || !same(p.Src, r.p.Src)
	r.dnat = r.dnat || dst
	r.p = p
	return changed, ""
}

// rewrite is false for a translation that does not fit the packet.
func (r *run) rewrite(rw *Rewrite, e *Endpoint) bool {
	switch {
	case rw.Masquerade:
		if a := r.route.Source; a.IsValid() && a.Is4() != r.is4 {
			return false
		}
		e.Addr, e.Among = r.route.Source, nil
	case rw.To != nil:
		if len(rw.To) == 0 || slices.ContainsFunc(rw.To, func(n netip.Prefix) bool { return n.Addr().Is4() != r.is4 }) {
			return false
		}
		switch to := rw.To[0]; {
		case rw.KeepHost && (len(rw.To) > 1 || !e.Addr.IsValid()):
			return false
		case rw.KeepHost:
			e.Addr = keepHost(to, e.Addr)
		case len(rw.To) == 1 && to.IsSingleIP():
			e.Addr, e.Among = to.Addr(), nil
		default:
			e.Addr, e.Among = netip.Addr{}, rw.To
		}
	}
	if rw.Port == (Ports{}) || !hasPorts(r.p.Proto) {
		return true
	}
	if old := e.Port; rw.PortFrom != 0 && old.First == old.Last && old.First >= rw.PortFrom && rw.Port.First <= rw.Port.Last {
		n := uint32(rw.Port.First) + uint32(old.First-rw.PortFrom)%(uint32(rw.Port.Last-rw.Port.First)+1)
		e.Port = Ports{uint16(n), uint16(n)}
		return true
	}
	e.Port = rw.Port
	return rw.PortFrom == 0
}

// keepHost is the address with its network replaced.
func keepHost(to netip.Prefix, a netip.Addr) netip.Addr {
	n, h := to.Addr().AsSlice(), a.AsSlice()
	for i := range n {
		mask := byte(0xff)
		if bits := to.Bits() - i*8; bits < 8 {
			mask <<= 8 - max(bits, 0)
		}
		n[i] = n[i]&mask | h[i]&^mask
	}
	out, _ := netip.AddrFromSlice(n)
	return out
}
