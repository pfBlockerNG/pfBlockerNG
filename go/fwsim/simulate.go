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
	r := &run{env: env, p: p, is4: p.Src.Addr.Is4(), dnat: No, under: rs.Under}
	done := !p.FromFirewall && r.ingress(rs.Ingress) || r.routing()
	switch {
	case done:
	case r.route.Kind == RouteLocal:
		done = r.point(Local, rs.Local)
	case p.FromFirewall:
		done = r.point(Output, rs.Output) || r.egress(rs.Egress)
	default:
		done = r.point(Forward, rs.Forward) || r.egress(rs.Egress)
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
	case (p.Proto == icmp || p.Proto == icmp6) != (p.ICMPType != 0):
		return errors.New("fwsim: ICMP has a type, and other protocols have none")
	case p.Proto == icmp && !src.Is4() || p.Proto == icmp6 && src.Is4():
		return errors.New("fwsim: ICMP is for IPv4 and ICMPv6 for IPv6")
	}
	return nil
}

func checkRuleset(rs *Ruleset) error {
	for at, lists := range [...][]List{Ingress: rs.Ingress, Local: rs.Local, Forward: rs.Forward, Output: rs.Output, Egress: rs.Egress} {
		for i, l := range lists {
			if l.Kind > Translation || l.Default > Reject {
				return errors.New("fwsim: a list is a filter or a translation list, with a default of the model")
			}
			if (l.Kind == Filter) != (l.Default != None) {
				return errors.New("fwsim: a filter list has a default, and a translation list none")
			}
			for _, rule := range l.Rules {
				if err := cmp.Or(checkRule(&rule, Point(at), l.Kind), checkMatch(&rule.Match)); err != nil {
					return err
				}
				if rule.Action > Reject {
					return errors.New("fwsim: a rule's action is one of the model")
				}
				if len(rule.Match.Out) > 0 && (Point(at) == Ingress || Point(at) == Local) {
					return errors.New("fwsim: the egress interface is known only after the routing, and not for the firewall")
				}
				if len(rule.Gateways) > 0 && Point(at) == Egress && i < len(lists)-1 {
					return errors.New("fwsim: at Egress only the last list has gateways")
				}
			}
		}
	}
	return nil
}

func checkRule(rule *Rule, at Point, kind Kind) error {
	ends := at == Ingress || at == Egress
	if len(rule.Gateways) > 0 && (!ends || kind != Filter || rule.Action != Pass ||
		slices.ContainsFunc(rule.Gateways, func(g Route) bool { return g.Kind == RouteLocal })) {
		return errors.New("fwsim: gateways are for a filter rule that passes, at Ingress or Egress, and not the firewall")
	}
	if kind == Translation && rule.Action != None && !rule.Final {
		return errors.New("fwsim: in a translation list the first rule with an action decides, so it is final")
	}
	if rule.Group != "" && (kind != Translation || !rule.Final) {
		return errors.New("fwsim: a group is of final rules in a translation list")
	}
	rw := rule.Translate
	switch {
	case rw == nil:
	case !ends || kind != Translation || !rule.Final || rule.Action != None:
		return errors.New("fwsim: a translation is in a translation list at Ingress or Egress, final and without an action")
	case rw.Masquerade && at == Ingress:
		return errors.New("fwsim: a masquerade is for the source")
	case rw.Masquerade && (rw.To != nil || rw.KeepHost):
		return errors.New("fwsim: a masquerade takes the route's address, instead of To")
	case rw.KeepHost && len(rw.To) != 1 || slices.ContainsFunc(rw.To, func(n netip.Prefix) bool { return !n.IsValid() || n.Addr().Is4In6() }):
		return errors.New("fwsim: a translation is to valid networks, and to one when the host stays")
	case rw.Port.First > rw.Port.Last || rw.Port.First == 0 && rw.Port != Ports{} || rw.PortFrom != 0 && (at == Egress || rw.Port == Ports{}):
		return errors.New("fwsim: a range of ports does not end before it starts, and only a destination port keeps its distance, in a range")
	}
	return nil
}

func checkMatch(m *Match) error {
	if m.Family != 0 && m.Family != 4 && m.Family != 6 {
		return errors.New("fwsim: a family is 4, 6 or 0")
	}
	for _, c := range slices.Concat(m.Src, m.Dst) {
		if slices.ContainsFunc(c.Any, func(a Addr) bool {
			return a.Set == "" && (!a.First.IsValid() || !a.Last.IsValid() || a.First.Is4() != a.Last.Is4())
		}) {
			return errors.New("fwsim: a condition on an address has a set, or a first and a last address of one family")
		}
	}
	return nil
}

// run is one simulation: the packet as it is now, what later steps need of earlier ones, and the steps so far.
type run struct {
	env        Env
	p          Packet
	is4        bool // the family, which no translation changes
	tag        string
	dnat       Truth
	route      Route
	under      map[string]Under
	keeps      Keeps  // of the rule that passed the last point
	changed    Truth  // whether a translation of the last point changed the packet
	redirected bool   // whether the rule that passed the last point sent the packet to a gateway of its own
	iface      string // that the rules are for, as a set may ask
	gateway    *Rule  // of Ingress, whose Gateways are the route
	steps      []Step
	verdict    Verdict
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

// ingress is Ingress, for the interface under that of the packet when the rules see it there.
func (r *run) ingress(lists []List) (done bool) {
	own := r.p.In
	under := r.under[own]
	if under.WhyIn != "" && len(lists) > 0 {
		return r.step(Step{Point: Ingress, Kind: StepFilter, Why: under.WhyIn})
	}
	r.p.In = cmp.Or(under.In, own)
	defer func() { r.p.In = own }()
	return r.point(Ingress, lists)
}

// egress is Egress, and then again for the interface under that of the route, if there is one.
func (r *run) egress(lists []List) (done bool) {
	if r.point(Egress, lists) {
		return true
	}
	stop := func(why string) bool { return r.step(Step{Point: Egress, Kind: StepFilter, Why: why}) }
	under, first, changed := r.under[r.route.Out], r.keeps, r.changed
	switch {
	case under.WhyOut != "":
		return stop(under.WhyOut)
	case under.Out == "":
		return false
	case first == KeepsEverywhere && changed == Maybe:
		return stop(WhyMayNotChange)
	case first == KeepsEverywhere && changed == No:
		// what is kept has the gateway of either end, and sends the packet there over and over
		return (r.redirected || r.gateway != nil) && stop(WhyPassedTwice)
	}
	own := r.p.In
	r.p.In, r.route = under.Out, Route{Kind: RouteForward, Out: under.Out}
	defer func() { r.p.In = own }()
	if r.point(Egress, lists) {
		return true
	}
	// a gateway back into a tunnel sends the packet there over and over; and each keeps it as its translation left it, in one place
	return (r.redirected && r.under[r.route.Out].Out != "" || changed != No && first != KeepsHere && r.keeps == KeepsEverywhere && r.changed != Yes) && stop(WhyPassedTwice)
}

func (r *run) point(at Point, lists []List) (done bool) {
	r.keeps, r.changed, r.redirected = KeepsNothing, No, false
	if r.iface = r.p.In; at == Output || at == Egress {
		r.iface = r.route.Out
	}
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
	var acted []*Rule // that set a tag, or ended the list without an action
	// finish adds the step for the rule, or for the default when it is nil.
	finish := func(rule *Rule) bool {
		for _, t := range acted {
			if t != rule {
				s.Also = append(s.Also, t.ID)
				s.assume(t)
			}
		}
		if rule != nil {
			s.Rule = rule.ID
			s.Label = rule.Label
			s.assume(rule)
		}
		return r.step(s)
	}

	var by *Rule // what decided; or, without an action, what ended the list or its group
	for i := range l.Rules {
		rule := &l.Rules[i]
		grouped := by != nil && by.Group != "" // a match in a group, which ended that group alone
		if grouped && rule.Group == by.Group {
			continue
		}
		is, why, asked := r.match(&rule.Match)
		if is == No || rule.Action == None && !rule.Final && rule.SetTag == "" && rule.Unknown == "" {
			continue
		}
		if grouped {
			s.Why = WhyOrder
			return finish(by)
		}
		if why = cmp.Or(why, rule.Unknown); why != "" {
			s.Why, s.Sets = why, asked
			return finish(rule)
		}
		if rule.SetTag != "" {
			r.tag = rule.SetTag
		}
		if rule.SetTag != "" || rule.Action == None && rule.Final {
			acted = append(acted, rule)
		}
		if rule.Action != None || rule.Final && by == nil {
			by, s.Sets = rule, asked
		}
		if rule.Final && rule.Group == "" {
			break
		}
	}

	// A rule that only ended the list does not stand in for a policy that blocks.
	if by == nil || by.Action == None && l.Default != None && l.Default != Pass {
		s.Action, s.Rule, s.Default, s.Sets = l.Default, l.DefaultID, true, nil
		r.keeps = KeepsNothing
		return finish(nil)
	}
	s.Action = by.Action
	s.Reset = by.Action == Reject && by.Reset && r.p.Proto == tcp
	switch {
	case by.Translate != nil:
		changed, why := r.translate(at, by.Translate)
		r.changed = changed
		if s.Why = why; by.SkipFilter && changed == Maybe {
			s.Why = cmp.Or(why, WhyMayNotChange)
		}
		if by.Translate.Masquerade && !r.route.Source.IsValid() {
			s.Assumes = append(s.Assumes, AssumesSource)
		}
		*translated, *skipFilter = true, by.SkipFilter && changed == Yes
	case len(by.Gateways) > 0 && at == Ingress:
		r.gateway = by
	case len(by.Gateways) > 0:
		s.Routes = slices.Clone(by.Gateways)
		if noRoute(s.Routes) {
			finish(by)
			r.verdict = NoRoute
			return true
		}
		for _, g := range s.Routes {
			s.Why = cmp.Or(s.Why, whyNot(g))
		}
		r.route, r.redirected = s.Routes[0], true
		if slices.ContainsFunc(s.Routes, func(g Route) bool { return g.Kind == RouteNone || r.under[g.Out] != r.under[r.route.Out] }) {
			s.Why = cmp.Or(s.Why, WhyOneOf)
		}
	}
	r.keeps = by.Keeps
	return finish(by)
}

func (s *Step) assume(rule *Rule) {
	if rule.Assumes != "" {
		s.Assumes = append(s.Assumes, rule.Assumes)
	}
}

// routing sets the route: that of a rule at Ingress, also for the firewall's own address, else the platform's.
func (r *run) routing() (done bool) {
	s := Step{Point: Routing, Kind: StepRoute}
	switch {
	case r.gateway != nil:
		s.Rule, s.Label, s.Routes = r.gateway.ID, r.gateway.Label, slices.Clone(r.gateway.Gateways)
	case !r.p.Dst.Addr.IsValid():
		s.Why = WhyAddress
		return r.step(s)
	default:
		if s.Routes = slices.Clone(r.env.Route(r.p)); len(s.Routes) == 0 {
			s.Routes = []Route{{}}
		}
		s.Rule = s.Routes[0].ID
	}
	r.route = s.Routes[0]
	if slices.ContainsFunc(s.Routes, func(g Route) bool { return !sameWay(g, r.route) }) {
		s.Why = WhyOneOf
		return r.step(s)
	}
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

// sameWay is whether nothing after the routing depends on which of the two routes the platform picks.
func sameWay(a, b Route) bool {
	return a.Kind == b.Kind && (a.Kind == RouteNone || a.Out == b.Out && a.Source == b.Source)
}

func noRoute(routes []Route) bool {
	return !slices.ContainsFunc(routes, func(g Route) bool { return g.Kind != RouteNone })
}

// whyNot is why a route does not say where the packet goes, "" when it does.
func whyNot(g Route) string {
	if g.Kind == RouteUnknown || g.Kind > RouteForward || g.Kind == RouteForward && g.Out == "" {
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
		}
		return t != No
	}
	p := &r.p
	ported := hasPorts(p.Proto)
	ok := (m.Family == 0 || (m.Family == 4) == r.is4) &&
		(m.Proto == nil || slices.Contains(m.Proto, p.Proto)) &&
		(m.ICMPType == nil || p.ICMPType != 0 && slices.Contains(m.ICMPType, p.ICMPType)) &&
		(!m.DNAT || and(r.dnat, WhyMayNotChange)) &&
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

// inPorts is whether the port, or every port it may be, is in them.
func inPorts(list []Ports, p Ports) Truth {
	if p == (Ports{}) {
		p = Ports{1, 65535}
	}
	list = slices.DeleteFunc(slices.Clone(list), func(x Ports) bool { return x.First > x.Last || x.Last < p.First || p.Last < x.First })
	if len(list) == 0 {
		return No
	}
	// Together the ranges hold every port it may be when they leave no hole from its first to its last.
	slices.SortFunc(list, func(a, b Ports) int { return cmp.Compare(a.First, b.First) })
	next := uint32(p.First)
	for _, x := range list {
		if uint32(x.First) > next {
			break
		}
		next = max(next, uint32(x.Last)+1)
	}
	if next > uint32(p.Last) {
		return Yes
	}
	return Maybe
}

func (r *run) inAddrs(c Addrs, e Endpoint) (is Truth, why string, asked []InSet) {
	is = No
	for _, a := range c.Any {
		t, w := Maybe, WhyAddress
		if a.Set == "" {
			t = inRange(a, e)
		} else if e.Addr.IsValid() {
			h := r.env.Holds(a.Set, e.Addr, r.iface)
			asked = append(asked, InSet{a.Set, e.Addr, h})
			t, w = h.Is, cmp.Or(h.Why, WhySet)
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
	if a.First.Compare(a.Last) > 0 {
		return No
	}
	if e.Addr.IsValid() {
		if a.First.Compare(e.Addr) <= 0 && e.Addr.Compare(a.Last) <= 0 {
			return Yes
		}
		return No
	}
	all, some := true, false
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

// translate changes the destination at Ingress and the source at Egress, and says whether that changed the packet. It gives a code when
// the translation does not fit, or when the address before is not known; a source port may not be either.
func (r *run) translate(at Point, rw *Rewrite) (changed Truth, why string) {
	e := &r.p.Dst
	if at == Egress {
		e = &r.p.Src
	}
	if !e.Addr.IsValid() { // a translation on the interface over this one left it open
		return Maybe, WhyAddress
	}
	to := *e
	changed = No
	if rw.To != nil && len(rw.To) == 0 || slices.ContainsFunc(rw.To, func(n netip.Prefix) bool { return n.Addr().Is4() != r.is4 }) {
		return Maybe, WhyTranslation
	}
	switch {
	case rw.Masquerade && r.route.Source.IsValid():
		if to.Addr = r.route.Source; to.Addr.Is4() != r.is4 || to.Addr.Is4In6() || to.Addr.Zone() != "" {
			return Maybe, WhyTranslation
		}
	case rw.Masquerade && r.is4:
		to.Addr, to.Among = netip.Addr{}, []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0)}
	case rw.Masquerade:
		to.Addr, to.Among = netip.Addr{}, []netip.Prefix{netip.PrefixFrom(netip.IPv6Unspecified(), 0)}
	case rw.KeepHost:
		to.Addr = keepHost(rw.To[0], e.Addr)
	case len(rw.To) == 1 && rw.To[0].IsSingleIP():
		to.Addr = rw.To[0].Addr()
	case rw.To != nil:
		to.Addr, to.Among = netip.Addr{}, slices.Clone(rw.To)
	}
	if to.Addr != e.Addr {
		changed = Yes
		if slices.ContainsFunc(to.Among, func(n netip.Prefix) bool { return n.Contains(e.Addr) }) {
			changed = Maybe
		}
	}
	if rw.Port != (Ports{}) && hasPorts(r.p.Proto) {
		to.Port = rw.Port
		if rw.PortFrom != 0 {
			if e.Port.First < rw.PortFrom {
				return Maybe, WhyTranslation
			}
			n := uint32(rw.Port.First) + uint32(e.Port.First-rw.PortFrom)%(uint32(rw.Port.Last-rw.Port.First)+1)
			to.Port = Ports{uint16(n), uint16(n)}
		}
		switch is := inPorts([]Ports{to.Port}, e.Port); {
		case is == No:
			changed = Yes
		case to.Port != e.Port && changed == No:
			changed = Maybe
		}
	}
	if at == Ingress {
		r.dnat = changed
	}
	*e = to
	return changed, ""
}

// keepHost is the address with its network replaced.
func keepHost(to netip.Prefix, a netip.Addr) netip.Addr {
	n, h := to.Addr().AsSlice(), a.AsSlice()
	for i := to.Bits(); i < len(n)*8; i++ {
		bit := byte(0x80) >> (i % 8)
		n[i/8] = n[i/8]&^bit | h[i/8]&bit
	}
	out, _ := netip.AddrFromSlice(n)
	return out
}
