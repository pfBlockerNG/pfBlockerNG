package clientpolicy

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gaissmai/bart"
	"go4.org/netipx"
)

// Generation is one compiled Config on one Platform. Its answers depend only on the client and the time, and it is safe for
// concurrent use.
type Generation struct {
	loc        *time.Location
	users      []string         // names; the other tables hold indexes into it
	macs       map[string]int   // each MAC address's User
	nets       bart.Table[held] // what each network holds; an address is its full-length network
	groups     []string         // IDs
	userGroups [][]int          // each User's groups
	policies   []compiled       // in order
}

// held is the User (-1 for none) and the groups a network is an identifier or a member of.
type held struct {
	user   int
	groups []int
}

type compiled struct {
	id       string
	groups   []int
	schedule *schedule // nil: always
	never    Why       // why it applies to nobody; "" when it can
	missing  []Problem // of NotThere
	zta      ZTA
}

// ZTA is what a policy says of Zero Trust (#5744): Mode as Policy.ZTAMode, the destinations never denied to its clients, and whether a Schedule
// decides when it applies.
type ZTA struct {
	Policy, Mode string
	ExemptTo     []netip.Prefix
	Timed        bool
}

// Compile makes the Generation of a Config that Validate accepts, with Schedules read in the zone loc. A policy that refers to
// an alias or a Schedule the platform does not have, or to a DNSBL group that is not on, never applies, whatever else it names; the problems say why.
func Compile(c Config, p Platform, loc *time.Location) (*Generation, []Problem) {
	g := &Generation{loc: loc, macs: map[string]int{}, userGroups: make([][]int, len(c.Users))}
	user, group, missing := map[string]int{}, map[string]int{}, map[string][]string{}
	for i, u := range c.Users {
		g.users, user[u.Name] = append(g.users, u.Name), i
		for _, id := range u.Identifiers {
			if prefix, ok := parsePrefix(id); ok {
				g.hold(prefix, func(h *held) { h.user = i })
			} else {
				g.macs[id] = i
			}
		}
	}
	for i, cg := range c.Groups {
		g.groups, group[cg.ID] = append(g.groups, cg.ID), i
		for _, name := range cg.Users {
			g.userGroups[user[name]] = append(g.userGroups[user[name]], i)
		}
		for _, network := range cg.Networks {
			prefix, _ := parsePrefix(network)
			g.join(prefix, i)
		}
		for _, alias := range cg.Aliases {
			members, found := p.Aliases[alias]
			if !found {
				missing[cg.ID] = append(missing[cg.ID], alias)
			}
			for _, prefix := range members {
				g.join(prefix.Masked(), i)
			}
		}
	}

	var problems []Problem
	for _, cp := range c.Policies {
		policy, before := compiled{id: cp.ID}, len(problems)
		for _, id := range cp.Groups {
			policy.groups = append(policy.groups, group[id])
			for _, alias := range missing[id] {
				problems = append(problems, Problem{Policy: cp.ID, Group: id, Kind: MissingAlias, Name: alias})
			}
		}
		if cp.Schedule != "" {
			ranges, found := p.Schedules[cp.Schedule]
			if !found {
				problems = append(problems, Problem{Policy: cp.ID, Kind: MissingSchedule, Name: cp.Schedule})
			}
			policy.schedule = new(platformSchedule(ranges))
		}
		for _, name := range cp.DNSBLGroups {
			if !c.DNSBLGroups[name] {
				problems = append(problems, Problem{Policy: cp.ID, Kind: MissingGroup, Name: name})
			}
		}
		if missing := problems[before:len(problems):len(problems)]; !cp.Enabled {
			policy.never = Disabled
		} else if len(missing) > 0 {
			policy.never, policy.missing = NotThere, missing
		}
		policy.zta = ZTA{Policy: cp.ID, Mode: cp.ZTAMode, Timed: policy.schedule != nil}
		if cp.ZTAExempt != "" {
			members, found := p.Aliases[cp.ZTAExempt]
			if !found {
				problems = append(problems, Problem{Policy: cp.ID, Kind: MissingExempt, Name: cp.ZTAExempt})
			}
			policy.zta.ExemptTo = members
		}
		g.policies = append(g.policies, policy)
	}
	return g, problems
}

// NeedsMAC is whether a User has a MAC address: without one, Resolve answers the same whatever MAC address it is given.
func (g *Generation) NeedsMAC() bool { return len(g.macs) > 0 }

func (g *Generation) hold(p netip.Prefix, change func(*held)) {
	g.nets.Modify(p, func(h held, found bool) (held, bool) {
		if !found {
			h.user = -1
		}
		change(&h)
		return h, false
	})
}

func (g *Generation) join(p netip.Prefix, group int) {
	g.hold(p, func(h *held) { h.groups = append(h.groups, group) })
}

// Resolve is the client at addr at now. mac is its MAC address as net.HardwareAddr prints it, "" when it is not known. The
// client's User is the one with the most specific identifier: the MAC address, then the address, then the smallest network.
func (g *Generation) Resolve(addr netip.Addr, mac string, now time.Time) Client {
	return g.resolve(full(addr), mac, now, nil)
}

// full is addr as a network of its own, without its zone; the zero Prefix for no address.
func full(addr netip.Addr) netip.Prefix { return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()) }

// ZTA is what each policy that can apply says of Zero Trust, in their order.
func (g *Generation) ZTA() (all []ZTA) {
	for i := range g.policies {
		if p := &g.policies[i]; p.never == "" {
			all = append(all, p.zta)
		}
	}
	return all
}

// Covered are the networks of the clients that is says yes to by the policies that apply to them at now, in order, Baseline last; none is within
// another. known is the MAC address of each address that has one: a User's MAC address stands for the addresses it has there.
func (g *Generation) Covered(is func(policies []string) bool, known map[netip.Addr]string, now time.Time) []netip.Prefix {
	var edges bart.Table[string] // where the answer may differ from the network around it, with the MAC address
	edges.Insert(netip.PrefixFrom(netip.IPv4Unspecified(), 0), "")
	edges.Insert(netip.PrefixFrom(netip.IPv6Unspecified(), 0), "")
	for p := range g.nets.All() {
		edges.Insert(p, "")
	}
	for a, mac := range known {
		if _, ofUser := g.macs[mac]; ofUser && !a.IsLinkLocalUnicast() { // no router forwards those
			edges.Insert(full(a), mac)
		}
	}
	var in, out [129][]netip.Prefix // by length: those of one length do not overlap
	for p, mac := range edges.All() {
		to := &out
		if is(g.resolve(p, mac, now, nil).Policies) {
			to = &in
		}
		to[p.Bits()] = append(to[p.Bits()], p)
	}
	var set netipx.IPSetBuilder
	for bits := range in { // each network before those in it, and all of a kind at once: the builder sorts all it has at each turn
		for _, p := range in[bits] {
			set.AddPrefix(p)
		}
		for _, p := range out[bits] {
			set.RemovePrefix(p)
		}
	}
	all, _ := set.IPSet() // it fails for a prefix that is not valid only, and the table holds none
	return all.Prefixes()
}

// Explain is Resolve with why the other policies do not apply (issue #4299).
func (g *Generation) Explain(addr netip.Addr, mac string, now time.Time) Explanation {
	e := Explanation{MACUnknown: mac == "" && g.NeedsMAC()}
	e.Client = g.resolve(full(addr), mac, now, &e)
	return e
}

// resolve is Resolve for the clients in a network that no smaller one is in; explain, unless it is nil, gets skipped policies and match attribution.
func (g *Generation) resolve(at netip.Prefix, mac string, now time.Time, explain *Explanation) Client {
	user := -1
	matchedBy := ""
	if i, found := g.macs[mac]; found {
		user, matchedBy = i, "mac"
	}
	var in []int
	if at.IsValid() {
		for p, h := range g.nets.Supernets(at) { // the smallest first
			if user < 0 && h.user >= 0 {
				user = h.user
				if p.Bits() == p.Addr().BitLen() {
					matchedBy = "ip"
				} else {
					matchedBy = "cidr"
				}
			}
			if matchedBy == "" && len(h.groups) > 0 {
				if p.Bits() == p.Addr().BitLen() {
					matchedBy = "ip"
				} else {
					matchedBy = "cidr"
				}
			}
			in = append(in, h.groups...)
		}
	}
	var c Client
	if user >= 0 {
		c.User = g.users[user]
		in = append(in, g.userGroups[user]...)
	}
	slices.Sort(in)
	in = slices.Compact(in)
	for _, i := range in {
		c.Groups = append(c.Groups, g.groups[i])
	}
	if explain != nil {
		explain.MatchedBy = matchedBy
	}
	for i := range g.policies {
		p := &g.policies[i]
		if why := g.whyNot(p, in, now); why == "" {
			c.Policies = append(c.Policies, p.id)
			if explain != nil {
				var matched []string
				for _, gid := range p.groups {
					if slices.Contains(in, gid) {
						matched = append(matched, g.groups[gid])
					}
				}
				if len(matched) > 0 {
					if explain.PolicyGroups == nil {
						explain.PolicyGroups = map[string][]string{}
					}
					explain.PolicyGroups[p.id] = matched
				}
			}
		} else if explain != nil {
			explain.Skipped = append(explain.Skipped, Skipped{p.id, why, p.missing})
		}
	}
	c.Policies = append(c.Policies, Baseline)
	return c
}

// whyNot is why p does not apply at now to a client in the groups in; "" when it does.
func (g *Generation) whyNot(p *compiled, in []int, now time.Time) Why {
	switch {
	case p.never != "":
		return p.never
	case !slices.ContainsFunc(p.groups, func(group int) bool { return slices.Contains(in, group) }):
		return NotInGroup
	case p.schedule != nil && !p.schedule.active(now, g.loc):
		return OutsideSchedule
	}
	return ""
}
