package clientpolicy

import (
	"net/netip"
	"slices"
	"time"

	"github.com/gaissmai/bart"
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

// Covered are the networks whose clients one of policies applies to at now, none within another, and whether that depends on the time. known
// is the MAC address of each address that has one: a User's MAC address stands for the addresses it has there.
func (g *Generation) Covered(policies []string, known map[netip.Addr]string, now time.Time) (covered []netip.Prefix, timed bool) {
	can := false
	for i := range g.policies {
		if p := &g.policies[i]; p.never == "" && slices.Contains(policies, p.id) {
			can, timed = true, timed || p.schedule != nil
		}
	}
	if !can {
		return nil, false
	}
	var edges bart.Table[string] // where the answer may differ from the network around it, with the MAC address
	for p := range g.nets.All() {
		edges.Insert(p, "")
	}
	for a, mac := range known {
		if _, ofUser := g.macs[mac]; ofUser && !a.IsLinkLocalUnicast() { // no router forwards those
			edges.Insert(full(a), mac)
		}
	}
	// whole is whether all of p is covered; when only a part is, it adds that part
	var whole func(p netip.Prefix) bool
	whole = func(p netip.Prefix) bool {
		for inner := range edges.Subnets(p) {
			if inner == p {
				continue
			}
			low, high := halves(p)
			l, h := whole(low), whole(high)
			if l && !h {
				covered = append(covered, low)
			} else if h && !l {
				covered = append(covered, high)
			}
			return l && h
		}
		mac, _ := edges.Get(p)
		return slices.ContainsFunc(g.resolve(p, mac, now, nil).Policies, func(id string) bool { return slices.Contains(policies, id) })
	}
	for _, all := range []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)} {
		if whole(all) {
			covered = append(covered, all)
		}
	}
	return covered, timed
}

// halves are the two networks that p, which is no single address, consists of.
func halves(p netip.Prefix) (low, high netip.Prefix) {
	bits := p.Bits()
	b := p.Addr().AsSlice()
	b[bits/8] |= 0x80 >> (bits % 8)
	half, _ := netip.AddrFromSlice(b)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(half, bits+1)
}

// Explain is Resolve with why the other policies do not apply (issue #4299).
func (g *Generation) Explain(addr netip.Addr, mac string, now time.Time) Explanation {
	e := Explanation{MACUnknown: mac == "" && g.NeedsMAC()}
	e.Client = g.resolve(full(addr), mac, now, &e.Skipped)
	return e
}

// resolve is Resolve for the clients in a network that no smaller one is in; skipped, unless it is nil, gets each policy that does not apply.
func (g *Generation) resolve(at netip.Prefix, mac string, now time.Time, skipped *[]Skipped) Client {
	user := -1
	if i, found := g.macs[mac]; found {
		user = i
	}
	var in []int
	if at.IsValid() {
		for _, h := range g.nets.Supernets(at) { // the smallest first
			if user < 0 {
				user = h.user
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
	for i := range g.policies {
		p := &g.policies[i]
		if why := g.whyNot(p, in, now); why == "" {
			c.Policies = append(c.Policies, p.id)
		} else if skipped != nil {
			*skipped = append(*skipped, Skipped{p.id, why, p.missing})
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
