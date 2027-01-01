package main

import (
	"cmp"
	"context"
	"math"
	"net/netip"
	"slices"
	"strings"

	"go4.org/netipx"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// The layer of a change, as in a finding.
const (
	layerDNS = "dns"
	layerIP  = "ip"
)

// changeCode is what a change does.
type changeCode string

const (
	addEntry    changeCode = "add_entry"
	removeEntry changeCode = "remove_entry"
	turnOff     changeCode = "turn_off"
)

// listAction is the action of the list that a change adds an entry to: that of a group's entry (feedset.Use.Mode), or exempt.
type listAction string

const (
	actionPermit listAction = "permit"
	actionDeny   listAction = "deny"
	actionExempt listAction = "exempt"
)

// change is one change of the settings that turns around what comes of the traffic (issue #6739): it lets a blocked target through, or blocks one
// that nothing blocks. The list, the group, the policy and the feature are named as the settings do.
type change struct {
	Layer    string     `json:"layer"` // dns or ip, as in a finding
	Code     changeCode `json:"code"`
	Action   listAction `json:"action,omitempty"` // of the list for addEntry
	List     string     `json:"list,omitempty"`   // the Custom List; without it one has to be made, in Group where there is one
	Group    string     `json:"group,omitempty"`
	Policy   string     `json:"policy,omitempty"`  // of turnOff: where it is turned off, "" for the setting of all clients
	Feature  string     `json:"feature,omitempty"` // of turnOff, as decider.LayerTrace has it
	Entry    string     `json:"entry,omitempty"`
	Policies []string   `json:"policies,omitempty"` // whose clients it affects; none is every client
}

// changer finds the changes in the settings.
type changer struct {
	groups     []feedset.Group
	policies   []clientpolicy.Policy // those that are on
	policyOnly map[string]bool       // the DNSBL groups that Baseline leaves out
	denying    func(context.Context, netip.Addr) ([]string, error)
}

func newChanger(conf map[string]map[string]any) changer {
	c := changer{groups: feedset.Read(conf, "").Groups, policyOnly: map[string]bool{}}
	c.policies = slices.DeleteFunc(settings.ClientPolicies(conf["policy/clients"]).Policies, func(p clientpolicy.Policy) bool { return !p.Enabled })
	only, _ := conf["policy/clients"]["policyOnlyGroups"].([]any)
	for _, row := range only {
		if g, ok := row.(map[string]any); ok {
			name, _ := g["group"].(string)
			c.policyOnly[name] = true
		}
	}
	return c
}

// changes are the changes by the settings of now; none before there are any.
func (l *lister) changes(ctx context.Context, trace *dns.Trace, in simulatedInput, found []finding, judged []simulatedAddress) []change {
	conf := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl", "policy/clients", "policy/dnsbl", "dns", "schedule", "ingest"} {
		var err error
		if conf[id], err = l.settings.GetClear(id); err != nil {
			return []change{}
		}
	}
	c := newChanger(conf)
	c.denying = func(ctx context.Context, a netip.Addr) ([]string, error) {
		return update.ListsDenying(ctx, conf, l.dbDir, a)
	}
	return c.changes(ctx, trace, in, found, judged)
}

// changes are the changes for found, the one with the narrowest effect first; none where Core cannot say with certainty that one works.
func (c changer) changes(ctx context.Context, trace *dns.Trace, in simulatedInput, found []finding, judged []simulatedAddress) []change {
	out := []change{}
	if in.Direction == "ingress" {
		return out
	}
	for _, f := range found {
		switch f.Layer + " " + f.Code {
		case " none":
			if trace != nil {
				out = append(out, c.names(*trace, in.Target, actionDeny)...)
			} else {
				out = append(out, c.blockAddress(judged)...)
			}
		case "dns blocked", "dns cname_blocked":
			out = append(out, c.names(*trace, in.Target, actionPermit)...)
		case "dns safesearch":
			out = append(out, c.features(*trace)...)
		case "ip blocked":
			out = append(out, c.freeAddress(ctx, judged)...)
		default: // the outcome is not known, or no list decides it
			return []change{}
		}
	}
	return out
}

// judgedBy is what each layer said of the name asked and of its CNAME targets; nil where no layer decides, or something temporary does.
func judgedBy(trace dns.Trace) (layers []decider.LayerTrace, aliases []decider.AliasTrace) {
	for _, s := range trace.Segments {
		switch d := s.Details.(type) {
		case dns.TracedClient:
			if d.BlockingOff {
				return nil, nil
			}
		case []decider.LayerTrace:
			layers = d
		case []decider.AliasTrace:
			aliases = d
		}
	}
	if _, a := answered(trace); a.Action == "bypass" {
		return nil, nil
	}
	temporary := func(t decider.NameTrace) bool { return t.Temporary != "" || t.Lock != "" }
	if slices.ContainsFunc(layers, func(l decider.LayerTrace) bool { return temporary(l.NameTrace) }) ||
		slices.ContainsFunc(aliases, func(a decider.AliasTrace) bool { return temporary(a.NameTrace) }) {
		return nil, nil
	}
	return layers, aliases
}

// names has an entry for name in a Custom List with this action: in the client's first policy, and in Baseline.
func (c changer) names(trace dns.Trace, name string, action listAction) (out []change) {
	layers, aliases := judgedBy(trace)
	if len(layers) == 0 {
		return nil
	}
	inFirst, inBaseline := overruled(layers, aliases, action)
	if first := layers[0].Policy; first != clientpolicy.Baseline && !inFirst {
		if ch, ok := c.list(first, action, name); ok {
			out = append(out, ch)
			if len(ch.Policies) == 0 { // Baseline has that list too
				return out
			}
		}
	}
	if inBaseline || layers[len(layers)-1].Policy != clientpolicy.Baseline { // a policy on Bypass All ends the client's policies
		return out
	}
	if ch, ok := c.list(clientpolicy.Baseline, action, name); ok {
		out = append(out, ch)
	}
	return out
}

// overruled is whether something beats a new entry of the user with this action in the first layer, and in Baseline. What the user wrote beats
// every feed and setting of all layers, and of two such entries the first layer's stands, or the Permit of one layer. What a feature hides
// (decider.LayerTrace.Hides) is lifted only by a Permit of a layer before it.
func overruled(layers []decider.LayerTrace, aliases []decider.AliasTrace, action listAction) (inFirst, inBaseline bool) {
	if action == actionDeny {
		permitted := func(l decider.LayerTrace) bool {
			return l.Strength == decider.StrengthUser && !l.Blocked && l.Permit != ""
		}
		return permitted(layers[0]), slices.ContainsFunc(layers, permitted)
	}
	denied := func(policy string, t decider.NameTrace) bool {
		return policy != clientpolicy.Baseline && t.Strength == decider.StrengthUser && t.Blocked
	}
	return layers[0].Hides, slices.ContainsFunc(layers, func(l decider.LayerTrace) bool { return l.Hides || denied(l.Policy, l.NameTrace) }) ||
		slices.ContainsFunc(aliases, func(a decider.AliasTrace) bool { return denied(a.Policy, a.NameTrace) })
}

// list has name in a Custom List of domains with this action that policy uses, else in a group of it that can have one: of several, in the one
// that the fewest policies use. ok is false when the policy has no group, or no list can have the name.
func (c changer) list(policy string, action listAction, name string) (_ change, ok bool) {
	if !takes("", name) {
		return change{}, false
	}
	var lists, groups []change
	for _, g := range c.groups {
		if g.Kind != "dnsbl" || !c.uses(policy, g.Name) {
			continue
		}
		in := change{Layer: layerDNS, Code: addEntry, Action: action, Entry: name, Group: g.Name}
		in.Policies = c.usedBy(func(o feedset.Group) bool { return o.Name == g.Name })
		groups = append(groups, in)
		for _, u := range g.Uses {
			if asTyped(u.List) && u.List.Content == "" && !c.usedOtherwise(u.List, func(_ feedset.Group, v feedset.Use) bool { return v.Mode == string(action) }) && takes(u.List.Text, name) {
				in.List = u.List.Ref
				in.Policies = c.usedBy(func(o feedset.Group) bool {
					return slices.ContainsFunc(o.Uses, func(v feedset.Use) bool { return v.List == u.List })
				})
				lists = append(lists, in)
			}
		}
	}
	offers := lists
	if len(offers) == 0 {
		offers = groups
	}
	if len(offers) == 0 {
		return change{}, false
	}
	reach := func(ch change) int { return cmp.Or(len(ch.Policies), math.MaxInt) } // none is every client
	return slices.MinFunc(offers, func(a, b change) int { return cmp.Compare(reach(a), reach(b)) }), true
}

// takes is whether name is a rule in a Custom List of domains with this text.
func takes(text, name string) bool {
	if strings.ContainsFunc(name, func(c rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-_.", c) }) {
		return false // a client can ask for any characters, and a list takes `!x` for a comment and `*.x` for more than that name
	}
	lines := customsource.Read(text+"\n"+name, "dnsbl")
	return lines[len(lines)-1].Kind == customsource.Rule
}

// asTyped is whether l is a Custom List whose lines are used as they are typed.
func asTyped(l *feedset.List) bool {
	return l.Origin == feedset.Typed && l.PreScript == "" && l.PostScript == ""
}

// usedOtherwise is whether an entry of a group uses l in another way than alike says: a new line in l would do the opposite there.
func (c changer) usedOtherwise(l *feedset.List, alike func(feedset.Group, feedset.Use) bool) bool {
	return slices.ContainsFunc(c.groups, func(g feedset.Group) bool {
		return slices.ContainsFunc(g.Uses, func(u feedset.Use) bool { return u.List == l && !alike(g, u) })
	})
}

// uses is whether policy, or Baseline, decides by the DNSBL group name.
func (c changer) uses(policy, name string) bool {
	if policy == clientpolicy.Baseline {
		return !c.policyOnly[name]
	}
	return slices.ContainsFunc(c.policies, func(p clientpolicy.Policy) bool { return p.ID == policy && slices.Contains(p.DNSBLGroups, name) })
}

// usedBy are the policies that decide by a DNSBL group that is one of those; none when Baseline does.
func (c changer) usedBy(those func(feedset.Group) bool) (ids []string) {
	by := func(policy string) bool {
		return slices.ContainsFunc(c.groups, func(g feedset.Group) bool { return g.Kind == "dnsbl" && those(g) && c.uses(policy, g.Name) })
	}
	if by(clientpolicy.Baseline) {
		return nil
	}
	for _, p := range c.policies {
		if by(p.ID) {
			ids = append(ids, p.ID)
		}
	}
	return ids
}

// features has the feature that hides the name turned off: in the policy that has it on, else in the client's first policy and for everyone.
func (c changer) features(trace dns.Trace) (out []change) {
	layers, _ := judgedBy(trace)
	i := slices.IndexFunc(layers, func(l decider.LayerTrace) bool { return l.Action == "safesearch" })
	if i < 0 || layers[i].Feature == "" || slices.ContainsFunc(layers, func(l decider.LayerTrace) bool { return l.Blocked }) { // a list blocks it as well
		return nil
	}
	off := func(policy string) change {
		return change{Layer: layerDNS, Code: turnOff, Feature: layers[i].Feature, Policy: policy, Policies: []string{policy}}
	}
	if layers[i].Policy != clientpolicy.Baseline {
		return []change{off(layers[i].Policy)}
	}
	if layers[0].Policy != clientpolicy.Baseline {
		out = append(out, off(layers[0].Policy))
	}
	return append(out, change{Layer: layerDNS, Code: turnOff, Feature: layers[i].Feature})
}

// one is the address judged and its family; ok is false for several, which one entry would not cover.
func one(judged []simulatedAddress) (a simulatedAddress, addr netip.Addr, family string, ok bool) {
	if len(judged) != 1 {
		return a, addr, "", false
	}
	addr, err := netip.ParseAddr(judged[0].Address)
	if family = "ipv4"; addr.Is6() {
		family = "ipv6"
	}
	return judged[0], addr, family, err == nil
}

// freeAddress has the address that the sets block let through: by an Exempt group when feeds list it, or without the line that the user typed.
func (c changer) freeAddress(ctx context.Context, judged []simulatedAddress) []change {
	a, addr, family, ok := one(judged)
	if !ok || slices.Contains(a.Unknown, "feeds") || slices.Contains(a.Unknown, "sets") {
		return nil
	}
	own := map[string]bool{} // the user's lists that hold it
	feeds := false
	for _, s := range a.Sets {
		if s.Effect == "unknown" && (s.Action == "" || blocks(s, "egress")) { // it can block the address too
			return nil
		}
		if s.Effect != "blocks" {
			continue
		}
		grouped := slices.ContainsFunc(c.groups, func(g feedset.Group) bool {
			table, _ := apply.Alias("ip-set/" + g.Name + "/" + family)
			return g.Kind == family && table == s.Table
		})
		if !grouped || s.Reputation != nil || len(s.Feeds) == 0 { // CrowdSec, a page of GeoIP or DNSBL IPs: no Exempt group lets it through
			return nil
		}
		for _, f := range s.Feeds {
			if f.Kind == update.KindCustom || f.Kind == update.KindResolved {
				own[f.Feed] = true
			} else {
				feeds = true
			}
		}
	}
	switch {
	case len(own) == 0 && feeds:
		return []change{c.addressList(family, actionExempt, a.Address, "Exempt")}
	case len(own) != 1 || feeds: // another entry blocks it as well
		return nil
	}
	by, err := c.denying(ctx, addr)
	if err != nil || slices.ContainsFunc(by, func(list string) bool { return !own[list] }) { // so would one that De-Duplication left out of the sets
		return nil
	}
	return c.withoutLine(own, family, addr)
}

// withoutLine has the only line that covers addr taken out of the Custom List own, by its name in the logs.
func (c changer) withoutLine(own map[string]bool, family string, addr netip.Addr) []change {
	for _, g := range c.groups {
		for _, u := range g.Uses {
			if g.Kind != family || !strings.HasPrefix(g.Action, "Deny_") || !own[u.List.LogName()] || !asTyped(u.List) {
				continue
			}
			lines := slices.DeleteFunc(customsource.Read(u.List.Text, family), func(l customsource.Line) bool { return l.Kind != customsource.Address || !covers(l.Value, addr) })
			if len(lines) != 1 || u.List.Names { // a name that it looks up can have the address too
				return nil
			}
			return []change{{Layer: layerIP, Code: removeEntry, List: u.List.Ref, Group: g.Name, Entry: lines[0].Value}}
		}
	}
	return nil
}

// covers is whether value, an address, a network or a range, has a.
func covers(value string, a netip.Addr) bool {
	if r, err := netipx.ParseIPRange(value); err == nil {
		return r.Contains(a)
	}
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Contains(a)
	}
	is, err := netip.ParseAddr(value)
	return err == nil && is == a
}

// blockAddress has the address that no set blocks in a group that denies what goes out.
func (c changer) blockAddress(judged []simulatedAddress) []change {
	a, _, family, ok := one(judged)
	if !ok || slices.ContainsFunc(a.Sets, func(s listedSet) bool {
		return s.Effect == "permits" || s.State == update.SetUnlocked // the order of the rules would say which; and an unlock ends by itself
	}) {
		return nil
	}
	if ch := c.addressList(family, actionDeny, a.Address, "Deny_Outbound", "Deny_Both"); ch.Group != "" {
		return []change{ch}
	}
	return nil
}

// addressList has address in a Custom List of a group with one of these actions, else in such a group, else in none.
func (c changer) addressList(family string, action listAction, address string, actions ...string) change {
	ch := change{Layer: layerIP, Code: addEntry, Action: action, Entry: address}
	for _, g := range c.groups {
		if g.Kind != family || !slices.Contains(actions, g.Action) {
			continue
		}
		if i := slices.IndexFunc(g.Uses, func(u feedset.Use) bool {
			return asTyped(u.List) && !(action == actionDeny && u.List.Names) && // an Exempt group takes addresses out of a list with names
				!c.usedOtherwise(u.List, func(o feedset.Group, _ feedset.Use) bool { return o.ListClass == g.ListClass })
		}); i >= 0 {
			ch.Group, ch.List = g.Name, g.Uses[i].List.Ref
			return ch
		}
		if ch.Group == "" {
			ch.Group = g.Name
		}
	}
	return ch
}
