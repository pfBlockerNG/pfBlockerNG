package main

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/customsource"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// change is one change of the settings that turns around what comes of the traffic (issue #6739): it lets a blocked target through, or blocks one
// that nothing blocks. The list, the group, the policy and the feature are named as the settings do.
type change struct {
	Layer    string   `json:"layer"`            // dns or ip, as in a finding
	Code     string   `json:"code"`             // add_entry, remove_entry or turn_off
	Action   string   `json:"action,omitempty"` // of the list for add_entry: permit, deny or exempt
	List     string   `json:"list,omitempty"`   // the Custom List; without it one has to be made, in Group where there is one
	Group    string   `json:"group,omitempty"`
	Policy   string   `json:"policy,omitempty"`  // of turn_off: where it is turned off, "" for the setting of all clients
	Feature  string   `json:"feature,omitempty"` // of turn_off, as decider.LayerTrace has it
	Entry    string   `json:"entry,omitempty"`
	Policies []string `json:"policies,omitempty"` // whose clients it affects; none is every client
}

// changer finds the changes in the settings.
type changer struct {
	groups     []feedset.Group
	policies   []clientpolicy.Policy // those that are on
	policyOnly map[string]bool       // the DNSBL groups that Baseline leaves out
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
func (l *lister) changes(trace *dns.Trace, in simulatedInput, found []finding, judged []simulatedAddress) []change {
	conf := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "feeds/dnsbl", "policy/clients", "schedule"} {
		var err error
		if conf[id], err = l.settings.GetClear(id); err != nil {
			return []change{}
		}
	}
	return newChanger(conf).changes(trace, in, found, judged)
}

// changes are the changes for found, the one with the narrowest effect first; none where Core cannot say with certainty that one works.
func (c changer) changes(trace *dns.Trace, in simulatedInput, found []finding, judged []simulatedAddress) []change {
	out := []change{}
	if in.Direction == "ingress" {
		return out
	}
	for _, f := range found {
		switch f.Layer + " " + f.Code {
		case " none":
			if trace != nil {
				out = append(out, c.names(*trace, in.Target, "deny")...)
			} else {
				out = append(out, c.blockAddress(judged)...)
			}
		case "dns blocked", "dns cname_blocked":
			out = append(out, c.names(*trace, in.Target, "permit")...)
		case "dns safesearch":
			out = append(out, c.features(*trace)...)
		case "ip blocked":
			out = append(out, c.freeAddress(judged)...)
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

// names has an entry for name in a Custom List with this action: in the client's first policy, and in Baseline. What the user wrote beats every
// feed and setting of all layers, and of two such entries the first layer's stands, or the Permit of one layer.
func (c changer) names(trace dns.Trace, name, action string) (out []change) {
	layers, aliases := judgedBy(trace)
	if len(layers) == 0 {
		return nil
	}
	first := layers[0].Policy
	hides := func(l decider.LayerTrace) bool { return action == "permit" && l.Hides } // SafeSearch does, and no Permit lifts that
	stands := func(policy string, t decider.NameTrace) bool {                         // against the new entry in Baseline, or in the first policy
		if t.Strength != decider.StrengthUser {
			return false
		}
		if action == "permit" {
			return t.Blocked && policy != clientpolicy.Baseline
		}
		return !t.Blocked && t.Permit != ""
	}
	if first != clientpolicy.Baseline && !hides(layers[0]) && (action == "permit" || !stands(first, layers[0].NameTrace)) {
		if ch, ok := c.list(first, action); ok {
			ch.Entry = name
			out = append(out, ch)
			if len(ch.Policies) == 0 { // Baseline has that list too
				return out
			}
		}
	}
	if slices.ContainsFunc(layers, func(l decider.LayerTrace) bool { return hides(l) || stands(l.Policy, l.NameTrace) }) ||
		action == "permit" && slices.ContainsFunc(aliases, func(a decider.AliasTrace) bool { return stands(a.Policy, a.NameTrace) }) {
		return out
	}
	if ch, ok := c.list(clientpolicy.Baseline, action); ok {
		ch.Entry = name
		out = append(out, ch)
	}
	return out
}

// list is the Custom List of domains with this action that policy uses, else a group of it that can have one: of several, the one that the fewest
// policies use. ok is false when the policy has no group.
func (c changer) list(policy, action string) (best change, ok bool) {
	better := func(ch change) bool {
		switch {
		case !ok || best.List == "" && ch.List != "":
			return true
		case best.List != "" && ch.List == "", len(ch.Policies) == 0:
			return false
		}
		return len(best.Policies) == 0 || len(ch.Policies) < len(best.Policies)
	}
	for _, g := range c.groups {
		if g.Kind != "dnsbl" || !c.uses(policy, g.Name) {
			continue
		}
		offers := []change{{Layer: "dns", Code: "add_entry", Action: action, Group: g.Name, Policies: c.usedBy(func(o feedset.Group) bool { return o.Name == g.Name })}}
		for _, u := range g.Uses {
			if asTyped(u.List) && u.List.Content == "" && u.Mode == action {
				offers = append(offers, change{Layer: "dns", Code: "add_entry", Action: action, List: u.List.Ref, Group: g.Name,
					Policies: c.usedBy(func(o feedset.Group) bool {
						return slices.ContainsFunc(o.Uses, func(v feedset.Use) bool { return v.List == u.List && v.Mode == action })
					})})
			}
		}
		for _, ch := range offers {
			if better(ch) {
				best, ok = ch, true
			}
		}
	}
	return best, ok
}

// asTyped is whether l is a Custom List whose lines are used as they are typed.
func asTyped(l *feedset.List) bool {
	return l.Origin == feedset.Typed && l.PreScript == "" && l.PostScript == ""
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
	groups := slices.DeleteFunc(slices.Clone(c.groups), func(g feedset.Group) bool { return g.Kind != "dnsbl" || !those(g) })
	by := func(policy string) bool {
		return slices.ContainsFunc(groups, func(g feedset.Group) bool { return c.uses(policy, g.Name) })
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
		return change{Layer: "dns", Code: "turn_off", Feature: layers[i].Feature, Policy: policy, Policies: []string{policy}}
	}
	if layers[i].Policy != clientpolicy.Baseline {
		return []change{off(layers[i].Policy)}
	}
	if layers[0].Policy != clientpolicy.Baseline {
		out = append(out, off(layers[0].Policy))
	}
	return append(out, change{Layer: "dns", Code: "turn_off", Feature: layers[i].Feature})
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
func (c changer) freeAddress(judged []simulatedAddress) []change {
	a, addr, family, ok := one(judged)
	if !ok || slices.Contains(a.Unknown, "feeds") || slices.Contains(a.Unknown, "sets") {
		return nil
	}
	own := map[string]bool{} // the user's lists that hold it
	feeds := false
	for _, s := range a.Sets {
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
		return []change{c.addressList(family, "exempt", a.Address, "Exempt")}
	case len(own) != 1 || feeds: // another entry blocks it as well
		return nil
	}
	for _, g := range c.groups {
		for _, u := range g.Uses {
			if g.Kind != family || !own[u.List.LogName()] || !asTyped(u.List) {
				continue
			}
			lines := slices.DeleteFunc(customsource.Read(u.List.Text, family), func(l customsource.Line) bool { return l.Kind != customsource.Address || !covers(l.Value, addr) })
			if len(lines) != 1 || u.List.Names { // a name that it looks up can have the address too
				return nil
			}
			return []change{{Layer: "ip", Code: "remove_entry", List: u.List.Ref, Group: g.Name, Entry: lines[0].Value}}
		}
	}
	return nil
}

// covers is whether value, an address, a network or a range, has a.
func covers(value string, a netip.Addr) bool {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Masked().Contains(a)
	}
	from, to, ranged := strings.Cut(value, "-")
	first, err := netip.ParseAddr(from)
	if err != nil || !ranged {
		return err == nil && first == a
	}
	last, err := netip.ParseAddr(to)
	return err == nil && first.Compare(a) <= 0 && a.Compare(last) <= 0
}

// blockAddress has the address that no set blocks in a group that denies what goes out.
func (c changer) blockAddress(judged []simulatedAddress) []change {
	a, _, family, ok := one(judged)
	if !ok || slices.ContainsFunc(a.Sets, func(s listedSet) bool { return s.Effect == "permits" }) { // the order of the rules would say which
		return nil
	}
	if ch := c.addressList(family, "deny", a.Address, "Deny_Outbound", "Deny_Both"); ch.Group != "" {
		return []change{ch}
	}
	return nil
}

// addressList has address in a Custom List of a group with one of these actions, else in such a group, else in none.
func (c changer) addressList(family, action, address string, actions ...string) change {
	ch := change{Layer: "ip", Code: "add_entry", Action: action, Entry: address}
	for _, g := range c.groups {
		if g.Kind != family || !slices.Contains(actions, g.Action) {
			continue
		}
		if i := slices.IndexFunc(g.Uses, func(u feedset.Use) bool { return asTyped(u.List) }); i >= 0 {
			ch.Group, ch.List = g.Name, g.Uses[i].List.Ref
			return ch
		}
		if ch.Group == "" {
			ch.Group = g.Name
		}
	}
	return ch
}
