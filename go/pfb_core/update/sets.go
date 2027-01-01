package update

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
)

// FirewallSet is one firewall set an Update publishes, as --check-settings reports it (#4839). Action and Direction are what
// the apply's request carries for it; an alias_only set has no direction.
type FirewallSet struct {
	Name      string   `json:"name"` // the alias the apply loads
	Family    string   `json:"family"`
	Resource  string   `json:"resource"` // the id in Core's store
	Action    string   `json:"action"`
	Direction []string `json:"direction,omitempty"`
	// Unchanged is whether the settings that decide this set's contents are the same as in the settings in force (#6821, SetsSince); nil
	// without those.
	Unchanged *bool  `json:"unchanged,omitempty"`
	class     string // the list class
	// keepsStates: its list has States Removal off, so Kill States leaves it out
	keepsStates bool
}

// firewallSet is the set published as id; an id without an alias (apply.Alias) has no name.
func firewallSet(id, family, class, action string) FirewallSet {
	name, _ := apply.Alias(id)
	verb, direction := actionOf(action)
	return FirewallSet{Name: name, Family: family, Resource: id, Action: verb, Direction: direction, class: class}
}

// Sets are the firewall sets an Update of settings, a load's values, publishes, in resource order (#4839). They are chosen
// by the code the Update uses, from the settings alone: a set whose data is not there yet is named too.
func Sets(settings map[string]map[string]any) []FirewallSet {
	sets := []FirewallSet{}
	claims, _ := claimIDs(settingsGroups(settings))
	for _, c := range claims {
		if c.ok && !c.taken {
			sets = append(sets, c.set)
		}
	}
	sets = append(sets, aggregateSets(settings["policy/ip"])...)
	slices.SortFunc(sets, func(a, b FirewallSet) int { return strings.Compare(a.Resource, b.Resource) })
	return sets
}

// settingsGroups are the groups that settings have, without their lists' texts; those of one family in the order in which IPSets.Build takes
// them.
func settingsGroups(settings map[string]map[string]any) []ipGroup {
	var groups []ipGroup
	for _, s := range continentSets(settings["feeds/geoip"]) {
		g := generatedGroup(s.GeoSet)
		g.from = s.isos
		groups = append(groups, g)
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		groups = append(groups, configuredGroups(settings, family)...)
	}
	for _, s := range dnsblipSets(settings) {
		g := generatedGroup(s)
		for _, group := range feedset.Read(settings, "").Groups {
			if group.Kind == "dnsbl" {
				g.uses = append(g.uses, group.Uses...)
			}
		}
		g.from = dnsblInputs(settings)
		groups = append(groups, g)
	}
	return groups
}

// dnsblInputs is what decides the lists of the DNSBL besides their own settings: where the archives of the categories come from, and whether a
// list is refused for its regex rules, with the addresses in it.
func dnsblInputs(settings map[string]map[string]any) []any {
	return []any{settings["policy/dnsbl"], settings["schedule"]["categoryProviders"], settings["dns"]["regexCap"]}
}

// SetsSince is Sets, which says of each set whether it is Unchanged since current, a load's values too. It does not know what the feeds, the
// GeoIP data and the scripts hold.
func SetsSince(current, settings map[string]map[string]any) []FirewallSet {
	was, is := setInputs(current), setInputs(settings)
	sets := Sets(settings)
	for i, s := range sets {
		before, held := was[s.Resource]
		sets[i].Unchanged = new(held && before == is[s.Resource])
	}
	return sets
}

// setInputs is a digest of the settings that decide what each of Sets holds, by resource. What IPSets.Build does with them decides what
// belongs in it; a setting that is there for nothing only makes a set not Unchanged. The digests hold credentials: they are for SetsSince alone.
func setInputs(settings map[string]map[string]any) map[string]string {
	policy := maps.Clone(settings["policy/ip"])
	delete(policy, "killStates") // of connections
	delete(policy, "aggregates") // which combined sets there are
	var run []hooks.Hook
	var hookSets any
	for _, h := range hooks.Rows(settings["hooks"]) {
		if h.Enabled {
			h.Description = ""
			run = append(run, h)
			if len(h.Credentials) > 0 {
				hookSets = settings["credentials"]
			}
		}
	}
	shipped := settings["maintenance"]["feedCatalogUpdates"] == "off" // Core drops a newer catalog, whose feeds may have other URLs and scripts
	every := inputDigest(policy, settings["ingest"], settings["extras"], run, hookSets, shipped)
	dedup, reputation := flag(policy, "dedup"), flag(policy, "max") || flag(policy, "dMax") || flag(policy, "pMax")

	groups := settingsGroups(settings)
	own := make([]string, len(groups))
	members := map[string][]string{} // the groups of each class and family, in order
	lists := feedset.Read(settings, "")
	exempt := map[string][]feedset.Use{}
	for _, g := range lists.Groups {
		if g.Action == "Exempt" {
			exempt[g.Kind] = append(exempt[g.Kind], g.Uses...)
		}
	}
	exempted := map[string]string{"ipv4": inputDigest(exempt["ipv4"]), "ipv6": inputDigest(exempt["ipv6"])}
	for i, g := range groups {
		own[i] = inputDigest(every, g.group, g.class, g.action, g.from, g.uses)
		if g.class == "deny" {
			own[i] = inputDigest(own[i], exempted[g.family])
		}
	}
	// a file of this machine can be a list that Core writes from any of the others, such as Reputation's for a Match group
	whole := inputDigest(own, lists.Groups, lists.Held, dnsblInputs(settings))
	for i, g := range groups {
		if slices.ContainsFunc(g.uses, readsFile) || g.class == "deny" && slices.ContainsFunc(exempt[g.family], readsFile) {
			own[i] = inputDigest(own[i], whole)
		}
		members[g.class+"/"+g.family] = append(members[g.class+"/"+g.family], own[i])
	}

	out := map[string]string{}
	claims, _ := claimIDs(groups)
	for _, c := range claims {
		if !c.ok {
			continue
		}
		g := groups[c.group]
		// with a group that took the id before this one: while that is a continent or DNSBLIP without its data, this one is published
		in := []string{own[c.group], out[c.set.Resource]}
		switch {
		case g.class != "deny":
		case reputation && g.family == "ipv4":
			in = append(in, members["deny/ipv4"]...)
		case dedup && !aliasAction(g.action): // no other list stands in for an Alias group's, nor it for them (scopeOf)
			for i, before := range groups[:c.group] {
				if before.class == "deny" && before.family == g.family && !aliasAction(before.action) {
					in = append(in, own[i])
				}
			}
		}
		out[c.set.Resource] = inputDigest(in)
	}
	for _, s := range aggregateSets(settings["policy/ip"]) {
		out[s.Resource] = inputDigest(every, members[s.class+"/"+s.Family])
	}
	return out
}

// readsFile is whether the list of u comes from a file of this machine.
func readsFile(u feedset.Use) bool {
	return slices.ContainsFunc(append([]string{u.List.Source}, u.List.Mirrors...), func(url string) bool { return strings.HasPrefix(url, "file:") })
}

func aliasAction(action string) bool { return strings.HasPrefix(action, "Alias_") }

func inputDigest(inputs ...any) string {
	b, _ := json.Marshal(inputs) // settings, which came as JSON: it cannot fail
	return digestOf(string(b))
}

// claim is what a group gets of the id it would be published under.
type claim struct {
	group  int // its index
	set    FirewallSet
	ok     bool // its name maps to an alias
	taken  bool // an earlier claim holds the id
	byLoop bool // and that one's is a set the loop builds
}

// claimIDs gives each id to the first group that takes it, the sets the loop builds before the configured groups. The claims
// are in that order; held is every id a group holds.
func claimIDs(groups []ipGroup) (claims []claim, held map[string]bool) {
	builtBy := map[string]bool{} // each id a group holds, and whether a set the loop builds holds it
	for _, generated := range []bool{true, false} {
		for i, g := range groups {
			if g.generated != generated {
				continue
			}
			id, ok := apply.SetID(g.group, g.family)
			byLoop, taken := builtBy[id]
			set := firewallSet(id, g.family, g.class, g.action)
			set.keepsStates = g.keepsStates
			claims = append(claims, claim{i, set, ok, taken, byLoop})
			if ok && !taken {
				builtBy[id] = generated
			}
		}
	}
	return claims, builtBy
}

// aggregateSets are the Uber unions policy, the policy/ip projection, selects (ADR-11), in class order.
func aggregateSets(policy map[string]any) []FirewallSet {
	var selected []string
	for _, r := range rows(policy["aggregates"]) {
		selected = append(selected, str(r, "class"))
	}
	var sets []FirewallSet
	for _, c := range classes {
		if slices.Contains(selected, c) {
			for _, family := range []string{"ipv4", "ipv6"} {
				sets = append(sets, firewallSet("ip-aggregate/"+c+"/"+family, family, c, "Alias"))
			}
		}
	}
	return sets
}
