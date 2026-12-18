package update

import (
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// FirewallSet is one firewall set an Update publishes, as --check-settings reports it (#4839). Action and Direction are what
// the apply's request carries for it; an alias_only set has no direction.
type FirewallSet struct {
	Name      string   `json:"name"` // the alias the apply loads
	Family    string   `json:"family"`
	Resource  string   `json:"resource"` // the id in Core's store
	Action    string   `json:"action"`
	Direction []string `json:"direction,omitempty"`
	class     string   // the list class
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
	var groups []ipGroup
	for _, s := range continentSets(settings["feeds/geoip"]) {
		groups = append(groups, generatedGroup(s.GeoSet))
	}
	for _, s := range dnsblipSets(settings) {
		groups = append(groups, generatedGroup(s))
	}
	for _, family := range []string{"ipv4", "ipv6"} {
		groups = append(groups, configuredGroups(settings, family)...)
	}
	sets := []FirewallSet{}
	claims, _ := claimIDs(groups)
	for _, c := range claims {
		if c.ok && !c.taken {
			sets = append(sets, c.set)
		}
	}
	sets = append(sets, aggregateSets(settings["policy/ip"])...)
	slices.SortFunc(sets, func(a, b FirewallSet) int { return strings.Compare(a.Resource, b.Resource) })
	return sets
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
