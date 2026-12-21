package eventlog

import (
	"encoding/json"
	"maps"
	"net/netip"
	"os"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// reputationFile, beside the list folders, is each /24 that Reputation blocks in the lists of an alias, and the entries there of the
// alias's feeds as the last Update read them (update.IPSets, issue #5134):
// {"pfB_A_v4": {"networks": ["192.0.2.0/24"], "entries": {"A1_v4": ["192.0.2.9"]}}}. There is none while Reputation blocks no /24.
const reputationFile = "ip_lists.reputation"

// reputationFeed is the feed the rows name for an address of such a /24 that no feed lists itself. A feed's own name ends in its family.
const reputationFeed = "Reputation"

// repNetworks is what Reputation did to the lists of one alias.
type repNetworks struct {
	networks map[netip.Prefix]bool
	lists    []uint32 // the alias's feeds, by their numbers in index.replaced; sorted, never nil
}

func (x *index) readReputation(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var aliases map[string]struct {
		Networks []netip.Prefix      `json:"networks"`
		Entries  map[string][]string `json:"entries"`
	}
	if err := json.Unmarshal(b, &aliases); err != nil {
		return err
	}
	x.reputation, x.replaced = map[string]repNetworks{}, &table{}
	for alias, a := range aliases {
		r := repNetworks{networks: map[netip.Prefix]bool{}, lists: []uint32{}}
		for _, n := range a.Networks {
			r.networks[n] = true
		}
		for _, feed := range slices.Sorted(maps.Keys(a.Entries)) {
			list := uint32(len(x.replaced.names))
			x.replaced.names, r.lists = append(x.replaced.names, feed), append(r.lists, list)
			for _, entry := range a.Entries[feed] {
				x.replaced.add(entry, list)
			}
		}
		x.reputation[alias] = r
	}
	x.replaced.sort()
	return nil
}

// reputationOf is the /24 that Reputation blocked in the list feed of the table in, which index.find found addr in for a rule of list,
// with the alias of that list, and the alias's feed that lists addr itself with its entry, or reputationFeed and the /24. All are ""
// when the list has its entry from its provider. A rule on a combined list has no feeds of its own: those of the found list's alias count.
func (x *index) reputationOf(action firewall.Action, list, feed string, in *table, addr netip.Addr) (own, entry, alias, network string) {
	if len(x.reputation) == 0 || !addr.Is4() {
		return "", "", "", ""
	}
	alias = x.aliasOf(action, list, func(p published) bool { return p.table == in && p.table.names[p.list] == feed })
	r, net := x.reputation[alias], netip.PrefixFrom(addr, 24).Masked()
	if !r.networks[net] {
		return "", "", "", ""
	}
	if own, entry = x.replaced.find(addr, r.lists); own == "" {
		own, entry = reputationFeed, net.String()
	}
	return own, entry, alias, net.String()
}
