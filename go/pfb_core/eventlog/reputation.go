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

// repAlias is an alias in whose lists Reputation blocks a /24.
type repAlias struct {
	alias string
	feeds []uint32 // the alias's feeds, by their numbers in index.replaced; sorted, never nil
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
	x.reputation, x.replaced = map[netip.Prefix][]repAlias{}, &table{}
	for _, alias := range slices.Sorted(maps.Keys(aliases)) {
		a, r := aliases[alias], repAlias{alias, []uint32{}}
		for _, feed := range slices.Sorted(maps.Keys(a.Entries)) {
			list := uint32(len(x.replaced.names))
			x.replaced.names, r.feeds = append(x.replaced.names, feed), append(r.feeds, list)
			for _, entry := range a.Entries[feed] {
				x.replaced.add(entry, list)
			}
		}
		for _, n := range a.Networks {
			x.reputation[n] = append(x.reputation[n], r)
		}
	}
	x.replaced.sort()
	return nil
}

// reputationOf is what holds addr for a rule of list when that is a /24 of Reputation, else the zero Current: the feed that lists addr
// itself, with its entry, or reputationFeed and the /24. A rule on a combined list has no feeds of its own: those of the first alias that
// was made from the list index.find finds count.
func (x *index) reputationOf(action firewall.Action, list string, addr netip.Addr) (now Current) {
	if len(x.reputation) == 0 {
		return now
	}
	net := netip.PrefixFrom(addr, 24).Masked()
	here := x.reputation[net]
	if here == nil {
		return now
	}
	holder, _, in := x.find(action, list, addr)
	var feeds []uint32
	for _, r := range here {
		g := x.groups[r.alias]
		if (now.Alias == "" || r.alias == list) && g.table == in && slices.ContainsFunc(g.lists, func(l uint32) bool { return in.names[l] == holder }) {
			now.Alias, feeds = r.alias, r.feeds
		}
	}
	if now.Alias == "" {
		return now
	}
	now.Holder, now.Reputation = holder, net.String()
	if now.Feed, now.Entry = x.replaced.find(addr, feeds); now.Feed == "" {
		now.Feed, now.Entry = reputationFeed, now.Reputation
	}
	return now
}
