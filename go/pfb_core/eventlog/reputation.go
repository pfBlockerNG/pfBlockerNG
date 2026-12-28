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
// {"pfB_A_v4": {"key": "…", "networks": ["192.0.2.0/24"], "entries": {"A1_v4": ["192.0.2.9"]}}}. There is none while Reputation is off.
const reputationFile = "ip_lists.reputation"

// reputationFeed is the feed the rows name for an address of such a /24 that no feed lists itself. A feed's own name ends in its family.
const reputationFeed = "Reputation"

// repAlias is an alias in whose lists Reputation blocks a /24.
type repAlias struct {
	alias string
	read  *table // the entries of the alias's feeds there, as they were read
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
	x.reputation = map[netip.Prefix][]repAlias{}
	for _, alias := range slices.Sorted(maps.Keys(aliases)) {
		a, r := aliases[alias], repAlias{alias, &table{}}
		for _, feed := range slices.Sorted(maps.Keys(a.Entries)) {
			list := uint32(len(r.read.names))
			r.read.names = append(r.read.names, feedName(feed))
			for _, entry := range a.Entries[feed] {
				r.read.add(entry, list)
			}
		}
		r.read.sort()
		for _, n := range a.Networks {
			x.reputation[n] = append(x.reputation[n], r)
		}
	}
	return nil
}

// reputationOf is what holds addr for a rule of list when that is a /24 of Reputation, else the zero Current: the feed that lists addr
// itself, with its entry, or reputationFeed and the /24. A rule on a combined list has no feeds of its own: those of the first alias that
// was made from the list index.find finds count, and read is what they had there. Not so for a
// continent's, on which Reputation never acts: only an older group of its name counts (#6049). an Exempt group can leave addr in a Custom Source
// alone: it is no /24 of Reputation that holds it then, but an entry that list has itself.
func (x *index) reputationOf(action firewall.Action, list string, addr netip.Addr) (now Current, read *table) {
	if len(x.reputation) == 0 {
		return now, nil
	}
	net := netip.PrefixFrom(addr, 24).Masked()
	here := x.reputation[net]
	if here == nil {
		return now, nil
	}
	holder, _, in := x.find(action, list, addr)
	own := false // a list of the rule's own group has it
	if g, ok := x.groups[list]; ok {
		name, _ := g.table.find(addr, g.lists)
		own = name != ""
	}
	for _, r := range here {
		g := x.groups[r.alias]
		if (r.alias == list || now.Alias == "" && !own && !ofContinent(list)) && g.table == in && slices.ContainsFunc(g.lists, func(l uint32) bool { held, _ := in.find(addr, []uint32{l}); return held == holder }) {
			now.Alias, read = r.alias, r.read
		}
	}
	if !slices.ContainsFunc(x.groups[now.Alias].lists, func(l uint32) bool {
		_, entry := in.network(addr, []uint32{l})
		return entry != "" && !read.has(in.names[l], entry)
	}) {
		return Current{}, nil
	}
	now.Reputation = net.String()
	if now.Feed, now.Entry = read.find(addr, nil); now.Feed == "" {
		now.Feed, now.Entry = reputationFeed, now.Reputation
	}
	return now, read
}
