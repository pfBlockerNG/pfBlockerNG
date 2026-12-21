package eventlog

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// Logged is what a row of the logs says of its address: the alias (List) whose rule acted on it, and the feed and its entry that held it.
type Logged struct {
	Action      firewall.Action
	List        string
	Feed, Entry string
	Address     netip.Addr
}

// Current is what holds that address now: Listed, the same entry of the same feed; else the feed that does, its entry and the alias
// the last Update published the feed's list in (index.aliasOf), all "" when none does. Reputation is the /24 that Reputation blocks and
// that holds the address, whether Listed or not: Feed is then the one that lists the address itself, or reputationFeed. "" when there is none.
type Current struct {
	Listed bool   `json:"listed"`
	Feed   string `json:"feed"`
	Entry  string `json:"entry"`
	Alias  string `json:"alias"`

	Reputation string `json:"reputation"`
}

// Check compares a row with the lists as they are published now, in the order attribute looks: of what it just named, Listed is true.
func (l *Log) Check(row Logged) Current {
	x := l.index()
	tables, feed := []*table{x.native, x.classes[row.Action]}, row.Feed
	label, logged, et := strings.Cut(row.Feed, ":")
	if et {
		tables, feed = []*table{x.et}, logged
	} else {
		if g, ok := x.groups[row.List]; ok {
			tables = append(tables, g.table)
		}
		if ofContinent(row.List) { // also an older group of that name, for which find goes on to the countries
			tables = append(tables, x.country())
		}
	}
	var now Current
	if len(x.reputation) > 0 {
		if found, _, in := x.find(row.Action, row.List, row.Address); found != "" {
			now.Feed, now.Entry, now.Alias, now.Reputation = x.reputationOf(row.Action, row.List, found, in, row.Address)
		}
	}
	listed := slices.ContainsFunc(tables, func(t *table) bool { return t.has(feed, row.Entry) })
	if now.Reputation != "" && !et { // the /24 in the feed's list is not the feed's
		listed = listed && row.Entry != now.Reputation || row.Feed == now.Feed && row.Entry == now.Entry || x.replaced.has(feed, row.Entry)
	}
	switch {
	case listed:
		return Current{Listed: true, Reputation: now.Reputation}
	case now.Reputation != "" && !et:
		return now
	}
	holds := func(p published) bool { // a category says nothing of the feed: attribute found one named with the label
		held, _ := p.table.find(row.Address, []uint32{p.list})
		return held != "" && strings.Contains(held, label)
	}
	if et {
		category, held := x.et.find(row.Address, nil)
		if now.Reputation != "" && (category == "" || now.Feed == reputationFeed) {
			return now
		}
		now.Feed, now.Entry = category, held
	} else {
		var in *table
		now.Feed, now.Entry, in = x.find(row.Action, row.List, row.Address)
		holds = func(p published) bool { // two lists can have one name: the alias's own holds the address
			held, _ := p.table.find(row.Address, []uint32{p.list})
			return p.table == in && held == now.Feed
		}
		if ofContinent(row.List) && in == x.country() { // a country's list is no alias's, but a continent's holds its entries
			holds = func(p published) bool { return p.table.names[p.list] == p.alias && p.table.has(p.alias, now.Entry) }
		}
	}
	if now.Feed != "" && now.Reputation == "" { // else it is known
		now.Alias = x.aliasOf(row.Action, row.List, holds)
	}
	return now
}
