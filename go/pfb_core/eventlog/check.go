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
// the last Update published the feed's list in (index.aliasOf), all "" when none does.
// Reputation is the /24 that Reputation blocks and that holds the address, also when Listed: Feed is then the one that lists the address
// itself, or reputationFeed; of a Listed one Feed, Entry and Alias are "". It is "" when there is none. Custom, only
// beside a /24, is whether the Custom Source of the group holds the address too, as it is published: no unlock opens
// that one, and an Exempt group only what nobody typed.
type Current struct {
	Listed     bool   `json:"listed"`
	Feed       string `json:"feed"`
	Entry      string `json:"entry"`
	Alias      string `json:"alias"`
	Reputation string `json:"reputation"`
	Custom     bool   `json:"custom"`
}

// Check compares a row with the lists as they are published now, in the order attribute looks: of what it just named, Listed is true.
func (l *Log) Check(row Logged) Current {
	x := l.index()
	tables, feed := []*table{x.native, x.classes[row.Action]}, row.Feed
	label, category, et := strings.Cut(row.Feed, ":")
	if et {
		tables, feed = []*table{x.et}, category
	} else {
		if g, ok := x.groups[row.List]; ok {
			tables = append(tables, g.table)
		}
		if ofContinent(row.List) { // also an older group of that name, for which find goes on to the countries
			tables = append(tables, x.country())
		}
	}
	if now, own := x.reputationOf(row.Action, row.List, row.Address); now.Reputation != "" { // that /24 in a feed's list is not the feed's
		g := x.groups[now.Alias]
		custom := strings.TrimSuffix(strings.TrimPrefix(now.Alias, "pfB_"), "_v4") + "_custom_v4"
		now.Custom = slices.ContainsFunc(g.lists, func(l uint32) bool {
			held, _ := g.table.find(row.Address, []uint32{l})
			return held == custom || held != "" && slices.Contains(g.typed, l)
		})
		if et && now.Feed != reputationFeed {
			own = x.et
			if category, held := x.et.find(row.Address, nil); category != "" {
				now.Feed, now.Entry = category, held
			}
		}
		if row.Feed == now.Feed && row.Entry == now.Entry || own.has(feed, row.Entry) {
			return Current{Listed: true, Reputation: now.Reputation, Custom: now.Custom}
		}
		return now
	}
	if slices.ContainsFunc(tables, func(t *table) bool { return t.has(feed, row.Entry) }) {
		return Current{Listed: true}
	}
	var now Current
	holds := func(p published) bool { // a category says nothing of the feed: attribute found one named with the label
		held, _ := p.table.find(row.Address, []uint32{p.list})
		return held != "" && strings.Contains(held, label)
	}
	if et {
		now.Feed, now.Entry = x.et.find(row.Address, nil)
	} else {
		var in *table
		now.Feed, now.Entry, in = x.find(row.Action, row.List, row.Address)
		holds = func(p published) bool { // two lists can have one name: the alias's own holds the address
			held, _ := p.table.find(row.Address, []uint32{p.list})
			return p.table == in && held == now.Feed
		}
		if ofContinent(row.List) && in == x.country() { // a country's list is no alias's, but a continent's holds its entries
			holds = func(p published) bool { return p.table.files[p.list] == p.alias && p.table.has(p.alias, now.Entry) }
		}
	}
	if now.Feed != "" {
		now.Alias = x.aliasOf(row.Action, row.List, holds)
	}
	return now
}
