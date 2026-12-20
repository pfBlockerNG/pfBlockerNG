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

// Current is what holds that address now: Listed, the same entry of the same feed; else the feed that does and its entry, both ""
// when none does.
type Current struct {
	Listed bool   `json:"listed"`
	Feed   string `json:"feed"`
	Entry  string `json:"entry"`
}

// Check compares a row with the lists as they are published now, in the order attribute looks: of what it just named, Listed is true.
func (l *Log) Check(row Logged) Current {
	x := l.index()
	tables, feed := []*table{x.native, x.classes[row.Action]}, row.Feed
	_, category, et := strings.Cut(row.Feed, ":")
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
	if slices.ContainsFunc(tables, func(t *table) bool { return t.has(feed, row.Entry) }) {
		return Current{Listed: true}
	}
	var now Current
	if et {
		now.Feed, now.Entry = x.et.find(row.Address, nil)
	} else {
		now.Feed, now.Entry = x.find(row.Action, row.List, row.Address)
	}
	return now
}
