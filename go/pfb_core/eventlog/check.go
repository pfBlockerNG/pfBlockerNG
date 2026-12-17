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
	addresses := []*table{x.native, x.classes[row.Action]}
	networks := []*table{x.classes[row.Action], x.native}
	feed := row.Feed
	if _, category, et := strings.Cut(row.Feed, ":"); et {
		addresses, networks, feed = []*table{x.et}, []*table{x.et}, category
	} else if ofContinent(row.List) {
		networks = []*table{x.country()}
	}
	if slices.ContainsFunc(slices.Concat(addresses, networks), func(t *table) bool { return t.has(feed, row.Entry) }) {
		return Current{Listed: true}
	}
	for _, t := range addresses {
		if name := t.exact(row.Address); name != "" {
			return Current{Feed: name, Entry: row.Address.String()}
		}
	}
	for _, t := range networks {
		if name, network := t.network(row.Address); name != "" {
			return Current{Feed: name, Entry: network.String()}
		}
	}
	return Current{}
}
