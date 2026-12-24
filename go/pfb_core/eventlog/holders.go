package eventlog

import (
	"net/netip"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
)

// Holder is a list, as the last Update published it, that has an address, and its entry. GeoIP: the list of a country, or of a continent
// for what no country's list has.
type Holder struct {
	Feed, Entry string
	GeoIP       bool
}

// Reputed is the network that Reputation blocks as a whole and that holds an address, and the feed that lists the address itself with its
// entry, or reputationFeed and the network. The zero one: there is none.
type Reputed struct {
	Network string `json:"network"`
	Feed    string `json:"feed"`
	Entry   string `json:"entry"`
}

// combined are the tables that hold the lists of every alias of their class.
var combined = map[string]bool{"pfB_Deny_Aggregated_v4": true, "pfB_Deny_Aggregated_v6": true, "pfB_Permit_Aggregated_v4": true, "pfB_Permit_Aggregated_v6": true,
	"pfB_Match_Aggregated_v4": true, "pfB_Match_Aggregated_v6": true, "pfB_Native_Aggregated_v4": true, "pfB_Native_Aggregated_v6": true}

// Holders are the lists that the table alias, of the list class class (deny, permit, match or native), was made from and that have addr.
func (l *Log) Holders(class, alias string, addr netip.Addr) (holders []Holder, reputed Reputed) {
	x := l.index()
	lists := map[string]*table{"deny": x.classes[firewall.Block], "permit": x.classes[firewall.Permit], "match": x.classes[firewall.Match], "native": x.native}[class]
	if lists == nil {
		return nil, Reputed{}
	}
	for _, p := range x.published {
		if p.table != lists || p.alias != alias && !combined[alias] {
			continue
		}
		h := Holder{}
		if h.Feed, h.Entry = p.table.find(addr, []uint32{p.list}); h.Feed == "" {
			continue
		}
		if h.Feed == p.alias && ofContinent(p.alias) {
			h.GeoIP = true
			if country, entry := x.country().find(addr, nil); country != "" {
				h.Feed, h.Entry = country, entry
			}
		}
		holders = append(holders, h)
	}
	if class == "deny" {
		if now, _ := x.reputationOf(firewall.Block, alias, addr); now.Reputation != "" {
			reputed = Reputed{now.Reputation, now.Feed, now.Entry}
		}
	}
	return holders, reputed
}
