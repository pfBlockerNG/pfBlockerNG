package eventlog

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Holder is a list, as the last Update published it, that has an address, and its entry. GeoIP: the list of a country, or of a continent
// for what no country's list has.
type Holder struct {
	Feed, Entry string
	GeoIP       bool
	Mark        string // Typed or Resolved for a Custom Source, "" for any other list
	// Made: Entry is none of the list's own, but of a /24 that Reputation blocks. Own is the list's own entry for the address, "" for none.
	Made bool
	Own  string
}

// Reputed is the network that Reputation blocks as a whole and that holds an address, and the feed that lists the address itself with its
// entry, or reputationFeed and the network. The zero one: there is none.
type Reputed struct {
	Network string `json:"network"`
	Feed    string `json:"feed"`
	Entry   string `json:"entry"`
}

// Holders are the lists that the table alias, of the list class class (deny, permit, match or native), was made from and that have addr.
// Not whole: a file of the lists could not be read, so one may be missing.
func (l *Log) Holders(class, alias string, addr netip.Addr) (holders []Holder, reputed Reputed, whole bool) {
	x := l.index()
	family := "ipv6"
	if addr.Is4() {
		family = "ipv4"
	}
	combined, _ := apply.Alias("ip-aggregate/" + class + "/" + family) // it has the lists of every alias of its class
	for _, p := range x.published {
		if p.table != x.folder(class) || p.alias != alias && alias != combined {
			continue
		}
		h := Holder{Mark: p.mark}
		if h.Feed, h.Entry = p.table.find(addr, []uint32{p.list}); h.Feed == "" {
			continue
		}
		if class == "deny" {
			made, own := x.reputedIn(p, addr)
			h.Made, h.Own, reputed = made != Reputed{}, own, cmp.Or(reputed, made)
		}
		if h.Feed == p.alias && ofContinent(p.alias) {
			h.GeoIP = true
			if country, entry := x.country().find(addr, nil); country != "" {
				h.Feed, h.Entry = country, entry
			}
		}
		holders = append(holders, h)
	}
	return holders, reputed, !x.partial.Load()
}

// reputedIn is the network of Reputation by which the list p has addr, and the entry for addr that p had when it was read; the zero one when p
// has addr by an entry of its own, or not at all.
func (x *index) reputedIn(p published, addr netip.Addr) (made Reputed, own string) {
	net := netip.PrefixFrom(addr, 24).Masked()
	for _, r := range x.reputation[net] {
		name := p.table.names[p.list]
		if _, entry := p.table.network(addr, []uint32{p.list}); r.alias != p.alias || entry == "" || r.read.has(name, entry) {
			continue
		}
		feed, entry := r.read.find(addr, nil)
		if feed == "" {
			feed, entry = reputationFeed, net.String()
		}
		if list := slices.Index(r.read.names, name); list >= 0 {
			_, own = r.read.find(addr, []uint32{uint32(list)})
		}
		return Reputed{net.String(), feed, entry}, own
	}
	return Reputed{}, ""
}
