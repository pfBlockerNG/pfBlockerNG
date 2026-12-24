package main

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// maxListed is how many addresses and domains one LookupListed takes together.
const maxListed = 1024

// crowdSecClass is the class of CrowdSec's two sets, which come from its decisions and no Update.
const crowdSecClass = "crowdsec"

// reasonNotLoaded is why Core cannot tell what those hold: the bouncer that fills them has read no decisions.
const reasonNotLoaded = "not_loaded"

// lister answers LookupListed (#4300): what the lists that are in force say of addresses and domains. It changes nothing.
type lister struct {
	store    *resources.Store // nil without --resource-dir
	settings *settings.Store
	dbDir    string        // "" without --db-dir
	geoipDir string        // "" without --geoip-dir
	events   *eventlog.Log // nil without --firewall-events: no feed is known
	dns      *pfbDNS       // nil without --dns-host
	crowdSec *crowdSecHost
	now      func() time.Time
	turn     chan struct{} // of one: a lookup reads every set, so only one runs at a time
}

// listedAddress is what LookupListed says of an address. Unknown names what Core cannot tell: sets, feeds, country, asn.
type listedAddress struct {
	Address string      `json:"address"`
	Sets    []listedSet `json:"sets"`
	Country string      `json:"country"`
	ASN     string      `json:"asn"`
	Unknown []string    `json:"unknown"`
}

// listedSet is one set's part of it.
type listedSet struct {
	update.SetEntry
	Reputation *eventlog.Reputed `json:"reputation,omitempty"`
	Origin     string            `json:"origin,omitempty"` // of CrowdSec's decision, as its scenario
	Scenario   string            `json:"scenario,omitempty"`
	Feeds      []listedFeed      `json:"feeds"`
}

type listedFeed struct {
	Feed  string `json:"feed"`
	Kind  string `json:"kind"`
	Entry string `json:"entry"`
}

// listedDomain is what LookupListed says of a domain: the trace's step that decides it before anything is resolved (docs/misc/dns-trace.md).
type listedDomain struct {
	Domain string      `json:"domain"`
	Result dns.Segment `json:"result"`
}

type listedAnswer struct {
	Addresses  []listedAddress `json:"addresses"`
	Domains    []listedDomain  `json:"domains"`
	Client     *dns.Segment    `json:"client,omitempty"`     // who the domains were looked up for: the trace's step
	Generation string          `json:"generation,omitempty"` // of the DNSBL snapshot that the domains were looked up in
}

func (l *lister) wrap(methods map[string]method) {
	methods["LookupListed"] = method{call: func(ctx context.Context, params []byte) (any, error) {
		var p struct {
			Addresses []string `json:"addresses"`
			Domains   []string `json:"domains"`
			Client    string   `json:"client"`
			Time      *int64   `json:"time"`
		}
		if err := decodeParams(params, &p); err != nil {
			return nil, err
		}
		if n := len(p.Addresses) + len(p.Domains); n == 0 || n > maxListed {
			return nil, newError(codeInvalidArgument, "a call looks up at least one address or domain, and a bounded number",
				fieldError{Field: "addresses", Message: fmt.Sprintf("1 to %d together with domains", maxListed)})
		}
		addrs := make([]netip.Addr, len(p.Addresses))
		for i, a := range p.Addresses {
			var err error
			if addrs[i], err = plainAddress(fmt.Sprintf("addresses[%d]", i), a); err != nil {
				return nil, err
			}
		}
		for i, d := range p.Domains {
			var err error
			if p.Domains[i], err = plainDomain(fmt.Sprintf("domains[%d]", i), d); err != nil {
				return nil, err
			}
		}
		var client netip.Addr
		if p.Client != "" {
			var err error
			if client, err = plainAddress("client", p.Client); err != nil {
				return nil, err
			}
		}
		at := l.now()
		if p.Time != nil {
			if *p.Time < 0 {
				return nil, newError(codeInvalidArgument, "no time to look up", fieldError{Field: "time", Message: "must be a time in Unix seconds"})
			}
			at = time.Unix(*p.Time, 0)
		}
		select {
		case l.turn <- struct{}{}:
			defer func() { <-l.turn }()
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		answer := listedAnswer{Domains: make([]listedDomain, len(p.Domains))}
		var err error
		if answer.Addresses, err = l.addresses(ctx, addrs); err != nil {
			return nil, err
		}
		for i, name := range p.Domains {
			answer.Domains[i].Domain = name
			if err := l.domain(ctx, &answer, i, client, at); err != nil {
				return nil, err
			}
		}
		return answer, nil
	}}
}

func plainAddress(field, s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return a, newError(codeInvalidArgument, "not an address", fieldError{Field: field, Message: "must be an IPv4 or IPv6 address"})
	}
	return a.Unmap(), nil
}

// plainDomain is s as DNS writes it, in lower case and without the trailing dot.
func plainDomain(field, s string) (string, error) {
	name, ok := feedparse.IDNToASCII(s)
	if name = strings.ToLower(strings.TrimSuffix(name, ".")); ok && name != "" && !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return name, nil
	}
	return "", newError(codeInvalidArgument, "not a domain", fieldError{Field: field, Message: "must be a domain name"})
}

// addresses is what the sets, the feeds and the GeoIP databases say of each of addrs.
func (l *lister) addresses(ctx context.Context, addrs []netip.Addr) ([]listedAddress, error) {
	out := make([]listedAddress, len(addrs))
	if len(addrs) == 0 {
		return out, nil
	}
	conf := map[string]map[string]any{}
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "policy/ip", "ingest"} {
		conf[id], _ = l.settings.GetClear(id) // none while the settings are not initialized: no group, and no Suppression
	}
	kind := update.ListKind(conf)
	var sets map[netip.Addr][]update.SetEntry
	var suppressed map[netip.Addr][]update.SuppressedList
	setsUnknown := l.store == nil
	if !setsUnknown {
		var err error
		if sets, err = update.SetsHolding(ctx, l.store, addrs, l.now()); err == nil && l.dbDir != "" {
			suppressed, err = update.SuppressedLists(ctx, conf, filepath.Join(l.dbDir, "original"), addrs)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		setsUnknown = err != nil
	}
	country, asn := geoip.Database{Path: filepath.Join(l.geoipDir, countryDatabase)}, geoip.Database{Path: filepath.Join(l.geoipDir, asnDatabase)}
	defer country.Close()
	defer asn.Close()
	for i, a := range addrs {
		r := listedAddress{Address: a.String(), Sets: []listedSet{}, Unknown: []string{}}
		if setsUnknown {
			r.Unknown = append(r.Unknown, "sets")
		}
		if l.events == nil {
			r.Unknown = append(r.Unknown, "feeds")
		}
		for _, s := range sets[a] {
			r.Sets = append(r.Sets, l.withFeeds(s, a, kind))
		}
		r.Sets = append(r.Sets, suppressedSets(sets[a], suppressed[a], kind)...)
		if s, ok := l.crowdSecSet(a); ok {
			r.Sets = append(r.Sets, s)
		}
		var err error
		if r.Country, err = country.Country(r.Address); l.geoipDir == "" || err != nil {
			r.Country, r.Unknown = "", append(r.Unknown, "country")
		}
		if r.ASN, err = asn.ASN(r.Address); l.geoipDir == "" || err != nil {
			r.ASN, r.Unknown = "", append(r.Unknown, "asn")
		}
		out[i] = r
	}
	return out, nil
}

// withFeeds is s with the lists that have a in it.
func (l *lister) withFeeds(s update.SetEntry, a netip.Addr, kind func(string) string) listedSet {
	set := listedSet{SetEntry: s, Feeds: []listedFeed{}}
	if l.events == nil || s.State == update.SetUnknown {
		return set
	}
	holders, reputed := l.events.Holders(s.Class, s.Table, a)
	for _, h := range holders {
		k := kind(h.Feed)
		if h.GeoIP {
			k = update.KindGeoIP
		}
		set.Feeds = append(set.Feeds, listedFeed{h.Feed, k, h.Entry})
	}
	if reputed.Network != "" {
		set.Reputation = &reputed
	}
	return set
}

// suppressedSets are the sets of lists, but for those that said says something of already.
func suppressedSets(said []update.SetEntry, lists []update.SuppressedList, kind func(string) string) (sets []listedSet) {
	known := map[string]bool{}
	for _, s := range said {
		known[s.Table] = true
	}
	for _, s := range lists {
		if known[s.Table] {
			continue
		}
		feed := listedFeed{s.List, kind(s.List), s.Entry}
		if n := len(sets); n > 0 && sets[n-1].Table == s.Table {
			sets[n-1].Feeds = append(sets[n-1].Feeds, feed)
			continue
		}
		sets = append(sets, listedSet{SetEntry: update.SetEntry{Table: s.Table, Class: s.Class, Action: s.Action, Direction: s.Direction,
			State: update.SetSuppressed, Entry: s.Entry}, Feeds: []listedFeed{feed}})
	}
	return sets
}

// crowdSecSet is what CrowdSec's set says of a; false when that is nothing.
func (l *lister) crowdSecSet(a netip.Addr) (listedSet, bool) {
	s := listedSet{SetEntry: update.SetEntry{Table: "crowdsec_v4", Class: crowdSecClass, State: update.SetHeld}, Feeds: []listedFeed{}}
	if a.Is6() {
		s.Table = "crowdsec_v6"
	}
	ban, known := l.crowdSec.banned(a)
	switch {
	case !known:
		s.State, s.Reason = update.SetUnknown, reasonNotLoaded
	case !ban.Entry.IsValid():
		return s, false
	default:
		s.Entry, s.Origin, s.Scenario = apply.Spell(ban.Entry), ban.Origin, ban.Scenario
	}
	return s, true
}

// domain is what the policies of client at at, or Baseline for no client, say of the domain i of answer.
func (l *lister) domain(ctx context.Context, answer *listedAnswer, i int, client netip.Addr, at time.Time) error {
	d := &answer.Domains[i]
	if l.dns == nil {
		d.Result = dns.Segment{ID: dns.SegmentAccess, Status: dns.Unknown, Code: "not_serving"}
		return nil
	}
	trace, err := l.dns.trace(ctx, dns.TraceQuery{Name: d.Domain, Type: uint16(dnsmessage.TypeA), Client: client, NoUpstream: true}, at)
	if err != nil { // plainDomain has let no name through that is none
		return err
	}
	for _, s := range trace.Segments {
		switch s.ID {
		case dns.SegmentClients:
			answer.Client = cmp.Or(answer.Client, &s)
		case dns.SegmentAccess, dns.SegmentOwnAnswer, dns.SegmentLayers:
			d.Result = s
		case dns.SegmentAnswer:
			if a, _ := s.Details.(dns.Answer); a.Generation != 0 {
				answer.Generation = strconv.FormatInt(a.Generation, 10)
			}
		}
	}
	return nil
}
