package main

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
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

// lister answers LookupListed and SimulateTraffic (#4300): what the lists that are in force say of addresses and domains. It changes nothing.
type lister struct {
	store    *resources.Store // nil without --resource-dir
	settings *settings.Store
	stateDir string
	dbDir    string        // "" without --db-dir
	geoipDir string        // "" without --geoip-dir
	ccDir    string        // the country folder in it, or --cc-dir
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
	AS      *geoip.AS   `json:"as,omitempty"` // the fields of ASN
	Unknown []string    `json:"unknown"`
}

// listedSet is one set's part of it.
type listedSet struct {
	update.SetEntry
	Effect     string            `json:"effect,omitempty"` // SimulateTraffic: blocks, permits, matches, alias_only, other_direction, inactive, unknown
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
	Domain     string      `json:"domain"`
	Result     dns.Segment `json:"result"`
	Generation string      `json:"generation,omitempty"` // of the DNSBL snapshot that it was looked up in
}

type listedAnswer struct {
	Addresses []listedAddress `json:"addresses"`
	Domains   []listedDomain  `json:"domains"`
	Client    *dns.Segment    `json:"client,omitempty"` // who the domains were looked up for: the trace's step
}

func (l *lister) wrap(methods map[string]method) {
	methods["SimulateTraffic"] = l.simulator()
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
		client, err := optionalAddress("client", p.Client)
		if err != nil {
			return nil, err
		}
		at, err := l.at(p.Time)
		if err != nil {
			return nil, err
		}
		done, err := take(ctx, l.turn)
		if err != nil {
			return nil, err
		}
		defer done()
		answer := listedAnswer{}
		if answer.Addresses, err = l.addresses(ctx, addrs); err != nil {
			return nil, err
		}
		if answer.Domains, answer.Client, err = l.domains(ctx, p.Domains, client, at); err != nil {
			return nil, err
		}
		return answer, nil
	}}
}

// take waits for one of the places of turn, as long as ctx lasts; done gives it back.
func take(ctx context.Context, turn chan struct{}) (done func(), err error) {
	select {
	case turn <- struct{}{}:
		return func() { <-turn }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// at is the time that a call asks for, now by default.
func (l *lister) at(unix *int64) (time.Time, error) {
	if unix == nil {
		return l.now(), nil
	}
	if *unix < 0 {
		return time.Time{}, newError(codeInvalidArgument, "no time to look up", fieldError{Field: "time", Message: "must be a time in Unix seconds"})
	}
	return time.Unix(*unix, 0), nil
}

// optionalAddress is plainAddress, and no address for "".
func optionalAddress(field, s string) (netip.Addr, error) {
	if s == "" {
		return netip.Addr{}, nil
	}
	return plainAddress(field, s)
}

func plainAddress(field, s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return a, newError(codeInvalidArgument, "not an address", fieldError{Field: field, Message: "must be an IPv4 or IPv6 address"})
	}
	return a.Unmap(), nil
}

// plainDomain is s as DNS writes it, in lower case and without the trailing dot. A name of ASCII alone stays as it is: clients also ask names
// that no registry has, and the logs that a page shows have them.
func plainDomain(field, s string) (string, error) {
	name, ok := s, true
	if strings.ContainsFunc(s, func(r rune) bool { return r > '~' }) {
		name, ok = feedparse.IDNToASCII(s)
	}
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	ok = ok && len(name) <= 253 && !strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' })
	for label := range strings.SplitSeq(name, ".") {
		ok = ok && label != "" && len(label) <= 63
	}
	if !ok {
		return "", newError(codeInvalidArgument, "not a domain", fieldError{Field: field, Message: "must be a domain name"})
	}
	return name, nil
}

// addresses is what the sets, the feeds and the GeoIP databases say of each of addrs.
func (l *lister) addresses(ctx context.Context, addrs []netip.Addr) ([]listedAddress, error) {
	out := make([]listedAddress, len(addrs))
	if len(addrs) == 0 {
		return out, nil
	}
	conf := map[string]map[string]any{}
	setsUnknown := l.store == nil
	for _, id := range []string{"feeds/ipv4", "feeds/ipv6", "policy/ip", "ingest"} {
		var err error
		conf[id], err = l.settings.GetClear(id)
		setsUnknown = setsUnknown || err != nil // not initialized
	}
	kind := update.ListKind(conf)
	var sets map[netip.Addr][]update.SetEntry
	var exempt map[netip.Addr][]update.ExemptList
	if !setsUnknown {
		off, _ := conf["ingest"]["packageDisabled"].(bool)
		var tables map[string]bool
		var err error
		if sets, tables, err = update.SetsHolding(ctx, l.store, l.stateDir, off, addrs, l.now()); err == nil && l.dbDir != "" {
			exempt, err = update.ExemptLists(ctx, conf, filepath.Join(l.dbDir, "original"), tables, addrs)
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		setsUnknown = err != nil
	}
	country, asn := geoip.Database{Path: filepath.Join(l.ccDir, geoip.Lookup)}, geoip.Database{Path: filepath.Join(l.geoipDir, asnDatabase)}
	defer country.Close()
	defer asn.Close()
	for i, a := range addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r := listedAddress{Address: a.String(), Sets: []listedSet{}, Unknown: []string{}}
		if setsUnknown {
			r.Unknown = append(r.Unknown, "sets")
		}
		feeds := l.events != nil
		for _, s := range sets[a] {
			set, whole := l.withFeeds(s, a, kind)
			r.Sets, feeds = append(r.Sets, set), feeds && whole
		}
		if !feeds {
			r.Unknown = append(r.Unknown, "feeds")
		}
		r.Sets = append(r.Sets, exemptSets(sets[a], exempt[a], kind)...)
		if s, ok := l.crowdSecSet(a); ok {
			r.Sets = append(r.Sets, s)
		}
		err := fs.ErrNotExist // without the folder nothing is read against the working directory
		if l.geoipDir != "" {
			r.Country, err = country.Country(r.Address)
		}
		if err != nil {
			r.Unknown = append(r.Unknown, "country")
		}
		if l.geoipDir != "" {
			if r.ASN, err = asn.ASN(r.Address); err == nil {
				r.AS, err = asn.AS(r.Address)
			}
		}
		if err != nil {
			r.Unknown = append(r.Unknown, "asn")
		}
		out[i] = r
	}
	return out, nil
}

// withFeeds is s with the lists that have a in it, and whether Core can tell them.
func (l *lister) withFeeds(s update.SetEntry, a netip.Addr, kind func(string) string) (set listedSet, whole bool) {
	set = listedSet{SetEntry: s, Feeds: []listedFeed{}}
	if l.events == nil || s.State == update.SetUnknown {
		return set, l.events != nil
	}
	holders, reputed, whole := l.events.Holders(s.Class, s.Table, a)
	for _, h := range holders {
		k := kind(h.Feed)
		switch {
		case h.GeoIP:
			k = update.KindGeoIP
		case h.Mark == eventlog.Typed:
			k = update.KindCustom
		case h.Mark == eventlog.Resolved:
			k = update.KindResolved
		}
		set.Feeds = append(set.Feeds, listedFeed{h.Feed, k, h.Entry})
	}
	if reputed.Network != "" {
		set.Reputation = &reputed
	}
	return set, whole
}

// exemptSets are the sets of lists, but for those that said says something of already.
func exemptSets(said []update.SetEntry, lists []update.ExemptList, kind func(string) string) (sets []listedSet) {
	known := map[string]bool{}
	for _, s := range said {
		known[s.Table] = true
	}
	for _, s := range lists {
		if known[s.Table] {
			continue
		}
		feed := listedFeed{Feed: s.List, Kind: kind(s.List), Entry: s.Entry}
		if n := len(sets); n > 0 && sets[n-1].Table == s.Table {
			sets[n-1].Feeds = append(sets[n-1].Feeds, feed)
			continue
		}
		sets = append(sets, listedSet{SetEntry: update.SetEntry{Table: s.Table, Class: s.Class, Action: s.Action, Direction: s.Direction,
			State: update.SetExempt, Entry: s.Entry}, Feeds: []listedFeed{feed}})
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

// domains is what the policies of client at at, or Baseline for no client, say of each of names, and the trace's step that says who the
// client is, nil when no name came as far.
func (l *lister) domains(ctx context.Context, names []string, client netip.Addr, at time.Time) (domains []listedDomain, who *dns.Segment, err error) {
	domains = make([]listedDomain, len(names))
	if len(names) == 0 {
		return domains, nil, nil
	}
	if l.dns == nil {
		for i, name := range names {
			domains[i] = listedDomain{Domain: name, Result: dns.Segment{ID: dns.SegmentAccess, Status: dns.Unknown, Code: "not_serving"}}
		}
		return domains, nil, nil
	}
	trace := l.dns.tracer(at)
	for i, name := range names {
		d := &domains[i]
		d.Domain = name
		t, err := trace(ctx, dns.TraceQuery{Name: name, Type: uint16(dnsmessage.TypeA), Client: client, NoUpstream: true})
		if err != nil { // plainDomain has let no name through that is none
			return nil, nil, err
		}
		for _, s := range t.Segments {
			switch s.ID {
			case dns.SegmentClients:
				who = cmp.Or(who, &s)
			case dns.SegmentAccess, dns.SegmentOwnAnswer, dns.SegmentLayers:
				d.Result = s
			case dns.SegmentAnswer:
				if a, _ := s.Details.(dns.Answer); a.Generation != 0 {
					d.Generation = strconv.FormatInt(a.Generation, 10)
				}
			}
		}
	}
	return domains, who, nil
}
