package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/clientpolicy"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

var listedNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// listedRig is LookupListed over the files an Update leaves: the store's sets, the published lists and the databases.
type listedRig struct {
	*lister
	t       *testing.T
	backend *csBackend
	dir     string
}

// listedSettings are two Deny groups, one with a country and a Custom Source, and an exempt network.
func listedSettings() map[string]map[string]any {
	feed := func(name string) map[string]any {
		return map[string]any{"id": feedID(name), "name": name, "url": "https://lists.example/" + name}
	}
	entries := func(names ...string) (entries []any) {
		for _, name := range names {
			entries = append(entries, map[string]any{"ref": feedID(name)})
		}
		return entries
	}
	return map[string]map[string]any{
		"feeds/ipv4": {
			"feeds": []any{feed("A1"), feed("P1"), feed("S1"),
				map[string]any{"id": feedID("Abuse_custom"), "name": "Abuse_custom", "typed": true, "text": "192.0.2.5"},
				map[string]any{"id": feedID("Free"), "name": "Free", "typed": true, "text": "203.0.113.0/24"}},
			"groups": []any{
				map[string]any{"name": "Abuse", "action": "Deny_Both", "listClass": "deny",
					"entries": append(entries("A1", "Abuse_custom"), map[string]any{"kind": "country", "ref": "NL", "name": "Land"})},
				map[string]any{"name": "Good", "action": "Permit_Outbound", "listClass": "permit", "entries": entries("P1")},
				map[string]any{"name": "Spam", "action": "Alias_Deny", "listClass": "deny", "entries": entries("S1")},
				map[string]any{"name": "Free", "action": "Exempt", "entries": entries("Free")}}},
		"feeds/ipv6": {"feeds": []any{feed("A1"), feed("Free")},
			"groups": []any{map[string]any{"name": "Abuse", "action": "Deny_Both", "listClass": "deny", "entries": entries("A1")},
				map[string]any{"name": "Free", "action": "Exempt", "entries": entries("Free")}}},
		"ingest": {"reservedFilter": true},
	}
}

// bareBackend has no settings yet.
type bareBackend struct{ *csBackend }

func (bareBackend) Read(context.Context) (settings.Stored, error) { return settings.Stored{}, nil }

func newListedRig(t *testing.T) *listedRig {
	t.Helper()
	r := &listedRig{t: t, backend: &csBackend{values: listedSettings()}, dir: t.TempDir()}
	st, err := settings.Load(r.backend, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	db := filepath.Join(r.dir, "db")
	config := eventlog.Config{DBDir: db, CCDir: filepath.Join(r.dir, "cc"), ListsDigest: filepath.Join(db, update.ListsDigestFile), Logf: t.Logf,
		Zone: func() *time.Location { return time.UTC }, Security: slog.DiscardHandler, Settings: func() eventlog.Settings { return eventlog.Settings{} }}
	r.lister = &lister{store: resources.Open(filepath.Join(r.dir, "store")), settings: st, stateDir: filepath.Join(r.dir, "state"), dbDir: db, geoipDir: filepath.Join(r.dir, "geoip"), ccDir: filepath.Join(r.dir, "geoip", "cc"),
		events: eventlog.Start(t.Context(), config), crowdSec: &crowdSecHost{settings: st, flushed: true}, now: func() time.Time { return listedNow }, turn: make(chan struct{}, 1)}
	t.Cleanup(r.events.Stop)
	for name, from := range map[string]string{"cc/.country.mmdb": "dns/decider/testdata/GeoLite2-Country-Test.mmdb", asnDatabase: "geoip/testdata/asn-test.mmdb"} {
		r.write("geoip/"+name, readFile(t, from))
	}
	r.write("db/original/"+feedID("Free")+".parsed.ip", "203.0.113.0/24\n")
	r.write("db/original/"+feedID("Free")+"-v6.parsed.ip", "2001:db8:1::/48\n")
	r.lists(map[string]string{
		"deny/Abuse.A1_v4":           "192.0.2.0/25 198.51.100.7",
		"deny/Abuse.Land_v4":         "198.51.100.0/24",
		"deny/Abuse.Abuse_custom_v4": "192.0.2.5",
		"deny/Spam.S1_v4":            "192.0.2.5",
		"deny/pfB_Europe_v4":         "2.125.160.0/24",
		"deny/DNSBLIP_v4":            "192.0.2.77",
		"permit/Good.P1_v4":          "192.0.2.5/32",
		"permit/Unpublished_v4":      "192.0.2.5",
		"deny/Abuse.A1_v6":           "2001:db8::/32",
		"native/Own.N1_v4":           "100.64.0.0/10",
		"match/Seen.M1_v4":           "100.64.0.1",
	}, `{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4","deny/Abuse.Abuse_custom_v4 typed"],"pfB_Spam_v4":["deny/Spam.S1_v4"],
	  "pfB_Europe_v4":["deny/pfB_Europe_v4"],
	  "pfB_DNSBLIP_v4":["deny/DNSBLIP_v4"],"pfB_Good_v4":["permit/Good.P1_v4"],"pfB_Abuse_v6":["deny/Abuse.A1_v6"],
	  "pfB_Own_v4":["native/Own.N1_v4"],"pfB_Seen_v4":["match/Seen.M1_v4"]}`)
	r.write("cc/GB_v4.txt", "2.125.160.0/25\n")
	both := map[string]any{"action": "deny", "listClass": "deny", "direction": []string{"egress", "ingress"}}
	kept := map[string]any{"kept": []string{filepath.Join(db, "deny", "Abuse.Abuse_custom_v4.txt")}}
	maps.Copy(kept, both)
	r.set("ip-set/Abuse/ipv4", kept, "192.0.2.0/25", "192.0.2.5", "198.51.100.0/24")
	r.set("ip-set/Abuse/ipv6", both, "2001:db8::/32")
	r.set("ip-set/Spam/ipv4", map[string]any{"action": "alias_only", "listClass": "deny"}, "192.0.2.5")
	r.set("ip-set/Europe/ipv4", both, "2.125.160.0/24")
	r.set("ip-set/DNSBLIP/ipv4", both, "192.0.2.77")
	r.set("ip-set/Good/ipv4", map[string]any{"action": "permit", "listClass": "permit", "direction": []string{"egress"}}, "192.0.2.5")
	r.set("ip-set/Own/ipv4", map[string]any{"action": "alias_only", "listClass": "native"}, "100.64.0.0/10")
	r.set("ip-set/Seen/ipv4", map[string]any{"action": "match", "listClass": "match"}, "100.64.0.1")
	r.set("ip-aggregate/deny/ipv4", map[string]any{"action": "alias_only", "listClass": "deny"}, "192.0.2.0/25", "198.51.100.0/24", "2.125.160.0/24")
	r.write("state/ipsets.state", "{}")
	return r
}

func (r *listedRig) write(name, text string) {
	r.t.Helper()
	writeFile(r.t, filepath.Join(r.dir, name), text)
}

// lists publishes lists, the entries of each separated by blanks, and what the aliases are made from, as an Update does.
func (r *listedRig) lists(lists map[string]string, groups string) {
	r.t.Helper()
	for name, entries := range lists {
		r.write("db/"+name+".txt", strings.ReplaceAll(entries, " ", "\n")+"\n")
	}
	r.write("db/ip_lists.groups", groups)
	r.events.ListsChanged()
}

// set publishes id and has it applied.
func (r *listedRig) set(id string, meta map[string]any, members ...string) {
	r.t.Helper()
	g, err := r.store.Publish(id, members, meta)
	if err == nil {
		err = r.store.Applied(id, g)
	}
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *listedRig) call(params string) (any, error) {
	methods := map[string]method{}
	r.wrap(methods)
	return methods["LookupListed"].call(r.t.Context(), []byte(params))
}

type listedReply struct {
	Addresses []struct {
		Address string
		Sets    []struct {
			Table, Class, Action, State, Reason, Entry, Generation, Origin, Scenario string
			Direction                                                                []string
			Expires                                                                  int64
			Pending                                                                  bool
			Reputation                                                               *struct{ Network, Feed, Entry string }
			Feeds                                                                    []struct{ Feed, Kind, Entry string }
		}
		Country, ASN string
		AS           *geoip.AS
		Unknown      []string
	}
	Domains []struct {
		Domain, Generation string
		Result             dns.Segment
	}
	Client *dns.Segment
}

func (r *listedRig) lookup(params string) (reply listedReply) {
	r.t.Helper()
	got, err := r.call(params)
	if err != nil {
		r.t.Fatalf("LookupListed %s: %v", params, err)
	}
	asJSON(r.t, got, &reply)
	return reply
}

// said is each of the sets that LookupListed names for addr, a line each: its table, its state with the reason, its entry, and the feeds.
func (r *listedRig) said(addr string) []string {
	r.t.Helper()
	reply := r.lookup(fmt.Sprintf(`{"addresses": [%q]}`, addr))
	if len(reply.Addresses) != 1 {
		r.t.Fatalf("%s: %d addresses in the reply", addr, len(reply.Addresses))
	}
	out := []string{}
	for _, s := range reply.Addresses[0].Sets {
		line := strings.TrimSpace(s.Table+" "+s.State+" "+s.Reason+" "+s.Entry) + " ["
		for i, f := range s.Feeds {
			line += strings.Repeat(", ", min(i, 1)) + f.Feed + " " + f.Kind + " " + f.Entry
		}
		out = append(out, strings.ReplaceAll(line+"]", "  ", " "))
	}
	return out
}

func (r *listedRig) wants(addr string, want ...string) {
	r.t.Helper()
	if got := r.said(addr); !slices.Equal(got, append([]string{}, want...)) {
		r.t.Errorf("%s:\n got %s\nwant %s", addr, strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// Scenario (#4300): every set that holds an address is named by its table, with its class, action and entry, and each of its lists that has
// the address, with its kind and entry; and the country and the AS of the address.
func TestLookupListedNamesEverySetOfAnAddress(t *testing.T) {
	r := newListedRig(t)
	r.wants("192.0.2.5",
		"pfB_Abuse_v4 held 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25, Abuse_custom_v4 custom 192.0.2.5]",
		"pfB_Deny_Aggregated_v4 held 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25, Abuse_custom_v4 custom 192.0.2.5, S1_v4 feed 192.0.2.5]",
		"pfB_Good_v4 held 192.0.2.5 [P1_v4 feed 192.0.2.5/32]",
		"pfB_Spam_v4 held 192.0.2.5 [S1_v4 feed 192.0.2.5]")
	r.wants("198.51.100.7",
		"pfB_Abuse_v4 held 198.51.100.0/24 [A1_v4 feed 198.51.100.7, Land_v4 geoip 198.51.100.0/24]",
		"pfB_Deny_Aggregated_v4 held 198.51.100.0/24 [A1_v4 feed 198.51.100.7, Land_v4 geoip 198.51.100.0/24]")
	r.wants("2.125.160.9", // the country that holds it, as the logs name it; and what no country's list has, by the continent
		"pfB_Deny_Aggregated_v4 held 2.125.160.0/24 [GB_v4 geoip 2.125.160.0/25]",
		"pfB_Europe_v4 held 2.125.160.0/24 [GB_v4 geoip 2.125.160.0/25]")
	r.wants("2.125.160.200",
		"pfB_Deny_Aggregated_v4 held 2.125.160.0/24 [pfB_Europe_v4 geoip 2.125.160.0/24]",
		"pfB_Europe_v4 held 2.125.160.0/24 [pfB_Europe_v4 geoip 2.125.160.0/24]")
	r.wants("192.0.2.77",
		"pfB_Abuse_v4 held 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25]",
		"pfB_DNSBLIP_v4 held 192.0.2.77 [DNSBLIP_v4 dnsbl 192.0.2.77]",
		"pfB_Deny_Aggregated_v4 held 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25, DNSBLIP_v4 dnsbl 192.0.2.77]")
	r.wants("2001:db8::9", "pfB_Abuse_v6 held 2001:db8::/32 [A1_v6 feed 2001:db8::/32]")
	r.set("ip-aggregate/deny/ipv6", map[string]any{"action": "alias_only", "listClass": "deny"}, "2001:db8::/32")
	r.wants("2001:db8::9", "pfB_Abuse_v6 held 2001:db8::/32 [A1_v6 feed 2001:db8::/32]", "pfB_Deny_Aggregated_v6 held 2001:db8::/32 [A1_v6 feed 2001:db8::/32]")
	r.wants("100.64.0.1", "pfB_Own_v4 held 100.64.0.0/10 [N1_v4 feed 100.64.0.0/10]", "pfB_Seen_v4 held 100.64.0.1 [M1_v4 feed 100.64.0.1]")
	r.wants("::ffff:192.0.2.77", r.said("192.0.2.77")...)
	r.wants("192.0.2.200")

	if got := r.lookup(`{"addresses": ["192.0.2.5", "192.0.2.200"]}`).Addresses[0].Sets[0].Entry; got != "192.0.2.0/25" {
		t.Errorf("of two rows of a set %s is named, want the first", got)
	}

	reply := r.lookup(`{"addresses": ["2.125.160.216", "192.0.2.7", "192.0.2.7"]}`)
	if n := len(reply.Addresses); n != 3 || reply.Domains == nil || len(reply.Domains) != 0 || reply.Client != nil {
		t.Fatalf("the reply %+v, want three addresses, no domain and no client", reply)
	}
	first, second := reply.Addresses[0], reply.Addresses[1]
	if first.Address != "2.125.160.216" || first.Country != "GB" || second.ASN == "" || second.Country != "" || first.Unknown == nil || len(first.Unknown) != 0 {
		t.Errorf("the country and the AS: %+v\n%+v", first, second)
	}
	if want := (geoip.AS{Number: 64500, Name: "Example, Inc.", Domain: "example.com"}); first.AS != nil || second.AS == nil || *second.AS != want {
		t.Errorf("the AS as fields (#6818): %+v and %+v, want none and %+v", first.AS, second.AS, want)
	}
	if !reflect.DeepEqual(second, reply.Addresses[2]) {
		t.Errorf("an address asked twice: %+v and %+v", second, reply.Addresses[2])
	}
	if s := second.Sets[0]; s.Class != "deny" || s.Action != "deny" || !slices.Equal(s.Direction, []string{"egress", "ingress"}) || s.Generation != "1" || s.Pending {
		t.Errorf("the first set: %+v", s)
	}
	if s := second.Sets[1]; s.Action != "alias_only" || s.Direction != nil {
		t.Errorf("the combined set: %+v", s)
	}
}

// Scenario (#4300): an address that a temporary unlock took out of a set is said to be unlocked there, whether an Update has built the set
// without it since or not; GeoIP and Custom Sources hold on to theirs, and an unlock that ended counts no more.
func TestLookupListedSaysWhatAnUnlockTookOut(t *testing.T) {
	r := newListedRig(t)
	unlock := func(address, table string, ends time.Duration) update.IPHole {
		return update.IPHole{Address: address, Table: table, Expires: listedNow.Add(ends).Unix()}
	}
	if err := update.SetIPHoles(r.store, []update.IPHole{unlock("192.0.2.9", "pfB_Abuse_v4", time.Hour), unlock("192.0.2.9", "pfB_Spam_v4", time.Minute), unlock("192.0.2.5", "pfB_Spam_v4", time.Hour),
		unlock("192.0.2.77", "pfB_Abuse_v4", -time.Second), unlock("192.0.2.10", "pfB_Abuse_v4", time.Hour)}); err != nil {
		t.Fatal(err)
	}
	r.wants("192.0.2.9", "pfB_Abuse_v4 unlocked 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25]", "pfB_Deny_Aggregated_v4 unlocked 192.0.2.0/25 [A1_v4 feed 192.0.2.0/25]")
	if got := r.lookup(`{"addresses": ["192.0.2.9"]}`).Addresses[0].Sets[0].Expires; got != listedNow.Add(time.Hour).Unix() {
		t.Errorf("the unlock ends at %d", got)
	}
	if got := r.said("192.0.2.5"); !strings.HasPrefix(got[0], "pfB_Abuse_v4 held ") || !strings.HasPrefix(got[2], "pfB_Good_v4 held ") || !strings.HasPrefix(got[3], "pfB_Spam_v4 unlocked ") {
		t.Errorf("an address of a Custom Source too: %q", got)
	}
	if got := r.said("192.0.2.77"); !strings.HasPrefix(got[0], "pfB_Abuse_v4 held ") {
		t.Errorf("after the unlock ended: %q", got)
	}
	// the set of an Update that ran meanwhile names what it left out
	r.set("ip-set/Abuse/ipv4", map[string]any{"action": "deny", "listClass": "deny", "unlocked": []string{"192.0.2.10", "192.0.2.77"}}, "192.0.2.0/29")
	for addr, state := range map[string]string{"192.0.2.10": "unlocked", "192.0.2.77": "held"} {
		if got := r.said(addr)[0]; got != "pfB_Abuse_v4 "+state+" "+addr+" [A1_v4 feed 192.0.2.0/25]" {
			t.Errorf("%s, left out of the set: %q", addr, got)
		}
	}
}

// Scenario (#4300): an address that a feed lists and an Exempt group keeps out of the feed's set is said to be exempt, with that feed.
func TestLookupListedSaysWhatAnExemptGroupTookOut(t *testing.T) {
	r := newListedRig(t)
	r.write("db/original/"+feedID("A1")+".parsed.ip", "192.0.2.0/25\n203.0.113.9\n203.0.113.10\n")
	r.write("db/original/country-NL.parsed.ip", "203.0.113.10\n")
	r.wants("203.0.113.10", "pfB_Abuse_v4 exempt 203.0.113.10 [A1_v4 feed 203.0.113.10, Land_v4 geoip 203.0.113.10]")
	r.write("db/original/"+feedID("S1")+".parsed.ip", "203.0.113.0/24")
	r.write("db/original/country-NL.parsed.ip", "198.51.100.200\n")
	r.write("db/original/"+feedID("Abuse_custom")+".parsed.ip", "203.0.113.8\n") // what the administrator typed is not exempt
	r.write("db/original/"+feedID("P1")+".parsed.ip", "203.0.113.8\n")           // nor is a Permit group's
	r.wants("203.0.113.9", "pfB_Abuse_v4 exempt 203.0.113.9 [A1_v4 feed 203.0.113.9]", "pfB_Spam_v4 exempt 203.0.113.0/24 [S1_v4 feed 203.0.113.0/24]")
	r.wants("203.0.113.8", "pfB_Spam_v4 exempt 203.0.113.0/24 [S1_v4 feed 203.0.113.0/24]")
	r.wants("192.0.2.200")
	r.write("db/original/"+feedID("A1")+"-v6.parsed.ip", "2001:db8:1::5\n")
	r.set("ip-set/Abuse/ipv6", map[string]any{"action": "deny", "listClass": "deny"}, "2001:db8:2::/48")
	r.wants("2001:db8:1::5", "pfB_Abuse_v6 exempt 2001:db8:1::5 [A1_v6 feed 2001:db8:1::5]")
	if err := errors.Join(r.store.Remove("ip-set/Spam/ipv4"), r.store.RemovalApplied("ip-set/Spam/ipv4")); err != nil {
		t.Fatal(err)
	}
	r.wants("203.0.113.8") // the firewall has no such set
	r.set("ip-set/Spam/ipv4", map[string]any{"action": "alias_only", "listClass": "deny"}, "192.0.2.5")
	r.set("ip-set/Abuse/ipv4", map[string]any{"action": "deny", "listClass": "deny"}, "203.0.113.9") // exempt since: no Update has run
	if got := r.said("203.0.113.9"); len(got) != 2 || got[0] != "pfB_Abuse_v4 held 203.0.113.9 []" {
		t.Errorf("before the Update that follows: %q", got)
	}
	r.backend.mu.Lock()
	r.backend.values["feeds/ipv4"]["groups"].([]any)[3].(map[string]any)["action"] = "Disabled"
	r.backend.mu.Unlock()
	if _, err := r.settings.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	r.wants("203.0.113.8")
}

// Scenario (#4300): an address in a /24 that Reputation blocks as a whole names the feed's own entry beside the set.
func TestLookupListedNamesReputationsNetwork(t *testing.T) {
	r := newListedRig(t)
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"A1_v4":["198.51.100.7"]}}}`)
	r.lists(map[string]string{"deny/Abuse.A1_v4": "198.51.100.0/24", "deny/Abuse.Land_v4": ""},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4"]}`)
	for addr, want := range map[string][3]string{"198.51.100.7": {"198.51.100.0/24", "A1_v4", "198.51.100.7"}, "198.51.100.8": {"198.51.100.0/24", "Reputation", "198.51.100.0/24"}} {
		rep := r.lookup(`{"addresses": ["` + addr + `"]}`).Addresses[0].Sets[0].Reputation
		if rep == nil || [3]string{rep.Network, rep.Feed, rep.Entry} != want {
			t.Errorf("%s: %+v, want %v", addr, rep, want)
		}
	}
	if rep := r.lookup(`{"addresses": ["192.0.2.5"]}`).Addresses[0].Sets[0].Reputation; rep != nil {
		t.Errorf("an address of no such network: %+v", rep)
	}
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"A1_v4":["198.51.100.0/24"]}}}`)
	r.events.ListsChanged()
	if rep := r.lookup(`{"addresses": ["198.51.100.8"]}`).Addresses[0].Sets[0].Reputation; rep != nil {
		t.Errorf("a network that the feed lists itself: %+v", rep)
	}
}

// Scenario (#4300): only the sets that Reputation's network is in name it: not another set that holds the address, and no matter what
// other lists have it.
func TestLookupListedGivesReputationToItsOwnSetsAlone(t *testing.T) {
	r := newListedRig(t)
	r.write("db/ip_lists.reputation", `{"pfB_Abuse_v4":{"networks":["198.51.100.0/24"],"entries":{"A1_v4":["198.51.100.7"]}}}`)
	r.lists(map[string]string{"deny/Abuse.A1_v4": "198.51.100.0/24", "deny/Abuse.Land_v4": "", "deny/pfB_Europe_v4": "198.51.0.0/16",
		"native/Own.N1_v4": "198.51.100.7",
		"deny/Spam.S1_v4":  "198.51.100.7", "permit/Good.P1_v4": "198.51.100.0/24"},
		`{"pfB_Abuse_v4":["deny/Abuse.A1_v4","deny/Abuse.Land_v4"],"pfB_Europe_v4":["deny/pfB_Europe_v4"],"pfB_Own_v4":["native/Own.N1_v4"],`+
			`"pfB_Spam_v4":["deny/Spam.S1_v4"],"pfB_Good_v4":["permit/Good.P1_v4"]}`)
	for id, class := range map[string]string{"ip-set/Europe/ipv4": "deny", "ip-set/Own/ipv4": "native", "ip-set/Spam/ipv4": "deny", "ip-set/Good/ipv4": "permit"} {
		r.set(id, map[string]any{"listClass": class}, "198.51.0.0/16")
	}
	var named []string
	for _, s := range r.lookup(`{"addresses": ["198.51.100.7"]}`).Addresses[0].Sets {
		if s.Reputation != nil {
			named = append(named, s.Table+" "+s.Reputation.Feed)
		}
	}
	if want := []string{"pfB_Abuse_v4 A1_v4", "pfB_Deny_Aggregated_v4 A1_v4"}; !slices.Equal(named, want) {
		t.Errorf("Reputation is named for %q, want %q", named, want)
	}
}

// Scenario (#4300): what counts is the set that the firewall has, not the one an Update has published and not yet applied.
func TestLookupListedAnswersByTheSetThatIsApplied(t *testing.T) {
	r := newListedRig(t)
	if _, err := r.store.Publish("ip-set/Spam/ipv4", []string{"203.0.113.77"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil {
		t.Fatal(err)
	}
	last := func(addr string) (string, string, bool) {
		sets := r.lookup(`{"addresses": ["` + addr + `"]}`).Addresses[0].Sets
		if len(sets) == 0 {
			return "", "", false
		}
		s := sets[len(sets)-1]
		return s.Table + " " + s.State + " " + s.Action, s.Generation, s.Pending
	}
	if set, g, pending := last("192.0.2.5"); set != "pfB_Spam_v4 held alias_only" || g != "1" || !pending {
		t.Errorf("an address of the set in force: %s, generation %s, pending %t", set, g, pending)
	}
	if set, _, _ := last("203.0.113.77"); set != "" {
		t.Errorf("an address of the set to come: %s", set)
	}
	if err := r.store.Remove("ip-set/Good/ipv4"); err != nil {
		t.Fatal(err)
	}
	good := func() (found bool) {
		for _, s := range r.lookup(`{"addresses": ["192.0.2.5"]}`).Addresses[0].Sets {
			found = found || s.Table == "pfB_Good_v4" && s.State == "held" && s.Pending && s.Generation == "1"
		}
		return found
	}
	if !good() {
		t.Error("a set whose group is gone, and which the firewall still has, is not named")
	}
	if err := r.store.RemovalApplied("ip-set/Good/ipv4"); err != nil {
		t.Fatal(err)
	}
	if good() {
		t.Error("a set that the firewall has no more is named")
	}
}

// Scenario (#4300): a package that is off still has its sets in the firewall until an apply has taken them out; then none is named, though Core
// keeps them, until the package is on again.
func TestLookupListedNamesNoSetOnceThePackageIsTakenDown(t *testing.T) {
	r := newListedRig(t)
	r.write("db/original/"+feedID("S1")+".parsed.ip", "203.0.113.0/24")
	off := func(off bool) {
		r.backend.mu.Lock()
		r.backend.values["ingest"]["packageDisabled"] = off
		r.backend.mu.Unlock()
		if _, err := r.settings.Reload(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	off(true)
	r.wants("198.51.100.7",
		"pfB_Abuse_v4 held 198.51.100.0/24 [A1_v4 feed 198.51.100.7, Land_v4 geoip 198.51.100.0/24]",
		"pfB_Deny_Aggregated_v4 held 198.51.100.0/24 [A1_v4 feed 198.51.100.7, Land_v4 geoip 198.51.100.0/24]")
	r.wants("203.0.113.8", "pfB_Spam_v4 exempt 203.0.113.0/24 [S1_v4 feed 203.0.113.0/24]")
	ids, err := r.store.IDs("ip-")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		if err := r.store.Applied(id, 0); err != nil {
			t.Fatal(err)
		}
	}
	r.wants("198.51.100.7")
	r.wants("203.0.113.8")
	if u := r.lookup(`{"addresses": ["192.0.2.5"]}`).Addresses[0].Unknown; len(u) != 0 {
		t.Errorf("unknown: %q", u)
	}
	off(false)
	r.wants("2001:db8:1::1", "pfB_Abuse_v6 unknown not_applied []")
}

// Scenario (#4300): CrowdSec's table is one of the sets, with the origin and the scenario of the ban, as far as the bouncer knows.
func TestLookupListedAsksCrowdSec(t *testing.T) {
	r := newListedRig(t)
	ask := func(addr string) string {
		sets := r.lookup(`{"addresses": ["` + addr + `"]}`).Addresses[0].Sets
		if len(sets) == 0 || sets[len(sets)-1].Class != "crowdsec" {
			return ""
		}
		s := sets[len(sets)-1]
		return strings.Join([]string{s.Table, s.State, s.Reason, s.Entry, s.Origin, s.Scenario}, "|")
	}
	if got := ask("198.51.100.9"); got != "" {
		t.Errorf("with the bouncer off: %s", got)
	}
	r.crowdSec.flushed = false
	if got := ask("198.51.100.9"); got != "crowdsec_v4|unknown|not_loaded|||" {
		t.Errorf("with the bouncer off and its tables not emptied: %s", got)
	}
	f := &fakeBouncer{}
	r.crowdSec.answers = f
	if got := ask("198.51.100.9"); got != "crowdsec_v4|held||198.51.100.0/24|CAPI|ssh-bf" {
		t.Errorf("a banned address: %s", got)
	}
	if got := ask("192.0.2.200"); got != "" {
		t.Errorf("an address that is not banned: %s", got)
	}
	f.starting.Store(true)
	if got := ask("2001:db8:1::1"); got != "crowdsec_v6|unknown|not_loaded|||" {
		t.Errorf("before the bouncer's first pull: %s", got)
	}
	r.crowdSec.answers = nil
	r.backend.mu.Lock()
	r.backend.values["crowdsec"] = map[string]any{"enabled": true, "apiKey": "k", "lapiUrl": "http://127.0.0.1:8080"}
	r.backend.values["maintenance"] = map[string]any{"enabled": true}
	r.backend.mu.Unlock()
	if _, err := r.settings.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := ask("192.0.2.200"); got != "crowdsec_v4|unknown|not_loaded|||" {
		t.Errorf("a bouncer that should run and does not: %s", got)
	}
}

// Scenario (#4300): what Core cannot tell is said to be unknown, never left out as if the address were in no set.
func TestLookupListedSaysWhatItCannotTell(t *testing.T) {
	unknown := func(r *listedRig, addr string) string {
		return strings.Join(r.lookup(`{"addresses": ["` + addr + `"]}`).Addresses[0].Unknown, " ")
	}
	r := newListedRig(t)
	for _, name := range []string{"cc/.country.mmdb", asnDatabase} {
		if err := os.Remove(filepath.Join(r.geoipDir, name)); err != nil {
			t.Fatal(err)
		}
	}
	if got := unknown(r, "192.0.2.5"); got != "country asn" {
		t.Errorf("without the databases: %q", got)
	}
	r.write("geoip/"+asnDatabase, "no database")
	if got := unknown(r, "192.0.2.5"); got != "country asn" {
		t.Errorf("with a broken database: %q", got)
	}
	r.events = nil
	if got := unknown(r, "192.0.2.5"); got != "feeds country asn" {
		t.Errorf("without the event log: %q", got)
	}
	r.wants("192.0.2.77", "pfB_Abuse_v4 held 192.0.2.0/25 []", "pfB_DNSBLIP_v4 held 192.0.2.77 []", "pfB_Deny_Aggregated_v4 held 192.0.2.0/25 []")

	r = newListedRig(t)
	if err := os.Remove(filepath.Join(r.stateDir, "ipsets.state")); err != nil { // an Update of the DNSBL alone builds DNSBLIP's sets, and no other
		t.Fatal(err)
	}
	if got := unknown(r, "192.0.2.77"); got != "sets" || len(r.said("192.0.2.77")) != 3 {
		t.Errorf("with sets, before an Update of the IP lists: unknown %q, %q", got, r.said("192.0.2.77"))
	}
	r.write("state/ipsets.state", "{}")
	r.write("db/original/"+feedID("S1")+".parsed.ip/x", "") // a folder: no list that can be read
	if got := unknown(r, "203.0.113.9"); got != "sets" {
		t.Errorf("with a feed's list that cannot be read: %q", got)
	}
	r.write("db/ip_lists.groups", "damaged")
	r.events.ListsChanged()
	if got := unknown(r, "192.0.2.77"); got != "feeds" {
		t.Errorf("with groups that cannot be read: %q", got)
	}

	r = newListedRig(t)
	if _, err := r.store.Publish("ip-set/New/ipv4", []string{"203.0.113.77"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil {
		t.Fatal(err)
	}
	body, err := filepath.Glob(filepath.Join(r.dir, "store", "ip-set~Spam~ipv4.*.body"))
	if err != nil || len(body) != 1 {
		t.Fatalf("the body of a set: %v, %v", body, err)
	}
	if err := os.WriteFile(body[0], []byte("192.0.2.200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.Publish("ip-set/Spam/ipv4", []string{"192.0.2.6"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil {
		t.Fatal(err)
	}
	r.wants("192.0.2.200", "pfB_New_v4 unknown not_applied []", "pfB_Spam_v4 unknown unreadable []")
	for _, a := range r.lookup(`{"addresses": ["192.0.2.200", "::ffff:192.0.2.200"]}`).Addresses {
		if len(a.Sets) != 2 {
			t.Errorf("an address asked twice: %d sets, want 2", len(a.Sets))
		}
	}
	if spam := r.lookup(`{"addresses": ["192.0.2.200"]}`).Addresses[0].Sets[1]; !spam.Pending {
		t.Errorf("a set that cannot be read, with a newer one to come: %+v", spam)
	}

	r.store = resources.Open(filepath.Join(r.dir, "none"))
	if err := os.Remove(filepath.Join(r.stateDir, "ipsets.state")); err != nil {
		t.Fatal(err)
	}
	if got := unknown(r, "192.0.2.5"); got != "sets" {
		t.Errorf("before the first Update: %q", got)
	}
	if _, err := r.store.Publish("dnsbl/manifest", []string{"x"}, nil); err != nil {
		t.Fatal(err)
	}
	if got := unknown(r, "192.0.2.5"); got != "sets" {
		t.Errorf("after an Update of the DNSBL alone: %q", got)
	}
	r.write("state/ipsets.state", "{}")
	if got := unknown(r, "192.0.2.5"); got != "" {
		t.Errorf("after an Update that had no set to build: %q", got)
	}
	r.write("none/index.json", "damaged")
	if got := unknown(r, "192.0.2.5"); got != "sets" {
		t.Errorf("with a damaged store: %q", got)
	}
	if got := readFile(t, filepath.Join(r.dir, "none", "index.json")); got != "damaged" {
		t.Errorf("the lookup changed the store's index to %q", got)
	}
	r.store = nil
	if got := unknown(r, "192.0.2.5"); got != "sets" {
		t.Errorf("without a store: %q", got)
	}
	r = newListedRig(t)
	bare, err := settings.Load(bareBackend{r.backend}, settings.Production())
	if err != nil {
		t.Fatal(err)
	}
	r.settings = bare
	if got := unknown(r, "192.0.2.5"); got != "sets" {
		t.Errorf("without settings: %q", got)
	}
	reply := r.lookup(`{"domains": ["bad.example"]}`)
	if d := reply.Domains[0]; d.Result.Status != dns.Unknown || d.Result.Code != "not_serving" || reply.Client != nil {
		t.Errorf("without pfB-DNS: %+v, client %+v", d, reply.Client)
	}
}

// Scenario (#4300): what the lists say of a domain depends on the client and the time: its policies at that time, or Baseline for none.
// Nothing is resolved.
func TestLookupListedAsksTheClientsPoliciesForDomains(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	unbound, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer unbound.Close()
	storeOwnPlatform(t, r.state, r.port, unbound.LocalAddr().String())
	r.document(loadedAliases(consoles), loadedSchedules(workRanges))
	r.changed()
	dnsValues, policy := r.h.dnsSettings()
	for _, id := range []string{"p.kids", "p.lan"} {
		r.layers = append(r.layers, decider.Layer{ID: id, DNS: dnsValues, Policy: policy, Set: blockingSet(id + ".example")})
	}
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	r.becomes(otherAddr, working, "p.kids")
	l := &lister{settings: r.store, dns: r.h, crowdSec: &crowdSecHost{settings: r.store}, now: func() time.Time { return evening }, turn: make(chan struct{}, 1)}
	methods := map[string]method{}
	l.wrap(methods)
	ask := func(more string) (string, listedReply) {
		t.Helper()
		got, err := methods["LookupListed"].call(t.Context(), []byte(`{"domains": ["P.Kids.Example.", "p.lan.example", "blocked.example", "bücher.example"]`+more+`}`))
		if err != nil {
			t.Fatal(err)
		}
		var reply listedReply
		asJSON(t, got, &reply)
		var out []string
		for _, d := range reply.Domains {
			if d.Result.ID != dns.SegmentLayers {
				t.Errorf("%s: the step %s", d.Domain, d.Result.ID)
			}
			out = append(out, strings.TrimSuffix(d.Domain+" "+string(d.Result.Status)+" "+d.Result.Code+" "+d.Result.Params["policy"], " "))
		}
		return strings.Join(out, ", "), reply
	}
	const free = "xn--bcher-kva.example pass no_match"
	kids := fmt.Sprintf(`, "client": %q, "time": `, otherAddr)
	for _, c := range []struct{ more, client, want string }{
		{"", "no_client", "p.kids.example pass no_match, p.lan.example pass no_match, blocked.example blocked block " + clientpolicy.Baseline + ", " + free},
		{kids + fmt.Sprint(working.Unix()), "policies", "p.kids.example blocked block p.kids, p.lan.example pass no_match, blocked.example blocked block " + clientpolicy.Baseline + ", " + free},
		{fmt.Sprintf(`, "client": %q`, otherAddr), "policies", "p.kids.example pass no_match, p.lan.example pass no_match, blocked.example blocked block " + clientpolicy.Baseline + ", " + free},
		{fmt.Sprintf(`, "client": %q`, lan), "mac_unknown", "p.kids.example pass no_match, p.lan.example blocked block p.lan, blocked.example blocked block " + clientpolicy.Baseline + ", " + free},
	} {
		got, reply := ask(c.more)
		if reply.Client == nil || reply.Client.Code != c.client || got != c.want {
			t.Errorf("%s:\n got %s\nwant %s\nthe client %+v", c.more, got, c.want, reply.Client)
		}
		var layers []decider.LayerTrace
		asJSON(t, reply.Domains[2].Result.Details, &layers)
		if last := layers[len(layers)-1]; last.Match == nil || last.Match.Feed == "" || last.Match.Group == "" || last.Match.Entry != "blocked.example" {
			t.Errorf("%s: blocked.example's entry %+v", c.more, last.Match)
		}
		if reply.Domains[0].Generation == "" || reply.Domains[3].Generation == "" {
			t.Errorf("%s: no generation of the DNSBL snapshot", c.more)
		}
	}
	for _, name := range []string{"xn--a.example", "_dmarc.example", "-a.example", strings.Repeat("a", 63) + ".example"} { // clients ask such names, and the logs have them
		got, err := methods["LookupListed"].call(t.Context(), []byte(`{"domains": ["`+name+`"]}`))
		var reply listedReply
		asJSON(t, got, &reply)
		if err != nil || len(reply.Domains) != 1 || reply.Domains[0].Domain != name || reply.Domains[0].Result.Code != "no_match" {
			t.Errorf("%s: %+v, %v", name, reply.Domains, err)
		}
	}
	if _, err := unbound.WriteTo([]byte("last"), unbound.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	first := make([]byte, 512)
	if n, _, err := unbound.ReadFrom(first); err != nil || string(first[:n]) != "last" {
		t.Errorf("Unbound was asked %q, %v; want nothing asked", first[:n], err)
	}
}

// Scenario (#4300): a call that asks many domains for a client reads the platform's neighbour table once for it, not once a domain.
func TestLookupListedReadsTheNeighboursOnce(t *testing.T) {
	r := newClientsRig(t, loadedAliases(consoles), loadedSchedules(workRanges))
	if err := r.save(clientPolicies); err != nil {
		t.Fatal(err)
	}
	r.update()
	waitFor(t, func() bool { return r.h.clients.Load().policies.NeedsMAC() })
	reads := 0
	r.h.neighbours.read = func(context.Context) (map[netip.Addr]link.Neighbour, error) { reads++; return nil, nil }
	l := &lister{settings: r.store, dns: r.h, crowdSec: &crowdSecHost{settings: r.store}, now: time.Now, turn: make(chan struct{}, 1)}
	methods := map[string]method{}
	l.wrap(methods)
	if _, err := methods["LookupListed"].call(t.Context(), []byte(`{"client": "203.0.113.77", "domains": ["a.example", "b.example", "c.example"]}`)); err != nil {
		t.Fatal(err)
	}
	if reads != 1 {
		t.Errorf("the table was read %d times", reads)
	}
}

// Scenario (#4300): a call with something Core cannot look up is refused whole, naming it; so is one with more than fits.
func TestLookupListedRefusesWhatItCannotLookUp(t *testing.T) {
	r := newListedRig(t)
	many := func(n int, item string) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }
	for params, field := range map[string]string{
		`{}`: "addresses",
		`{"addresses": ["192.0.2.1", "nowhere"]}`:                  "addresses[1]",
		`{"addresses": ["fe80::1%em0"]}`:                           "addresses[0]",
		`{"addresses": ["192.0.2.0/24"]}`:                          "addresses[0]",
		`{"domains": ["a.example", ""]}`:                           "domains[1]",
		`{"domains": ["."]}`:                                       "domains[0]",
		`{"domains": ["a b.example"]}`:                             "domains[0]",
		`{"domains": ["` + strings.Repeat("a", 64) + `.example"]}`: "domains[0]",
		`{"domains": ["` + strings.Repeat("a.", 124) + `aaaaaa"]}`: "domains[0]", // 254 characters
		`{"domains": ["a.example"], "client": "x"}`:                "client",
		`{"domains": ["a.example"], "time": -1}`:                   "time",
		`{"addresses": [` + many(1025, `"192.0.2.1"`) + `]}`:       "addresses",
		`{"addresses": [` + many(1000, `"192.0.2.1"`) + `], "domains": [` + many(25, `"a.example"`) + `]}`: "addresses",
	} {
		_, err := r.call(params)
		var e *apiError
		if apiCode(err) == codeInvalidArgument {
			e = err.(*apiError)
		}
		if e == nil || len(e.FieldErrors) != 1 || e.FieldErrors[0].Field != field {
			t.Errorf("%.80s: %v %+v, want it refused for %s", params, err, e, field)
		}
	}
	if reply := r.lookup(`{"addresses": [` + many(1024, `"192.0.2.5"`) + `]}`); len(reply.Addresses) != 1024 {
		t.Errorf("a full call answered %d addresses", len(reply.Addresses))
	}
}

// Scenario (#4300): a lookup changes no file, and only one runs at a time: another waits, as long as its caller does.
func TestLookupListedChangesNothingAndTakesTurns(t *testing.T) {
	r := newListedRig(t)
	if err := update.SetIPHoles(r.store, []update.IPHole{{Address: "192.0.2.9", Table: "pfB_Abuse_v4", Expires: 1}}); err != nil {
		t.Fatal(err)
	}
	files := func() map[string]string {
		out := map[string]string{}
		if err := filepath.WalkDir(r.dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				out[path] = readFile(t, path)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := files()
	r.lookup(`{"addresses": ["192.0.2.9", "203.0.113.9"], "domains": ["bad.example"]}`)
	simulate(r.lister, t, `{"target": "192.0.2.9"}`)
	if !maps.Equal(before, files()) {
		t.Error("the lookup or the simulation changed a file")
	}
	r.turn <- struct{}{}
	ctx, cancel := context.WithCancel(t.Context())
	methods, done := map[string]method{}, make(chan error, 1)
	r.wrap(methods)
	go func() {
		_, err := methods["LookupListed"].call(ctx, []byte(`{"domains": ["a.example"]}`)) // which needs no context but for its turn
		done <- err
	}()
	cancel()
	if err := <-done; err == nil {
		t.Error("a lookup ran beside another")
	}
	<-r.turn
	r.lookup(`{"addresses": ["192.0.2.9"]}`)
}

// Scenario (#4300): Core answers LookupListed over its API with what it runs, also in safe mode, where it knows neither the feeds nor
// CrowdSec's bans.
func TestCoreAnswersLookupListed(t *testing.T) {
	for _, safe := range []bool{false, true} {
		dir := scratchDir(t)
		writeSnapshot(t, filepath.Join(dir, "state", "dnsbl.snapshot"), blockingSet("blocked.example"))
		store := resources.Open(filepath.Join(dir, "store"))
		if g, err := store.Publish("ip-set/A/ipv4", []string{"192.0.2.0/24"}, map[string]any{"action": "deny", "listClass": "deny"}); err != nil || store.Applied("ip-set/A/ipv4", g) != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "state", "ipsets.state"), "{}")
		args, want := dnsOnlyFlags(t, dir), "country asn"
		if safe {
			args, want = append(args, "--dns-only"), "feeds country asn"
		}
		c := startDNSCore(t, dir, nil, args...)
		got := c.post("LookupListed", `{"addresses": ["192.0.2.9"], "domains": ["blocked.example"]}`)
		var reply listedReply
		if err := json.Unmarshal([]byte(got.body), &reply); err != nil || got.status != 200 {
			t.Fatalf("safe mode %t: %d %s", safe, got.status, got.body)
		}
		a, d := reply.Addresses[0], reply.Domains[0]
		if len(a.Sets) == 0 || a.Sets[0].Table != "pfB_A_v4" || strings.Join(a.Unknown, " ") != want || d.Result.Code != "block" {
			t.Errorf("safe mode %t: %s", safe, got.body)
		}
		if last := a.Sets[len(a.Sets)-1]; safe && (last.Table != "crowdsec_v4" || last.Reason != "not_loaded") { // no bouncer ever emptied its tables
			t.Errorf("safe mode: %s", got.body)
		}
		c.stop()
	}
}
