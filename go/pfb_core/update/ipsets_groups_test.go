package update

import (
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/firewall"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/eventlog"
)

// The feeds of each group, which the event log names a rule's row by (issue #5133).

// eventsOf is an event log over the lists s publishes, as Core configures it.
func eventsOf(t *testing.T, s IPSets) *eventlog.Log {
	db := filepath.Dir(s.Folders["deny"])
	return &eventlog.Log{Config: eventlog.Config{DBDir: db, CCDir: filepath.Join(db, "cc"), ListsDigest: filepath.Join(db, ListsDigestFile), Logf: t.Logf}}
}

// wantFeed checks which feed a rule on list is said to have acted on addr for, list being its alias, and that a row naming it is listed.
func wantFeed(t *testing.T, l *eventlog.Log, action firewall.Action, list, addr, feed, entry string) {
	t.Helper()
	row := eventlog.Logged{Action: action, List: list, Address: netip.MustParseAddr(addr)}
	if got, want := l.Check(row), (eventlog.Current{Feed: feed, Entry: entry, Alias: list}); got != want {
		t.Errorf("%s by %s, %s: expected %+v, actual %+v", addr, list, action, want, got)
	}
	row.Feed, row.Entry = feed, entry
	if got := l.Check(row); feed != "" && !got.Listed {
		t.Errorf("%+v: expected it listed, actual %+v", row, got)
	}
}

// Scenario: a rule's row names the feed of its own group
// GIVEN the groups A, Permit Inbound, and B, Permit Outbound, whose feeds A1 and B1 both hold 192.0.2.1
// WHEN an Update published them
// THEN a packet that the rule of A matched names A1, and one that the rule of B matched B1.
func TestARuleNamesTheFeedOfItsOwnGroup(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A1_v4", "192.0.2.1\n")
	parsed(t, s, "B1_v4", "192.0.2.1\n")
	build(t, s, IPInput{Settings: ipSettings([]any{group("A", "Permit_Inbound", "permit", "A1"), group("B", "Permit_Outbound", "permit", "B1")}, nil)})
	l := eventsOf(t, s)
	wantFeed(t, l, firewall.Permit, "pfB_A_v4", "192.0.2.1", "A1_v4", "192.0.2.1")
	wantFeed(t, l, firewall.Permit, "pfB_B_v4", "192.0.2.1", "B1_v4", "192.0.2.1")
}

// Scenario Outline: the administrator's own rules on an alias
// GIVEN two groups of one Alias action, whose feeds hold the same address
// WHEN a rule of any action on the first group's alias matched
// THEN its row names that group's feed, whatever folder the group's lists are in.
func TestARuleOfTheAdministratorNamesTheFeedOfItsAlias(t *testing.T) {
	t.Parallel()
	for action, class := range map[string]string{"Alias_Deny": "deny", "Alias_Permit": "permit", "Alias_Match": "match", "Alias_Native": "native"} {
		t.Run(action, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A1_v4", "192.0.2.1\n")
			parsed(t, s, "B1_v4", "192.0.2.1\n")
			build(t, s, IPInput{Settings: ipSettings([]any{group("A", action, class, "A1"), group("B", action, class, "B1")}, nil)})
			l := eventsOf(t, s)
			for _, rule := range []firewall.Action{firewall.Block, firewall.Permit, firewall.Match} {
				wantFeed(t, l, rule, "pfB_A_v4", "192.0.2.1", "A1_v4", "192.0.2.1")
			}
		})
	}
}

// Scenario: a feed that moved to another group with its content unchanged
// GIVEN the feed F in the group A, and the feed G, with the same address, in the group B
// WHEN the settings move F to B and G to A
// THEN the rows name the feeds as they were published until the next Update, also after a dnsbl Update, and then as they are now.
func TestAMovedFeedIsNamedUnderItsNewGroupAfterTheNextUpdate(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "F_v4", "192.0.2.1\n")
	parsed(t, s, "G_v4", "192.0.2.1\n")
	l := eventsOf(t, s)
	named := func(a, b string) {
		t.Helper()
		wantFeed(t, l, firewall.Permit, "pfB_A_v4", "192.0.2.1", a, "192.0.2.1")
		wantFeed(t, l, firewall.Permit, "pfB_B_v4", "192.0.2.1", b, "192.0.2.1")
	}
	dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	touch(t, dnsblip, "198.51.100.2\n")
	sets := []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}
	build(t, s, IPInput{Settings: ipSettings([]any{group("A", "Permit_Both", "permit", "F"), group("B", "Permit_Both", "permit", "G")}, nil), DNSBLIP: sets})
	named("F_v4", "G_v4")
	moved := ipSettings([]any{group("A", "Permit_Both", "permit", "G"), group("B", "Permit_Both", "permit", "F")}, nil)

	touch(t, dnsblip, "198.51.100.1\n")
	build(t, s, IPInput{Settings: moved, DNSBLIPOnly: true, DNSBLIP: sets})
	wantFeed(t, l, firewall.Block, "pfB_DNSBLIP_v4", "198.51.100.1", "DNSBLIP_v4", "198.51.100.1") // the event log read the lists again
	named("F_v4", "G_v4")

	build(t, s, IPInput{Settings: moved})
	named("G_v4", "F_v4")
}

// WHEN an Update publishes groups of feeds and the sets the loop builds itself THEN the lists of each alias are written: a group's feeds
// and Custom Source, a continent's and DNSBLIP's own one. A combined list, or a group whose alias another set has, has none.
func TestTheListsOfEachPublishedAliasAreWritten(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	asia, dnsblip := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt"), filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	touch(t, asia, "192.0.2.0/24\n")
	touch(t, dnsblip, "192.0.2.1\n")
	custom := group("A", "Deny_Both", "deny", "A1", "A2")
	custom["customList"] = "192.0.2.7"
	settings := ipSettings([]any{custom, group("Off", "Disabled", "none", "F"), group("Asia", "Deny_Both", "deny", "F"),
		group("A_name_too_long_for_a_table", "Deny_Both", "deny", "F"), group("N", "Alias_Native", "native", "N1")}, []any{group("A", "Match_Both", "match", "A1")})
	settings["policy/ip"] = map[string]any{"aggregates": []any{map[string]any{"class": "deny"}}}
	in := IPInput{Settings: settings,
		GeoSets: []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Inbound", ListClass: "deny", Path: asia}},
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}}
	file := filepath.Join(filepath.Dir(s.Folders["deny"]), "ip_lists.groups")
	written := func(want string) {
		t.Helper()
		if b, err := os.ReadFile(file); err != nil || string(b) != want {
			t.Errorf("expected %s, actual %s (%v)", want, b, err)
		}
	}
	build(t, s, in)
	written(`{"pfB_A_v4":["deny/A.A1_v4","deny/A.A2_v4","deny/A.A_custom_v4 typed"],"pfB_A_v6":["match/A.A1_v6"],"pfB_Asia_v4":["deny/pfB_Asia_v4"],"pfB_DNSBLIP_v4":["deny/DNSBLIP_v4"],"pfB_N_v4":["native/N.N1_v4"]}`)
	digest := listsDigest(t, s)
	build(t, s, in)
	if got := listsDigest(t, s); got != digest {
		t.Errorf("an Update that changed neither a list nor a group moved the digest: %q, then %q", digest, got)
	}
	in.Settings = maps.Clone(settings)
	in.Settings["feeds/ipv4"], in.Settings["feeds/ipv6"] = nil, nil
	in.GeoSets = nil // the continent's list stays on disk
	build(t, s, in)
	written(`{"pfB_DNSBLIP_v4":["deny/DNSBLIP_v4"]}`)
}

// Scenario: DNSBLIP is first enabled by a dnsbl Update
// GIVEN an Update that published the group A, and no DNSBLIP
// WHEN a dnsbl Update publishes DNSBLIP
// THEN its alias is written beside that of A, which that Update did not publish, and a row whose address it holds now names it.
func TestADNSBLUpdateWritesTheListOfDNSBLIP(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "F_v4", "192.0.2.1\n")
	settings := ipSettings([]any{group("A", "Deny_Both", "deny", "F")}, nil)
	build(t, s, IPInput{Settings: settings})
	dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	touch(t, dnsblip, "198.51.100.1\n")
	build(t, s, IPInput{Settings: settings, DNSBLIPOnly: true,
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}})
	want := `{"pfB_A_v4":["deny/A.F_v4"],"pfB_DNSBLIP_v4":["deny/DNSBLIP_v4"]}`
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(s.Folders["deny"]), listGroupsFile)); err != nil || string(b) != want {
		t.Errorf("expected %s, actual %s (%v)", want, b, err)
	}
	got := eventsOf(t, s).Check(eventlog.Logged{Action: firewall.Block, List: "pfB_A_v4", Feed: "Was_v4", Address: netip.MustParseAddr("198.51.100.1")})
	if got.Alias != "pfB_DNSBLIP_v4" {
		t.Errorf("expected the alias of DNSBLIP, actual %+v", got)
	}
}
