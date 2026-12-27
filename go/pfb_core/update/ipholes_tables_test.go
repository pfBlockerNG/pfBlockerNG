package update

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// issue #4716: an unlock lifts what a suppression would: the rows of feeds. Rows of GeoIP and Custom Sources keep blocking.

const unlockedIP = "93.184.216.1"

// feedsTree is a tree whose feed lists A, B, N and M hold the unlocked address, A in a range, and whose feed C holds another.
func feedsTree(t *testing.T) IPSets {
	t.Helper()
	s := ipTree(t)
	parsed(t, s, "A_v4", "93.184.216.0/30\n")
	for _, name := range []string{"B_v4", "N_v4", "M_v4"} {
		parsed(t, s, name, unlockedIP+"\n")
	}
	parsed(t, s, "C_v4", "198.51.100.1\n")
	return s
}

// withCustom is g with a Custom Source of the unlocked address, whose parsed list s holds.
func withCustom(t *testing.T, s IPSets, g map[string]any) map[string]any {
	t.Helper()
	g["customList"] = unlockedIP
	parsed(t, s, g["name"].(string)+"_custom_v4", unlockedIP+"\n")
	return g
}

// wantSets fails t unless each set holds its rows.
func wantSets(t *testing.T, store *resources.Store, want map[string][]string) {
	t.Helper()
	for id, rows := range want {
		if got := body(t, store, id); !slices.Equal(got, rows) {
			t.Errorf("%s holds %q, want %q", id, got, rows)
		}
	}
}

// wantTables fails t unless an unlock from table lifts the block of the address in exactly want.
func wantTables(t *testing.T, store *resources.Store, table string, want ...string) {
	t.Helper()
	got, err := HoleTables(store, IPHole{Address: unlockedIP, Table: table}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("an unlock from %s changes %q, want %q", table, got, want)
	}
}

// Scenario: an Update leaves an unlocked address out of every Deny set that holds it through a feed, the Deny aggregate too, and
// of no Native set but the unlock's own.
//
// GIVEN the Deny groups Wide (a range) and Exact, the Deny aggregate, and the Native groups Own and Other, all fed the address
// WHEN an Update builds them during an unlock from pfB_Own_v4
// THEN the Deny sets, the aggregate and Own leave it out, the rest of the range stays, and Other holds it
// AND the unlock still covers those tables, so its end puts the address back into each
// WHEN an Update builds them after the unlock THEN every set holds it again.
func TestAnUpdateKeepsAnUnlockedIPOutOfEveryFeedsSet(t *testing.T) {
	t.Parallel()
	s := feedsTree(t)
	settings := ipSettings([]any{group("Wide", "Deny_Both", "deny", "A"), group("Exact", "Deny_Both", "deny", "B"),
		group("Own", "Alias_Native", "native", "N"), group("Other", "Alias_Native", "native", "M")}, nil)
	settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
	rest := []string{"93.184.216.0", "93.184.216.2/31"}
	build(t, s, IPInput{Settings: settings, Holes: []IPHole{{Address: unlockedIP, Table: "pfB_Own_v4"}}})
	wantSets(t, s.Store, map[string][]string{"ip-set/Wide/ipv4": rest, "ip-set/Exact/ipv4": {}, "ip-aggregate/deny/ipv4": rest,
		"ip-set/Own/ipv4": {}, "ip-set/Other/ipv4": {unlockedIP}})
	wantTables(t, s.Store, "pfB_Own_v4", "pfB_Own_v4", "pfB_Deny_Aggregated_v4", "pfB_Exact_v4", "pfB_Wide_v4")

	build(t, s, IPInput{Settings: settings})
	wantSets(t, s.Store, map[string][]string{"ip-set/Wide/ipv4": {"93.184.216.0/30"}, "ip-set/Exact/ipv4": {unlockedIP},
		"ip-aggregate/deny/ipv4": {"93.184.216.0/30"}, "ip-set/Own/ipv4": {unlockedIP}, "ip-set/Other/ipv4": {unlockedIP}})
}

// Scenario: GeoIP and Custom Source rows keep blocking an unlocked address, as they do a suppressed one.
//
// GIVEN the Deny groups Feeds (a range), Mixed (feed C and a Custom Source of the address) and Both (feed B and that Custom
// List), the continent Asia whose range holds it, the Native group Own with it in its Custom Source, and the Deny aggregate
// WHEN an Update builds them during an unlock
// THEN Feeds alone leaves it out, and each of the others is built as without the unlock
// AND the unlock opens no table but pfB_Feeds_v4, whether the sets were built during it or not.
func TestAnUnlockLeavesGeoIPAndCustomListRowsBlocking(t *testing.T) {
	t.Parallel()
	s := feedsTree(t)
	continent := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt")
	touch(t, continent, "93.184.216.0/24\n")
	settings := ipSettings([]any{group("Feeds", "Deny_Both", "deny", "A"), withCustom(t, s, group("Mixed", "Deny_Both", "deny", "C")),
		withCustom(t, s, group("Both", "Deny_Both", "deny", "B")), withCustom(t, s, group("Own", "Alias_Native", "native", "N"))}, nil)
	settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
	in := IPInput{Settings: settings, Holes: []IPHole{{Address: unlockedIP, Table: "pfB_Own_v4"}},
		GeoSets: []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}}}
	build(t, s, in)
	wantSets(t, s.Store, map[string][]string{"ip-set/Feeds/ipv4": {"93.184.216.0", "93.184.216.2/31"},
		"ip-set/Mixed/ipv4": {"198.51.100.1", unlockedIP}, "ip-set/Both/ipv4": {unlockedIP}, "ip-set/Asia/ipv4": {"93.184.216.0/24"},
		"ip-set/Own/ipv4": {unlockedIP}, "ip-aggregate/deny/ipv4": {"198.51.100.1", "93.184.216.0/24"}})
	wantTables(t, s.Store, "pfB_Own_v4", "pfB_Feeds_v4")

	in.Holes = nil
	build(t, s, in)
	wantTables(t, s.Store, "pfB_Own_v4", "pfB_Feeds_v4")
}

// Scenario: an unlock opens DNSBLIP, which counts as a feed. It also opens the Deny aggregate when only the Custom Source of a
// Native group holds the address, since that group is no part of the aggregate.
func TestAnUnlockOpensDNSBLIPAndTheAggregateBesideANativeCustomList(t *testing.T) {
	t.Parallel()
	s := feedsTree(t)
	list := filepath.Join(t.TempDir(), "DNSBLIP_v4.txt")
	touch(t, list, "93.184.216.0/30\n")
	settings := ipSettings([]any{withCustom(t, s, group("Own", "Alias_Native", "native", "N"))}, nil)
	settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
	build(t, s, IPInput{Settings: settings, Holes: []IPHole{{Address: unlockedIP, Table: "pfB_DNSBLIP_v4"}},
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: list, Changed: true}}})
	rest := []string{"93.184.216.0", "93.184.216.2/31"}
	wantSets(t, s.Store, map[string][]string{"ip-set/DNSBLIP/ipv4": rest, "ip-aggregate/deny/ipv4": rest, "ip-set/Own/ipv4": {unlockedIP}})
	wantTables(t, s.Store, "pfB_DNSBLIP_v4", "pfB_DNSBLIP_v4", "pfB_Deny_Aggregated_v4")
}

// Scenario: each of several unlocked addresses is looked up in every row of every Custom Source.
//
// GIVEN the Deny group Wide, whose feed holds 93.184.216.0/29, the Custom Source of One with .1 and .4 and that of Two with the
// range of .2 and .3, and the Deny aggregate
// WHEN an Update builds them while .1 to .5 are unlocked
// THEN the aggregate leaves out .5 alone, which no Custom Source holds.
func TestSeveralUnlocksAreLookedUpInEveryRowOfEveryCustomList(t *testing.T) {
	t.Parallel()
	s := feedsTree(t)
	parsed(t, s, "A_v4", "93.184.216.0/29\n")
	one, two := withCustom(t, s, group("One", "Deny_Both", "deny", "C")), withCustom(t, s, group("Two", "Deny_Both", "deny", "C2"))
	parsed(t, s, "One_custom_v4", "93.184.216.1\n93.184.216.4\n")
	parsed(t, s, "Two_custom_v4", "93.184.216.2/31\n")
	settings := ipSettings([]any{group("Wide", "Deny_Both", "deny", "A"), one, two}, nil)
	settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
	var unlocks []IPHole
	for _, last := range []string{"5", "1", "2", "3", "4"} {
		unlocks = append(unlocks, IPHole{Address: "93.184.216." + last, Table: "pfB_Wide_v4"})
	}
	build(t, s, IPInput{Settings: settings, Holes: unlocks})
	wantUnlocked(t, s.Store, "ip-aggregate/deny/ipv4", "93.184.216.5")
	wantUnlocked(t, s.Store, "ip-set/One/ipv4")
	wantUnlocked(t, s.Store, "ip-set/Two/ipv4")
}

// Scenario: an address unlocked from two tables is left out of a set once.
func TestASetNamesAnAddressUnlockedTwiceOnce(t *testing.T) {
	t.Parallel()
	s := feedsTree(t)
	build(t, s, IPInput{Settings: ipSettings([]any{group("Wide", "Deny_Both", "deny", "A")}, nil),
		Holes: []IPHole{{Address: unlockedIP, Table: "pfB_Own_v4"}, {Address: unlockedIP, Table: "pfB_Wide_v4"}}})
	wantUnlocked(t, s.Store, "ip-set/Wide/ipv4", unlockedIP)
}
