package update

import (
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// Scenario: after an Update, an unlock lifts nothing any more when GeoIP or a Custom Source holds the address in every table that
// has it (issue #5811): in the unlock's own, or in a Deny table that holds it in the own one's place.
//
// GIVEN the Deny groups Ads and Own, in this order, a feed of Own with the address, unlocked from pfB_Own_v4, and the Deny aggregate
// WHEN an Update builds them with the address in a Custom Source or a country, or in neither
// THEN the unlock has lapsed only when no table is left whose block it lifts.
func TestAnUnlockLapsesWhenItLiftsNothing(t *testing.T) {
	t.Parallel()
	ads := func(action string) map[string]any { return group("Ads", action, "deny", "C") }
	own := func(action string) map[string]any { return group("Own", action, "deny", "B") }
	for name, c := range map[string]struct {
		table  string
		groups func(t *testing.T, s IPSets) []any
		geo    bool
		dedup  bool
		want   bool
	}{
		"no list blocks it": {table: "pfB_Own_v4", dedup: true, groups: func(*testing.T, IPSets) []any {
			return []any{ads("Deny_Both"), own("Deny_Both")}
		}},
		"the Custom Source of an earlier group takes it": {table: "pfB_Own_v4", dedup: true, want: true, groups: func(t *testing.T, s IPSets) []any {
			return []any{withCustom(t, s, ads("Deny_Both")), own("Deny_Both")}
		}},
		"an earlier Custom Source, without De-Duplication": {table: "pfB_Own_v4", groups: func(t *testing.T, s IPSets) []any {
			return []any{withCustom(t, s, ads("Deny_Both")), own("Deny_Both")}
		}},
		"an earlier Custom Source that blocks the other direction": {table: "pfB_Own_v4", dedup: true, groups: func(t *testing.T, s IPSets) []any {
			return []any{withCustom(t, s, ads("Deny_Inbound")), own("Deny_Outbound")}
		}},
		"the own Custom Source": {table: "pfB_Own_v4", want: true, groups: func(t *testing.T, s IPSets) []any {
			return []any{ads("Deny_Both"), withCustom(t, s, own("Deny_Both"))}
		}},
		"a country": {table: "pfB_Own_v4", geo: true, dedup: true, want: true, groups: func(*testing.T, IPSets) []any {
			return []any{ads("Deny_Both"), own("Deny_Both")}
		}},
		"no table holds it": {table: "pfB_Ads_v4", dedup: true, groups: func(*testing.T, IPSets) []any {
			return []any{ads("Deny_Both")}
		}},
		"a Native table's own Custom Source": {table: "pfB_Nat_v4", dedup: true, want: true, groups: func(t *testing.T, s IPSets) []any {
			return []any{ads("Deny_Both"), withCustom(t, s, group("Nat", "Alias_Native", "native", "N"))}
		}},
		"a Native table's own Custom Source beside a Deny feed": {table: "pfB_Nat_v4", dedup: true, groups: func(t *testing.T, s IPSets) []any {
			return []any{own("Deny_Both"), withCustom(t, s, group("Nat", "Alias_Native", "native", "N"))}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := feedsTree(t)
			settings := ipSettings(c.groups(t, s), nil)
			settings["policy/ip"]["dedup"] = c.dedup
			settings["policy/ip"]["aggregates"] = []any{map[string]any{"class": "deny"}}
			h := IPHole{Address: unlockedIP, Table: c.table}
			in := IPInput{Settings: settings, Holes: []IPHole{h}}
			if c.geo {
				continent := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt")
				touch(t, continent, "93.184.216.0/24\n")
				in.GeoSets = []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: continent, Changed: true}}
			}
			build(t, s, in)
			if got, err := Lapsed(s.Store, h); err != nil || got != c.want {
				t.Errorf("Lapsed = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

// Scenario: an unlock that lifts the block of one table stays, without an error, also when another table's set cannot be read; when
// nothing else tells, the error is given.
func TestASetThatCannotBeReadDoesNotLapseAnUnlock(t *testing.T) {
	t.Parallel()
	store := resources.Open(t.TempDir())
	publish := func(id, row string, kept ...string) {
		if _, err := store.Publish(id, []string{row}, map[string]any{"listClass": "deny", "kept": kept}); err != nil {
			t.Fatal(err)
		}
	}
	publish("ip-set/Own/ipv4", unlockedIP)
	publish("ip-set/Bad/ipv4", unlockedIP, t.TempDir()) // a directory in the list's place: a read of it fails for root too
	h := IPHole{Address: unlockedIP, Table: "pfB_Own_v4"}
	if got, err := Lapsed(store, h); got || err != nil {
		t.Errorf("beside a table it lifts, Lapsed = %v, %v; want false, nil", got, err)
	}
	publish("ip-set/Own/ipv4", "198.51.100.1")
	if got, err := Lapsed(store, h); got || err == nil {
		t.Errorf("with the unreadable set alone, Lapsed = %v, %v; want false and the error", got, err)
	}
}
