package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// CIDR Aggregation of the IPv6 sets (issue #5130).

const (
	v6Halves = "2001:db8::1\n2001:db8::/65\n2001:db8:0:0:8000::/65\n"
	v6Whole  = "2001:db8::/64"
)

// Scenario Outline: CIDR Aggregation merges the IPv6 lists of every class
// GIVEN one group with one IPv6 list of each class, a continent, DNSBLIP, and the combined lists, each list two halves of a network
// WHEN the sets are built with CIDR Aggregation on THEN each holds the network, as does each list the Outpost reads
// WHEN they are built with it off THEN each set holds the rows of its list, and only the combined lists are merged.
func TestCIDRAggregationMergesIPv6(t *testing.T) {
	t.Parallel()
	for _, agg := range []bool{true, false} {
		for class, action := range map[string]string{"deny": "Deny_Both", "permit": "Permit_Both", "match": "Match_Both", "native": "Alias_Native"} {
			s := ipTree(t)
			parsed(t, s, "F_v6", v6Halves)
			continent := filepath.Join(s.Folders[class], "pfB_Asia_v6.txt")
			touch(t, continent, "2a00::/17\n2a00:8000::/17\n")
			dnsblip := filepath.Join(t.TempDir(), "DNSBLIP_v6.txt")
			touch(t, dnsblip, "2a02::2\n2a02::3\n")
			settings := ipSettings(nil, []any{group("G", action, class, "F")})
			settings["policy/ip"] = map[string]any{"aggregate": agg, "aggregates": []any{map[string]any{"class": class}}}
			build(t, s, IPInput{Settings: settings,
				GeoSets: []GeoSet{{Alias: "pfB_Asia_v6", Group: "Asia", Family: "ipv6", Action: action, ListClass: class, Path: continent, Changed: true}},
				DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v6", Group: "DNSBLIP", Family: "ipv6", Action: action, ListClass: class, Path: dnsblip, Changed: true}}})
			want := map[string][]string{"ip-set/G/ipv6": {v6Whole}, "ip-set/Asia/ipv6": {"2a00::/16"}, "ip-set/DNSBLIP/ipv6": {"2a02::2/127"}}
			list := v6Whole + "\n"
			if !agg {
				want = map[string][]string{"ip-set/G/ipv6": {"2001:db8:0:0:8000::/65", "2001:db8::/65", "2001:db8::1"},
					"ip-set/Asia/ipv6": {"2a00:8000::/17", "2a00::/17"}, "ip-set/DNSBLIP/ipv6": {"2a02::2", "2a02::3"}}
				list = v6Halves
			}
			want["ip-aggregate/"+class+"/ipv6"] = []string{v6Whole, "2a00::/16", "2a02::2/127"}
			for id, w := range want {
				if got := body(t, s.Store, id); !slices.Equal(got, w) {
					t.Errorf("CIDR Aggregation %v, %s: expected %q, actual %q", agg, id, w, got)
				}
			}
			if b, _ := os.ReadFile(filepath.Join(s.Folders[class], "F_v6.txt")); string(b) != list {
				t.Errorf("CIDR Aggregation %v, %s/F_v6.txt: expected %q, actual %q", agg, class, list, b)
			}
		}
	}
}

// Scenario: switching CIDR Aggregation alone builds the IPv6 Deny list anew
// GIVEN an IPv6 Deny list that does not change
// WHEN CIDR Aggregation is off, on, and off again
// THEN the set holds the rows of the list, the merged network, and the rows again.
func TestSwitchingCIDRAggregationRebuildsIPv6(t *testing.T) {
	t.Parallel()
	for _, dedup := range []bool{false, true} {
		s := ipTree(t)
		parsed(t, s, "F_v6", v6Halves)
		rows := []string{"2001:db8:0:0:8000::/65", "2001:db8::/65", "2001:db8::1"}
		for _, step := range []struct {
			agg  bool
			want []string
		}{{false, rows}, {true, []string{v6Whole}}, {false, rows}} {
			settings := ipSettings(nil, []any{group("G", "Deny_Both", "deny", "F")})
			settings["policy/ip"] = map[string]any{"aggregate": step.agg, "dedup": dedup}
			wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/G/ipv6": step.want})
		}
	}
}

// WHEN an IPv6 list holds a row Core does not publish THEN the rest of the list is merged and published, and an issue names the row.
func TestAnIPv6RowThatCannotMergeIsReported(t *testing.T) {
	t.Parallel()
	for _, class := range []string{"deny", "permit"} {
		s := ipTree(t)
		parsed(t, s, "F_v6", v6Halves+"2001:db8::/0\n")
		settings := ipSettings(nil, []any{group("G", "Deny_Both", class, "F")})
		settings["policy/ip"] = map[string]any{"aggregate": true}
		out := build(t, s, IPInput{Settings: settings})
		if got := body(t, s.Store, "ip-set/G/ipv6"); !slices.Equal(got, []string{v6Whole}) {
			t.Errorf("%s: expected %q, actual %q", class, v6Whole, got)
		}
		const msg = `1 rows are left out, being no address or prefix Core publishes, the first "2001:db8::/0"`
		if len(out.Issues) != 1 || out.Issues[0].Code != "member_refused" || out.Issues[0].Message != msg {
			t.Errorf("%s: expected one member_refused issue %q, actual %+v", class, msg, out.Issues)
		}
	}
}

// stateBeforeIPv6Aggregation is the ipsets.state the package before #5130 saved for the settings and list of
// TestAnUpgradeMergesTheIPv6Lists.
const stateBeforeIPv6Aggregation = `{"order":["F_v6"],"inputs":{"F_v6":"225b67a3b5358f7fc6fe5e6a7a276c63edbd5e278f24e58e62fb19624a00c96f"},` +
	`"policy":"6d08cbe7c5f304642a3259d4e419fd978e5d6d9167f9e6ce32aadd129e458e67","snap":{"F_v6":"2001:db8::1\n2001:db8::/65\n2001:db8:0:0:8000::/65\n"},"deny":{"F_v6":"2001:db8:0:0:8000::/65\n2001:db8::/65\n2001:db8::1\n"},"master":["F_v6 2001:db8:0:0:8000::/65","F_v6 2001:db8::/65","F_v6 2001:db8::1"]}`

// Scenario: the first Update after an upgrade merges the IPv6 Deny lists
// GIVEN CIDR Aggregation on and the ipsets.state the package before #5130 saved, which holds the rows of an IPv6 list unmerged
// WHEN the sets are built with no feed, order or policy changed
// THEN the set holds the merged network, and the next Update, which finds nothing changed, leaves its generation.
func TestAnUpgradeMergesTheIPv6Lists(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "F_v6", v6Halves)
	touch(t, filepath.Join(s.StateDir, ipStateName), stateBeforeIPv6Aggregation)
	settings := ipSettings(nil, []any{group("G", "Deny_Both", "deny", "F")})
	settings["policy/ip"] = map[string]any{"aggregate": true, "dedup": true}
	for range 2 {
		out := build(t, s, IPInput{Settings: settings})
		if got := body(t, s.Store, "ip-set/G/ipv6"); !slices.Equal(got, []string{v6Whole}) {
			t.Errorf("expected %q, actual %q", v6Whole, got)
		}
		if r, _ := resourceOf(out, "ip-set/G/ipv6"); r.Generation != 1 {
			t.Errorf("expected generation 1, actual %d", r.Generation)
		}
	}
}
