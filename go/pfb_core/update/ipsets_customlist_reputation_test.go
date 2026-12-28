package update

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// rowsHold reports whether a network or address of the published rows holds addr.
func rowsHold(t *testing.T, rows []string, addr string) bool {
	t.Helper()
	return slices.ContainsFunc(rows, func(row string) bool {
		if a, err := netip.ParseAddr(row); err == nil {
			return a.String() == addr
		}
		return netip.MustParsePrefix(row).Contains(netip.MustParseAddr(addr))
	})
}

// Scenario Outline: a /24 that Reputation makes of Custom Source rows leaves out the suppressed addresses nobody typed (issue #5746)
// GIVEN a limit of 2 rows for each /24, Custom Sources that alone hold a /24 over it, and a Suppression entry in that /24
// WHEN the sets are built with Max, pMax, dMax or the pMax pass after dMax, De-Duplication on or off
// THEN the rest of the /24 is blocked, and so is what was typed, and no other address of the Suppression entry; with Suppression off
// the whole /24 is.
func TestAReputationNetworkOfACustomListIsOpenedWhereNothingWasTyped(t *testing.T) {
	t.Parallel()
	const hosts = "192.0.2.10\n192.0.2.11\n192.0.2.12\n"
	type want struct{ blocked, open []string }
	for _, tc := range []struct {
		name     string
		lists    map[string]string // by group
		resolved bool
		off      bool // Suppression
		entry    string
		together bool // no list is over the limit alone, so Max makes no /24
		want     map[string]want
	}{
		{name: "a suppressed address nobody typed", lists: map[string]string{"A": hosts}, entry: "192.0.2.100/32",
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.10", "192.0.2.99", "192.0.2.101", "192.0.2.255"}, []string{"192.0.2.100"}}}},
		{name: "a suppressed address that is typed", lists: map[string]string{"A": hosts + "192.0.2.100\n"}, entry: "192.0.2.100/32",
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.10", "192.0.2.100", "192.0.2.255"}, nil}}},
		{name: "a typed address in a suppressed network", lists: map[string]string{"A": hosts + "192.0.2.100\n"}, entry: "192.0.2.96/28",
			want: map[string]want{"A": {[]string{"192.0.2.10", "192.0.2.95", "192.0.2.100", "192.0.2.112"}, []string{"192.0.2.96", "192.0.2.99", "192.0.2.101", "192.0.2.111"}}}},
		{name: "a typed network that holds a suppressed address", lists: map[string]string{"A": hosts + "192.0.2.96/29\n"}, entry: "192.0.2.100/32",
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.96", "192.0.2.100", "192.0.2.103", "192.0.2.255"}, nil}}},
		{name: "a suppressed network over the whole /24", lists: map[string]string{"A": hosts}, entry: "192.0.2.0/24",
			want: map[string]want{"A": {[]string{"192.0.2.10", "192.0.2.11", "192.0.2.12"}, []string{"192.0.2.0", "192.0.2.9", "192.0.2.13", "192.0.2.255"}}}},
		{name: "two lists hold it together", lists: map[string]string{"A": "192.0.2.10\n192.0.2.11\n", "B": "192.0.2.12\n"}, entry: "192.0.2.100/32", together: true,
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.12", "192.0.2.255"}, []string{"192.0.2.100"}}, "B": {nil, []string{"192.0.2.12", "192.0.2.100"}}}},
		{name: "two lists, the suppressed address typed in the second", lists: map[string]string{"A": "192.0.2.10\n192.0.2.11\n", "B": "192.0.2.100\n"},
			entry: "192.0.2.100/32", together: true,
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.255"}, []string{"192.0.2.100"}}, "B": {[]string{"192.0.2.100"}, []string{"192.0.2.0"}}}},
		{name: "a resolved list has no typed address", lists: map[string]string{"A": hosts + "192.0.2.100\n"}, resolved: true, entry: "192.0.2.100/32",
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.10", "192.0.2.255"}, []string{"192.0.2.100"}}}},
		{name: "Suppression off", lists: map[string]string{"A": hosts}, off: true, entry: "192.0.2.100/32",
			want: map[string]want{"A": {[]string{"192.0.2.0", "192.0.2.100", "192.0.2.255"}, nil}}},
	} {
		modes := reputationModes(2)
		if !tc.together {
			modes["Max"] = map[string]any{"max": true, "maxLimit": int64(2), "countryBlacklistAction": "block"}
		}
		for mode, policy := range modes {
			for _, dedup := range []bool{false, true} {
				t.Run(tc.name+", "+mode+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = noCountry
					var groups []any
					for _, name := range slices.Sorted(maps.Keys(tc.lists)) {
						groups = append(groups, customOf(name, "Deny_Both", tc.resolved))
						parsed(t, s, name+"_custom_v4", tc.lists[name])
					}
					settings := ipSettings(groups, nil)
					settings["ingest"]["suppression"] = !tc.off
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"], settings["policy/ip"]["suppressionV4"] = dedup, []any{map[string]any{"cidr": tc.entry}}
					wantBodies(t, s, IPInput{Settings: settings}, nil)
					for name, w := range tc.want {
						rows := body(t, s.Store, "ip-set/"+name+"/ipv4")
						for _, addr := range w.blocked {
							if !rowsHold(t, rows, addr) {
								t.Errorf("%s: expected %s blocked, actual %q", name, addr, rows)
							}
						}
						for _, addr := range w.open {
							if rowsHold(t, rows, addr) {
								t.Errorf("%s: expected %s left out, actual %q", name, addr, rows)
							}
						}
					}
				})
			}
		}
	}
}

// WHEN Suppression meets a typed list whose rows no Reputation changed THEN the list keeps them as they are, overlaps included.
func TestATypedListWithoutAReputationNetworkKeepsItsRows(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_custom_v4", "192.0.2.0/28\n192.0.2.4\n198.51.100.0/24\n")
	settings := ipSettings([]any{customOf("A", "Deny_Both", false)}, nil)
	settings["policy/ip"] = map[string]any{"pMax": true, "pMaxLimit": int64(50),
		"suppressionV4": []any{map[string]any{"cidr": "192.0.2.4/32"}, map[string]any{"cidr": "198.51.100.7/32"}}}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.0/28", "192.0.2.4", "198.51.100.0/24"}})
}

// Scenario: the one row that stands for a full /24 follows the same rule with Reputation off (issue #5746)
// GIVEN De-Duplication or CIDR Aggregation on, a typed list of 254 addresses of a /24, and the 255th and one of the 254 suppressed
// WHEN the sets are built
// THEN the 255th address is left out, and the typed one stays.
func TestAFullNetworkOfATypedListIsOpenedWhereNothingWasTyped(t *testing.T) {
	t.Parallel()
	var hosts strings.Builder
	for i := range 254 {
		fmt.Fprintf(&hosts, "192.0.2.%d\n", i)
	}
	for _, stage := range []string{"dedup", "aggregate"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, "A_custom_v4", hosts.String())
			settings := ipSettings([]any{customOf("A", "Deny_Both", false)}, nil)
			settings["policy/ip"] = map[string]any{stage: true, "suppressionV4": []any{map[string]any{"cidr": "192.0.2.255/32"}, map[string]any{"cidr": "192.0.2.7/32"}}}
			wantBodies(t, s, IPInput{Settings: settings}, nil)
			rows := body(t, s.Store, "ip-set/A/ipv4")
			if rowsHold(t, rows, "192.0.2.255") || !rowsHold(t, rows, "192.0.2.254") || !rowsHold(t, rows, "192.0.2.7") {
				t.Errorf("expected the /24 without 192.0.2.255, actual %q", rows)
			}
		})
	}
}
