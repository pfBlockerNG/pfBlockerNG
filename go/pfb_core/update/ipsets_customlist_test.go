package update

import (
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"
)

// A Deny group's Custom Source beside the feeds (issues #5316, #5552 and #5516): typed, its addresses are the user's own; with Enable
// Domain/AS, they are what its domains and AS numbers resolve to. De-Duplication takes no row of either. A /24 that pMax or dMax
// makes goes to a feed, else to a resolved list, else to a typed one, else to DNSBLIP. The Suppression list opens a resolved list as
// it does a feed, and takes no typed address.

// customOf is a Deny group of a Custom Source alone, whose list is <name>_custom, with Enable Domain/AS when resolved.
func customOf(name, action string, resolved bool) map[string]any {
	g := group(name, action, "deny")
	g["customList"], g["whoisConvert"] = "a list", resolved
	return g
}

// reputationModes are the two passes that make a /24 of the rows of several lists, and the one that runs after dMax, with limit.
func reputationModes(limit int64) map[string]map[string]any {
	dmax := func(limit int64) map[string]any {
		return map[string]any{"dMax": true, "dMaxLimit": limit, "countryBlacklistAction": "block"}
	}
	after := dmax(50) // dMax finds no offender: the pass after it does
	after["pMax"], after["pMaxLimit"] = true, limit
	return map[string]map[string]any{"pMax": {"pMax": true, "pMaxLimit": limit}, "dMax": dmax(limit), "pMax after dMax": after}
}

func noCountry(string) string { return "" }

// Scenario Outline: De-Duplication keeps every row of a Custom Source (issue #5552)
// GIVEN De-Duplication on and the groups in this order
// WHEN the sets are built
// THEN a Custom Source, typed or resolved, keeps the rows an earlier list covers, a feed loses those an earlier list covers, a
// Custom Source included, and the closing check reports no fault.
func TestDeduplicationKeepsEveryRowOfACustomList(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		groups []any
		lists  map[string]string
		want   map[string][]string
	}{
		{"typed after a feed's network", []any{denyOf("F", "Deny_Both"), customOf("C", "Deny_Both", false)},
			map[string]string{"F_v4": "192.0.2.0/24\n", "C_custom_v4": "192.0.2.9\n198.51.100.1\n"},
			map[string][]string{"ip-set/F/ipv4": {"192.0.2.0/24"}, "ip-set/C/ipv4": {"192.0.2.9", "198.51.100.1"}}},
		{"resolved after the same row of a feed", []any{denyOf("F", "Deny_Both"), customOf("C", "Deny_Both", true)},
			map[string]string{"F_v4": "192.0.2.9\n", "C_custom_v4": "192.0.2.9\n"},
			map[string][]string{"ip-set/F/ipv4": {"192.0.2.9"}, "ip-set/C/ipv4": {"192.0.2.9"}}},
		{"typed after a resolved one", []any{customOf("R", "Deny_Both", true), customOf("C", "Deny_Both", false)},
			map[string]string{"R_custom_v4": "192.0.2.9\n", "C_custom_v4": "192.0.2.9\n"},
			map[string][]string{"ip-set/R/ipv4": {"192.0.2.9"}, "ip-set/C/ipv4": {"192.0.2.9"}}},
		{"a feed after a Custom Source and a feed", []any{denyOf("F", "Deny_Both"), customOf("C", "Deny_Both", false), denyOf("G", "Deny_Both")},
			map[string]string{"F_v4": "192.0.2.1\n", "C_custom_v4": "192.0.2.1\n192.0.2.128/25\n", "G_v4": "192.0.2.1\n192.0.2.200\n192.0.2.3\n"},
			map[string][]string{"ip-set/F/ipv4": {"192.0.2.1"}, "ip-set/C/ipv4": {"192.0.2.1", "192.0.2.128/25"}, "ip-set/G/ipv4": {"192.0.2.3"}}},
		{"a feed whose name ends as a Custom Source's", []any{denyOf("F", "Deny_Both"), denyOf("Own_custom", "Deny_Both")},
			map[string]string{"F_v4": "192.0.2.9\n", "Own_custom_v4": "192.0.2.9\n192.0.2.10\n"},
			map[string][]string{"ip-set/F/ipv4": {"192.0.2.9"}, "ip-set/Own_custom/ipv4": {"192.0.2.10"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			for name, text := range tc.lists {
				parsed(t, s, name, text)
			}
			settings := ipSettings(tc.groups, nil)
			settings["policy/ip"] = map[string]any{"dedup": true}
			wantBodies(t, s, IPInput{Settings: settings}, tc.want)
		})
	}
	t.Run("IPv6", func(t *testing.T) {
		t.Parallel()
		s := ipTree(t)
		parsed(t, s, "F_v6", "2001:db8::/64\n")
		parsed(t, s, "C_custom_v6", "2001:db8::1\n")
		settings := ipSettings(nil, []any{denyOf("F", "Deny_Both"), customOf("C", "Deny_Both", false)})
		settings["policy/ip"] = map[string]any{"dedup": true}
		wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/F/ipv6": {"2001:db8::/64"}, "ip-set/C/ipv6": {"2001:db8::1"}})
	})
}

// Scenario Outline: which list gets the /24 that pMax or dMax makes, and which rows stay (issues #5316 and #5516)
// GIVEN a limit of 2 rows for each /24, a /24 over it, and the groups in this order
// WHEN the sets are built with pMax, dMax or the pMax pass after dMax, De-Duplication on or off
// THEN the /24 goes to a feed, else to a resolved Custom Source, else to a typed one, and the rows of the other kinds stay.
func TestAReputationNetworkLeavesTheRowsOfACustomList(t *testing.T) {
	t.Parallel()
	const hosts = "192.0.2.10\n192.0.2.11\n192.0.2.12\n"
	net := []string{"192.0.2.0/24"}
	feed := func(name string) any { return denyOf(name, "Deny_Both") }
	typed := func(name string) any { return customOf(name, "Deny_Both", false) }
	resolved := func(name string) any { return customOf(name, "Deny_Both", true) }
	for _, tc := range []struct {
		name   string
		groups []any
		lists  map[string]string
		want   map[string][]string
	}{
		{"typed after the feed", []any{feed("A"), typed("B")}, map[string]string{"A_v4": hosts, "B_custom_v4": "192.0.2.20\n192.0.2.21\n"},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": {"192.0.2.20", "192.0.2.21"}}},
		{"typed before the feeds", []any{typed("A"), feed("B"), feed("C")},
			map[string]string{"A_custom_v4": "192.0.2.20\n", "B_v4": hosts, "C_v4": "192.0.2.30\n"},
			map[string][]string{"ip-set/A/ipv4": {"192.0.2.20"}, "ip-set/B/ipv4": net, "ip-set/C/ipv4": {}}},
		{"resolved before the feed", []any{resolved("A"), feed("B")}, map[string]string{"A_custom_v4": "192.0.2.20\n", "B_v4": hosts},
			map[string][]string{"ip-set/A/ipv4": {"192.0.2.20"}, "ip-set/B/ipv4": net}},
		{"typed and resolved beside the feed", []any{typed("A"), resolved("B"), feed("C")},
			map[string]string{"A_custom_v4": "192.0.2.20\n", "B_custom_v4": "192.0.2.21\n", "C_v4": hosts},
			map[string][]string{"ip-set/A/ipv4": {"192.0.2.20"}, "ip-set/B/ipv4": {"192.0.2.21"}, "ip-set/C/ipv4": net}},
		{"no feed: typed before resolved", []any{typed("A"), resolved("B")}, map[string]string{"A_custom_v4": "192.0.2.20\n", "B_custom_v4": hosts},
			map[string][]string{"ip-set/A/ipv4": {"192.0.2.20"}, "ip-set/B/ipv4": net}},
		{"no feed: resolved before typed", []any{resolved("A"), typed("B")}, map[string]string{"A_custom_v4": hosts, "B_custom_v4": "192.0.2.20\n"},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": {"192.0.2.20"}}},
		{"typed lists alone", []any{typed("A"), typed("B")}, map[string]string{"A_custom_v4": "192.0.2.20\n", "B_custom_v4": hosts},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": {}}},
		{"typed holds the /24 itself", []any{feed("A"), typed("B")}, map[string]string{"A_v4": hosts, "B_custom_v4": "192.0.2.0/24\n"},
			map[string][]string{"ip-set/A/ipv4": net, "ip-set/B/ipv4": net}},
		{"a feed whose name ends as a Custom Source's", []any{feed("A_custom"), feed("B")},
			map[string]string{"A_custom_v4": "192.0.2.20\n", "B_v4": hosts}, map[string][]string{"ip-set/A_custom/ipv4": net, "ip-set/B/ipv4": {}}},
	} {
		for mode, policy := range reputationModes(2) {
			for _, dedup := range []bool{false, true} {
				t.Run(tc.name+", "+mode+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = noCountry
					for name, text := range tc.lists {
						parsed(t, s, name, text)
					}
					settings := ipSettings(tc.groups, nil)
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"] = dedup
					wantBodies(t, s, IPInput{Settings: settings}, tc.want)
				})
			}
		}
	}
}

// Scenario Outline: no address of a Custom Source rests on the /24 of DNSBLIP, which a dnsbl Update builds from its own list alone (issue #5316)
// GIVEN a limit of 2 rows for each /24, and a Custom Source, typed or resolved, that only goes over it together with DNSBLIP
// WHEN the sets are built, and a dnsbl Update then builds DNSBLIP
// THEN the /24 is the Custom Source's, before and after.
func TestDNSBLIPLeavesTheReputationNetworkToACustomList(t *testing.T) {
	t.Parallel()
	for _, resolved := range []bool{false, true} {
		for mode, policy := range reputationModes(2) {
			for _, dedup := range []bool{false, true} {
				t.Run(map[bool]string{false: "typed, ", true: "resolved, "}[resolved]+mode+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = noCountry
					parsed(t, s, "C_custom_v4", "192.0.2.10\n192.0.2.11\n")
					dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
					touch(t, dnsblip, "192.0.2.12\n")
					settings := ipSettings([]any{customOf("C", "Deny_Both", resolved)}, nil)
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"] = dedup
					in := IPInput{Settings: settings,
						DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}}
					wantBodies(t, s, in, map[string][]string{"ip-set/C/ipv4": {"192.0.2.0/24"}, "ip-set/DNSBLIP/ipv4": {}})
					in.DNSBLIPOnly = true
					wantBodies(t, s, in, map[string][]string{"ip-set/C/ipv4": {"192.0.2.0/24"}, "ip-set/DNSBLIP/ipv4": {"192.0.2.12"}})
				})
			}
		}
	}
}

// Scenario Outline: an address a Custom Source keeps beside an earlier list counts once towards the /24's limit (issue #5552)
// GIVEN De-Duplication on, a limit of 3, a feed, and a Custom Source after it
// WHEN the sets are built with pMax, dMax or the pMax pass after dMax
// THEN the rows the feed covers do not count, and those no list holds do.
func TestAKeptCustomListRowCountsOnce(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, feed, custom string
		want               []string // the feed's set
	}{
		{"a copy of a feed's host", "192.0.2.1\n192.0.2.2\n192.0.2.3\n", "192.0.2.1\n", []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}},
		{"hosts in a feed's network", "192.0.2.0/28\n", "192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n", []string{"192.0.2.0/28"}},
		{"a host of its own", "192.0.2.1\n192.0.2.2\n192.0.2.3\n", "192.0.2.4\n", []string{"192.0.2.0/24"}},
	} {
		for mode, policy := range reputationModes(3) {
			t.Run(tc.name+", "+mode, func(t *testing.T) {
				t.Parallel()
				s := ipTree(t)
				s.Geo = noCountry
				parsed(t, s, "A_v4", tc.feed)
				parsed(t, s, "B_custom_v4", tc.custom)
				settings := ipSettings([]any{denyOf("A", "Deny_Both"), customOf("B", "Deny_Both", false)}, nil)
				settings["policy/ip"] = maps.Clone(policy)
				settings["policy/ip"]["dedup"] = true
				own := slices.Sorted(slices.Values(regexp.MustCompile(`\S+`).FindAllString(tc.custom, -1)))
				wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": tc.want, "ip-set/B/ipv4": own})
			})
		}
	}
}

// Scenario Outline: the Suppression list and a Custom Source (issue #5516)
// GIVEN a suppressed address that a Deny group's feed and its Custom Source both hold
// WHEN the sets are built, De-Duplication on or off
// THEN a typed Custom Source keeps it, and a resolved one loses it as the feed does, but not with Suppression off or a Permit action.
func TestTheSuppressionListOpensAResolvedCustomListOnly(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, action, class string
		resolved, supp      bool
		v4, v6              []string
	}{
		{"typed", "Deny_Both", "deny", false, true, []string{"192.0.2.1"}, []string{"2001:db8::1"}},
		{"resolved", "Deny_Both", "deny", true, true, []string{}, []string{}},
		{"resolved, Suppression off", "Deny_Both", "deny", true, false, []string{"192.0.2.1"}, []string{"2001:db8::1"}},
		{"resolved, Permit", "Permit_Both", "permit", true, true, []string{"192.0.2.1"}, []string{"2001:db8::1"}},
		{"resolved, inverted Deny", "Deny_Both", "native", true, true, []string{"192.0.2.1"}, []string{"2001:db8::1"}},
	} {
		for _, dedup := range []bool{false, true} {
			t.Run(tc.name+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
				t.Parallel()
				s := ipTree(t)
				for name, text := range map[string]string{"F_v4": "192.0.2.1\n", "G_custom_v4": "192.0.2.1\n", "F_v6": "2001:db8::1\n",
					"G_custom_v6": "2001:db8::1\n"} {
					parsed(t, s, name, text)
				}
				g := group("G", tc.action, tc.class, "F")
				g["customList"], g["whoisConvert"] = "a list", tc.resolved
				settings := ipSettings([]any{g}, []any{g})
				settings["ingest"]["suppression"] = tc.supp
				settings["policy/ip"] = map[string]any{"dedup": dedup, "suppressionV4": []any{map[string]any{"cidr": "192.0.2.1/32"}},
					"suppressionV6": []any{map[string]any{"cidr": "2001:db8::1/128"}}}
				wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/G/ipv4": tc.v4, "ip-set/G/ipv6": tc.v6})
			})
		}
	}
}

// Scenario Outline: an address typed into a Custom Source stays blocked whatever the lists before it hold (issues #5316 and #5552)
// GIVEN De-Duplication and a pMax limit of 2, a suppressed address, and an earlier list whose rows cover it or reach the limit with it
// WHEN the sets are built
// THEN the earlier list is opened at the address, and the typed list still holds it.
func TestATypedAddressIsBlockedThoughItIsSuppressedElsewhere(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		earlier map[string]any
		list    string
		rows    string
	}{
		{"a feed's network", denyOf("A", "Deny_Both"), "A_v4", "192.0.2.8/31\n"},
		{"a resolved list", customOf("A", "Deny_Both", true), "A_custom_v4", "192.0.2.8\n192.0.2.9\n"},
		{"a feed's /24 of Reputation", denyOf("A", "Deny_Both"), "A_v4", "192.0.2.9\n192.0.2.10\n192.0.2.11\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			parsed(t, s, tc.list, tc.rows)
			parsed(t, s, "B_custom_v4", "192.0.2.9\n")
			settings := ipSettings([]any{tc.earlier, customOf("B", "Deny_Both", false)}, nil)
			settings["policy/ip"] = map[string]any{"dedup": true, "pMax": true, "pMaxLimit": int64(2),
				"suppressionV4": []any{map[string]any{"cidr": "192.0.2.9/32"}}}
			wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/B/ipv4": {"192.0.2.9"}})
			if got := body(t, s.Store, "ip-set/A/ipv4"); rowsHold(t, got, "192.0.2.9") || !rowsHold(t, got, "192.0.2.8") {
				t.Errorf("the earlier list: expected it opened at 192.0.2.9 alone, actual %q", got)
			}
		})
	}
}

// Scenario: lists built before the upgrade take the new rules with the first Update that builds the IP lists
// GIVEN a state in which De-Duplication took a typed address, as an earlier Core left it: its digests know no kind of Custom Source
// WHEN an Update builds the sets and no list changed
// THEN the Custom Source holds the address again.
func TestAStateSavedBeforeTheCustomListRulesIsRecomputed(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "F_v4", "192.0.2.0/24\n")
	parsed(t, s, "C_custom_v4", "192.0.2.9\n")
	settings := ipSettings([]any{denyOf("F", "Deny_Both"), customOf("C", "Deny_Both", false)}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true}
	in := IPInput{Settings: settings}
	build(t, s, in)
	st := s.loadState()
	st.Deny["C.C_custom_v4"] = ""
	st.Master = []string{"F.F_v4 192.0.2.0/24"}
	st.Inputs["F.F_v4"] = digestOf("prepared=false nosuppress=false action=Deny_Both group=\"F\"\n192.0.2.0/24\n")
	st.Inputs["C.C_custom_v4"] = digestOf("prepared=false nosuppress=true action=Deny_Both group=\"C\"\n192.0.2.9\n")
	if err := s.saveState(st); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Folders["deny"], "C.C_custom_v4.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	wantBodies(t, s, in, map[string][]string{"ip-set/C/ipv4": {"192.0.2.9"}})
}

// Scenario: the nftables platforms keep De-Duplication and CIDR Aggregation on
// GIVEN both on, a feed whose merged rows hold a suppressed address, a feed and a typed Custom Source of another group that hold it, and
// neighbors of it in both lists
// WHEN the sets are built
// THEN the first set is opened at the address, and the second holds the typed rows, merged, and none of its feed's that the first covers.
func TestACustomListWithAggregationKeepsItsRows(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.8\n192.0.2.9\n")
	parsed(t, s, "B_v4", "192.0.2.8\n192.0.2.9\n")
	parsed(t, s, "B_custom_v4", "192.0.2.9\n192.0.2.10\n192.0.2.11\n")
	b := group("B", "Deny_Both", "deny", "B")
	b["customList"] = "a list"
	settings := ipSettings([]any{denyOf("A", "Deny_Both"), b}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true, "aggregate": true, "suppressionV4": []any{map[string]any{"cidr": "192.0.2.9/32"}}}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.8"}, "ip-set/B/ipv4": {"192.0.2.10/31", "192.0.2.9"}})
}
