package update

import (
	"maps"
	"path/filepath"
	"slices"
	"testing"
)

// The Deny lists and what each blocks (issue #5119): De-Duplication and Reputation may take an address from a list only for an
// earlier list that keeps it and blocks at least the same directions; an Alias Deny list stands in for its own group's alone.

// denyOf is a group whose one feed has its name.
func denyOf(name, action string) map[string]any { return group(name, action, "deny", name) }

// wantBodies builds in and checks the published sets, and, with De-Duplication on, that the closing check reports no fault.
func wantBodies(t *testing.T, s IPSets, in IPInput, want map[string][]string) {
	t.Helper()
	out := build(t, s, in)
	for _, id := range slices.Sorted(maps.Keys(want)) {
		if got := body(t, s.Store, id); !slices.Equal(got, want[id]) {
			t.Errorf("%s: expected %q, actual %q", id, want[id], got)
		}
	}
	if c := out.Closing; c != nil && flag(in.Settings["policy/ip"], "dedup") && (!c.Passed || len(c.DupMaster) > 0 || len(c.DupDeny) > 0) {
		t.Errorf("closing check: expected no fault, actual %+v", *c)
	}
}

// Scenario Outline: an earlier Deny list takes an address from a later one only if it blocks at least the same directions
// GIVEN De-Duplication on and the groups in this order
// WHEN the sets are built
// THEN a later list loses the rows an earlier one that blocks as much holds, and keeps every other one.
func TestDeduplicationKeepsAnAddressForEachDirection(t *testing.T) {
	t.Parallel()
	const ip = "192.0.2.1\n"
	one, none := []string{"192.0.2.1"}, []string{}
	for _, tc := range []struct {
		name   string
		groups []any
		lists  map[string]string
		want   map[string][]string
	}{
		{"inbound, then outbound", []any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound")},
			map[string]string{"A_v4": ip, "B_v4": ip}, map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": one}},
		{"inbound, then both", []any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Both")},
			map[string]string{"A_v4": ip, "B_v4": ip}, map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": one}},
		{"both, then inbound and outbound", []any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Inbound"), denyOf("C", "Deny_Outbound")},
			map[string]string{"A_v4": ip, "B_v4": ip, "C_v4": ip},
			map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": none, "ip-set/C/ipv4": none}},
		{"the same direction twice", []any{denyOf("A", "Deny_Outbound"), denyOf("B", "Deny_Outbound")},
			map[string]string{"A_v4": ip, "B_v4": ip}, map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": none}},
		{"outbound and inbound, then both: no one earlier list blocks both",
			[]any{denyOf("A", "Deny_Outbound"), denyOf("B", "Deny_Inbound"), denyOf("C", "Deny_Both"), denyOf("D", "Deny_Both"), denyOf("E", "Deny_Inbound")},
			map[string]string{"A_v4": ip, "B_v4": ip, "C_v4": ip, "D_v4": ip, "E_v4": ip},
			map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": one, "ip-set/C/ipv4": one, "ip-set/D/ipv4": none, "ip-set/E/ipv4": none}},
		{"a network covers the hosts of its direction alone",
			[]any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Both"), denyOf("C", "Deny_Inbound")},
			map[string]string{"A_v4": "192.0.2.0/24\n", "B_v4": "192.0.2.1\n192.0.2.64/26\n", "C_v4": "192.0.2.2\n192.0.2.0/25\n198.51.100.1\n"},
			map[string][]string{"ip-set/A/ipv4": {"192.0.2.0/24"}, "ip-set/B/ipv4": {"192.0.2.1", "192.0.2.64/26"}, "ip-set/C/ipv4": {"198.51.100.1"}}},
		{"Alias Deny and the rule groups never stand in for each other",
			[]any{denyOf("A", "Alias_Deny"), denyOf("B", "Deny_Both"), denyOf("C", "Alias_Deny"), denyOf("D", "Deny_Inbound")},
			map[string]string{"A_v4": ip, "B_v4": ip, "C_v4": ip, "D_v4": ip},
			map[string][]string{"ip-set/A/ipv4": one, "ip-set/B/ipv4": one, "ip-set/C/ipv4": one, "ip-set/D/ipv4": none}},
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
}

// WHEN an IPv6 address is in an inbound, an outbound and a second inbound list THEN the first two keep it.
func TestDeduplicationKeepsAnIPv6AddressForEachDirection(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v6", "2001:db8::/64\n")
	parsed(t, s, "B_v6", "2001:db8::1\n")
	parsed(t, s, "C_v6", "2001:db8::1\n2001:db8:1::1\n")
	settings := ipSettings(nil, []any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound"), denyOf("C", "Deny_Inbound")})
	settings["policy/ip"] = map[string]any{"dedup": true}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv6": {"2001:db8::/64"}, "ip-set/B/ipv6": {"2001:db8::1"},
		"ip-set/C/ipv6": {"2001:db8:1::1"}})
}

// WHEN two feeds of one Alias Deny group hold an address THEN the second list loses it: the group still blocks it.
func TestAnAliasDenyGroupIsDeduplicatedWithinItself(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A1_v4", "192.0.2.1\n")
	parsed(t, s, "A2_v4", "192.0.2.1\n192.0.2.2\n")
	settings := ipSettings([]any{group("A", "Alias_Deny", "deny", "A1", "A2")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.1", "192.0.2.2"}})
	if got, _ := readList(filepath.Join(s.Folders["deny"], "A.A2_v4.txt")); got != "192.0.2.2\n" {
		t.Errorf("A2_v4: expected %q, actual %q", "192.0.2.2\n", got)
	}
}

// Scenario: a continent and DNSBLIP follow their own action
// GIVEN De-Duplication on, an inbound continent, an outbound group and DNSBLIP for both directions, each with one address
// WHEN the sets are built
// THEN each keeps it; a second inbound group loses it to the continent.
func TestAContinentAndDNSBLIPFollowTheirOwnAction(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	asia, dnsblip := filepath.Join(s.Folders["deny"], "pfB_Asia_v4.txt"), filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	touch(t, asia, "192.0.2.0/24\n")
	touch(t, dnsblip, "192.0.2.1\n")
	parsed(t, s, "A_v4", "192.0.2.1\n")
	parsed(t, s, "B_v4", "192.0.2.1\n198.51.100.1\n")
	settings := ipSettings([]any{denyOf("A", "Deny_Outbound"), denyOf("B", "Deny_Inbound")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true}
	wantBodies(t, s, IPInput{Settings: settings,
		GeoSets: []GeoSet{{Alias: "pfB_Asia_v4", Group: "Asia", Family: "ipv4", Action: "Deny_Inbound", ListClass: "deny", Path: asia}},
		DNSBLIP: []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}},
		map[string][]string{"ip-set/Asia/ipv4": {"192.0.2.0/24"}, "ip-set/A/ipv4": {"192.0.2.1"}, "ip-set/B/ipv4": {"198.51.100.1"},
			"ip-set/DNSBLIP/ipv4": {"192.0.2.1"}})
}

// Scenario Outline: the /24 Reputation puts in the place of rows is in a list for every direction they blocked
// GIVEN a limit of 2 rows for each /24 and a /24 with 3 over several groups
// WHEN the sets are built with dMax, with pMax or with the pMax pass after dMax, De-Duplication on or off
// THEN the /24 is in the first list that held a row, and in each later one no earlier holder of it blocks as much as.
func TestAReputationNetworkIsInAListForEveryDirection(t *testing.T) {
	t.Parallel()
	net, none := []string{"198.51.100.0/24"}, []string{}
	dmax := func(limit int64) map[string]any {
		return map[string]any{"dMax": true, "dMaxLimit": limit, "countryBlacklistAction": "block"}
	}
	both := dmax(50) // dMax finds no offender: the pass after it does
	both["pMax"], both["pMaxLimit"] = true, int64(2)
	for mode, policy := range map[string]map[string]any{"pMax": {"pMax": true, "pMaxLimit": int64(2)}, "dMax": dmax(2), "pMax after dMax": both} {
		for _, dedup := range []bool{false, true} {
			for _, tc := range []struct {
				name    string
				actions []string // of the groups A, B and so on, with one row of the /24 each
				want    [][]string
			}{
				{"one direction", []string{"Deny_Inbound", "Deny_Inbound", "Deny_Inbound"}, [][]string{net, none, none}},
				{"inbound, outbound, inbound", []string{"Deny_Inbound", "Deny_Outbound", "Deny_Inbound"}, [][]string{net, net, none}},
				{"inbound, outbound, both", []string{"Deny_Inbound", "Deny_Outbound", "Deny_Both"}, [][]string{net, net, net}},
				{"both, inbound, outbound", []string{"Deny_Both", "Deny_Inbound", "Deny_Outbound"}, [][]string{net, none, none}},
				{"Alias Deny, both, Alias Deny", []string{"Alias_Deny", "Deny_Both", "Alias_Deny"}, [][]string{net, net, net}},
			} {
				name := mode + ", no dedup, " + tc.name
				if dedup {
					name = mode + ", dedup, " + tc.name
				}
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = func(string) string { return "" }
					var groups []any
					want := map[string][]string{}
					for i, action := range tc.actions {
						g := string(rune('A' + i))
						parsed(t, s, g+"_v4", "198.51.100."+string(rune('1'+i))+"\n")
						groups = append(groups, denyOf(g, action))
						want["ip-set/"+g+"/ipv4"] = tc.want[i]
					}
					settings := ipSettings(groups, nil)
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"] = dedup
					wantBodies(t, s, IPInput{Settings: settings}, want)
				})
			}
		}
	}
}

// Scenario: an address De-Duplication keeps for two directions is one member of its /24
// GIVEN De-Duplication on, a limit of 2 and two addresses of a /24, each in an inbound and an outbound list
// WHEN the sets are built
// THEN Reputation widens neither list: two addresses are not over the limit.
func TestAnAddressKeptForTwoDirectionsCountsOnceForReputation(t *testing.T) {
	t.Parallel()
	for name, policy := range map[string]map[string]any{
		"pMax":            {"dedup": true, "pMax": true, "pMaxLimit": int64(2)},
		"dMax":            {"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"},
		"pMax after dMax": {"dedup": true, "dMax": true, "dMaxLimit": int64(50), "countryBlacklistAction": "block", "pMax": true, "pMaxLimit": int64(2)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = func(string) string { return "" }
			two := []string{"198.51.100.1", "198.51.100.2"}
			parsed(t, s, "A_v4", "198.51.100.1\n198.51.100.2\n")
			parsed(t, s, "B_v4", "198.51.100.1\n198.51.100.2\n")
			settings := ipSettings([]any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound")}, nil)
			settings["policy/ip"] = policy
			wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": two, "ip-set/B/ipv4": two})
		})
	}
}

// Scenario: a changed action alone recomputes the lists
// GIVEN De-Duplication on and an address in group A, for both directions, and in group B, outbound, which lost it to A
// WHEN A becomes inbound and no feed changed, and then both again
// THEN B gets the address back, and loses it again.
func TestAnActionChangeAloneRecomputesTheLists(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.1\n")
	parsed(t, s, "B_v4", "192.0.2.1\n")
	for _, step := range []struct {
		action string
		b      []string
	}{{"Deny_Both", []string{}}, {"Deny_Inbound", []string{"192.0.2.1"}}, {"Deny_Both", []string{}}} {
		settings := ipSettings([]any{denyOf("A", step.action), denyOf("B", "Deny_Outbound")}, nil)
		settings["policy/ip"] = map[string]any{"dedup": true}
		wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.1"}, "ip-set/B/ipv4": step.b})
	}
}

// Scenario: a feed that moves from one Alias Deny group to the next recomputes the lists
// GIVEN De-Duplication on and the Alias Deny group A with the feeds F1 and F2, both with one address, before the group B with F3
// WHEN F2 moves to B, which changes neither a feed nor the order of the feeds
// THEN B has the address, which it lost to F1 as a feed of A.
func TestAFeedMovedBetweenAliasDenyGroupsRecomputesTheLists(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "F1_v4", "192.0.2.1\n")
	parsed(t, s, "F2_v4", "192.0.2.1\n")
	parsed(t, s, "F3_v4", "198.51.100.1\n")
	settings := ipSettings([]any{group("A", "Alias_Deny", "deny", "F1", "F2"), group("B", "Alias_Deny", "deny", "F3")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.1"}, "ip-set/B/ipv4": {"198.51.100.1"}})
	settings["feeds/ipv4"] = ownFeeds("ipv4", []any{group("A", "Alias_Deny", "deny", "F1"), group("B", "Alias_Deny", "deny", "F2", "F3")})
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.1"}, "ip-set/B/ipv4": {"192.0.2.1", "198.51.100.1"}})
}

// stateBeforeDirections is the ipsets.state the package before #5119 saved for the settings and lists of
// TestAnUpgradeGivesBackTheAddressesOfAnotherDirection.
const stateBeforeDirections = `{"order":["A_v4","B_v4"],"inputs":{` +
	`"A_v4":"fc253295329379d78b78b74ae54a80039980fb5fc9067c2ead197554159b3839","B_v4":"fc253295329379d78b78b74ae54a80039980fb5fc9067c2ead197554159b3839"},` +
	`"policy":"71bda30113caf37dc2cd6a9a4042f3dcabdf430e32c92f9ef7ae64166b3deca3",` +
	`"snap":{"A_v4":"192.0.2.1\n","B_v4":"192.0.2.1\n"},"deny":{"A_v4":"192.0.2.1\n","B_v4":""},"master":["A_v4 192.0.2.1"]}`

// Scenario: the first Update after an upgrade gives each direction its addresses back
// GIVEN the ipsets.state the package before #5119 saved, in which the inbound group A took an address from the outbound group B
// WHEN the sets are built with no feed, order or policy changed
// THEN both groups hold the address.
func TestAnUpgradeGivesBackTheAddressesOfAnotherDirection(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	parsed(t, s, "A_v4", "192.0.2.1\n")
	parsed(t, s, "B_v4", "192.0.2.1\n")
	touch(t, filepath.Join(s.StateDir, ipStateName), stateBeforeDirections)
	settings := ipSettings([]any{denyOf("A", "Deny_Inbound"), denyOf("B", "Deny_Outbound")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true}
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/A/ipv4": {"192.0.2.1"}, "ip-set/B/ipv4": {"192.0.2.1"}})
}
