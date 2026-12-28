package update

import (
	"maps"
	"slices"
	"testing"
)

// countryOf is a Deny group with one GeoIP row and one other feed, their lists named header and header + "Feed".
func countryOf(header string) map[string]any {
	g := group(header, "Deny_Both", "deny", header, header+"Feed")
	g["feeds"].([]any)[0].(map[string]any)["format"] = "geoip"
	return g
}

var countryNets = []string{"198.51.100.0/28", "198.51.100.32/28", "198.51.100.64/28", "198.51.100.96/28"}

// reputationOf is each way Reputation can block a /24 of more than limit rows, all outside the excluded countries.
func reputationOf(limit int64) map[string]map[string]any {
	modes := reputationModes(limit)
	modes["Max"] = map[string]any{"max": true, "maxLimit": limit, "countryBlacklistAction": "block"}
	return modes
}

// Scenario Outline: the networks of a GeoIP row are no listed addresses for Reputation (issue #5862)
// GIVEN a limit of 2, and a list with four networks of a country in one /24 beside another feed
// WHEN the sets are built with Max, pMax, dMax or the pMax pass after dMax, De-Duplication on or off
// THEN the /24 is blocked as a whole only when the other feed alone is over the limit, and the country's networks stay either way.
func TestReputationDoesNotCountTheNetworksOfACountry(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, feed string
		want       []string
	}{
		{"the country alone", "192.0.2.1\n", append([]string{"192.0.2.1"}, countryNets...)},
		{"the other feed at the limit", "198.51.100.200\n198.51.100.201\n", append(slices.Clone(countryNets), "198.51.100.200", "198.51.100.201")},
		{"the other feed over the limit", "198.51.100.200\n198.51.100.201\n198.51.100.202\n", append([]string{"198.51.100.0/24"}, countryNets...)},
	} {
		for mode, policy := range reputationOf(2) {
			for _, dedup := range []bool{false, true} {
				t.Run(tc.name+", "+mode+map[bool]string{false: "", true: ", De-Duplication"}[dedup], func(t *testing.T) {
					t.Parallel()
					s := ipTree(t)
					s.Geo = noCountry
					parsed(t, s, "Mix_v4", lines(countryNets))
					parsed(t, s, "MixFeed_v4", tc.feed)
					settings := ipSettings([]any{countryOf("Mix")}, nil)
					settings["policy/ip"] = maps.Clone(policy)
					settings["policy/ip"]["dedup"] = dedup
					want := slices.Clone(tc.want)
					slices.Sort(want)
					wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/Mix/ipv4": want})
				})
			}
		}
	}
}

// Scenario: a feed counts for Reputation whatever its name is (issue #5753)
// GIVEN a limit of 2, and a feed and a Custom Source's group whose names start with pfB, each with three addresses of a /24
// WHEN the sets are built with Max, pMax, dMax or the pMax pass after dMax
// THEN both /24s are blocked as a whole.
func TestAFeedWhoseNameStartsWithPfBCounts(t *testing.T) {
	t.Parallel()
	for mode, policy := range reputationOf(2) {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			s := ipTree(t)
			s.Geo = noCountry
			parsed(t, s, "pfBmine_v4", "198.51.100.1\n198.51.100.2\n198.51.100.3\n")
			parsed(t, s, "pfBown_custom_v4", "203.0.113.1\n203.0.113.2\n203.0.113.3\n")
			settings := ipSettings([]any{denyOf("pfBmine", "Deny_Both"), customOf("pfBown", "Deny_Both", false)}, nil)
			settings["policy/ip"] = maps.Clone(policy)
			wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/pfBmine/ipv4": {"198.51.100.0/24"}, "ip-set/pfBown/ipv4": {"203.0.113.0/24"}})
		})
	}
}

// Scenario: a list that an earlier Core built is built again when its row is a country's
// GIVEN a feed that Max blocks as a /24
// WHEN its row becomes a GeoIP row with the same networks
// THEN the networks are blocked as they are.
func TestARowThatBecomesACountrysIsBuiltAgain(t *testing.T) {
	t.Parallel()
	s := ipTree(t)
	s.Geo = noCountry
	parsed(t, s, "Mix_v4", lines(countryNets))
	settings := ipSettings([]any{denyOf("Mix", "Deny_Both")}, nil)
	settings["policy/ip"] = reputationOf(2)["Max"]
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/Mix/ipv4": {"198.51.100.0/24"}})
	mix := denyOf("Mix", "Deny_Both")
	mix["feeds"].([]any)[0].(map[string]any)["format"] = "geoip"
	settings["feeds/ipv4"] = ownFeeds("ipv4", []any{mix})
	parsed(t, s, "Mix_v4", lines(countryNets)) // the build before removed the rows of a country no group had
	wantBodies(t, s, IPInput{Settings: settings}, map[string][]string{"ip-set/Mix/ipv4": countryNets})
}
