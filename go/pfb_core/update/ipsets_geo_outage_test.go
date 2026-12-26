package update

import (
	"maps"
	"path/filepath"
	"testing"
)

// The lists an Update rebuilt without the country database are recomputed once, by the first Update that has it (issue #5159).

// outageFixture has the Deny feeds A and B with three addresses each of 198.51.100.0/24, over the limits of dMax (5) and Max (2),
// and ccblack Action set to Block; the country CN is excluded.
func outageFixture(t *testing.T, policy map[string]any) (IPSets, IPInput) {
	t.Helper()
	s := ipTree(t)
	mkdirs(t, generatedDir(s))
	parsed(t, s, "A_v4", "198.51.100.1\n198.51.100.2\n198.51.100.3\n")
	parsed(t, s, "B_v4", "198.51.100.4\n198.51.100.5\n198.51.100.6\n")
	settings := ipSettings([]any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Both")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true, "countryWhitelist": []any{map[string]any{"code": "CN"}}, "countryBlacklistAction": "block"}
	maps.Copy(settings["policy/ip"], policy)
	return s, IPInput{Settings: settings}
}

func everywhere(country string) func(string) string { return func(string) string { return country } }

var (
	dMaxOf5 = map[string]any{"dMax": true, "dMaxLimit": int64(5)}
	singleA = []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	singleB = []string{"198.51.100.4", "198.51.100.5", "198.51.100.6"}
	net24   = []string{"198.51.100.0/24"}
)

func sets(a, b []string) map[string][]string {
	return map[string][]string{"ip-set/A/ipv4": a, "ip-set/B/ipv4": b}
}

// Scenario: the first Update that has the country database again recomputes the lists, once
// GIVEN dMax on with a limit of 5, and six addresses of one US /24 in the Deny feeds
// WHEN the database is missing while an Update builds the lists, missing at the next one, there at the third, and still there at the
// fourth, by which a recompute would find the /24 in an excluded country, with no feed and no setting changed
// THEN the /24 is single rows, still single rows, blocked as a whole, and, as nothing is recomputed any more, still blocked.
func TestDMaxRecomputesOnceWhenTheCountryDatabaseIsBack(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, dMaxOf5)
	for range 2 {
		s.Geo = nil
		wantBodies(t, s, in, sets(singleA, singleB))
	}
	s.Geo = everywhere("US")
	wantBodies(t, s, in, sets(net24, []string{}))
	s.Geo = everywhere("CN")
	wantBodies(t, s, in, sets(net24, []string{}))
}

// Scenario Outline: a new release of the country database alone recomputes the lists that rest on it, once (issue #5907)
// GIVEN a US /24 that dMax, or Max, blocks as a whole
// WHEN a newer release moves the /24 to an excluded country
// THEN the /24 falls back to its single rows, and the same release recomputes nothing more.
func TestANewCountryDatabaseAloneRecomputesOnce(t *testing.T) {
	t.Parallel()
	for name, policy := range map[string]map[string]any{"dMax": dMaxOf5, "Max": {"max": true, "maxLimit": int64(2)}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, in := outageFixture(t, policy)
			s.Geo, s.GeoRelease = everywhere("US"), 1
			wantBodies(t, s, in, sets(net24, []string{}))
			s.Geo, s.GeoRelease = everywhere("CN"), 2
			wantBodies(t, s, in, sets(singleA, singleB))
			s.Geo = everywhere("US")
			wantBodies(t, s, in, sets(singleA, singleB))
		})
	}
}

// Scenario: with Reputation off, a new release of the country database recomputes nothing
func TestANewCountryDatabaseRecomputesNothingWithoutReputation(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, map[string]any{})
	s.Geo, s.GeoRelease = everywhere("US"), 1
	build(t, s, in)
	s.GeoRelease = 2
	if build(t, s, in).Closing != nil {
		t.Error("the lists were recomputed")
	}
}

// Scenario: the country database disappears while dMax blocks a /24
// GIVEN a /24 that dMax blocks as a whole and, with ccwhite set to Match, the Match list of an excluded one
// WHEN the database is missing with nothing changed, then a feed changes, and then the database is back
// THEN the /24 stays, falls back to its single rows, and is blocked as a whole again; the Match list stays throughout.
func TestDMaxBlocksTheNetworkUntilAFeedChangesWithoutTheCountryDatabase(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, map[string]any{"dMax": true, "dMaxLimit": int64(2), "countryWhitelistAction": "match"})
	parsed(t, s, "B_v4", "203.0.113.1\n203.0.113.2\n203.0.113.3\n")
	database := func(octets string) string { return map[string]string{"198.51.100": "US", "203.0.113": "CN"}[octets] }
	match := map[string]string{exemptList: "203.0.113.0/24\n!203.0.113.1\n!203.0.113.2\n!203.0.113.3\n"}
	b := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"}

	s.Geo = database
	wantBodies(t, s, in, sets(net24, b))
	wantGenerated(t, s, "with the database", match)

	s.Geo = nil
	wantBodies(t, s, in, sets(net24, b))
	wantGenerated(t, s, "without it, nothing changed", match)

	parsed(t, s, "B_v4", "203.0.113.1\n203.0.113.2\n203.0.113.3\n192.0.2.1\n")
	b = append([]string{"192.0.2.1"}, b...)
	wantBodies(t, s, in, sets(singleA, b))
	wantGenerated(t, s, "without it, a feed changed", match)

	s.Geo = database
	wantBodies(t, s, in, sets(net24, b))
	wantGenerated(t, s, "with the database again", match)
}

// Scenario: Max, the Reputation of a single feed, recomputes when the country database is back
// GIVEN Max on with a country excluded, and the lists built without the database, which blocks no /24 as a whole
// WHEN an Update has the database, by which the /24 is not one of the excluded country
// THEN the /24 is blocked as a whole.
func TestMaxRecomputesWhenTheCountryDatabaseIsBack(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, map[string]any{"max": true, "maxLimit": int64(2)})
	s.Geo = nil
	wantBodies(t, s, in, sets(singleA, singleB))
	s.Geo = everywhere("US")
	wantBodies(t, s, in, sets(net24, []string{}))
}

// stateBeforeGeo is the ipsets.state the package of cc9d4b109, before #5158 and #5159, saved for the settings and lists of
// TestAnUpgradeRecomputesWhatWasBuiltWithoutTheCountryDatabase, without the country database.
const stateBeforeGeo = `{"order":["A_v4","B_v4"],"inputs":{"A_v4":"8f2cbe0ae88612e9cdcb366753c9d037d9e4eb2c90fd4e8e6a1211855fe95204",` +
	`"B_v4":"67dcea0990263743ed84d901b6c28c8a1d7006e796e32f161fe382d7e46afde7"},` +
	`"policy":"bf094e508df7e951d956fa97973a93653fb72c28d543d5632b59a028e5d02e38",` +
	`"snap":{"A_v4":"198.51.100.1\n198.51.100.2\n198.51.100.3\n","B_v4":"198.51.100.4\n198.51.100.5\n198.51.100.6\n"},` +
	`"deny":{"A_v4":"198.51.100.1\n198.51.100.2\n198.51.100.3\n","B_v4":"198.51.100.4\n198.51.100.5\n198.51.100.6\n"},` +
	`"master":["A_v4 198.51.100.1","A_v4 198.51.100.2","A_v4 198.51.100.3","B_v4 198.51.100.4","B_v4 198.51.100.5","B_v4 198.51.100.6"]}`

// Scenario: the first Update after an upgrade recomputes what was built without the country database
// GIVEN the ipsets.state the package before #5159 saved after it built the lists of outageFixture without the database
// WHEN an Update has no database, and the next one has it
// THEN the first leaves the lists alone and the second blocks the /24.
func TestAnUpgradeRecomputesWhatWasBuiltWithoutTheCountryDatabase(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, dMaxOf5)
	touch(t, filepath.Join(s.StateDir, ipStateName), stateBeforeGeo)
	s.Geo = nil
	wantBodies(t, s, in, sets(singleA, singleB))
	s.Geo = everywhere("US")
	wantBodies(t, s, in, sets(net24, []string{}))
}
