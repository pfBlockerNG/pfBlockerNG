package update

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Reputation without the MaxMind country database (issue #5864).

// Scenario Outline: Max without the country database
// GIVEN Max with a limit of 2, and two feeds with three addresses each of one /24
// WHEN the sets are built without the database
// THEN no /24 is blocked as a whole while a country is excluded, and with none excluded both feeds' are, which the returned database
// does not recompute.
func TestMaxWithoutTheCountryDatabase(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		excluded []any
		want     map[string][]string
		again    bool // the returned database recomputes the lists
	}{
		{"a country excluded", []any{map[string]any{"code": "CN"}}, sets(singleA, singleB), true},
		{"none excluded", []any{}, sets(net24, []string{}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := outageFixture(t, map[string]any{"max": true, "maxLimit": int64(2), "countryWhitelist": tc.excluded})
			wantBodies(t, s, in, tc.want)
			s.Geo = everywhere("US")
			if ran := build(t, s, in).Closing != nil; ran != tc.again {
				t.Errorf("with the database back: recomputed %t, want %t", ran, tc.again)
			}
			wantBodies(t, s, in, sets(net24, []string{}))
		})
	}
}

// Scenario Outline: a missing country database is open while Max or dMax needs it
// GIVEN no country database
// WHEN an Update builds the lists THEN the failure is open, and in the apply request, when dMax has a limit, or Max has one and a
// country is excluded, and only then.
func TestAMissingCountryDatabaseIsOpenWhileReputationNeedsIt(t *testing.T) {
	cn := []any{map[string]any{"code": "CN"}}
	for _, tc := range []struct {
		name   string
		policy map[string]any
		open   bool
	}{
		{"Max with a country excluded", map[string]any{"max": true, "maxLimit": int64(2), "countryWhitelist": cn}, true},
		{"Max with none excluded", map[string]any{"max": true, "maxLimit": int64(2)}, false},
		{"Max without a limit", map[string]any{"max": true, "countryWhitelist": cn}, false},
		{"dMax with none excluded", map[string]any{"dMax": true, "dMaxLimit": int64(2)}, true},
		{"dMax without a limit", map[string]any{"dMax": true}, false},
		{"pMax", map[string]any{"pMax": true, "pMaxLimit": int64(2), "countryWhitelist": cn}, false},
		{"Reputation off", map[string]any{"countryWhitelist": cn}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.settings["policy/ip"] = tc.policy
			fx.reply(t)
			var want []string
			if tc.open {
				want = []string{databaseMissing + " 1000"}
			}
			must(t, fx, manual(), 1000, false)
			wantOpen(t, fx, "without the database", want...)
			if issues := jsonText(t, fx.request(t)["issues"]); strings.Contains(issues, "country_database_missing") != tc.open {
				t.Errorf("the apply request has the issues %s, want country_database_missing in them: %t", issues, tc.open)
			}
			fx.settings["policy/ip"] = map[string]any{}
			fx.reply(t)
			must(t, fx, Request{Trigger: "apply"}, 2000, false)
			wantOpen(t, fx, "with Reputation off")
		})
	}
}

const databaseMissing = "geoip dedup country_database_missing"

// Scenario: a missing country database stays open until the IP lists were built with one
// GIVEN dMax, and lists built without the database
// WHEN the database is there, and a DNSBL Update and a scheduled one outside the apply window run, which leave the lists as they are
// THEN the failure stays open
// WHEN the database is damaged, missing again, and back
// THEN the failure gives way to that of a damaged one, is open again, and is closed by the Update that recomputes the lists
// WHEN the database is missing and back while nothing changes THEN the failure opens, and closes without a recompute.
func TestAMissingCountryDatabaseClosesOnceTheListsUseOne(t *testing.T) {
	fx := newLoopFixture(t)
	policy := maps.Clone(dMaxOf5)
	policy["countryBlacklistAction"] = "block"
	fx.settings["policy/ip"] = policy
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	wantOpen(t, fx, "without the database", databaseMissing+" 1000")
	mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(fx.geoip, "GeoLite2-Country.mmdb")
	touch(t, path, string(mmdb))
	must(t, fx, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}, 2000, false)
	wantOpen(t, fx, "after a DNSBL Update", databaseMissing+" 1000")
	hour := time.Unix(3000, 0).In(time.Local).Hour()
	fx.settings["ingest"]["applyWindow"] = fmt.Sprintf("%02d:00-%02d:00", (hour+6)%24, (hour+7)%24)
	fx.reply(t)
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, 3000, false)
	wantOpen(t, fx, "after a scheduled one outside the window", databaseMissing+" 1000")
	touch(t, path, "not a MaxMind database") // it is there, but cannot be opened, which has a code of its own
	must(t, fx, manual(), 3500, false)
	wantOpen(t, fx, "with a damaged database", "geoip dedup country_lookup_failed 1000")
	lose(t, path)
	must(t, fx, manual(), 3600, false)
	wantOpen(t, fx, "without the database again", databaseMissing+" 1000")
	touch(t, path, string(mmdb))
	must(t, fx, manual(), 4000, false)
	wantOpen(t, fx, "after an Update that recomputed the lists")
	must(t, fx, manual(), 5000, false)
	wantOpen(t, fx, "after another one")
	lose(t, path)
	must(t, fx, manual(), 6000, false)
	wantOpen(t, fx, "without the database, and nothing changed", databaseMissing+" 6000")
	touch(t, path, string(mmdb))
	must(t, fx, manual(), 7000, false)
	wantOpen(t, fx, "with lists that were already built with the database")
}

// Scenario: a missing country database is no failure once nothing needs one, also while pfBlockerNG is off
// GIVEN the failure, open with dMax, and pfBlockerNG switched off
// WHEN the apply runs THEN the failure stays open
// WHEN dMax is switched off too THEN the next apply closes it.
func TestAMissingCountryDatabaseClosesWithReputationWhilePfBlockerNGIsOff(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["policy/ip"] = maps.Clone(dMaxOf5)
	fx.reply(t)
	must(t, fx, manual(), 1000, false)
	wantOpen(t, fx, "without the database", databaseMissing+" 1000")
	fx.settings["ingest"]["packageDisabled"] = true
	fx.reply(t)
	must(t, fx, Request{Trigger: "apply"}, 2000, false)
	wantOpen(t, fx, "with pfBlockerNG off", databaseMissing+" 1000")
	fx.settings["policy/ip"] = map[string]any{}
	fx.reply(t)
	must(t, fx, Request{Trigger: "apply"}, 3000, false)
	wantOpen(t, fx, "with dMax off too")
}
