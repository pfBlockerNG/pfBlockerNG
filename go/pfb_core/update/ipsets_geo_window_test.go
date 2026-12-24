package update

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// What the recompute for a returned country database (issue #5159) leaves alone: the blocks outside the apply window, and lists
// that were not built without the database.

// Scenario: the recompute for the returned database waits for the apply window
// GIVEN dMax with a limit of 2, and the three addresses of one /24 blocked one by one as there was no country database
// WHEN the database is there, and a scheduled Update and a retry that find the feed unchanged run outside the window
// THEN they leave the addresses as they are, and the /24 is blocked by the next Update inside the window, or by one asked for by
// hand outside it.
func TestTheRecomputeForTheReturnedDatabaseWaitsForTheApplyWindow(t *testing.T) {
	due := func(trigger string) Request { return Request{Trigger: trigger, Feeds: []string{"ipv4:A_v4"}} }
	t.Run("the next one inside the window", func(t *testing.T) { returnedDatabase(t, "", due("scheduled")) })
	t.Run("one asked for by hand", func(t *testing.T) { returnedDatabase(t, "05:00-06:00", manual()) })
}

// returnedDatabase runs the scenario: the unattended Updates outside the window, and then last with its window.
func returnedDatabase(t *testing.T, window string, last Request) {
	t.Helper()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "111.235.160.1\n111.235.160.2\n111.235.160.3\n")
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"}
	fx.reply(t)
	prev := loopNow
	t.Cleanup(func() { loopNow = prev })
	loopNow = func() time.Time { return time.Date(2026, 6, 10, 12, 0, 0, 0, time.Local) }
	single := []string{"111.235.160.1", "111.235.160.2", "111.235.160.3", "93.184.217.1"}
	want := func(when string, members []string) {
		t.Helper()
		if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Equal(got, members) {
			t.Fatalf("%s: ip-set/Abuse/ipv4 = %q, want %q", when, got, members)
		}
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	want("without the database", single)

	mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), string(mmdb))
	fx.settings["ingest"]["applyWindow"] = "05:00-06:00"
	fx.reply(t)
	for _, trigger := range []string{"scheduled", "retry"} {
		if _, err := fx.run(t, Request{Trigger: trigger, Feeds: []string{"ipv4:A_v4"}}); err != nil {
			t.Fatal(err)
		}
		want(trigger+" outside the window", single)
	}

	fx.settings["ingest"]["applyWindow"] = window
	fx.reply(t)
	if _, err := fx.run(t, last); err != nil {
		t.Fatal(err)
	}
	want("the last Update", []string{"111.235.160.0/24", "93.184.217.1"})
}

// Scenario: Max keeps the lists it built with the country database until an IPv4 feed that it reads changes without it
// GIVEN Max with a limit of 2, which blocks a US /24 as a whole, an IPv6 feed and an IPv4 GeoIP feed
// WHEN the database is missing while the IPv6 and the GeoIP feed alone change, and is then back in a version that moves the /24 to the
// excluded country
// THEN the /24 stays blocked as a whole: no IPv4 list that Max reads was built without the database, and a new version alone changes none
// WHEN an IPv4 feed changes without the database, which is then back
// THEN every list is recomputed, and the /24 falls back to its single rows.
func TestAnIPv6ChangeWithoutTheDatabaseLeavesMaxAlone(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, map[string]any{"max": true, "maxLimit": int64(2)})
	in.Settings["feeds/ipv6"]["groups"] = []any{denyOf("C", "Deny_Both")}
	parsed(t, s, "C_v6", "2606:4700::1\n")
	country := denyOf("D", "Deny_Both")
	country["feeds"].([]any)[0].(map[string]any)["format"] = "geoip"
	in.Settings["feeds/ipv4"]["groups"] = append(in.Settings["feeds/ipv4"]["groups"].([]any), country)
	parsed(t, s, "D_v4", "203.0.113.0/28\n")
	s.Geo = everywhere("US")
	wantBodies(t, s, in, sets(net24, []string{}))
	s.Geo = nil
	parsed(t, s, "C_v6", "2606:4700::1\n2606:4700::2\n")
	parsed(t, s, "D_v4", "203.0.113.0/28\n203.0.113.32/28\n")
	wantBodies(t, s, in, sets(net24, []string{}))
	s.Geo = everywhere("CN")
	wantBodies(t, s, in, sets(net24, []string{}))

	s.Geo = nil
	parsed(t, s, "B_v4", "198.51.100.4\n198.51.100.5\n198.51.100.6\n198.51.100.7\n")
	wantBodies(t, s, in, sets(net24, []string{}))
	s.Geo = everywhere("CN")
	wantBodies(t, s, in, sets(singleA, append(slices.Clone(singleB), "198.51.100.7")))
}
