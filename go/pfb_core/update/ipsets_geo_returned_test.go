package update

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// Scenario: a scheduled Update recomputes the lists for a returned country database (issue #5159)
// GIVEN dMax with a limit of 2, and the three addresses of one /24 blocked one by one as there was no country database
// WHEN the database is there, and a scheduled Update that finds the feed unchanged runs
// THEN the /24 is blocked as a whole.
func TestAScheduledUpdateRecomputesForTheReturnedDatabase(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "111.235.160.1\n111.235.160.2\n111.235.160.3\n")
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"}
	fx.reply(t)
	want := func(when string, req Request, members ...string) {
		t.Helper()
		if _, err := fx.run(t, req); err != nil {
			t.Fatal(err)
		}
		if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Equal(got, members) {
			t.Fatalf("%s: ip-set/Abuse/ipv4 = %q, want %q", when, got, members)
		}
	}
	want("without the database", manual(), "111.235.160.1", "111.235.160.2", "111.235.160.3", "93.184.217.1")
	mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.geoip, "cc", geoip.Lookup), string(mmdb))
	want("with it", Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, "111.235.160.0/24", "93.184.217.1")
}

// Scenario: a new release of the country database is used by the next Update that builds the IP lists (issue #5907)
// GIVEN dMax with a limit of 2, which blocks a /24 as a whole, and lists built with a release of the database
// WHEN a newer release is there, and a scheduled Update that finds the feed unchanged runs
// THEN the lists were recomputed with the newer release.
func TestAnUpdateRecomputesForANewCountryDatabase(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "111.235.160.1\n111.235.160.2\n111.235.160.3\n")
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block"}
	mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(fx.geoip, "cc", geoip.Lookup)
	touch(t, database, string(mmdb))
	fx.reply(t)
	recorded := func() uint {
		return IPSets{StateDir: fx.state}.loadState().GeoRelease
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	old := recorded()
	if old == 0 {
		t.Fatal("the lists' state names no release")
	}

	// the same database with another build time: its last byte in the metadata
	epoch := bytes.LastIndex(mmdb, []byte("build_epoch"))
	value := epoch + len("build_epoch") + 2 // the type and length bytes of an extended type
	mmdb[value+int(mmdb[value-2]&0x1f)-1]++
	touch(t, database, string(mmdb))
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}); err != nil {
		t.Fatal(err)
	}
	if got := recorded(); got != old+1 {
		t.Fatalf("the lists were built with release %d, want %d", got, old+1)
	}
}

// Scenario: Max keeps the lists it built with the country database until an IPv4 feed that it reads changes without it
// GIVEN Max with a limit of 2, which blocks a US /24 as a whole, an IPv6 feed and an IPv4 GeoIP feed
// WHEN the database is missing while the IPv6 and the GeoIP feed alone change, and the same release is then back, by which a recompute
// would find the /24 in the excluded country
// THEN the /24 stays blocked as a whole: no IPv4 list that Max reads was built without the database
// WHEN an IPv4 feed changes without the database, which is then back
// THEN every list is recomputed, and the /24 falls back to its single rows.
func TestAnIPv6ChangeWithoutTheDatabaseLeavesMaxAlone(t *testing.T) {
	t.Parallel()
	s, in := outageFixture(t, map[string]any{"max": true, "maxLimit": int64(2)})
	in.Settings["feeds/ipv6"] = ownFeeds("ipv6", []any{denyOf("C", "Deny_Both")})
	parsed(t, s, "C_v6", "2606:4700::1\n")
	country := denyOf("D", "Deny_Both")
	country["feeds"].([]any)[0].(map[string]any)["format"] = "geoip"
	in.Settings["feeds/ipv4"]["groups"] = append(in.Settings["feeds/ipv4"]["groups"].([]any), ownFeeds("ipv4", []any{country})["groups"].([]any)...)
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
