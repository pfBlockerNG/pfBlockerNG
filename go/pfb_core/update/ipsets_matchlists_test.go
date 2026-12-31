package update

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// The Match lists of Reputation (issue #5158): the files in match/generated that an Alias Match group takes as its source.

const exemptList = "pfB_Match_Exempt_v4.txt"

// rowsOfA are the rows of the feed A of matchFixture.
const rowsOfA = "198.51.100.1\n198.51.100.2\n203.0.113.1\n203.0.113.2\n"

// matchFixture has De-Duplication on and the Deny feeds A and B, with three addresses each in 198.51.100.0/24 (CN, which is
// excluded) and 203.0.113.0/24 (US): more than the limit of 2.
func matchFixture(t *testing.T, policy map[string]any) (IPSets, IPInput) {
	t.Helper()
	s := ipTree(t)
	mkdirs(t, generatedDir(s))
	s.Geo = chinaOrUS
	parsed(t, s, "A_v4", rowsOfA)
	parsed(t, s, "B_v4", "198.51.100.3\n203.0.113.3\n192.0.2.1\n")
	settings := ipSettings([]any{denyOf("A", "Deny_Both"), denyOf("B", "Deny_Both")}, nil)
	settings["policy/ip"] = map[string]any{"dedup": true, "dMaxLimit": int64(2), "maxLimit": int64(1), "countryWhitelist": []any{map[string]any{"code": "CN"}}}
	maps.Copy(settings["policy/ip"], policy)
	return s, IPInput{Settings: settings}
}

func chinaOrUS(octets string) string {
	return map[string]string{"198.51.100": "CN", "203.0.113": "US", "192.0.2": "US"}[octets]
}

func generatedDir(s IPSets) string { return filepath.Join(s.Folders["match"], "generated") }

// wantGenerated checks the names and the text of every file in match/generated.
func wantGenerated(t *testing.T, s IPSets, when string, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	files, err := os.ReadDir(generatedDir(s))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(generatedDir(s), f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		got[f.Name()] = string(b)
	}
	if !maps.Equal(got, want) {
		t.Errorf("%s: match/generated holds %q, want %q", when, got, want)
	}
}

const (
	exemptText = "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n!198.51.100.3\n"
	repA       = "203.0.113.0/24\n!203.0.113.1\n!203.0.113.2\n"
	repB       = "203.0.113.0/24\n!203.0.113.3\n"
)

// Scenario Outline: an Update writes the Match lists the settings ask for
// GIVEN a /24 over the limit in an excluded country and one in another country
// WHEN the sets are built with the actions of the two kinds of country
// THEN match/generated holds the lists of the actions set to Match alone, and the Deny sets are as the actions leave them.
func TestReputationWritesTheMatchListsItsActionsAskFor(t *testing.T) {
	t.Parallel()
	rows := map[string][]string{"ip-set/A/ipv4": {"198.51.100.1", "198.51.100.2", "203.0.113.1", "203.0.113.2"},
		"ip-set/B/ipv4": {"192.0.2.1", "198.51.100.3", "203.0.113.3"}}
	blocked := map[string][]string{"ip-set/A/ipv4": {"198.51.100.1", "198.51.100.2", "203.0.113.0/24"},
		"ip-set/B/ipv4": {"192.0.2.1", "198.51.100.3"}}
	for _, tc := range []struct {
		name   string
		policy map[string]any
		files  map[string]string
		deny   map[string][]string
	}{
		{"dMax, ccwhite Match", map[string]any{"dMax": true, "countryWhitelistAction": "match"}, map[string]string{exemptList: exemptText}, rows},
		{"dMax, ccwhite Match and ccblack Block", map[string]any{"dMax": true, "countryWhitelistAction": "match", "countryBlacklistAction": "block"},
			map[string]string{exemptList: exemptText}, blocked},
		{"dMax, ccblack Match", map[string]any{"dMax": true, "countryBlacklistAction": "match"},
			map[string]string{"pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}, rows},
		{"dMax, both Match", map[string]any{"dMax": true, "countryWhitelistAction": "match", "countryBlacklistAction": "match"},
			map[string]string{exemptList: exemptText, "pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}, rows},
		{"dMax, ccwhite Ignore and ccblack Block", map[string]any{"dMax": true, "countryWhitelistAction": "ignore", "countryBlacklistAction": "block"},
			map[string]string{}, blocked},
		{"Max, ccwhite Match", map[string]any{"max": true, "countryWhitelistAction": "match"},
			map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"}, rows},
		{"no Reputation", map[string]any{"countryWhitelistAction": "match", "countryBlacklistAction": "match"}, map[string]string{}, rows},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, tc.policy)
			wantBodies(t, s, in, tc.deny)
			wantGenerated(t, s, "after the Update", tc.files)
			for name := range tc.files {
				info, err := os.Stat(filepath.Join(generatedDir(s), name))
				if err != nil {
					t.Errorf("%s: %v", name, err)
				} else if info.Mode().Perm() != 0o644 {
					t.Errorf("%s has mode %v, want 0644 as every other list", name, info.Mode().Perm())
				}
			}
		})
	}
}

// Scenario: a Match list that no longer applies is removed, and no other file is
// GIVEN the lists of both actions, the ET IQRisk Match list and a file nothing here wrote
// WHEN a /24 is no longer over the limit, a feed leaves, or an action is no longer Match
// THEN the lists that rest on it go, the others follow, and the two other files stay.
func TestAMatchListThatNoLongerAppliesIsRemoved(t *testing.T) {
	t.Parallel()
	both := map[string]any{"dMax": true, "countryWhitelistAction": "match", "countryBlacklistAction": "match"}
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, s IPSets, in IPInput)
		want   map[string]string
	}{
		{"the /24 of the excluded country", func(t *testing.T, s IPSets, _ IPInput) { parsed(t, s, "B_v4", "203.0.113.3\n") },
			map[string]string{"pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}},
		{"the /24 of the other country", func(t *testing.T, s IPSets, _ IPInput) { parsed(t, s, "B_v4", "198.51.100.3\n") },
			map[string]string{exemptList: exemptText}},
		{"a feed without a row in it", func(t *testing.T, s IPSets, _ IPInput) {
			parsed(t, s, "A_v4", "198.51.100.1\n198.51.100.2\n203.0.113.1\n203.0.113.2\n203.0.113.3\n")
			parsed(t, s, "B_v4", "198.51.100.3\n")
		}, map[string]string{exemptList: exemptText, "pfB_Match_Rep_A_v4.txt": "203.0.113.0/24\n!203.0.113.1\n!203.0.113.2\n!203.0.113.3\n"}},
		{"a feed that left", func(_ *testing.T, _ IPSets, in IPInput) {
			in.Settings["policy/ip"]["dMaxLimit"] = int64(1)
			in.Settings["feeds/ipv4"] = ownFeeds("ipv4", []any{denyOf("A", "Deny_Both")})
		}, map[string]string{exemptList: "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n", "pfB_Match_Rep_A_v4.txt": repA}},
		{"ccwhite Ignore", func(_ *testing.T, _ IPSets, in IPInput) {
			in.Settings["policy/ip"]["countryWhitelistAction"] = "ignore"
		},
			map[string]string{"pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}},
		{"ccblack Block", func(_ *testing.T, _ IPSets, in IPInput) { in.Settings["policy/ip"]["countryBlacklistAction"] = "block" },
			map[string]string{exemptList: exemptText}},
		{"dMax off", func(_ *testing.T, _ IPSets, in IPInput) { in.Settings["policy/ip"]["dMax"] = false }, map[string]string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, both)
			others := map[string]string{"pfB_Match_ET_v4.txt": "192.0.2.9\n", "mine.txt": "192.0.2.8\n"}
			for name, text := range others {
				touch(t, filepath.Join(generatedDir(s), name), text)
			}
			build(t, s, in)
			all := map[string]string{exemptList: exemptText, "pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}
			maps.Copy(all, others)
			wantGenerated(t, s, "before", all)
			tc.change(t, s, in)
			build(t, s, in)
			maps.Copy(tc.want, others)
			wantGenerated(t, s, "after", tc.want)
		})
	}
}

// Scenario Outline: the last Match lists stay while the country database is missing
// GIVEN the lists an Update wrote with the database there
// WHEN the database is missing while a feed changes, and then is there again
// THEN the files stay as they are, and the next Update that rebuilds the lists brings them up to date.
func TestTheMatchListsStayWhileTheCountryDatabaseIsMissing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		policy        map[string]any
		before, after map[string]string
	}{
		{"dMax", map[string]any{"dMax": true, "countryWhitelistAction": "match", "countryBlacklistAction": "match"},
			map[string]string{exemptList: exemptText, "pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB},
			map[string]string{exemptList: "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n!198.51.100.3\n!198.51.100.4\n", "pfB_Match_Rep_A_v4.txt": repA, "pfB_Match_Rep_B_v4.txt": repB}},
		{"Max", map[string]any{"max": true, "countryWhitelistAction": "match"},
			map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"},
			map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n",
				"pfB_Match_Rep_B_v4.txt": "198.51.100.0/24\n!198.51.100.3\n!198.51.100.4\n"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, in := matchFixture(t, tc.policy)
			build(t, s, in)
			wantGenerated(t, s, "before", tc.before)
			s.Geo = nil
			parsed(t, s, "A_v4", "198.51.100.1\n198.51.100.2\n203.0.113.1\n203.0.113.2\n198.18.0.1\n")
			parsed(t, s, "B_v4", "198.51.100.3\n198.51.100.4\n203.0.113.3\n")
			build(t, s, in)
			wantGenerated(t, s, "while it is missing", tc.before)
			s.Geo = chinaOrUS
			in.Changed = map[string]bool{"A_v4": true, "B_v4": true}
			build(t, s, in)
			wantGenerated(t, s, "once it is back and a feed changed", tc.after)
		})
	}
}

// Scenario: without excluded countries no Match list of Max stays, also while the country database is missing
// GIVEN the Match list of Max, written with the database there
// WHEN the database is missing and the last excluded country is removed
// THEN the next Update removes the file, and the returned database does not bring it back.
func TestTheMatchListsGoWithTheLastExcludedCountryWithoutTheDatabase(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"max": true, "countryWhitelistAction": "match"})
	build(t, s, in)
	wantGenerated(t, s, "before", map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"})
	s.Geo = nil
	in.Settings["policy/ip"]["countryWhitelist"] = []any{}
	build(t, s, in)
	wantGenerated(t, s, "with none excluded", map[string]string{})
	s.Geo = chinaOrUS
	build(t, s, in)
	wantGenerated(t, s, "with the database back", map[string]string{})
}

// becomesCountry has the group of the feed A use a country of the same name and rows in its place.
func becomesCountry(t *testing.T, s IPSets, in IPInput) {
	t.Helper()
	parsed(t, s, "A_v4", rowsOfA) // the build before pruned the list of a country that no group used
	entry := rows(rows(in.Settings["feeds/ipv4"]["groups"])[0]["entries"])[0]
	entry["kind"], entry["ref"], entry["name"] = "country", "A_v4", "A"
}

// Scenario: a row that becomes a GeoIP row keeps no Match list of Max, also while the country database is missing
// GIVEN the Match list of Max of a feed, written with the database there
// WHEN the database is missing and the feed becomes a GeoIP row, with the country still excluded
// THEN the next Update removes the file.
func TestTheMatchListGoesWithARowThatBecomesACountrysWithoutTheDatabase(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"max": true, "countryWhitelistAction": "match"})
	build(t, s, in)
	wantGenerated(t, s, "before", map[string]string{"pfB_Match_Rep_A_v4.txt": "198.51.100.0/24\n!198.51.100.1\n!198.51.100.2\n"})
	s.Geo = nil
	becomesCountry(t, s, in)
	build(t, s, in)
	wantGenerated(t, s, "as a country's", map[string]string{})
}

// The same with dMax, while another feed alone has a /24 over the limit: that feed keeps its list.
func TestTheMatchListOfDMaxGoesWithARowThatBecomesACountrysWithoutTheDatabase(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryBlacklistAction": "match"})
	parsed(t, s, "B_v4", "203.0.113.3\n203.0.113.4\n203.0.113.5\n")
	build(t, s, in)
	ofB := "203.0.113.0/24\n!203.0.113.3\n!203.0.113.4\n!203.0.113.5\n"
	wantGenerated(t, s, "before", map[string]string{"pfB_Match_Rep_A_v4.txt": "203.0.113.0/24\n!203.0.113.1\n!203.0.113.2\n", "pfB_Match_Rep_B_v4.txt": ofB})
	s.Geo = nil
	becomesCountry(t, s, in)
	build(t, s, in)
	wantGenerated(t, s, "as a country's", map[string]string{"pfB_Match_Rep_B_v4.txt": ofB})
}

// WHEN nothing changed THEN an Update leaves the Match lists as they are, and puts back one that was deleted.
func TestADeletedMatchListComesBackWithTheNextUpdate(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "match"})
	build(t, s, in)
	want := map[string]string{exemptList: exemptText}
	wantGenerated(t, s, "before", want)
	build(t, s, in)
	wantGenerated(t, s, "nothing changed", want)
	if err := os.Remove(filepath.Join(generatedDir(s), exemptList)); err != nil {
		t.Fatal(err)
	}
	build(t, s, in)
	wantGenerated(t, s, "after it was deleted", want)
}

// Scenario: neither an Update of DNSBL alone nor one that fails touches the Match lists
// GIVEN the list an Update wrote
// WHEN a dnsbl Update builds DNSBLIP's sets, or a feed's list cannot be read
// THEN the list is as it was.
func TestADNSBLUpdateAndAFailedOneLeaveTheMatchListsAlone(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "match"})
	build(t, s, in)
	want := map[string]string{exemptList: exemptText}
	wantGenerated(t, s, "before", want)

	dnsblip := filepath.Join(s.StateDir, "DNSBLIP_v4.txt")
	touch(t, dnsblip, "192.0.2.77\n")
	only := in
	only.DNSBLIPOnly = true
	only.DNSBLIP = []GeoSet{{Alias: "DNSBLIP_v4", Group: "DNSBLIP", Family: "ipv4", Action: "Deny_Both", ListClass: "deny", Path: dnsblip}}
	build(t, s, only)
	wantGenerated(t, s, "after a dnsbl Update", want)

	list := filepath.Join(s.FeedDirs["ipv4"], "B_v4.parsed.ip")
	if err := os.Remove(list); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, list) // a folder in the list's place cannot be read as one
	if _, err := s.Build(context.Background(), in); err == nil || !strings.Contains(err.Error(), "B_v4.parsed.ip") {
		t.Fatalf("Build with an unreadable B_v4.parsed.ip = %v, want an error that names it", err)
	}
	wantGenerated(t, s, "after a failed Update", want)
}

// stateBeforeMatchLists is the ipsets.state the package before #5158 saved for the settings and lists of TestAnUpgradeWritesTheMatchLists.
const stateBeforeMatchLists = `{"order":["A_v4",` +
	`"B_v4"],"inputs":{"A_v4":"21da7de64b5e962f37c2fdbc0d54ca9aa1e4128bb76a23e3a6a420bf9f613899","B_v4":"c8a81d9fd63a20d1818ab3a54ee4f22495b31837917a177f6340a30c9f7b043e"},` +
	`"policy":"5ba541fb603585e8fb974b4da622320ae836101f049fd3ed8afbcdfe630473ae",` +
	`"snap":{"A_v4":"198.51.100.1\n198.51.100.2\n203.0.113.1\n203.0.113.2\n","B_v4":"198.51.100.3\n203.0.113.3\n192.0.2.1\n"},` +
	`"deny":{"A_v4":"198.51.100.1\n198.51.100.2\n203.0.113.1\n203.0.113.2\n","B_v4":"192.0.2.1\n198.51.100.3\n203.0.113.3\n"},` +
	`"master":["A_v4 198.51.100.1","A_v4 198.51.100.2","A_v4 203.0.113.1","A_v4 203.0.113.2","B_v4 192.0.2.1","B_v4 198.51.100.3","B_v4 203.0.113.3"]}`

// Scenario: the first Update after an upgrade writes the Match lists
// GIVEN the ipsets.state the package before #5158 saved for the same settings and lists
// WHEN the sets are built with no feed, order or policy changed
// THEN the list is there.
func TestAnUpgradeWritesTheMatchLists(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "match"})
	touch(t, filepath.Join(s.StateDir, ipStateName), stateBeforeMatchLists)
	build(t, s, in)
	wantGenerated(t, s, "after the first Update", map[string]string{exemptList: exemptText})
}

// Scenario: an Alias Match group gets the Match list at the Update after the one that wrote it
// GIVEN a Deny feed with three addresses of a Chinese /24, dMax with ccwhite set to Match, and an Alias Match group whose source is
// the file the Reputation page names
// WHEN an Update runs, and then another one that downloads the group's source
// THEN the first writes the list, and the second gives the group its /24 alone, without the addresses.
func TestAnAliasMatchGroupGetsTheMatchListAtTheNextUpdate(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	mmdb, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(fx.geoip, "cc", geoip.Lookup), string(mmdb))
	touch(t, filepath.Join(fx.src, "A.txt"), "111.235.160.1\n111.235.160.2\n111.235.160.3\n")
	file := filepath.Join(fx.db, "match", "generated", exemptList)
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryWhitelistAction": "match",
		"countryWhitelist": []any{map[string]any{"code": "CN"}}}
	fx.settings["feeds/ipv4"]["groups"] = append(fx.settings["feeds/ipv4"]["groups"].([]any), map[string]any{"name": "Watch", "action": "Alias_Match",
		"listClass": "match", "updateFrequency": "01hour", "feeds": []any{map[string]any{"header": "Exempt", "state": "enabled", "format": "auto", "url": "file://" + file}}})
	fx.reply(t)

	if _, err := fx.run(t, manual()); err != nil {
		t.Fatalf("first Update = %v, want success", err)
	}
	if got, err := os.ReadFile(file); err != nil || string(got) != "111.235.160.0/24\n!111.235.160.1\n!111.235.160.2\n!111.235.160.3\n" {
		t.Fatalf("after the first Update %s holds %q, %v; want the /24 and its three addresses", exemptList, got, err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Watch/ipv4"); len(got) != 0 {
		t.Errorf("after the first Update ip-set/Watch/ipv4 = %q, want none: its source came after its download", got)
	}
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "download"}); err != nil {
		t.Fatalf("second Update = %v, want success", err)
	}
	if got := storeMembers(t, fx.storeOf(), "ip-set/Watch/ipv4"); !slices.Equal(got, []string{"111.235.160.0/24"}) {
		t.Errorf("after the second Update ip-set/Watch/ipv4 = %q, want the /24 alone", got)
	}
}
