package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// The country data comes from MaxMind or from IPinfo Lite, as the settings say (issue #291).

// liteAnswers has each extra:dcc download a database of IPinfo Lite with the networks of rows, or be refused when rows is empty, and leave
// the markers that the download leaves (feedfetch's own tests hold it to them). It counts the runs.
func liteAnswers(t *testing.T, fx *loopFixture, rows string) *int {
	t.Helper()
	runs := new(int)
	fx.extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		*runs++
		if v.Settings.CountryDownload() != "ipinfo_lite.mmdb" {
			t.Errorf("the download is %s, want IPinfo's", v.Settings.CountryDownload())
		}
		row := feedfetch.ExtrasRow{Kind: "geoip", Download: "ipinfo_lite.mmdb", Result: feedfetch.Result{Stage: "fetch", Reason: "401 Unauthorized", Status: 401}}
		if rows == "" {
			return 1, feedfetch.ExtrasResult{Rows: []feedfetch.ExtrasRow{row}}
		}
		geoiptest.WriteLite(t, filepath.Join(fx.geoip, "ipinfo_lite.mmdb"), rows)
		touch(t, filepath.Join(fx.db, "geoip.update"), "")
		touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
		row.Result = feedfetch.Result{OK: true}
		ok := v.Convert(ctx)
		return map[bool]int{true: 2, false: 3}[ok], feedfetch.ExtrasResult{OK: ok, Rows: []feedfetch.ExtrasRow{row}}
	}
	return runs
}

// useIPinfo chooses IPinfo Lite for the country data.
func (fx *loopFixture) useIPinfo(t *testing.T, token string) {
	t.Helper()
	fx.settings["extras"]["countryProvider"], fx.settings["extras"]["ipinfoToken"] = "ipinfo", token
	fx.reply(t)
}

// foundCountry is what the lookups of Core find for address.
func foundCountry(t *testing.T, fx *loopFixture, address string) string {
	t.Helper()
	code, err := geoip.Country(filepath.Join(fx.geoip, "cc", geoip.Lookup), address)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

// Scenario: the lists, the lookups and the files change from one provider to the other in one step
//
// GIVEN country lists made from MaxMind's data
// WHEN IPinfo is chosen, and its download fails THEN the lists, the lookups and MaxMind's file stay, and the failure names IPinfo's download
// WHEN the next scheduled Update downloads it THEN the set and the lookups are IPinfo's, and MaxMind's file is gone
// WHEN MaxMind is chosen again THEN the set and the lookups are MaxMind's, and IPinfo's file is gone.
func TestTheCountryDataChangesFromOneProviderToTheOther(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
	maxMindAnswers(t, fx, true)
	must(t, fx, daily(), 1500, false)
	maxmind, lite := filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), filepath.Join(fx.geoip, "ipinfo_lite.mmdb")
	check := func(when, set string, there, gone string) {
		t.Helper()
		if got := europeSet(t, fx); got != set {
			t.Errorf("%s: the set = %q, want %q", when, got, set)
		}
		for _, address := range []string{"93.184.219.1", "93.184.220.1"} {
			want := ""
			if strings.TrimSuffix(address, ".1") == strings.TrimSuffix(set, ".0/24") {
				want = "DE"
			}
			if got := foundCountry(t, fx, address); got != want {
				t.Errorf("%s: the lookup of %s = %q, want %q", when, address, got, want)
			}
		}
		if !exists(there) || exists(gone) {
			t.Errorf("%s: want %s and no %s", when, filepath.Base(there), filepath.Base(gone))
		}
	}
	check("with MaxMind", "93.184.219.0/24", maxmind, lite)
	maxMindAnswers(t, fx, false)
	must(t, fx, daily(), 1800, false)
	wantOpen(t, fx, "after MaxMind refused the key", "extra/geoip/GeoLite2-Country.tar.gz download extra_failed 1800")

	fx.useIPinfo(t, "tok")
	liteAnswers(t, fx, "")
	must(t, fx, manual(), 2000, false)
	wantOpen(t, fx, "after IPinfo refused the token", "extra/geoip/ipinfo_lite.mmdb download http_status 2000")
	check("after IPinfo refused the token", "93.184.219.0/24", maxmind, lite)

	liteAnswers(t, fx, "93.184.220.0/24,DE,AS64500\n")
	must(t, fx, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, 3000, false)
	wantOpen(t, fx, "with IPinfo's data")
	check("with IPinfo's data", "93.184.220.0/24", lite, maxmind)

	delete(fx.settings["extras"], "countryProvider")
	fx.reply(t)
	newCountries(t, fx, false)
	maxMindAnswers(t, fx, true)
	must(t, fx, manual(), 4000, false)
	check("with MaxMind again", "93.184.219.0/24", maxmind, lite)
}

// Scenario: IPinfo without a token leaves the country lists as they are
// GIVEN country lists of MaxMind's, and a failed download of MaxMind's
// WHEN IPinfo is chosen without a token THEN no Update downloads or converts, not even the daily one, the set stays, and the failure of the
// provider that is no longer used closes.
func TestIPinfoWithoutATokenLeavesTheCountryLists(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	maxMindAnswers(t, fx, false)
	must(t, fx, daily(), 2000, false)
	wantOpen(t, fx, "with MaxMind", "extra/geoip/GeoLite2-Country.tar.gz download extra_failed 2000")
	fx.useIPinfo(t, "")
	fx.extrasAnswer()
	for i, req := range []Request{manual(), daily()} {
		must(t, fx, req, 3000+int64(i), false)
	}
	if n := attempts(t, fx); n != 0 {
		t.Errorf("%d conversions, want none", n)
	}
	if got := europeSet(t, fx); got != "93.184.218.0/24" {
		t.Errorf("the set = %q, want it as it was", got)
	}
	wantOpen(t, fx, "with IPinfo")
}

// Scenario: a backup is restored on a firewall that has no country data
// GIVEN settings that choose IPinfo and block Germany, and no country list
// WHEN the first Update runs THEN it downloads the data once, and builds the set from it.
func TestARestoredBackupGetsItsCountryData(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	europe(t, fx)
	if err := os.RemoveAll(filepath.Join(fx.geoip, "cc")); err != nil {
		t.Fatal(err)
	}
	fx.settings["extras"] = map[string]any{}
	fx.useIPinfo(t, "tok")
	fx.extrasAnswer()
	runs := liteAnswers(t, fx, "93.184.220.0/24,DE,AS64500\n")
	must(t, fx, manual(), 1000, false)
	if got := europeSet(t, fx); got != "93.184.220.0/24" || *runs != 1 {
		t.Errorf("the set = %q after %d downloads, want IPinfo's after one", got, *runs)
	}
}

// Scenario: an alias that IPinfo leaves empty is named
//
// GIVEN lists of MaxMind's, a continent that blocks what is registered in Germany and located elsewhere (DE_rep), and three groups: one of the
// same selection, one with a feed beside it, and one of Germany itself
// WHEN IPinfo's data, which knows no registered country, takes the place of MaxMind's
// THEN the continent's set and the first group's are empty, not MaxMind's old ones, and both are named; the other groups are not
// WHEN MaxMind is chosen again THEN both have their networks, and nothing is named.
func TestAnAliasThatIPinfoLeavesEmptyIsNamed(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	country := func(code string) map[string]any {
		return map[string]any{"header": code, "state": "enabled", "format": "geoip", "url": code}
	}
	groups := fx.settings["feeds/ipv4"]["groups"].([]any)
	touch(t, filepath.Join(fx.src, "C.txt"), "93.184.222.1\n")
	feed := map[string]any{"header": "C", "state": "enabled", "format": "auto", "url": "file://" + filepath.Join(fx.src, "C.txt")}
	for name, feeds := range map[string][]any{"Registered": {country("DE_rep")}, "Mixed": {country("DE_rep"), feed}, "Located": {country("DE")}} {
		groups = append(groups, map[string]any{"name": name, "action": "Permit_Inbound", "listClass": "permit", "updateFrequency": "01hour", "feeds": feeds})
	}
	fx.settings["feeds/ipv4"]["groups"] = groups
	fx.settings["feeds/geoip"]["groups"].([]any)[slices.Index(continents, "pfB_Europe")].(map[string]any)["countriesV4"] = []any{map[string]any{"code": "DE_rep"}}
	database := func() {
		geoiptest.WriteCountries(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), "93.184.219.0/24,DE,DE\n93.184.221.0/24,US,DE\n")
		maxMindAnswers(t, fx, true)
	}
	check := func(when, continent, registered, mixed, located string) {
		t.Helper()
		got := europeSet(t, fx)
		for _, name := range []string{"Registered", "Mixed", "Located"} {
			got += "|" + strings.Join(storeMembers(t, fx.storeOf(), "ip-set/"+name+"/ipv4"), " ")
		}
		if want := strings.Join([]string{continent, registered, mixed, located}, "|"); got != want {
			t.Errorf("%s: the sets = %q, want %q", when, got, want)
		}
	}
	database()
	fx.reply(t)
	must(t, fx, daily(), 2000, false)
	const net = "93.184.221.0/24"
	check("with MaxMind", net, net, net+" 93.184.222.1", "93.184.219.0/24")
	wantOpen(t, fx, "with MaxMind")

	fx.useIPinfo(t, "tok")
	liteAnswers(t, fx, "93.184.220.0/24,DE,AS64500\n")
	must(t, fx, manual(), 3000, false)
	check("with IPinfo", "", "", "93.184.222.1", "93.184.220.0/24")
	wantOpen(t, fx, "with IPinfo", "ip-set/Europe/ipv4 parse country_set_empty 3000", "ip-set/Registered/ipv4 parse country_set_empty 3000")
	must(t, fx, Request{Trigger: "manual", Scope: "dnsbl", Force: "none"}, 3500, false)
	wantOpen(t, fx, "after a DNSBL Update", "ip-set/Europe/ipv4 parse country_set_empty 3000", "ip-set/Registered/ipv4 parse country_set_empty 3000")

	delete(fx.settings["extras"], "countryProvider")
	fx.reply(t)
	database()
	must(t, fx, manual(), 4000, false)
	check("with MaxMind again", net, net, net+" 93.184.222.1", "93.184.219.0/24")
	wantOpen(t, fx, "with MaxMind again")
}

// Scenario: GIVEN dMax, which blocks a whole /24 by its country, and lists built with MaxMind's data
// WHEN IPinfo's takes its place, and places the /24 elsewhere THEN the lists are built again with it, though no feed changed.
func TestReputationIsBuiltAgainForAnotherProvider(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t) // no list of a country, which would have the sets built again anyway
	fx.settings["extras"] = map[string]any{"maxmindAccount": "1", "maxmindKey": "key", "maxmindLocale": "en"}
	fx.extrasAnswer()
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.221.1\n93.184.221.2\n93.184.221.3\n")
	fx.settings["policy/ip"] = map[string]any{"dedup": true, "dMax": true, "dMaxLimit": int64(2), "countryBlacklistAction": "block",
		"countryWhitelist": []any{map[string]any{"code": "US"}}}
	geoiptest.WriteCountries(t, filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"), "93.184.221.0/24,US,US\n")
	maxMindAnswers(t, fx, true)
	fx.reply(t)
	must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}, Feeds: []string{"ipv4:A_v4"}}, 2000, false)
	const abuse = "ip-set/Abuse/ipv4"
	fx.wantMembers(t, "in the US by MaxMind", abuse, "93.184.217.1", "93.184.221.1", "93.184.221.2", "93.184.221.3")
	fx.useIPinfo(t, "tok")
	liteAnswers(t, fx, "93.184.221.0/24,CN,AS64500\n")
	must(t, fx, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}, 3000, false)
	fx.wantMembers(t, "in China by IPinfo", abuse, "93.184.217.1", "93.184.221.0/24")
}
