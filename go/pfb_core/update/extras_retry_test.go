package update

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

const (
	locationsCSV = "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n" +
		"2921044,en,EU,Europe,DE,Germany,1\n"
	damagedCSV = "geoname_id,locale_code,continent_code,continent_name,country_iso_code,country_name,is_in_european_union\n" +
		"2921044,en,EU,\"Eu\nrope\",DE,Germany,1\n" // a row the conversion refuses
	blocksHeader = "network,geoname_id,registered_country_geoname_id,represented_country_geoname_id,is_anonymous_proxy,is_satellite_provider\n"
)

// conversionBox is a loop fixture with MaxMind access, Europe's Germany blocked, and older country lists: 93.184.218.0/24, already built
// into its set. The CSVs in the share are the newer data: 93.184.219.0/24.
func conversionBox(t *testing.T) *loopFixture {
	t.Helper()
	fx := newLoopFixture(t)
	fx.settings["extras"] = map[string]any{"maxmindAccount": "1", "maxmindKey": "key", "maxmindLocale": "en"}
	europe(t, fx)
	database, err := os.ReadFile("../dns/decider/testdata/GeoLite2-Country-Test.mmdb")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"cc/.geoip_isos": "DE\n", "cc/Top_Spammers_v4.info": "",
		"cc/.geoip_locale": "en\n", "GeoLite2-Country.mmdb": string(database), "GeoLite2-Country-Locations-en.csv": locationsCSV,
		"GeoLite2-Country-Blocks-IPv4.csv": blocksHeader + "93.184.219.0/24,2921044,2921044,,0,0\n", "GeoLite2-Country-Blocks-IPv6.csv": blocksHeader} {
		touch(t, filepath.Join(fx.geoip, name), text)
	}
	fx.reply(t)
	extrasAnswer(t)
	must(t, fx, manual(), 1000, false)
	if got := europeSet(t, fx); got != "93.184.218.0/24" {
		t.Fatalf("the older set = %q", got)
	}
	return fx
}

func europeSet(t *testing.T, fx *loopFixture) string {
	t.Helper()
	return strings.Join(storeMembers(t, fx.storeOf(), "ip-set/Europe/ipv4"), " ")
}

// maxMindAnswers has each extra:dcc download the database and the CSVs, each with the outcome given, and leave the markers that
// the download leaves (feedfetch's own tests hold it to them).
func maxMindAnswers(t *testing.T, fx *loopFixture, database, csv bool) {
	t.Helper()
	extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		if database || csv {
			touch(t, filepath.Join(fx.db, "geoip.update"), "")
		}
		if csv {
			touch(t, filepath.Join(fx.db, "geoip.unconverted"), "")
		}
		rows := []feedfetch.ExtrasRow{{Kind: "geoip", Download: "GeoLite2-Country.tar.gz", Result: feedfetch.Result{OK: database}},
			{Kind: "geoip", Download: feedfetch.GeoIPCSV, Result: feedfetch.Result{OK: csv}}}
		ok := database && csv && v.Convert(ctx)
		_, err := os.Stat(filepath.Join(fx.db, "geoip.update"))
		return map[bool]int{true: 0, false: 1}[ok] + map[bool]int{true: 2, false: 0}[err == nil], feedfetch.ExtrasResult{OK: ok, Rows: rows}
	}
}

// attempts is how many country conversions have started in fx.
func attempts(t *testing.T, fx *loopFixture) int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fx.logs, "extras.log"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return strings.Count(string(b), "Country code update Start")
}

func daily() Request { return Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}} }

// Feature: a failed country conversion is tried again (issue #5899)
//
// Scenario: GIVEN older country lists, a new download and a conversion that fails
// WHEN other Updates run THEN none of them converts, and none takes the country data as changed
// WHEN the next daily run comes and its downloads fail THEN it converts the files that are there, once
// WHEN the fault has passed THEN the daily run publishes the new lists and their set, and the failure closes
// AND the daily run after it, without a new download, converts nothing.
func TestAFailedCountryConversionIsTriedAgainAtTheNextDailyRun(t *testing.T) {
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.geoip, "GeoLite2-Country-Locations-en.csv"), damagedCSV)
	maxMindAnswers(t, fx, true, true)
	const failed = conversionWork + " parse country_conversion_failed 2000"
	must(t, fx, daily(), 2000, false)
	wantOpen(t, fx, "after the conversion failed", failed)

	maxMindAnswers(t, fx, false, false)
	list := filepath.Join(fx.db, "deny", "pfB_Europe_v4.txt")
	before, err := os.Stat(list)
	if err != nil {
		t.Fatal(err)
	}
	for i, req := range []Request{manual(), {Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}}, {Trigger: "apply"}} {
		must(t, fx, req, 3000+int64(i), false)
		if n := attempts(t, fx); n != 1 {
			t.Errorf("%s Update: %d conversions, want the first alone", req.Trigger, n)
		}
	}
	if after, err := os.Stat(list); err != nil || !os.SameFile(before, after) {
		t.Errorf("another Update built the continent's set again (%v)", err)
	}

	down := []string{"extra/geoip/GeoLite2-Country-CSV.zip download extra_failed 4000", "extra/geoip/GeoLite2-Country.tar.gz download extra_failed 4000"}
	must(t, fx, daily(), 4000, false)
	if n := attempts(t, fx); n != 2 {
		t.Errorf("the next daily run: %d conversions in all, want 2", n)
	}
	wantOpen(t, fx, "after it failed again", append(slices.Clone(down), failed)...)

	touch(t, filepath.Join(fx.geoip, "GeoLite2-Country-Locations-en.csv"), locationsCSV)
	must(t, fx, daily(), 5000, false)
	wantOpen(t, fx, "after it succeeded", down...)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
	must(t, fx, daily(), 6000, false)
	if n := attempts(t, fx); n != 3 {
		t.Errorf("%d conversions in all, want 3: nothing is left to convert", n)
	}
}

// Scenario: GIVEN new CSVs, and a database whose download fails, for example at MaxMind's daily limit
// WHEN the daily run ends THEN the new CSVs are converted and in use, and the failed download is listed.
func TestNewCSVsAreConvertedThoughTheDatabaseDownloadFails(t *testing.T) {
	fx := conversionBox(t)
	maxMindAnswers(t, fx, false, true)
	must(t, fx, daily(), 2000, false)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
	wantOpen(t, fx, "after the daily run", "extra/geoip/GeoLite2-Country.tar.gz download extra_failed 2000")
}

// Scenario: GIVEN a manual Update that downloads all data of the IP side again, while no daily run is due
// WHEN the database download fails and the CSVs arrive THEN that Update converts them and puts them in use.
func TestNewCSVsOfAForcedDownloadAreConvertedThoughTheDatabaseDownloadFails(t *testing.T) {
	fx := conversionBox(t)
	maxMindAnswers(t, fx, false, true)
	must(t, fx, Request{Trigger: "manual", Scope: "ip", Force: "download", Reach: "all"}, 2000, false)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
	if exists(filepath.Join(fx.db, "geoip.unconverted")) {
		t.Error("the converted CSVs still wait for a conversion")
	}
}

// Scenario: GIVEN CSVs that an Update downloaded and, stopped, did not convert WHEN the next daily run comes THEN it converts them.
func TestCSVsAStoppedUpdateLeftAreConvertedAtTheNextDailyRun(t *testing.T) {
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.db, "geoip.unconverted"), "")
	maxMindAnswers(t, fx, false, false)
	must(t, fx, daily(), 2000, false)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
}

// Scenario: GIVEN a retry that succeeds, and a continent set that cannot be written WHEN the Update ends
// THEN the country data still counts as new, for the next Update.
func TestARetriedConversionStaysNewUntilItsSetsAreBuilt(t *testing.T) {
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.db, "geoip.unconverted"), "")
	maxMindAnswers(t, fx, false, false)
	rename := geoRename
	t.Cleanup(func() { geoRename = rename })
	geoRename = func(string, string) error { return errors.New("no room") }
	must(t, fx, daily(), 2000, false)
	if !exists(filepath.Join(fx.db, "geoip.update")) || exists(filepath.Join(fx.db, "geoip.unconverted")) {
		t.Error("want the converted data marked as new, and nothing left to convert")
	}
}

// Scenario Outline: GIVEN a changed MaxMind locale whose conversion failed
// WHEN another Update runs THEN it is not tried again; at the daily run it is, and at once for yet another locale.
func TestALocaleWhoseConversionFailedWaitsForTheDailyRun(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, locale string
		due          []string
		want         int
	}{
		{name: "another Update", want: 1},
		{name: "the daily run", due: []string{"extra:dcc"}, want: 2},
		{name: "another locale", locale: "de", want: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := extrasBox(t)
			n := 0
			x.Convert = func(context.Context) bool { n++; return false }
			stand(&x, nil)
			x.Locale = "fr"
			maxmindCSVs(t, x)
			x.Stage(context.Background(), nil)
			x.Locale = cmp.Or(tc.locale, x.Locale)
			maxmindCSVs(t, x)
			x.Stage(context.Background(), tc.due)
			if n != tc.want {
				t.Errorf("%d conversions, want %d", n, tc.want)
			}
		})
	}
}
