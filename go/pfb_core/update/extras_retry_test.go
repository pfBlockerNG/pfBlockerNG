package update

import (
	"cmp"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// newCountries puts a new country database in the share, with 93.184.219.0/24 in Germany; a damaged one is refused by the conversion.
func newCountries(t *testing.T, fx *loopFixture, damaged bool) {
	t.Helper()
	path := filepath.Join(fx.geoip, "GeoLite2-Country.mmdb")
	geoiptest.WriteCountries(t, path, "93.184.219.0/24,DE,DE\n")
	if damaged {
		geoiptest.DamageTree(t, path)
	}
}

// conversionBox is a loop fixture with MaxMind access, Europe's Germany blocked, and older country lists: 93.184.218.0/24, already built
// into its set. The database in the share is the newer data: 93.184.219.0/24.
func conversionBox(t *testing.T) *loopFixture {
	t.Helper()
	fx := newLoopFixture(t)
	fx.settings["extras"] = map[string]any{"maxmindAccount": "1", "maxmindKey": "key", "maxmindLocale": "en"}
	europe(t, fx)
	for name, text := range map[string]string{"cc/.geoip_isos": "DE\n", "cc/Top_Spammers_v4.info": "", "cc/.geoip_locale": "en\n"} {
		touch(t, filepath.Join(fx.geoip, name), text)
	}
	newCountries(t, fx, false)
	fx.reply(t)
	fx.extrasAnswer()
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

// maxMindAnswers has each extra:dcc download the database, with the outcome given, and leave the markers that the download leaves
// (feedfetch's own tests hold it to them).
func maxMindAnswers(t *testing.T, fx *loopFixture, ok bool) {
	t.Helper()
	fx.extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		if ok {
			touch(t, filepath.Join(fx.db, "geoip.update"), "")
			touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
		}
		rows := []feedfetch.ExtrasRow{{Kind: "geoip", Download: "GeoLite2-Country.tar.gz", Result: feedfetch.Result{OK: ok}}}
		ok := ok && v.Convert(ctx)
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
// WHEN the next daily run comes and its download fails THEN it converts the database that is there, once
// WHEN the fault has passed THEN the daily run publishes the new lists and their set, and the failure closes
// AND the daily run after it, without a new download, converts nothing.
func TestAFailedCountryConversionIsTriedAgainAtTheNextDailyRun(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	newCountries(t, fx, true)
	maxMindAnswers(t, fx, true)
	const failed = conversionWork + " parse country_conversion_failed 2000"
	must(t, fx, daily(), 2000, false)
	wantOpen(t, fx, "after the conversion failed", failed)

	maxMindAnswers(t, fx, false)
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

	const down = "extra/geoip/GeoLite2-Country.tar.gz download extra_failed 4000"
	must(t, fx, daily(), 4000, false)
	if n := attempts(t, fx); n != 2 {
		t.Errorf("the next daily run: %d conversions in all, want 2", n)
	}
	wantOpen(t, fx, "after it failed again", down, failed)

	newCountries(t, fx, false)
	must(t, fx, daily(), 5000, false)
	wantOpen(t, fx, "after it succeeded", down)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
	must(t, fx, daily(), 6000, false)
	if n := attempts(t, fx); n != 3 {
		t.Errorf("%d conversions in all, want 3: nothing is left to convert", n)
	}
}

// Scenario: GIVEN a database that an Update downloaded and, stopped, did not convert WHEN the next daily run comes THEN it converts it.
func TestADatabaseAStoppedUpdateLeftIsConvertedAtTheNextDailyRun(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
	maxMindAnswers(t, fx, false)
	must(t, fx, daily(), 2000, false)
	if got := europeSet(t, fx); got != "93.184.219.0/24" {
		t.Errorf("the set = %q, want the new data", got)
	}
}

// Scenario: GIVEN a retry that succeeds, and a continent set that cannot be written WHEN the Update ends
// THEN the country data still counts as new, for the next Update.
func TestARetriedConversionStaysNewUntilItsSetsAreBuilt(t *testing.T) {
	fx := conversionBox(t)
	touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
	maxMindAnswers(t, fx, false)
	rename := geoRename
	t.Cleanup(func() { geoRename = rename })
	geoRename = func(string, string) error { return errors.New("no room") }
	must(t, fx, daily(), 2000, false)
	if !exists(filepath.Join(fx.db, "geoip.update")) || exists(filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted)) {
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
			x.Stage(context.Background(), nil)
			x.Locale = cmp.Or(tc.locale, x.Locale)
			x.Stage(context.Background(), tc.due)
			if n != tc.want {
				t.Errorf("%d conversions, want %d", n, tc.want)
			}
		})
	}
}

// Scenario Outline: GIVEN a country database left unconverted
// WHEN an Extra runs and the verb converts nothing, as the download of MaxMind failed
// THEN the database is converted by a due extra:dcc alone, also when only the lists are missing: a list that is missing while the download keeps failing converts nothing at each
// Update.
func TestOnlyADueRunConvertsWhatWasLeft(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		due        []string
		missing    string // a file of the share
		redownload string
		noAccess   bool
		converted  bool // the database is not marked as unconverted
		want       bool
	}{
		{name: "extra:dcc due", due: []string{"extra:dcc"}, want: true},
		{name: "extra:dcc due, without MaxMind access", due: []string{"extra:dcc"}, noAccess: true, want: true},
		{name: "extra:dcc due, with nothing to convert", due: []string{"extra:dcc"}, noAccess: true, missing: "GeoLite2-Country.mmdb"},
		{name: "extra:dcc due, with the country lists missing and no marker", due: []string{"extra:dcc"}, missing: "cc/.geoip_isos", converted: true, want: true},
		{name: "extra:dcc due, with the database missing and no marker", due: []string{"extra:dcc"}, missing: "GeoLite2-Country.mmdb", converted: true},
		{name: "extra:dcc due, with nothing missing and no marker", due: []string{"extra:dcc"}, converted: true},
		{name: "extra:bl alone due", due: []string{"extra:bl"}},
		{name: "the database missing", missing: "GeoLite2-Country.mmdb"},
		{name: "the country lists missing", missing: "cc/.geoip_isos"},
		{name: "a forced download", redownload: "ip"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := extrasBox(t)
			var log strings.Builder
			x.Log, x.Redownload = &log, tc.redownload
			if !tc.converted {
				touchFile(t, filepath.Join(x.GeoIPShare, feedfetch.GeoIPUnconverted))
			}
			if tc.missing != "" {
				if err := os.Remove(filepath.Join(x.GeoIPShare, tc.missing)); err != nil {
					t.Fatal(err)
				}
			}
			if tc.noAccess {
				x.Settings.MaxMindAccount, x.Settings.MaxMindKey = "", ""
			}
			ran, converted := false, false
			x.RunVerb = func(context.Context, feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
				ran = true
				return 1, feedfetch.ExtrasResult{Rows: []feedfetch.ExtrasRow{{Kind: "geoip"}}}
			}
			x.Convert = func(context.Context) bool { converted = true; return true }
			x.Stage(context.Background(), tc.due)
			if !ran || converted != tc.want {
				t.Errorf("a verb ran: %t, converted: %t, want %t", ran, converted, tc.want)
			}
			if said := strings.Contains(log.String(), "not converted yet"); said != tc.want {
				t.Errorf("the log says why: %t, want %t: %q", said, tc.want, log.String())
			}
		})
	}
}
