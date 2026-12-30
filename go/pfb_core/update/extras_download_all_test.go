package update

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// downloads records each row a verb of the stage downloads, as "kind" or "blacklist/<provider>", with a "!" for one fetched without
// asking the source whether it changed. As the verb does, a MaxMind download leaves the marker of new data, and none of them may fail for
// the country conversion to run.
func downloads(x *Extras, fail ...string) *[]string {
	var got []string
	x.RunVerb = func(ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		var rows []feedfetch.ExtrasRow
		add := func(kind, provider string) {
			name := kind
			if provider != "" {
				name += "/" + provider
			}
			rows = append(rows, feedfetch.ExtrasRow{Kind: kind, Provider: provider, Result: feedfetch.Result{OK: !slices.Contains(fail, name)}})
			if kind == "top1m" && v.Force {
				name += "!"
			}
			got = append(got, name)
			if kind == "geoip" && rows[len(rows)-1].OK {
				if err := os.WriteFile(filepath.Join(v.DBDir, "geoip.update"), nil, 0o644); err != nil {
					panic(err)
				}
			}
		}
		s := v.Settings
		if v.Name == "bl" {
			for _, id := range strings.Split(v.Args[1], ",") {
				add("blacklist", id)
			}
		} else {
			if s.MaxMindAccount != "" && s.MaxMindKey != "" {
				add("geoip", "")
			}
			if s.Top1M {
				add("top1m", "")
			}
			if s.ASNToken != "" {
				add("asn", "")
			}
			if v.Convert != nil && !slices.Contains(fail, "geoip") {
				v.Convert(ctx)
			}
		}
		if slices.ContainsFunc(rows, func(r feedfetch.ExtrasRow) bool { return !r.OK }) {
			return 1, feedfetch.ExtrasResult{Rows: rows}
		}
		return 0, feedfetch.ExtrasResult{OK: true, Rows: rows}
	}
	return &got
}

// Feature: a forced download of all downloadable data (issue #5906)
//
// Scenario Outline: GIVEN a box whose every Extra has its data, and none is due
// WHEN a manual Update of a scope downloads all data again
// THEN each source that is set up and in use in that scope is downloaded without asking whether it changed, and no other one.
func TestAllDownloadableDataIsTheScopesSourcesInUse(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, scope string
		edit        func(*Extras)
		want        string
	}{
		{"ip", "ip", nil, "geoip asn"},
		{"dnsbl", "dnsbl", nil, "top1m! blacklist/ut1 blacklist/olbat"},
		{"both", "both", nil, "geoip top1m! asn blacklist/ut1 blacklist/olbat"},
		{"no forced download", "", nil, ""},
		{"no MaxMind access", "ip", func(x *Extras) { x.Settings.MaxMindKey = "" }, "asn"},
		{"no ASN token", "ip", func(x *Extras) { x.Settings.ASNToken = "" }, "geoip"},
		{"nothing set up for IP", "ip", func(x *Extras) { x.Settings.MaxMindKey, x.Settings.ASNToken = "", "" }, ""},
		{"no TOP1M", "dnsbl", func(x *Extras) { x.Settings.Top1M = false }, "blacklist/ut1 blacklist/olbat"},
		{"DNSBL Category off", "dnsbl", func(x *Extras) { x.Settings.BlacklistEnabled = false }, "top1m!"},
		{"no provider selected", "dnsbl", func(x *Extras) { x.Settings.Providers = nil }, "top1m!"},
		// The run for the missing data downloads every source of extra:dcc, whatever the scope, as it does without a force.
		{"missing data", "ip", func(x *Extras) { os.Remove(filepath.Join(x.DBDir, "top-1m.csv")) }, "geoip top1m asn"},
		{"missing MaxMind data", "ip", func(x *Extras) { os.Remove(filepath.Join(x.CCDir, ".geoip_isos")) }, "geoip top1m asn"},
		{"missing MaxMind data, both", "both", func(x *Extras) { os.Remove(filepath.Join(x.CCDir, ".geoip_isos")) },
			"geoip top1m! asn blacklist/ut1 blacklist/olbat"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := extrasBox(t)
			x.Settings.ASNToken = "token"
			x.Redownload = tc.scope
			if tc.edit != nil {
				tc.edit(&x)
			}
			got := downloads(&x)
			x.Stage(context.Background(), nil)
			if strings.Join(*got, " ") != tc.want {
				t.Errorf("downloaded %q, want %q", *got, tc.want)
			}
		})
	}
}

// Scenario Outline: GIVEN such a download
// WHEN every source of an Extra answers THEN the Extra was checked: the country data by its MaxMind downloads, the categories by theirs
// WHEN one of those downloads fails THEN that Extra reports nothing, neither a check nor a failed scheduled run, and the other Extra runs
// all the same; TOP1M, which is not country data, does not keep the country data from being checked
// AND the country lists are converted from new MaxMind data alone.
func TestAllDownloadableDataReportsWhatSucceeded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, scope, fail, want string
		converts                bool
	}{
		{"all succeed", "both", "", "extra:dcc extra:bl", true},
		{"MaxMind fails", "both", "geoip", "extra:bl", false},
		{"TOP1M fails", "both", "top1m", "extra:dcc extra:bl", true},
		{"a provider fails", "both", "blacklist/olbat", "extra:dcc", true},
		{"MaxMind is not asked", "dnsbl", "", "extra:bl", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := extrasBox(t)
			x.Redownload = tc.scope
			x.Convert = func(context.Context) bool { return true }
			got := downloads(&x, tc.fail)
			out := x.Stage(context.Background(), nil)
			if out.GeoIPChanged != tc.converts {
				t.Errorf("the country lists were converted: %t, want %t", out.GeoIPChanged, tc.converts)
			}
			if strings.Join(out.Succeeded, " ") != tc.want || len(out.Attempted) != 0 {
				t.Errorf("succeeded %q, attempted %q; want %q and none", out.Succeeded, out.Attempted, tc.want)
			}
			if n := len(out.Rows); n != len(*got) {
				t.Errorf("%d rows reported of %d downloads", n, len(*got))
			}
		})
	}
}

// Scenario Outline: GIVEN no MaxMind access and no country lists
// WHEN all data is downloaded again THEN the lists are converted from the MaxMind database that is there, as without a forced download;
// without one there is nothing to convert.
func TestAllDownloadableDataWithoutMaxMindAccessConvertsTheDatabaseThatIsThere(t *testing.T) {
	t.Parallel()
	for _, scope := range []string{"", "ip", "dnsbl", "both"} {
		for _, database := range []bool{true, false} {
			x := extrasBox(t)
			x.Settings.MaxMindAccount, x.Settings.MaxMindKey, x.Settings.ASNToken = "", "", "token"
			lose(t, filepath.Join(x.CCDir, ".geoip_isos"), filepath.Join(x.DBDir, "top-1m.csv"))
			if !database {
				lose(t, filepath.Join(x.GeoIPShare, "GeoLite2-Country.mmdb"))
			}
			x.Redownload = scope
			x.Convert = func(context.Context) bool { return true }
			downloads(&x)
			if out := x.Stage(context.Background(), nil); out.GeoIPChanged != database {
				t.Errorf("scope %q, database %t: converted %t", scope, database, out.GeoIPChanged)
			}
		}
	}
}

// Scenario: GIVEN a box with all its data, a feed on Hold and a list set to Never, whose sources have new content
// WHEN a manual Update forces a download of all feeds THEN no Extra runs; of all data THEN the Extras of its scope run;
// WHEN MaxMind refuses its key THEN the failed download is listed as one, the feeds are downloaded, those two included, and the Update
// reports the categories as checked.
func TestAnUpdateDownloadsAllDataAndListsWhatFailed(t *testing.T) {
	fx := newLoopFixture(t)
	fx.settings["extras"] = map[string]any{"maxmindAccount": "12345678", "maxmindKey": "MMKEYsecret01"}
	fx.settings["schedule"] = map[string]any{"categoryUpdates": true, "categoryProviders": []any{map[string]any{"id": "ut1",
		"title": "UT1", "selected": true, "categories": "ads", "feed": "https://lists.example/ut1.tar.gz"}}}
	fx.reply(t)
	rows := extrasAnswer(t)
	rows["dcc"] = []feedfetch.ExtrasRow{{Kind: "geoip", Download: "GeoLite2-Country.tar.gz",
		Result: feedfetch.Result{Stage: "fetch", Reason: "401 Unauthorized", Status: 401}}}
	rows["bl"] = []feedfetch.ExtrasRow{{Kind: "blacklist", Download: "ut1.tar.gz", Provider: "ut1", Result: feedfetch.Result{OK: true}}}
	mkdirs(t, filepath.Join(fx.db, "ut1"))
	touch(t, filepath.Join(fx.db, "ut1", "ut1_ads"), "ads.example\n")
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	for _, path := range []string{filepath.Join(fx.geoip, "GeoLite2-Country.mmdb"),
		filepath.Join(cc, ".geoip_isos"), filepath.Join(cc, "Top_Spammers_v4.info"), filepath.Join(fx.db, "top-1m.csv.zip.orig")} {
		touch(t, path, "x\n")
	}
	touch(t, filepath.Join(fx.db, "top-1m.csv"), "1,first.com\n")
	policy := fx.settings["policy/dnsbl"]
	policy["top1m"], policy["top1mCount"], policy["top1mInclusions"] = true, int64(1), []any{map[string]any{"tld": "com"}}
	groupOf(fx, "feeds/ipv4")["feeds"].([]any)[0].(map[string]any)["state"] = "hold"
	groupOf(fx, "feeds/dnsbl")["updateFrequency"] = "Never"
	fx.reply(t)
	var ran []string
	answer := extrasRun // extrasAnswer puts the real one back
	extrasRun = func(f *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		name := v.Name
		if v.Name == "dcc" {
			name = fmt.Sprintf("dcc maxmind=%t top1m=%t", v.Settings.MaxMindKey != "", v.Settings.Top1M)
		}
		ran = append(ran, name)
		return answer(f, ctx, v)
	}
	fx.mustRun(t, manual())
	for _, tc := range []struct {
		scope, reach string
		want         []string
	}{
		{"both", "feeds", nil},
		{"ip", "all", []string{"dcc maxmind=true top1m=false"}},
		{"dnsbl", "all", []string{"dcc maxmind=false top1m=true", "bl"}},
	} {
		ran = nil
		fx.mustRun(t, Request{Trigger: "manual", Scope: tc.scope, Force: "download", Reach: tc.reach})
		if !slices.Equal(ran, tc.want) {
			t.Errorf("scope %s, %s: the Extras %q ran, want %q", tc.scope, tc.reach, ran, tc.want)
		}
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.9\n")
	touch(t, filepath.Join(fx.src, "D.txt"), "new.example\n")

	res, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Outcomes; got["extra:bl"] != "success" || got["extra:dcc"] != "" || slices.Contains(res.Attempted, "extra:dcc") {
		t.Errorf("outcomes %v, attempted %v; want extra:bl a success and extra:dcc unreported", got, res.Attempted)
	}
	if a, d := fx.published(t, "original", "A_v4.parsed.ip"), fx.published(t, "dnsbl", "D.parsed.ndjson"); a != "93.184.216.9" || !strings.Contains(d, "new.example") {
		t.Errorf("the feed on Hold has %q and that of the list set to Never %q, want their new content", a, d)
	}
	open, err := fx.failures()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(open, func(f Failure) bool { return f.Resource == "extra/geoip/GeoLite2-Country.tar.gz" }) {
		t.Errorf("open failures = %+v, want the MaxMind download", open)
	}
}

// Scenario: GIVEN a forced download that brought new country data WHEN its pass ends at its limit before it converts the lists (issue #6431)
// THEN they are converted from that data in the same Update, though no Extra is due.
func TestANewCountryDatabaseIsConvertedWhenItsPassWasStopped(t *testing.T) {
	t.Parallel()
	x := extrasBox(t)
	x.Redownload = "both"
	x.RunVerb = func(_ context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		if v.Name != "dcc" {
			return 0, feedfetch.ExtrasResult{OK: true}
		}
		touchFile(t, x.geoIPUpdate())
		touchFile(t, x.unconverted())
		return 3, feedfetch.ExtrasResult{Rows: []feedfetch.ExtrasRow{{Kind: "geoip", Result: feedfetch.Result{OK: true}}, {Kind: "top1m"}}}
	}
	x.Convert = func(context.Context) bool { return true }
	if out := x.Stage(context.Background(), nil); !out.GeoIPChanged {
		t.Error("the country lists stay those of the former data")
	}
}
