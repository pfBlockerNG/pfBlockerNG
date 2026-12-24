package update

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// downloads records each row a verb of the stage downloads, as "kind" or "blacklist/<provider>", with a "!" for one fetched without
// asking the source whether it changed.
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
			if v.Convert != nil {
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
// WHEN one fails THEN that Extra reports nothing, neither a check nor a failed scheduled run, and the other Extra runs all the same.
func TestAllDownloadableDataReportsWhatSucceeded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, scope, fail, want string }{
		{"all succeed", "both", "", "extra:dcc extra:bl"},
		{"MaxMind fails", "both", "geoip", "extra:bl"},
		{"TOP1M fails", "both", "top1m", "extra:dcc extra:bl"},
		{"a provider fails", "both", "blacklist/olbat", "extra:dcc"},
		{"MaxMind is not asked", "dnsbl", "", "extra:bl"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := extrasBox(t)
			x.Redownload = tc.scope
			got := downloads(&x, tc.fail)
			out := x.Stage(context.Background(), nil)
			if strings.Join(out.Succeeded, " ") != tc.want || len(out.Attempted) != 0 {
				t.Errorf("succeeded %q, attempted %q; want %q and none", out.Succeeded, out.Attempted, tc.want)
			}
			if n := len(out.Rows); n != len(*got) {
				t.Errorf("%d rows reported of %d downloads", n, len(*got))
			}
		})
	}
}

// Scenario: GIVEN no MaxMind access and no country lists WHEN all data is downloaded again THEN no country conversion runs, which
// would fail for want of a file.
func TestAllDownloadableDataConvertsNothingWithoutMaxMindAccess(t *testing.T) {
	t.Parallel()
	x := extrasBox(t)
	x.Settings.MaxMindAccount, x.Settings.MaxMindKey = "", ""
	os.Remove(filepath.Join(x.CCDir, ".geoip_isos"))
	x.Redownload = "both"
	x.Convert = func(context.Context) bool { t.Error("the country conversion ran"); return false }
	downloads(&x)
	if out := x.Stage(context.Background(), nil); out.Converted != nil {
		t.Errorf("converted = %v, want no conversion", *out.Converted)
	}
}

// Scenario: GIVEN a whole manual Update that forces a download of all data, MaxMind refusing its key
// THEN the failed download is listed as one, the feeds are downloaded, and the Update reports the categories as checked.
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

	res, err := fx.run(t, Request{Trigger: "manual", Scope: "both", Force: "download", Reach: "all"})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Outcomes; got["extra:bl"] != "success" || got["extra:dcc"] != "" || slices.Contains(res.Attempted, "extra:dcc") {
		t.Errorf("outcomes %v, attempted %v; want extra:bl a success and extra:dcc unreported", got, res.Attempted)
	}
	open, err := ReadFailures(fx.state)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(open, func(f Failure) bool { return f.Resource == "extra/geoip/GeoLite2-Country.tar.gz" }) {
		t.Errorf("open failures = %+v, want the MaxMind download", open)
	}
}
