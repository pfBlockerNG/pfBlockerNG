package update

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Feature: without MaxMind access and without its database there is nothing to convert (#5863)
//
//	Scenario: a box with a continent selected and nothing of MaxMind's runs its daily extra:dcc
//	  It completes the occurrence without a check, and the continents still say that their data is missing.
func TestADailyRunWithNothingToConvertCompletes(t *testing.T) {
	t.Parallel()
	fx := newLoopFixture(t)
	groups := []any{}
	for _, name := range continents {
		groups = append(groups, map[string]any{"name": name, "action": "Disabled"})
	}
	groups[slices.Index(continents, "pfB_Europe")] = map[string]any{"name": "pfB_Europe", "action": "Deny_Inbound", "listClass": "deny",
		"countriesV4": []any{map[string]any{"code": "DE"}}}
	fx.settings["feeds/geoip"] = map[string]any{"groups": groups}
	fx.reply(t)
	daily := Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}
	must(t, fx, daily, 1000, false)
	wantOpen(t, fx, "after the daily run", "geoip parse country_data_missing 1000")
	res, err := fx.run(t, daily)
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Outcomes["extra:dcc"]; got != "retry-cap-reached" || len(res.Attempted) != 0 {
		t.Errorf("extra:dcc outcome = %q, attempted = %q; want retry-cap-reached and none", got, res.Attempted)
	}
}

// Scenario Outline: only a box with neither has nothing to convert.
func TestTheCountryListsAreConvertedFromWhatThereIs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name               string
		key                string
		database, converts bool
	}{
		{"no key, no database", "", false, false},
		{"no key, a database", "", true, true},
		{"a key, no database", "k", false, true}, // the download just made should have brought it: a failure to report
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			x := Extras{GeoIPShare: t.TempDir(), DBDir: t.TempDir(), CCDir: filepath.Join(t.TempDir(), "cc"),
				Settings: feedfetch.ExtrasSettings{MaxMindAccount: "1", MaxMindKey: tc.key}}
			if tc.database {
				touchFile(t, filepath.Join(x.GeoIPShare, "GeoLite2-Country.mmdb"))
			}
			ran := false
			x.Convert = func(context.Context) bool { ran = true; return false }
			stand(&x, nil)
			if x.Stage(context.Background(), []string{"extra:dcc"}); ran != tc.converts {
				t.Errorf("converted = %v, want %v", ran, tc.converts)
			}
		})
	}
}
