package update

import (
	"context"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Feature: extra:dcc is reported a success, which stamps its last successful check, when MaxMind was asked and answered (#5863)
//
//	Scenario Outline: extra:dcc also downloads TOP1M and the ASN data; the MaxMind rows alone decide
//	  A manual Update names no Extra: extra:dcc runs in it because the country data of the box is missing.
//	  "retry-cap-reached" completes the occurrence and leaves the time of the last check as it is.
func TestTheCountryCheckIsMaxMindsOwn(t *testing.T) {
	row := func(kind string, ok bool) feedfetch.ExtrasRow {
		return feedfetch.ExtrasRow{Kind: kind, Download: kind, Result: feedfetch.Result{OK: ok, Reason: map[bool]string{false: "HTTP 503"}[ok]}}
	}
	scheduled := Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}
	for _, tc := range []struct {
		name      string
		req       Request
		code      int
		rows      []feedfetch.ExtrasRow
		outcome   string // "": none
		attempted bool
		converts  bool // and fails to
	}{
		{"a manual Update downloads it", manual(), 2, []feedfetch.ExtrasRow{row("geoip", true), row("geoip", true)}, "success", false, false},
		{"a manual Update fails to", manual(), 1, []feedfetch.ExtrasRow{row("geoip", true), row("geoip", false)}, "", false, false},
		{"a manual Update downloads TOP1M alone", manual(), 2, []feedfetch.ExtrasRow{row("top1m", true)}, "", false, false},
		{"a manual Update downloads it, TOP1M fails", manual(), 3, []feedfetch.ExtrasRow{row("geoip", true), row("top1m", false)}, "success", false, false},
		{"the daily run downloads it", scheduled, 2, []feedfetch.ExtrasRow{row("geoip", true), row("top1m", true)}, "success", false, false},
		{"the daily run downloads it, TOP1M fails", scheduled, 3, []feedfetch.ExtrasRow{row("geoip", true), row("top1m", false)}, "success", false, false},
		{"the daily run downloads it, the ASN data fails", scheduled, 1, []feedfetch.ExtrasRow{row("geoip", true), row("asn", false)}, "success", false, false},
		{"the daily run downloads it, its conversion fails", scheduled, 1, []feedfetch.ExtrasRow{row("geoip", true), row("geoip", true)}, "success", false, true},
		{"the daily run fails to, TOP1M succeeds", scheduled, 3, []feedfetch.ExtrasRow{row("geoip", false), row("top1m", true)}, "", true, false},
		{"the daily run asks nothing", scheduled, 0, nil, "retry-cap-reached", false, false},
		{"the daily run asks for the ASN data alone", scheduled, 0, []feedfetch.ExtrasRow{row("asn", true)}, "retry-cap-reached", false, false},
		{"the daily run asks for TOP1M alone", scheduled, 2, []feedfetch.ExtrasRow{row("top1m", true)}, "retry-cap-reached", false, false},
		{"the daily run asks for TOP1M alone, which fails", scheduled, 1, []feedfetch.ExtrasRow{row("top1m", false)}, "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			fx.settings["extras"] = map[string]any{"maxmindAccount": "1", "maxmindKey": "k"} // its data is missing
			fx.reply(t)
			prev := extrasRun
			t.Cleanup(func() { extrasRun = prev })
			ran := 0
			extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
				ran++
				if tc.converts && v.Convert(ctx) { // there is no file to convert
					t.Error("the conversion succeeded, want it to fail")
				}
				return tc.code, feedfetch.ExtrasResult{OK: tc.code == 0 || tc.code == 2, Rows: tc.rows}
			}
			res, err := fx.run(t, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if ran != 1 {
				t.Fatalf("the Extras verb ran %d times, want 1", ran)
			}
			if got := res.Outcomes["extra:dcc"]; got != tc.outcome {
				t.Errorf("extra:dcc outcome = %q, want %q", got, tc.outcome)
			}
			if got := slices.Contains(res.Checked, "extra:dcc"); got != (tc.outcome == "success") { // what a deferred Update keeps (issue #5886)
				t.Errorf("extra:dcc checked = %v beside the outcome %q", got, tc.outcome)
			}
			var attempted []string
			if tc.attempted {
				attempted = []string{"extra:dcc"}
			}
			if !slices.Equal(res.Attempted, attempted) {
				t.Errorf("attempted = %q, want %q", res.Attempted, attempted)
			}
		})
	}
}
