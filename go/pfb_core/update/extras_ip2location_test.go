package update

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip/geoiptest"
)

// Scenario: the country data comes from IP2Location LITE, whose fields are those of MaxMind's database (issue #291)
//
// GIVEN lists of IPinfo's, a continent that blocks Germany, and a group of what is registered in Germany and located elsewhere (DE_rep)
// WHEN IP2Location is chosen with its token THEN the next Update downloads its database, the lists and the lookups are made of it, IPinfo's
// file is gone, and the alias that stays empty since IPinfo's data is named with IP2Location as the source
// WHEN another Update runs THEN the lists are not made again for a changed source.
func TestTheCountryDataComesFromIP2Location(t *testing.T) {
	t.Parallel()
	fx := conversionBox(t)
	groups := fx.settings["feeds/ipv4"]["groups"].([]any)
	fx.settings["feeds/ipv4"]["groups"] = append(groups, map[string]any{"name": "Registered", "action": "Permit_Inbound", "listClass": "permit", "updateFrequency": "01hour",
		"feeds": []any{map[string]any{"header": "DE_rep", "state": "enabled", "format": "geoip", "url": "DE_rep"}}})
	fx.useIPinfo(t, "tok")
	liteAnswers(t, fx, "93.184.220.0/24,DE,AS64500\n")
	must(t, fx, manual(), 2000, false)

	x := fx.settings["extras"]
	x["countryProvider"], x["ip2locationToken"] = "ip2location", "tok2"
	fx.reply(t)
	database := filepath.Join(fx.geoip, "ip2location_lite.mmdb")
	fx.extrasRun = func(_ *feedfetch.Fetcher, ctx context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		if v.Settings.CountryDownload() != "ip2location_lite.mmdb" || v.Settings.IP2LocationToken != "tok2" {
			t.Errorf("the download is %s with the token %q", v.Settings.CountryDownload(), v.Settings.IP2LocationToken)
		}
		geoiptest.WriteCountries(t, database, "93.184.221.0/24,DE,DE\n")
		touch(t, filepath.Join(fx.db, "geoip.update"), "")
		touch(t, filepath.Join(fx.geoip, feedfetch.GeoIPUnconverted), "")
		ok := v.Convert(ctx)
		return map[bool]int{true: 2, false: 3}[ok], feedfetch.ExtrasResult{OK: ok, Rows: []feedfetch.ExtrasRow{{Kind: "geoip", Download: "ip2location_lite.mmdb", Result: feedfetch.Result{OK: true}}}}
	}
	must(t, fx, manual(), 3000, false)
	if got := europeSet(t, fx); got != "93.184.221.0/24" {
		t.Errorf("the set = %q, want IP2Location's", got)
	}
	if got := foundCountry(t, fx, "93.184.221.1"); got != "DE" {
		t.Errorf("the lookup = %q, want DE", got)
	}
	if !exists(database) || exists(filepath.Join(fx.geoip, "ipinfo_lite.mmdb")) {
		t.Error("the share does not have IP2Location's database alone")
	}
	wantOpen(t, fx, "with IP2Location", "ip-set/Registered/ipv4 parse country_set_empty 2000")
	state, err := loadUpdaterState(fx.state)
	if err != nil || len(state.OpenWork) != 1 || state.OpenWork[0].Params["provider"] != geoip.IP2Location {
		t.Errorf("the open failures are %+v (%v), want one that names the provider", state.OpenWork, err)
	}
	before := attempts(t, fx)
	fx.extrasAnswer()
	must(t, fx, manual(), 4000, false)
	if n := attempts(t, fx); n != before {
		t.Errorf("%d conversions more, want none", n-before)
	}
}

// Scenario Outline: a download that is asked for again takes the sources that have what they need (issue #5906)
// GIVEN the settings' two sources and the tokens
// WHEN a manual Update asks for the data of the IP side again, or of the DNSBL side THEN only a source of that side counts.
func TestIP2LocationIsAskedAgain(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, scope string
		s           feedfetch.ExtrasSettings
		want        bool
	}{
		{"its ASN data", "ip", feedfetch.ExtrasSettings{ASNProvider: "ip2location", IP2LocationToken: "tok"}, true},
		{"its countries", "ip", feedfetch.ExtrasSettings{CountryProvider: "ip2location", IP2LocationToken: "tok"}, true},
		{"IPinfo's token alone", "ip", feedfetch.ExtrasSettings{ASNProvider: "ip2location", ASNToken: "tok"}, false},
		{"the DNSBL side", "dnsbl", feedfetch.ExtrasSettings{CountryProvider: "ip2location", ASNProvider: "ip2location", IP2LocationToken: "tok"}, false},
	} {
		if _, got := (Extras{Settings: tc.s, Redownload: tc.scope}).redownloaded(); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
