package update

import (
	"reflect"
	"testing"
	"time"
)

// Scenario Outline: country data that no check has updated for a week is listed (issue #5907)
// GIVEN the last successful check of the country data, and what Updates left failed
// WHEN the failures are read THEN the data's age is one of them from the seventh day on, with the reason when one is known.
func TestCountryDataOld(t *testing.T) {
	t.Parallel()
	const checked = int64(1_800_000_000)
	day := int64(24 * time.Hour / time.Second)
	refused := Failure{Resource: "extra/geoip/GeoLite2-Country.tar.gz", Stage: "download", Code: "http_status", Params: map[string]any{"status": 401.0}, Since: checked + day}
	lite := refused
	lite.Resource = "extra/geoip/ipinfo_lite.mmdb"
	conversion := Failure{Resource: conversionWork, Stage: "parse", Code: "country_conversion_failed", Since: checked + day}
	other := Failure{Resource: "extra/top1m", Stage: "download", Code: "curl_incomplete", Since: checked}
	for _, tc := range []struct {
		name   string
		source string // "": MaxMind
		open   []Failure
		at     int64
		now    int64
		stop   string // what stops the checks
		since  int64  // 0: not listed
		params map[string]any
	}{
		{"six days", "", []Failure{refused}, checked, checked + 7*day - 1, "", 0, nil},
		{"seven days, no reason known", "", []Failure{other}, checked, checked + 7*day, "", checked, nil},
		{"a refused key", "", []Failure{other, refused}, checked, checked + 7*day, "", checked, map[string]any{"reason": "http_status", "status": 401.0}},
		{"a refused key, and a conversion that failed before it", "", []Failure{refused, conversion}, checked, checked + 7*day, "", checked,
			map[string]any{"reason": "http_status", "status": 401.0}},
		{"scheduled work off", "", []Failure{refused}, checked, checked + 7*day, "updates_off", checked, map[string]any{"reason": "updates_off"}},
		{"downloads work, the conversion does not", "", []Failure{conversion}, checked + 9*day, checked + 9*day, "", checked + day,
			map[string]any{"reason": "country_conversion_failed"}},
		{"the conversion failed first today", "", []Failure{conversion}, checked + day, checked + 2*day, "", 0, nil},
		{"IPinfo, its token refused", "ipinfo", []Failure{lite}, checked, checked + 7*day, "", checked, map[string]any{"reason": "http_status", "status": 401.0, "provider": "ipinfo"}},
		{"IPinfo without a token", "ipinfo", nil, checked, checked + 7*day, "token_missing", checked, map[string]any{"reason": "token_missing", "provider": "ipinfo"}},
		{"IPinfo, no reason known", "ipinfo", nil, checked, checked + 7*day, "", checked, map[string]any{"provider": "ipinfo"}},
		{"IPinfo, and what MaxMind refused before", "ipinfo", []Failure{refused}, checked, checked + 7*day, "", checked, map[string]any{"provider": "ipinfo"}},
		{"MaxMind, and what IPinfo refused before", "", []Failure{lite}, checked, checked + 7*day, "", checked, nil},
		{"IP2Location without a token", "ip2location", nil, checked, checked + 7*day, "token_missing", checked, map[string]any{"reason": "token_missing", "provider": "ip2location"}},
		{"no country data yet", "", []Failure{refused}, 0, checked, "", 0, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, old := CountryDataOld(tc.open, tc.at, tc.source, tc.stop, time.Unix(tc.now, 0))
			if old != (tc.since != 0) {
				t.Fatalf("listed %t, want %t", old, tc.since != 0)
			}
			provider := map[string]string{"": "MaxMind", "ipinfo": "IPinfo", "ip2location": "IP2Location"}[tc.source]
			want := "the " + provider + " country data was not updated since " + time.Unix(tc.since, 0).UTC().Format(time.DateOnly) + map[string]string{
				"updates_off":   ": scheduled work is disabled (scheduledWorkDisabled), so nothing checks for new data",
				"token_missing": ": the settings have no token (" + tc.source + "Token), so nothing asks for new data"}[tc.stop]
			if old && (f.Resource != "extra/geoip" || f.Stage != "download" || f.Code != "country_data_old" || f.Since != tc.since ||
				f.Message != want || !reflect.DeepEqual(f.Params, tc.params)) {
				t.Errorf("failure = %+v, want since %d and params %v", f, tc.since, tc.params)
			}
		})
	}
}
