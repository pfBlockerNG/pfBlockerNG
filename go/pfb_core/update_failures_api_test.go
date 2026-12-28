package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// GIVEN a state with open failures, which an earlier Core's Updates left
// WHEN GetUpdateFailures is asked THEN it answers them without Core's own bookkeeping; none is an empty list, and a state that
// cannot be read is unavailable, never "no failure".
func TestGetUpdateFailuresAnswersWhatTheStateHolds(t *testing.T) {
	c, _ := startUpdateCore(t)
	wantJSON(t, c.post("GetUpdateFailures", `{}`), http.StatusOK, `{"failures":[]}`)
	state := filepath.Join(c.state, "updater.json")
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(state, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"pendingFeeds":[],"openWork":[{"work":"feed/ipv4:A_v4","resource":"feed/ipv4:A_v4","stage":"download","code":"http_status",` +
		`"params":{"status":404},"message":"gone","since":1700000000,"feed":"A","group":"Abuse"}]}`)
	wantJSON(t, c.post("GetUpdateFailures", `{}`), http.StatusOK, `{"failures":[{"resource":"feed/ipv4:A_v4","stage":"download",`+
		`"code":"http_status","params":{"status":404},"message":"gone","since":1700000000,"feed":"A","group":"Abuse"}]}`)
	wantError(t, c.post("GetUpdateFailures", `{"x":1}`), http.StatusBadRequest, codeInvalidArgument, "x")
	write(`{bad`)
	wantError(t, c.post("GetUpdateFailures", `{}`), http.StatusServiceUnavailable, codeUnavailable)
}

func TestGetUpdateFailuresNeedsTheUpdates(t *testing.T) {
	c := startCore(t, scratchDir(t))
	wantError(t, c.post("GetUpdateFailures", `{}`), http.StatusServiceUnavailable, codeUnavailable)
}

// Scenario Outline: GetUpdateFailures lists country data that is a week old (issue #5907)
// GIVEN a country database of 2024 beside the country lists, a schedule state that names no check of it, or one of 2024 too, and a
// download that MaxMind refused, and a feed that is gone
// WHEN the failures are asked for THEN country_data_old is among them while pfBlockerNG is on and has MaxMind access, or uses another provider, with the time
// of the check, or else of the database. The other
// failures stay, in their order. Its reason is the refusal, also with Scheduled Feed Updates off, which does not stop the daily
// check, unless scheduled work is disabled, which does.
func TestGetUpdateFailuresListsOldCountryData(t *testing.T) {
	const filed = int64(1_710_000_000)
	access := map[string]any{"maxmindAccount": "123456", "maxmindKey": "abcdef"}
	ipinfo := func(token string) map[string]any {
		return map[string]any{"countryProvider": "ipinfo", "ipinfoToken": token, "maxmindAccount": "123456", "maxmindKey": "abcdef"}
	}
	for name, tc := range map[string]struct {
		extras, ingest map[string]any
		state          string
		feeds          bool   // Scheduled Feed Updates
		since          string // "": not listed
	}{
		"no check recorded":            {access, nil, "", true, `1710000000,"reason":"http_status"`},
		"a check of 2024":              {access, nil, `{"schema":1,"items":{"extra:dcc":{"last_successful_check":1720000000}}}`, true, `1720000000,"reason":"http_status"`},
		"scheduled work off":           {access, map[string]any{"scheduledWorkDisabled": true}, "", true, `1710000000,"reason":"updates_off"`},
		"Scheduled Feed Updates off":   {access, nil, "", false, `1710000000,"reason":"http_status"`},
		"IPinfo, with a token":         {ipinfo("tok"), nil, "", true, `1710000000,"reason":""`}, // the open failure is MaxMind's
		"IPinfo, without a token":      {ipinfo(""), nil, "", true, `1710000000,"reason":"token_missing"`},
		"IP2Location, without a token": {map[string]any{"countryProvider": "ip2location", "ipinfoToken": "tok"}, nil, "", true, `1710000000,"reason":"token_missing"`},
		"IP2Location, with a token":    {map[string]any{"countryProvider": "ip2location", "ip2locationToken": "tok"}, nil, "", true, `1710000000,"reason":""`},
		"no MaxMind access":            {map[string]any{"maxmindAccount": "123456"}, nil, "", true, ""},
		"pfBlockerNG is off":           {access, map[string]any{"packageDisabled": true}, "", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			holdQuarters(t)
			dir := scratchDir(t)
			share, state := filepath.Join(dir, "GeoIP"), filepath.Join(dir, "state")
			for _, folder := range []string{filepath.Join(share, "cc"), state} {
				if err := os.MkdirAll(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			database := filepath.Join(share, "cc", ".country.mmdb")
			if err := errors.Join(os.WriteFile(database, nil, 0o600), os.Chtimes(database, time.Unix(filed, 0), time.Unix(filed, 0))); err != nil {
				t.Fatal(err)
			}
			csv := filepath.Join(share, "GeoLite2-Country-Blocks-IPv4.csv") // an earlier version's, which nothing reads
			if err := errors.Join(os.WriteFile(csv, nil, 0o600), os.Chtimes(csv, time.Unix(filed-1000, 0), time.Unix(filed-1000, 0))); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(state, "updater.json"), []byte(`{"pendingFeeds":[],"openWork":[{"work":"extra/geoip/GeoLite2-Country.tar.gz",`+
				`"resource":"extra/geoip/GeoLite2-Country.tar.gz","stage":"download","code":"http_status","params":{"status":401},"message":"refused","since":1700000000},`+
				`{"work":"feed/ipv4:A_v4","resource":"feed/ipv4:A_v4","stage":"download","code":"http_status","params":{"status":404},"message":"gone","since":1700000000}]}`), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(tc.state), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(dir, "settings.json")
			settings := map[string]any{"schedule": map[string]any{"scheduledUpdates": tc.feeds}, "extras": tc.extras, "ingest": tc.ingest}
			if tc.ingest == nil {
				delete(settings, "ingest")
			}
			replaceFile(t, file, tokenDocument(t, `"tok-A"`, settings), 0o600)
			c := startCore(t, dir, "--update-cmd", newFakeUpdate(t).path, "--settings-file", file, "--geoip-dir", share)
			got := c.post("GetUpdateFailures", `{}`)
			var answer struct {
				Failures []struct {
					Resource, Code string
					Since          int64
					Params         struct{ Reason string }
				}
			}
			if err := json.Unmarshal(got.body, &answer); err != nil || got.status != http.StatusOK {
				t.Fatalf("GetUpdateFailures = %d %s", got.status, got.body)
			}
			listed, resources := "", []string{}
			for _, f := range answer.Failures {
				resources = append(resources, f.Resource)
				if f.Code == "country_data_old" && f.Resource == "extra/geoip" {
					listed = fmt.Sprintf(`%d,"reason":%q`, f.Since, f.Params.Reason)
				}
			}
			want := []string{"extra/geoip", "extra/geoip/GeoLite2-Country.tar.gz", "feed/ipv4:A_v4"}
			if tc.since == "" {
				want = want[1:]
			}
			if !slices.Equal(resources, want) {
				t.Errorf("resources %q, want %q", resources, want)
			}
			if listed != tc.since {
				t.Errorf("GetUpdateFailures = %s, want %q", got.body, tc.since)
			}
		})
	}
}
