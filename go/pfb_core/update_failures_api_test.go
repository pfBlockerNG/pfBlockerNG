package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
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

// Scenario Outline: GetUpdateFailures lists MaxMind data that is a week old (issue #5907)
// GIVEN a country database of 2024 in the GeoIP share, and a schedule state that names no check of it, or one of 2024 too
// WHEN the failures are asked for THEN country_data_old is among them while pfBlockerNG is on and has MaxMind access, with the time
// of the check, or else of the file.
func TestGetUpdateFailuresListsOldCountryData(t *testing.T) {
	const filed = int64(1_710_000_000)
	access := map[string]any{"maxmindAccount": "123456", "maxmindKey": "abcdef"}
	for name, tc := range map[string]struct {
		extras, ingest map[string]any
		state          string
		since          string // "": not listed
	}{
		"no check recorded":  {access, nil, "", `1710000000,"reason":""`},
		"a check of 2024":    {access, nil, `{"schema":1,"items":{"extra:dcc":{"last_successful_check":1720000000}}}`, `1720000000,"reason":""`},
		"scheduled work off": {access, map[string]any{"scheduledWorkDisabled": true}, "", `1710000000,"reason":"updates_off"`},
		"no MaxMind access":  {map[string]any{"maxmindAccount": "123456"}, nil, "", ""},
		"pfBlockerNG is off": {access, map[string]any{"packageDisabled": true}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			holdQuarters(t)
			dir := scratchDir(t)
			share, state := filepath.Join(dir, "GeoIP"), filepath.Join(dir, "state")
			for _, folder := range []string{share, state} {
				if err := os.MkdirAll(folder, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			database := filepath.Join(share, "GeoLite2-Country.mmdb")
			if err := errors.Join(os.WriteFile(database, nil, 0o600), os.Chtimes(database, time.Unix(filed, 0), time.Unix(filed, 0))); err != nil {
				t.Fatal(err)
			}
			if tc.state != "" {
				if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(tc.state), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			file := filepath.Join(dir, "settings.json")
			settings := map[string]any{"schedule": map[string]any{"scheduledUpdates": true}, "extras": tc.extras, "ingest": tc.ingest}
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
			listed := ""
			for _, f := range answer.Failures {
				if f.Code == "country_data_old" && f.Resource == "extra/geoip" {
					listed = fmt.Sprintf(`%d,"reason":%q`, f.Since, f.Params.Reason)
				}
			}
			if listed != tc.since || tc.since == "" && len(answer.Failures) != 0 {
				t.Errorf("GetUpdateFailures = %s, want %q", got.body, tc.since)
			}
		})
	}
}
