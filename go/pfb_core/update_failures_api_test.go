package main

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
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
