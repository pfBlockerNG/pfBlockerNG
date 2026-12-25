package main

import (
	"net/http"
	"testing"
)

// Issue #4599 (owner, 2026-12-11): an HA receive only reports to Core, with SettingsChanged carrying `pendingApply: true`,
// and Core starts the apply Update itself at once, as its scheduler would at the next quarter hour. A notice without it, a deferred page's save, leaves the change to that quarter
// hour. The receive's apply is an event, as a page save's apply is: the scheduled-work off switch does not hold it back.
func TestANoticeOfAPendingChangeStartsTheApply(t *testing.T) {
	for _, tc := range []struct {
		name, params, settings string
		want                   string // the trigger of the Update the notice started, "" for none
	}{
		{name: "a receive's notice of a pending change", params: `{"pendingApply":true}`, settings: `{}`, want: "apply"},
		{name: "a deferred page's notice", params: `{}`, settings: `{}`},
		{name: "a receive's notice with scheduled work off", params: `{"pendingApply":true}`,
			settings: `{"ingest":{"scheduledWorkDisabled":true}}`, want: "apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdQuarters(t) // no quarter hour fires: only the notice can start the apply
			f := newFakeUpdate(t)
			f.release()
			adapter := newFakeAdapter(t, `{"version":1,"revision":5,"settings":`+tc.settings+`,"platform":{"pendingToken":"tok","pendingApply":true}}`)
			flags, _ := loopFlags(t)
			dir := scratchDir(t)
			c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
			wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`) // before: none
			if got := c.post("SettingsChanged", tc.params); got.status != http.StatusOK {
				t.Fatalf("SettingsChanged %s = %d %s, want 200", tc.params, got.status, got.body)
			}
			v := c.getUpdate("")
			got := ""
			if v.Update != nil {
				got = v.Update.Trigger
			}
			if got != tc.want {
				t.Fatalf("after SettingsChanged %s, the Update started is of trigger %q, want %q", tc.params, got, tc.want)
			}
			if got != "" {
				c.waitFinished(got)
			}
		})
	}
}
