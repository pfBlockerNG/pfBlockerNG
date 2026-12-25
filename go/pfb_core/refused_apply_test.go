package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Issue #5868: a change that is saved or received while an Update runs is applied when that Update ends, not at the next quarter
// hour: Core refuses the `apply` Update asked for it, and starts it itself once the running Update has given the gate back.
//
// Scenario: an apply asked for while an Update runs longer than the delay
//
//	Given a manual Update that runs, and no quarter hour that could start anything
//	When an apply is refused because of it, and the Update ends more than a delay later
//	Then the apply starts with the change's token, no sooner than the delay after that end: until then whoever follows the
//	    manual Update still finds its log and result
func TestAnApplyRefusedWhileAnUpdateRunsStartsWhenThatUpdateEnds(t *testing.T) {
	const pending = `{"version":1,"revision":6,"settings":{},"platform":{"pendingToken":"new","pendingApply":true}}`
	for _, tc := range []struct {
		name, method, params string
		status               int
		late                 bool // the change counts as due only shortly before the manual Update ends, as when the window opens then
	}{
		{name: "a page save's StartUpdate", method: "StartUpdate", params: `{"requestId":"save","trigger":"apply"}`, status: http.StatusConflict},
		{name: "a StartUpdate whose change is due only at the end", method: "StartUpdate", params: `{"requestId":"save","trigger":"apply"}`, status: http.StatusConflict, late: true},
		{name: "an HA receive's notice", method: "SettingsChanged", params: `{"pendingApply":true}`, status: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdQuarters(t)
			delay := retryApplyDelay
			t.Cleanup(func() { retryApplyDelay = delay }) // runs after the Core's own cleanup, as holdQuarters' does
			retryApplyDelay = 2 * time.Second
			f := newFakeUpdate(t)
			adapter := newFakeAdapter(t, `{"version":1,"revision":5,"settings":{}}`)
			flags, _ := loopFlags(t)
			c := startCore(t, scratchDir(t), append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
			wantJSON(t, c.post("StartUpdate", `{"requestId":"run-now","trigger":"manual","scope":"both"}`), http.StatusOK, `{}`)
			waitFor(t, func() bool { return f.runs() == 1 }) // the manual Update has read its settings and waits in its apply

			if !tc.late {
				adapter.reply(pending)
			}
			if got := c.post(tc.method, tc.params); got.status != tc.status {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.params, got.status, got.body, tc.status)
			}
			time.Sleep(retryApplyDelay + 500*time.Millisecond) // the Update runs on past the delay counted from its own start
			adapter.reply(pending)
			released := time.Now().Unix()
			f.release()

			end := c.waitFinished("apply")
			if waited := end.Update.StartedAt - released; waited < 2 {
				t.Errorf("the apply started %d s after the manual Update was let go, want the delay of 2 s", waited)
			}
			if req := f.request(); !strings.Contains(req, `"pendingToken":"new"`) {
				t.Errorf("the apply's request = %s, want the token of the change that came while the manual Update ran", req)
			}
		})
	}
}
