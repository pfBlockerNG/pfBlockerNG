package main

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// Issue #5868: a change that is saved or received while an Update runs is applied when that Update ends, not at the next quarter
// hour: Core refuses the `apply` Update asked for it, and starts it itself once the running Update gives the gate back.
func TestAnApplyRefusedWhileAnUpdateRunsStartsWhenThatUpdateEnds(t *testing.T) {
	for _, tc := range []struct {
		name, method, params string
		status               int
	}{
		{"a page save's StartUpdate", "StartUpdate", `{"requestId":"save","trigger":"apply"}`, http.StatusConflict},
		{"an HA receive's notice", "SettingsChanged", `{"pendingApply":true}`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdQuarters(t) // no quarter hour fires: only the end of the running Update can start the apply
			f := newFakeUpdate(t)
			adapter := newFakeAdapter(t, `{"version":1,"revision":5,"settings":{}}`)
			flags, _ := loopFlags(t)
			c := startCore(t, scratchDir(t), append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
			wantJSON(t, c.post("StartUpdate", `{"requestId":"run-now","trigger":"manual","scope":"both","force":"none"}`), http.StatusOK, `{}`)
			waitFor(t, func() bool { return f.runs() == 1 }) // the manual Update has read its settings and waits in its apply

			adapter.reply(`{"version":1,"revision":6,"settings":{},"platform":{"pendingToken":"new","pendingApply":true}}`)
			if got := c.post(tc.method, tc.params); got.status != tc.status {
				t.Fatalf("%s %s = %d %s, want %d", tc.method, tc.params, got.status, got.body, tc.status)
			}
			f.release()

			// whoever follows the manual Update polls once a second and must still find its result
			if end := c.waitFinished("manual"); end.Update.Result != "success" {
				t.Fatalf("the manual Update ended %q, want success\n%s", end.Update.Result, end.Log)
			}
			time.Sleep(time.Second)
			if v := c.getUpdate(""); v.Update.Trigger != "manual" {
				t.Fatalf("a second after its end the manual Update's result is gone: GetUpdate reports %+v", v.Update)
			}
			c.waitFinished("apply")
			if req := f.request(); !strings.Contains(req, `"pendingToken":"new"`) {
				t.Errorf("the apply's request = %s, want the token of the change that came while the manual Update ran", req)
			}
		})
	}
}
