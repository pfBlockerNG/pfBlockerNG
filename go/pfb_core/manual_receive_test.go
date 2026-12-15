package main

import (
	"net/http"
	"strings"
	"testing"
)

// Issue #4621 (owner, 2026-12-11): a manual Update of both scopes walks every feed of the snapshot that holds the pending
// token, so it builds what an HA receive added and its apply carries, and settles, the receive's token, as Run Now has always done.
func TestAManualUpdateAfterAReceiveCarriesItsTokenAndBuildsItsGroup(t *testing.T) {
	holdQuarters(t) // no quarter hour fires: only the manual Update runs
	f := newFakeUpdate(t)
	f.release()
	adapter := newFakeAdapter(t, `{"version":1,"revision":6,"settings":{"feeds/ipv4":{"groups":[{"name":"Beta","action":"Deny_Inbound",`+
		`"updateFrequency":"Never","feeds":[{"header":"Feed2","state":"enabled","url":"https://example.org/Feed2.txt"}]}]}},`+
		`"platform":{"pendingToken":"rx1","pendingApply":true}}`)
	flags, _ := loopFlags(t)
	c := startCore(t, scratchDir(t), append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"run-now","trigger":"manual","scope":"both","force":"none"}`), http.StatusOK, `{}`)
	if end := c.waitFinished("manual"); end.Update.Result != "success" {
		t.Fatalf("the manual Update ended %q, want success\n%s", end.Update.Result, end.Log)
	}
	if req := f.request(); !strings.Contains(req, `"pendingToken":"rx1"`) || !strings.Contains(req, `"ip-set/Beta/`) {
		t.Fatalf("the manual Update's apply request = %s, want the receive's token rx1 and the group Beta", req)
	}
}
