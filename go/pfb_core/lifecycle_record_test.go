//go:build linux || freebsd

package main

import (
	"encoding/json"
	"net/http"
	"testing"
)

// Issue #4599: the install lifecycle a package resync could not hand Core (#3977) is reported by the settings read
// (`platform.lifecycle`), and the Update that applies the pending change carries it to its hooks, as the PHP tick's
// StartUpdate did: an apply, or a retry, which does what an apply does while a change waits (issue #6095). A manual
// Update does not, and a lifecycle or package operation the Update was asked for wins over the record.
func TestAnUpdateCarriesTheRecordedInstallLifecycle(t *testing.T) {
	for _, tc := range []struct{ name, params, request string }{
		{"an apply", `{"requestId":"a","trigger":"apply"}`,
			`{"version":1,"trigger":"apply","scope":"both","force":"none","lifecycle":"install","pkgOp":"upgrade"}`},
		{"a retry", `{"requestId":"r","trigger":"retry"}`,
			`{"version":1,"trigger":"retry","scope":"both","force":"none","extras":["extra:dcc"],"lifecycle":"install","pkgOp":"upgrade"}`},
		{"an apply asked for with its own lifecycle", `{"requestId":"b","trigger":"apply","lifecycle":"install","pkgOp":"reinstall"}`,
			`{"version":1,"trigger":"apply","scope":"both","force":"none","lifecycle":"install","pkgOp":"reinstall"}`},
		{"an apply asked for with its own package operation", `{"requestId":"d","trigger":"apply","pkgOp":"reinstall"}`,
			`{"version":1,"trigger":"apply","scope":"both","force":"none","pkgOp":"reinstall"}`},
		{"a manual Update", `{"requestId":"c","trigger":"manual"}`, `{"version":1,"trigger":"manual","scope":"both","force":"none"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			holdQuarters(t)
			f := newFakeUpdate(t)
			adapter := newFakeAdapter(t, `{"version":1,"revision":5,"settings":{},"platform":{"pendingToken":null,"pendingApply":true,`+
				`"lifecycle":{"lifecycle":"install","pkgOp":"upgrade"}}}`)
			c := startCore(t, scratchDir(t), "--update-cmd", f.path, "--settings-backend-cmd", adapter.path)
			f.release()
			wantJSON(t, c.post("StartUpdate", tc.params), http.StatusOK, `{}`)
			var asked struct{ Trigger string }
			if err := json.Unmarshal([]byte(tc.params), &asked); err != nil {
				t.Fatal(err)
			}
			c.waitFinished(asked.Trigger)
			sameJSON(t, f.request(), tc.request)
		})
	}
}

// Issue #4599: the record is read again before each Update; when that read fails, the lifecycle the read before it held may be
// one an apply already took, so the apply carries none.
func TestAnApplyWhoseSettingsReadFailsCarriesNoRecordedLifecycle(t *testing.T) {
	holdQuarters(t)
	f := newFakeUpdate(t)
	adapter := newFakeAdapter(t, `{"version":1,"revision":5,"settings":{},"platform":{"pendingToken":null,"pendingApply":true,`+
		`"lifecycle":{"lifecycle":"install","pkgOp":"upgrade"}}}`)
	c := startCore(t, scratchDir(t), "--update-cmd", f.path, "--settings-backend-cmd", adapter.path)
	adapter.failing()
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"a","trigger":"apply"}`), http.StatusOK, `{}`)
	c.waitFinished("apply")
	sameJSON(t, f.request(), `{"version":1,"trigger":"apply","scope":"both","force":"none"}`)
}
