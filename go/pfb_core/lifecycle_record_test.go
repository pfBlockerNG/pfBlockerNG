//go:build linux || freebsd

package main

import (
	"net/http"
	"testing"
)

// Issue #4599: the install lifecycle a package resync could not hand Core (#3977) is reported by the settings read
// (`platform.lifecycle`), and the apply Update that applies the pending change carries it to its hooks, as the PHP tick's
// StartUpdate did; a scheduled Update does not (the record waits for its apply), and a lifecycle or package operation the
// Update was asked for wins over the record.
func TestAnApplyUpdateCarriesTheRecordedInstallLifecycle(t *testing.T) {
	for _, tc := range []struct{ name, params, request string }{
		{"an apply", `{"requestId":"a","trigger":"apply"}`,
			`{"version":1,"trigger":"apply","scope":"both","force":"none","lifecycle":"install","pkgOp":"upgrade"}`},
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
			c.waitFinished(map[bool]string{true: "manual", false: "apply"}[tc.name == "a manual Update"])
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
