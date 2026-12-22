//go:build linux || freebsd

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// heldCore is a Core whose scheduled Update held a change of Feed1 back outside the apply window, with the window closed.
type heldCore struct {
	c       *runningCore
	f       *fakeUpdate
	adapter *fakeAdapter
	doc     func(window string) string
	quarter func(armed int32)
	pending func() []string
}

// heldBackCore starts a Core with the Core Updater loop, its scheduler on held quarter hours and a settings adapter that
// never reports pendingApply, as the settings file backend never does. A manual Update publishes the IPv4 feed Feed1,
// updated every day; its source then changes and the first quarter hour starts the scheduled Update of its day outside the
// apply window, which holds the change back. The scheduler loop has armed its timer twice.
func heldBackCore(t *testing.T) *heldCore {
	t.Helper()
	src := filepath.Join(t.TempDir(), "Feed1.txt")
	if err := os.WriteFile(src, []byte("93.184.216.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	process.SetLink(linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		u, err := url.Parse(strings.Join(j.Args, ""))
		if j.Name != "localfeed" || len(j.Args) != 1 || err != nil || u.Path != src {
			return link.Outcome{Exit: 126, Err: "refused: not the localfeed job of Feed1"}
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return link.Outcome{Exit: 1, Err: err.Error()}
		}
		_, _ = files[1].Write(b)
		return link.Outcome{}
	}, nil))
	t.Cleanup(func() { process.SetLink(nil) })
	// the day's update is twelve hours away from now: no occurrence falls between two quarter hours of the test
	hour := (time.Now().Hour() + 12) % 24
	doc := func(window string) string {
		b, err := json.Marshal(map[string]any{"version": 1, "revision": 5, "settings": map[string]any{
			"schedule": map[string]any{"scheduledUpdates": true, "weekday": 1, "hour": hour, "minute": 0},
			"ingest":   map[string]any{"applyWindow": window},
			"feeds/ipv4": map[string]any{"groups": []any{map[string]any{"name": "Alpha", "action": "Deny_Inbound", "listClass": "deny",
				"updateFrequency": "EveryDay", "feeds": []any{map[string]any{"header": "Feed1", "state": "enabled", "format": "auto", "url": "file://" + src}}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	q := holdQuarters(t)
	// the apply applies the generation of Feed1's group its request names, as an Outpost's apply reports it; a file "defer"
	// makes its next run defer (exit 75) instead
	f := newFakeUpdate(t)
	apply := "#!/bin/sh\nD='" + f.dir + "'\n" + `cat > "$D/req"; echo run >> "$D/runs"
if [ -e "$D/defer" ]; then rm "$D/defer"; exit 75; fi
g=$(sed -n 's|.*"id":"ip-set/Alpha/ipv4","generation":"\([0-9]*\)".*|\1|p' "$D/req")
if [ -n "$g" ]; then printf '{"version":2,"applied":{"ip-set/Alpha/ipv4":"%s"}}\n' "$g" >&3; fi
`
	if err := os.WriteFile(f.path, []byte(apply), 0o755); err != nil {
		t.Fatal(err)
	}
	adapter := newFakeAdapter(t, doc(""))
	flags, _ := loopFlags(t)
	dir := scratchDir(t)
	state := filepath.Join(dir, "state")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// the Extras finished an occurrence later than any of today's, and the feed last finished one three days ago: its day's
	// update is due at the first quarter hour
	done := `{"last_completed_occurrence":4102444800,"completion_outcome":"success"}`
	feed := fmt.Sprintf(`{"last_completed_occurrence":%d,"completion_outcome":"success"}`, time.Now().Unix()-3*86400)
	if err := os.WriteFile(filepath.Join(state, "schedule_state.json"), []byte(`{"schema":1,"items":{"ipv4:Feed1_v4":`+feed+
		`,"extra:dcc":`+done+`,"extra:bl":`+done+`}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	c := startCore(t, dir, append([]string{"--update-cmd", f.path, "--update-loop", "--settings-backend-cmd", adapter.path}, flags...)...)
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	quarter := func(armed int32) {
		t.Helper()
		select {
		case q.fire <- time.Now():
		case <-time.After(watchdog):
			t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
		}
		waitFor(t, func() bool { return q.armed.Load() == armed }) // the evaluation is over: what it started is admitted
	}
	pending := func() []string {
		t.Helper()
		var st struct {
			PendingFeeds []string `json:"pendingFeeds"`
		}
		b, err := os.ReadFile(filepath.Join(state, "updater.json"))
		if err != nil || json.Unmarshal(b, &st) != nil {
			t.Fatalf("updater.json = %q, %v", b, err)
		}
		return st.PendingFeeds
	}

	wantJSON(t, c.post("StartUpdate", `{"requestId":"m1","trigger":"manual"}`), http.StatusOK, `{}`)
	if end := c.waitFinished("manual"); end.Update.Result != "success" {
		t.Fatalf("the manual Update that publishes Feed1 ended %q\n%s", end.Update.Result, end.Log)
	}
	if err := os.WriteFile(src, []byte("93.184.216.1\n93.184.216.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	adapter.reply(doc(closedWindow()))
	quarter(2)
	if end := c.waitFinished("scheduled"); end.Update.Result != "success" || !strings.Contains(end.Log, "outside the apply window") {
		t.Fatalf("the scheduled Update ended %q, want a success that held Feed1 back\n%s", end.Update.Result, end.Log)
	}
	if got := pending(); !slices.Contains(got, "ipv4:Feed1_v4") {
		t.Fatalf("after the scheduled Update outside the window, the pending feeds are %q, want Feed1", got)
	}

	return &heldCore{c: c, f: f, adapter: adapter, doc: doc, quarter: quarter, pending: pending}
}

// Issue #5486: with a platform that keeps no record of a waiting apply (the settings adapter here never reports
// pendingApply, as the settings file backend never does), a download held back outside the apply window is built by the apply
// Update the first quarter hour inside the window starts, and the quarter hour after it starts none.
//
// Scenario: a held-back download is applied when the window opens
//
//	Given a published IPv4 feed Feed1, updated every day, whose source changed, and a closed apply window
//	When the quarter hour starts the scheduled Update of its day, which finds the change and holds it back
//	And the window opens and the next quarter hour comes
//	Then that quarter hour starts an apply Update, which builds Feed1 and leaves nothing pending
//	And the quarter hour after it starts no Update
func TestAHeldBackDownloadIsAppliedByTheFirstQuarterHourInsideTheWindow(t *testing.T) {
	h := heldBackCore(t)
	c, f, adapter, doc, quarter, pending := h.c, h.f, h.adapter, h.doc, h.quarter, h.pending
	adapter.reply(doc(""))
	quarter(3)
	if v := c.getUpdate(""); v.Update == nil || v.Update.Trigger != "apply" {
		t.Fatalf("the last Update after the first quarter hour inside the window is %+v, want an apply", v.Update)
	}
	end := c.waitFinished("apply")
	if end.Update.Result != "success" {
		t.Fatalf("the apply Update ended %q\n%s", end.Update.Result, end.Log)
	}
	if got := pending(); len(got) != 0 {
		t.Errorf("after the apply Update, the pending feeds are %q, want none: it built Feed1", got)
	}
	// the manual Update published generation 1, and the Update outside the window none
	if req := f.request(); !strings.Contains(req, `"id":"ip-set/Alpha/ipv4","generation":"2"`) {
		t.Errorf("the apply Update's request = %s, want generation 2 of Feed1's group: its change built", req)
	}

	runs := f.runs()
	quarter(4)
	// an Update that applied nothing would leave the runs as they are: its trigger tells it apart within the same second
	if v := c.getUpdate(""); f.runs() != runs || v.Running || v.Update == nil || v.Update.Trigger != "apply" ||
		v.Update.StartedAt != end.Update.StartedAt {
		t.Errorf("the quarter hour after the apply started an Update: runs %d (want %d), last %+v", f.runs(), runs, v.Update)
	}
}

// Issue #5486: an apply that defers leaves the held-back download to the next quarter hour inside the window, which starts one
// apply Update; the quarter hour after it starts none.
//
// Scenario: an apply that defers is asked for again
//
//	Given a download of Feed1 held back outside the window
//	When the window opens and the apply Update its first quarter hour starts builds Feed1, and its apply defers (exit 75)
//	Then the next quarter hour starts another apply Update, whose apply applies Feed1's change and leaves nothing pending
//	And the quarter hour after it starts no Update
func TestAnApplyThatDefersIsAskedForAgainAtTheNextQuarterHour(t *testing.T) {
	h := heldBackCore(t)
	if err := os.WriteFile(filepath.Join(h.f.dir, "defer"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	h.adapter.reply(h.doc(""))
	h.quarter(3)
	if end := h.c.waitFinished("apply"); end.Update.Result != "skipped" {
		t.Fatalf("the first apply Update ended %q, want skipped: its apply deferred\n%s", end.Update.Result, end.Log)
	}
	h.quarter(4)
	// the deferred one is the last Update unless the quarter hour started another (start times are whole seconds)
	v := h.c.getUpdate("")
	if v.Update == nil || v.Update.Trigger != "apply" || v.Update.FinishedAt != nil && v.Update.Result == "skipped" {
		t.Fatalf("the last Update after the next quarter hour is %+v, want a second apply", v.Update)
	}
	end := h.c.waitFinished("apply")
	if end.Update.Result != "success" {
		t.Fatalf("the second apply Update ended %q\n%s", end.Update.Result, end.Log)
	}
	if got := h.pending(); len(got) != 0 {
		t.Errorf("after the second apply Update, the pending feeds are %q, want none: it built Feed1", got)
	}
	runs := h.f.runs()
	h.quarter(5)
	if v := h.c.getUpdate(""); h.f.runs() != runs || v.Running || v.Update == nil || v.Update.Trigger != "apply" ||
		v.Update.StartedAt != end.Update.StartedAt {
		t.Errorf("the quarter hour after the apply started an Update: runs %d (want %d), last %+v", h.f.runs(), runs, v.Update)
	}
}
