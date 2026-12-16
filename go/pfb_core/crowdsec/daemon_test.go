package crowdsec

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

const startupBody = `{"new":[
 {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"4h","scenario":"s"},
 {"id":2,"origin":"cscli","type":"ban","scope":"Ip","value":"198.51.100.11","duration":"4h","scenario":"manual"},
 {"id":3,"origin":"crowdsec","type":"ban","scope":"Range","value":"203.0.113.0/24","duration":"4h","scenario":"s"},
 {"id":4,"origin":"CAPI","type":"ban","scope":"Ip","value":"2001:db8:dead::1","duration":"4h","scenario":"s"},
 {"id":5,"origin":"crowdsec","type":"ban","scope":"Range","value":"2001:db8:beef::/48","duration":"4h","scenario":"s"}
],"deleted":[]}`

var (
	startupV4 = []string{"198.51.100.10", "198.51.100.11", "203.0.113.0/24"}
	startupV6 = []string{"2001:db8:beef::/48", "2001:db8:dead::1"}
)

const emptyDelta = `{"new":[],"deleted":[]}`

// synced returns a harness whose daemon has set up its tables and applied startupBody.
func synced(t *testing.T, more ...lapiReply) *harness {
	t.Helper()
	h := newHarness(t, append([]lapiReply{ok(startupBody)}, more...)...)
	if err := h.d.setup(context.Background()); err != nil {
		t.Fatalf("setup = %v", err)
	}
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatalf("startup pull = %v", err)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	h.pf.takeCalls()
	return h
}

// statusJSON is the daemon's published status as Core serves it.
func statusJSON(h *harness) []byte {
	data, _ := json.Marshal(h.d.status.Load())
	return data
}

func readStatus(t *testing.T, h *harness) map[string]any {
	t.Helper()
	data := statusJSON(h)
	var st map[string]any
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatalf("status is not JSON: %v (%s)", err, data)
	}
	return st
}

// nextEvent returns the run loop's next event, failing at once if run returns first instead of waiting forever.
func nextEvent(t *testing.T, events <-chan string, result <-chan error) string {
	t.Helper()
	select {
	case e := <-events:
		return e
	case err := <-result:
		t.Fatalf("run returned %v before the expected event", err)
		return ""
	case <-time.After(time.Minute): // salvage watchdog only: events follow synchronous work at once
		t.Fatal("STUCK/ENVIRONMENT: the run loop sent no event within a minute")
		return ""
	}
}

// Start-up creates both tables when missing and empties them when present.
func TestSetupFailsWhenATableCannotBeCreated(t *testing.T) {
	h := newHarness(t)
	h.pf.failOn = func(c tablesCall) error {
		if c.table == "crowdsec_v6" {
			return errors.New("pfctl: Operation not permitted")
		}
		return nil
	}
	if err := h.d.setup(context.Background()); err == nil {
		t.Fatal("setup = nil; want the driver's error")
	}
}

// Scenario: the LAPI is down at start-up. The daemon keeps asking for the full set (startup=true) on every tick,
// leaves the tables empty and logs each failure; once a pull succeeds it switches to deltas.
func TestStartupPullIsRetriedUntilItSucceeds(t *testing.T) {
	h := newHarness(t,
		lapiReply{http.StatusBadGateway, `bad gateway`},
		lapiReply{http.StatusServiceUnavailable, `{"message":"busy"}`},
		ok(startupBody),
		ok(emptyDelta),
	)
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if err := h.d.pull(ctx); err == nil {
			t.Fatalf("pull %d against a failing LAPI = nil", i+1)
		}
		assertTable(t, h.pf, "crowdsec_v4")
		assertTable(t, h.pf, "crowdsec_v6")
	}
	if got := strings.Count(h.logs.String(), "level=error msg=LAPI pull failed"); got != 2 {
		t.Fatalf("logged %d pull failures; want 2:\n%s", got, h.logs.String())
	}
	if err := h.d.pull(ctx); err != nil {
		t.Fatalf("third pull = %v", err)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	if err := h.d.pull(ctx); err != nil {
		t.Fatalf("fourth pull = %v", err)
	}
	reqs, _ := h.lapi.requests()
	var startups []string
	for _, r := range reqs {
		startups = append(startups, r.URL.Query().Get("startup"))
	}
	if want := []string{"true", "true", "true", ""}; !slices.Equal(startups, want) {
		t.Fatalf("startup parameter per request = %q; want %q", startups, want)
	}
}

// A failed pull changes nothing in pf: no patch, replace or flush is run and both tables keep the last known set.
func TestAFailedPullLeavesTheTablesAlone(t *testing.T) {
	h := synced(t, lapiReply{http.StatusInternalServerError, `oops`}, ok(`{"new":[`))
	ctx := context.Background()
	for i := range 2 {
		if err := h.d.pull(ctx); err == nil {
			t.Fatalf("failing pull %d = nil", i+1)
		}
		for _, c := range h.pf.takeCalls() {
			if slices.Contains([]string{"patch", "replace", "flush"}, c.op) {
				t.Fatalf("failed pull %d ran %s", i+1, c)
			}
		}
		assertTable(t, h.pf, "crowdsec_v4", startupV4...)
		assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	}
}

// One patch per table per pull, holding the validated values it adds and deletes.
func TestAPullBatchesOneCallPerTable(t *testing.T) {
	h := synced(t, ok(`{"new":[
	 {"id":10,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.20","duration":"4h","scenario":"s"},
	 {"id":11,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.21","duration":"4h","scenario":"s"},
	 {"id":12,"origin":"crowdsec","type":"ban","scope":"Ip","value":"2001:db8::20","duration":"4h","scenario":"s"},
	 {"id":13,"origin":"crowdsec","type":"ban","scope":"Ip","value":"bogus","duration":"4h","scenario":"s"}
	],"deleted":[
	 {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"s"},
	 {"id":3,"origin":"crowdsec","type":"ban","scope":"Range","value":"203.0.113.0/24","duration":"-1s","scenario":"s"},
	 {"id":4,"origin":"CAPI","type":"ban","scope":"Ip","value":"2001:db8:dead::1","duration":"-1s","scenario":"s"}
	]}`))
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	var patches []string
	for _, c := range h.pf.takeCalls() {
		if c.op == "patch" {
			patches = append(patches, c.String())
		}
	}
	want := []string{
		"patch crowdsec_v4 +198.51.100.20 +198.51.100.21 -198.51.100.10 -203.0.113.0/24",
		"patch crowdsec_v6 +2001:db8::20 -2001:db8:dead::1",
	}
	if !slices.Equal(patches, want) {
		t.Fatalf("patches = %q; want %q", patches, want)
	}
	assertTable(t, h.pf, "crowdsec_v4", "198.51.100.11", "198.51.100.20", "198.51.100.21")
	assertTable(t, h.pf, "crowdsec_v6", "2001:db8:beef::/48", "2001:db8::20")
}

// A pull that only deletes bans patches its table; reconcile's count check is not what removes them.
func TestADeleteOnlyPullPatchesItsTable(t *testing.T) {
	h := synced(t, ok(`{"new":[],"deleted":[
	 {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"s"}
	]}`))
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, c := range h.pf.takeCalls() {
		if c.op == "patch" || c.op == "replace" {
			changes = append(changes, c.String())
		}
	}
	if want := []string{"patch crowdsec_v4 -198.51.100.10"}; !slices.Equal(changes, want) {
		t.Fatalf("table changes = %q; want %q", changes, want)
	}
}

func TestAnEmptyDeltaRunsNoTableChange(t *testing.T) {
	h := synced(t, ok(emptyDelta))
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.pf.takeCalls() {
		if !slices.Contains([]string{"counts", "counters"}, c.op) {
			t.Fatalf("an empty delta ran %s", c)
		}
	}
}

// Criterion 1 at the daemon level: a value banned by two decisions stays in its table until both are deleted.
func TestAValueBannedTwiceStaysUntilBothDecisionsGo(t *testing.T) {
	h := synced(t,
		ok(`{"new":[{"id":20,"origin":"cscli","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"4h","scenario":"m"}],"deleted":[]}`),
		ok(`{"new":[],"deleted":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"s"}]}`),
		ok(`{"new":[],"deleted":[{"id":20,"origin":"cscli","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"m"}]}`),
	)
	ctx := context.Background()
	for range 2 {
		if err := h.d.pull(ctx); err != nil {
			t.Fatal(err)
		}
		assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	}
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	assertTable(t, h.pf, "crowdsec_v4", "198.51.100.11", "203.0.113.0/24")
}

// States are killed only for newly added single addresses: not for a new range, and in one call per pull (the driver kills
// those that have any).
func TestStateKillsAreLimitedToNewSingleAddresses(t *testing.T) {
	h := newHarness(t, ok(startupBody))
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.pf.takeCalls()
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	var kills []string
	for _, c := range h.pf.takeCalls() {
		if c.op == "kill" {
			kills = append(kills, c.String())
		}
	}
	if want := []string{"kill 198.51.100.10 198.51.100.11 2001:db8:dead::1"}; !slices.Equal(kills, want) {
		t.Fatalf("kills = %q; want %q", kills, want)
	}
}

func TestNoStatesAreKilledWhenAPullAddsOnlyRanges(t *testing.T) {
	h := synced(t, ok(`{"new":[{"id":30,"origin":"crowdsec","type":"ban","scope":"Range","value":"192.0.2.0/24","duration":"4h","scenario":"s"}],"deleted":[]}`))
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.pf.takeCalls() {
		if c.op == "kill" {
			t.Fatalf("a range-only pull ran %s", c)
		}
	}
}

// Reconcile: a table killed by a filter reload is re-created and refilled; the other table is left alone.
func TestReconcileRecreatesAMissingTable(t *testing.T) {
	h := synced(t)
	h.pf.killTable("crowdsec_v4")
	h.d.reconcile(context.Background())
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	want := []string{"counts", "ensure crowdsec_v4", "replace crowdsec_v4 " + strings.Join(startupV4, " ")}
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want the tables read, then crowdsec_v4 created and replaced: %q", got, want)
	}
}

func TestReconcileRefillsAShortTable(t *testing.T) {
	h := synced(t)
	h.pf.setTable("crowdsec_v6", "2001:db8:beef::/48")
	h.d.reconcile(context.Background())
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	want := []string{"counts", "replace crowdsec_v6 2001:db8:beef::/48 2001:db8:dead::1"}
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, want) {
		t.Fatalf("calls = %q; want the tables read and crowdsec_v6 replaced: %q", got, want)
	}
}

func TestReconcileDoesNothingWhenTheTablesMatch(t *testing.T) {
	h := synced(t)
	h.d.reconcile(context.Background())
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, []string{"counts"}) {
		t.Fatalf("calls = %q; want only the tables read", got)
	}
}

// A failed read of the tables is no table missing: reconcile creates and refills nothing on it.
func TestReconcileChangesNothingWhenTheTablesCannotBeRead(t *testing.T) {
	h := synced(t)
	h.pf.failOn = func(c tablesCall) error {
		if c.op == "counts" {
			return errors.New("pfctl: Operation not permitted")
		}
		return nil
	}
	h.d.reconcile(context.Background())
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, []string{"counts"}) {
		t.Fatalf("calls = %q; want only the failed read", got)
	}
}

// After every pull, failed or not, the tables are checked: with the LAPI down, a reload's kill is still repaired.
func TestEveryPullReconcilesEvenWhenItFails(t *testing.T) {
	h := synced(t, lapiReply{http.StatusBadGateway, `down`})
	h.pf.killTable("crowdsec_v4")
	h.pf.killTable("crowdsec_v6")
	if err := h.d.pull(context.Background()); err == nil {
		t.Fatal("pull against a down LAPI = nil")
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
}

// Every way a pull can fail counts as a LAPI error in the status: an error status, a body over the cap, bad JSON.
func TestEveryFailedPullCountsAsALAPIError(t *testing.T) {
	for name, reply := range map[string]lapiReply{
		"error status": {http.StatusForbidden, `{"message":"access forbidden"}`},
		"oversized":    ok(startupBody),
		"bad JSON":     ok(`{"new":[`),
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, reply)
			h.d.api.maxBody = int64(len(startupBody)) - 1
			if err := h.d.pull(context.Background()); err == nil {
				t.Fatal("pull = nil; want an error")
			}
			if st := readStatus(t, h); st["lapi_requests"] != float64(1) || st["lapi_errors"] != float64(1) {
				t.Fatalf("lapi_requests, lapi_errors = %v, %v; want 1, 1", st["lapi_requests"], st["lapi_errors"])
			}
		})
	}
}

// A failed patch leaves pf short of the set; the same pull's reconcile replaces the table.
func TestAFailedPatchIsRepairedByReplace(t *testing.T) {
	h := synced(t, ok(`{"new":[{"id":40,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.40","duration":"4h","scenario":"s"}],"deleted":[]}`))
	h.pf.failOn = func(c tablesCall) error {
		if c.op == "patch" {
			return errors.New("pfctl: Cannot allocate memory")
		}
		return nil
	}
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatalf("pull = %v; a table failure is not a LAPI failure", err)
	}
	assertTable(t, h.pf, "crowdsec_v4", append(slices.Clone(startupV4), "198.51.100.40")...)
	if !strings.Contains(h.logs.String(), "level=error msg=updating table crowdsec_v4: pfctl: Cannot allocate memory") {
		t.Fatalf("logs = %q; want the failure logged", h.logs.String())
	}
}

// Scenario: a filter reload. Given a running daemon that has synced, when both tables are killed and
// the filter reload arrives, then both are back with the full set without any LAPI request; when the context ends the
// daemon returns.
func TestRunReconcilesAfterAFilterReload(t *testing.T) {
	h := newHarness(t, ok(startupBody))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	reloaded := make(chan struct{}, 1)
	events := make(chan string, 16)
	result := make(chan error, 1)
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { h.d.run(ctx, ticks, nil, nil, reloaded, func(e string) { events <- e }); result <- nil }()
	if e := nextEvent(t, events, result); e != "pull" {
		t.Fatalf("first event = %q; want the immediate start-up pull", e)
	}
	if e := nextEvent(t, events, result); e != "usage" {
		t.Fatalf("second event = %q; want the usage post that follows the first successful pull", e)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	reqsBefore, _ := h.lapi.requests()

	h.pf.killTable("crowdsec_v4")
	h.pf.killTable("crowdsec_v6")
	select {
	case reloaded <- struct{}{}:
	case err := <-result:
		t.Fatalf("run returned %v before the filter reload", err)
	case <-time.After(time.Minute):
		t.Fatal("STUCK/ENVIRONMENT: the run loop did not take the filter reload within a minute")
	}
	if e := nextEvent(t, events, result); e != "reconcile" {
		t.Fatalf("event after the filter reload = %q; want reconcile", e)
	}
	assertTable(t, h.pf, "crowdsec_v4", startupV4...)
	assertTable(t, h.pf, "crowdsec_v6", startupV6...)
	if reqsAfter, _ := h.lapi.requests(); len(reqsAfter) != len(reqsBefore) {
		t.Fatalf("the filter reload made %d LAPI requests; want none", len(reqsAfter)-len(reqsBefore))
	}

	select {
	case ticks <- time.Now():
	case err := <-result:
		t.Fatalf("run returned %v before the tick", err)
	case <-time.After(time.Minute):
		t.Fatal("STUCK/ENVIRONMENT: the run loop did not take the tick within a minute")
	}
	if e := nextEvent(t, events, result); e != "pull" {
		t.Fatalf("event after a tick = %q; want pull", e)
	}

	stopRun(t, cancel, result)
}

// Scenario: after the post that follows the first successful pull, each usage tick posts again.
func TestRunPostsUsageOnItsTicker(t *testing.T) {
	h := newHarness(t, ok(startupBody))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	usage := make(chan time.Time)
	events := make(chan string, 16)
	result := make(chan error, 1)
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	go func() { h.d.run(ctx, nil, usage, nil, nil, func(e string) { events <- e }); result <- nil }()
	for _, want := range []string{"pull", "usage"} {
		if e := nextEvent(t, events, result); e != want {
			t.Fatalf("start-up event = %q; want %s", e, want)
		}
	}
	send(t, usage, "usage", result)
	if e := nextEvent(t, events, result); e != "usage" {
		t.Fatalf("event after the usage tick = %q; want usage", e)
	}
	stopRun(t, cancel, result)
	reqs, _ := h.lapi.requests()
	var got []string
	for _, r := range reqs {
		got = append(got, r.Method+" "+r.URL.Path)
	}
	want := []string{"GET /v1/decisions/stream", "POST /v1/usage-metrics", "POST /v1/usage-metrics"}
	if !slices.Equal(got, want) {
		t.Fatalf("requests = %q; want %q", got, want)
	}
}

// The status after each pull: the D1 fields.
func TestStatusReportsThePull(t *testing.T) {
	h := newHarness(t, ok(startupBody), lapiReply{http.StatusBadGateway, `upstream down`})
	h.pf.setCounters(map[Family]RuleCounters{inet: {Packets: 7, Bytes: 420}, inet6: {Packets: 2, Bytes: 160}})
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.now = testEpoch.Add(5 * time.Second)
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	st := readStatus(t, h)
	want := map[string]any{
		"version":                  version,
		"start_time":               float64(testEpoch.Unix()),
		"update_frequency_seconds": float64(10),
		"updated_at":               float64(testEpoch.Unix() + 5),
		"last_pull":                float64(testEpoch.Unix() + 5),
		"last_error_time":          float64(0),
		"last_error":               "",
		"lapi_requests":            float64(1),
		"lapi_errors":              float64(0),
		"banned": map[string]any{
			"ipv4": map[string]any{"total": float64(3), "origins": map[string]any{"crowdsec": float64(2), "cscli": float64(1)}},
			"ipv6": map[string]any{"total": float64(2), "origins": map[string]any{"CAPI": float64(1), "crowdsec": float64(1)}},
		},
		"dropped": map[string]any{
			"ipv4": map[string]any{"packets": float64(7), "bytes": float64(420)},
			"ipv6": map[string]any{"packets": float64(2), "bytes": float64(160)},
		},
	}
	gotJSON, _ := json.Marshal(st)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("status =\n%s\nwant\n%s", gotJSON, wantJSON)
	}
	h.now = testEpoch.Add(15 * time.Second)
	if err := h.d.pull(ctx); err == nil {
		t.Fatal("second pull against a 502 = nil")
	}
	st = readStatus(t, h)
	if st["last_pull"] != float64(testEpoch.Unix()+5) || st["last_error_time"] != float64(testEpoch.Unix()+15) ||
		!strings.Contains(st["last_error"].(string), "502") || st["lapi_requests"] != float64(2) ||
		st["lapi_errors"] != float64(1) || st["updated_at"] != float64(testEpoch.Unix()+15) {
		t.Fatalf("status after a failed pull = %v; want last_pull kept, the error recorded and counted", st)
	}
	if b := st["banned"].(map[string]any)["ipv4"].(map[string]any)["total"]; b != float64(3) {
		t.Fatalf("banned ipv4 after a failed pull = %v; want the last known 3", b)
	}
}

// The key appears in no log line and not in the status, even when the LAPI echoes it back.
func TestTheKeyNeverReachesLogsOrTheStatus(t *testing.T) {
	h := newHarness(t,
		lapiReply{http.StatusForbidden, `{"message":"bouncer key ` + testKey + ` is unknown"}`},
		ok(startupBody),
	)
	ctx := context.Background()
	if err := h.d.setup(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.d.pull(ctx); err == nil {
		t.Fatal("pull against a 403 = nil")
	}
	status1 := statusJSON(h)
	if err := h.d.pull(ctx); err != nil {
		t.Fatal(err)
	}
	h.d.sendUsage(ctx)
	status2 := statusJSON(h)
	if !strings.Contains(string(status1), "403") {
		t.Fatalf("status after the 403 = %s; want the error recorded", status1)
	}
	for what, text := range map[string]string{
		"logs": h.logs.String(), "status after the 403": string(status1), "final status": string(status2),
	} {
		if strings.Contains(text, testKey) {
			t.Errorf("%s carry the key:\n%s", what, text)
		}
	}
	if !strings.Contains(h.logs.String(), "level=debug") {
		t.Fatal("debug logging was not exercised")
	}
}

func TestInvalidValuesAreLoggedOncePerPull(t *testing.T) {
	h := synced(t, ok(`{"new":[
	 {"id":50,"origin":"crowdsec","type":"ban","scope":"Ip","value":"bad-1","duration":"4h","scenario":"s"},
	 {"id":51,"origin":"crowdsec","type":"ban","scope":"Ip","value":"bad-2\nlevel=error","duration":"4h","scenario":"s"},
	 {"id":52,"origin":"crowdsec","type":"ban","scope":"Range","value":"10.0.0.0/99","duration":"4h","scenario":"s"}
	],"deleted":[]}`))
	before := strings.Count(h.logs.String(), "\n")
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	logs := h.logs.String()
	newLines := strings.Split(strings.TrimSuffix(logs, "\n"), "\n")[before:]
	var invalid []string
	for _, line := range newLines {
		if strings.Contains(line, "invalid") {
			invalid = append(invalid, line)
		}
	}
	if len(invalid) != 1 || !strings.HasPrefix(invalid[0], "level=warning") ||
		!strings.Contains(invalid[0], "3 ") || !strings.Contains(invalid[0], "bad-1") {
		t.Fatalf("invalid-value lines = %q; want one warning naming the count and a sample", invalid)
	}
	for _, line := range newLines {
		if strings.HasPrefix(line, "level=error") {
			t.Fatalf("a LAPI value forged a log line: %q", line)
		}
	}
}

// Scenario: a patch adding and deleting as many values fails, so pf's count still matches memory.
// The failure alone must make the reconcile replace the table, and once replaced the table is left alone again.
func TestAFailedAddAndDeleteOfTheSameSizeAreRepairedOnce(t *testing.T) {
	h := synced(t, ok(`{"new":[{"id":60,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.60","duration":"4h","scenario":"s"}],
	"deleted":[{"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"s"}]}`))
	h.pf.failOn = func(c tablesCall) error {
		if c.op == "patch" {
			return errors.New("pfctl: Cannot allocate memory")
		}
		return nil
	}
	if err := h.d.pull(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertTable(t, h.pf, "crowdsec_v4", "198.51.100.11", "198.51.100.60", "203.0.113.0/24")
	h.pf.takeCalls()
	h.d.reconcile(context.Background())
	if got := callStrings(h.pf.takeCalls()); !slices.Equal(got, []string{"counts"}) {
		t.Fatalf("calls after the repair = %q; want only the tables read", got)
	}
}

// Scenario (#4077): given a synced daemon, when a delta pull fails (over the cap, invalid JSON, timeout), the tables
// stay and the next pull asks for startup=true; its reply replaces memory and both tables, states are killed only for
// addresses new to the daemon, and the pull after that is a delta again.
func TestAFailedDeltaPullIsFollowedByAFullResync(t *testing.T) {
	// The engine's set after the lost delta, which deleted ids 1 and 4 and added id 7.
	const fullBody = `{"new":[
	 {"id":2,"origin":"cscli","type":"ban","scope":"Ip","value":"198.51.100.11","duration":"4h","scenario":"manual"},
	 {"id":3,"origin":"crowdsec","type":"ban","scope":"Range","value":"203.0.113.0/24","duration":"4h","scenario":"s"},
	 {"id":5,"origin":"crowdsec","type":"ban","scope":"Range","value":"2001:db8:beef::/48","duration":"4h","scenario":"s"},
	 {"id":7,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.30","duration":"4h","scenario":"s"}
	],"deleted":[]}`
	const lostDelta = `{"new":[
	 {"id":7,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.30","duration":"4h","scenario":"s"}
	],"deleted":[
	 {"id":1,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.10","duration":"-1s","scenario":"s"},
	 {"id":4,"origin":"CAPI","type":"ban","scope":"Ip","value":"2001:db8:dead::1","duration":"-1s","scenario":"s"}
	]}`
	cases := map[string]struct {
		lost  []lapiReply // the failing delta, when the harness's stub LAPI serves it
		setup func(*testing.T, *harness)
	}{
		"body over the cap": {[]lapiReply{ok(lostDelta + strings.Repeat(" ", 4096))},
			func(_ *testing.T, h *harness) { h.d.api.maxBody = 2048 }},
		"invalid JSON": {[]lapiReply{ok(lostDelta[:len(lostDelta)/2])}, func(*testing.T, *harness) {}},
		"timeout mid-body": {nil, func(t *testing.T, h *harness) {
			// The server has sent its reply's start and moved the cursor; the client times out reading the rest.
			stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, lostDelta[:len(lostDelta)/2])
				w.(http.Flusher).Flush()
				<-r.Context().Done()
			}))
			t.Cleanup(stall.Close)
			h.d.api.streamURL = stall.URL + "/v1/decisions/stream"
			h.d.api.http.Timeout = 100 * time.Millisecond
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := synced(t, append(tc.lost, ok(fullBody), ok(emptyDelta))...)
			streamURL := h.d.api.streamURL
			tc.setup(t, h)
			ctx := context.Background()
			if err := h.d.pull(ctx); err == nil {
				t.Fatal("the lost delta's pull = nil; want an error")
			}
			assertTable(t, h.pf, "crowdsec_v4", startupV4...)
			assertTable(t, h.pf, "crowdsec_v6", startupV6...)
			h.d.api.streamURL, h.d.api.maxBody, h.d.api.http.Timeout = streamURL, defaultMaxBody, requestTimeout
			h.pf.takeCalls()

			if err := h.d.pull(ctx); err != nil {
				t.Fatalf("the pull after the failure = %v", err)
			}
			wantV4 := []string{"198.51.100.11", "198.51.100.30", "203.0.113.0/24"}
			wantV6 := []string{"2001:db8:beef::/48"}
			assertTable(t, h.pf, "crowdsec_v4", wantV4...)
			assertTable(t, h.pf, "crowdsec_v6", wantV6...)
			if got := h.d.bans.keys(inet); !slices.Equal(got, wantV4) {
				t.Fatalf("in-memory IPv4 set = %q; want %q", got, wantV4)
			}
			if got := h.d.bans.keys(inet6); !slices.Equal(got, wantV6) {
				t.Fatalf("in-memory IPv6 set = %q; want %q", got, wantV6)
			}
			var replaced, kills []string
			for _, c := range h.pf.takeCalls() {
				switch c.op {
				case "replace":
					replaced = append(replaced, c.table)
				case "kill":
					kills = append(kills, c.String())
				}
			}
			if want := []string{"crowdsec_v4", "crowdsec_v6"}; !slices.Equal(replaced, want) {
				t.Fatalf("tables replaced by the resync = %q; want %q", replaced, want)
			}
			if want := []string{"kill 198.51.100.30"}; !slices.Equal(kills, want) {
				t.Fatalf("kills = %q; want %q (only the address new to the daemon)", kills, want)
			}

			if err := h.d.pull(ctx); err != nil {
				t.Fatalf("the pull after the resync = %v", err)
			}
			reqs, _ := h.lapi.requests()
			var startups []string
			for _, r := range reqs[len(reqs)-2:] {
				startups = append(startups, r.URL.Query().Get("startup"))
			}
			if want := []string{"true", ""}; !slices.Equal(startups, want) {
				t.Fatalf("startup parameter of the two pulls after the failure = %q; want %q", startups, want)
			}
		})
	}
}

// The resync itself replaces both tables, before the reconcile reads them: a lost delta that swapped one value for
// another leaves each table's count unchanged, which the reconcile alone would never notice (#4077).
func TestAResyncReplacesTablesWhoseCountDidNotChange(t *testing.T) {
	const fullBody = `{"new":[
	 {"id":2,"origin":"cscli","type":"ban","scope":"Ip","value":"198.51.100.11","duration":"4h","scenario":"manual"},
	 {"id":3,"origin":"crowdsec","type":"ban","scope":"Range","value":"203.0.113.0/24","duration":"4h","scenario":"s"},
	 {"id":8,"origin":"crowdsec","type":"ban","scope":"Ip","value":"198.51.100.80","duration":"4h","scenario":"s"},
	 {"id":5,"origin":"crowdsec","type":"ban","scope":"Range","value":"2001:db8:beef::/48","duration":"4h","scenario":"s"},
	 {"id":9,"origin":"crowdsec","type":"ban","scope":"Ip","value":"2001:db8:cafe::1","duration":"4h","scenario":"s"}
	],"deleted":[]}`
	h := synced(t, ok(`{"new":[`), ok(fullBody))
	ctx := context.Background()
	if err := h.d.pull(ctx); err == nil {
		t.Fatal("the lost delta's pull = nil; want an error")
	}
	h.pf.takeCalls()
	if err := h.d.pull(ctx); err != nil {
		t.Fatalf("the resync pull = %v", err)
	}
	assertTable(t, h.pf, "crowdsec_v4", "198.51.100.11", "198.51.100.80", "203.0.113.0/24")
	assertTable(t, h.pf, "crowdsec_v6", "2001:db8:beef::/48", "2001:db8:cafe::1")
	var before []string // the table operations run before the reconcile's first read of the tables
	for _, c := range h.pf.takeCalls() {
		if c.op == "counts" {
			break
		}
		if c.op != "counters" {
			before = append(before, c.table+" "+c.op)
		}
	}
	if want := []string{"crowdsec_v4 replace", "crowdsec_v6 replace"}; !slices.Equal(before, want) {
		t.Fatalf("table operations before the reconcile = %q; want %q", before, want)
	}
}

// A bouncer whose SPOA check is off answers nothing on Core's listener, which may still run for pfBlockerNG's lists (#4303):
// HAProxy's one agent would otherwise deny on CrowdSec's decisions the admin did not ask it to use.
func TestABouncerWithItsSPOACheckOffAnswersNothing(t *testing.T) {
	h := newHarness(t)
	h.cfg.SPOA = false
	h.d = newDaemon(h.cfg, slog.New(slog.DiscardHandler), h.pf, nil, time.Now)
	if acts, blocked := (&Bouncer{d: h.d}).CheckSPOA(context.Background(), netip.MustParseAddr("198.51.100.10"), spoa.Message{}, true); acts != nil || blocked {
		t.Fatalf("CheckSPOA = (%v, %v); want nothing while the SPOA check is off", acts, blocked)
	}
}
