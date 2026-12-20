package crowdsec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/syslogport"
)

// tablesCall is one call the fake Tables saw, rendered as "<op> [<table>] [values]": a patch's adds as +value and deletes
// as -value.
type tablesCall struct {
	op     string
	table  string
	values []string
}

func (c tablesCall) String() string {
	return strings.Join(slices.DeleteFunc(append([]string{c.op, c.table}, c.values...), func(s string) bool { return s == "" }), " ")
}

// fakeTables stands in for the platform's driver: it keeps the tables pf would hold and records every call.
type fakeTables struct {
	mu       sync.Mutex
	tables   map[string][]string // table -> addresses, in insertion order
	counters map[Family]RuleCounters
	calls    []tablesCall
	failOn   func(c tablesCall) error
}

var _ Tables = (*fakeTables)(nil)

func newFakeTables() *fakeTables { return &fakeTables{tables: map[string][]string{}} }

var tableNames = [2]string{tableV4, tableV6}

func render(ps []netip.Prefix, mark string) []string {
	var out []string
	for _, p := range ps {
		if p.IsSingleIP() {
			out = append(out, mark+p.Addr().String())
		} else {
			out = append(out, mark+p.String())
		}
	}
	return out
}

// call records c and returns failOn's verdict on it.
func (f *fakeTables) call(c tablesCall) error {
	f.calls = append(f.calls, c)
	if f.failOn != nil {
		return f.failOn(c)
	}
	return nil
}

func (f *fakeTables) Counts(context.Context) (map[Family]TableCount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call(tablesCall{op: "counts"}); err != nil {
		return nil, err
	}
	out := map[Family]TableCount{}
	for fam, name := range tableNames {
		have, exists := f.tables[name]
		out[Family(fam)] = TableCount{N: len(have), Exists: exists}
	}
	return out, nil
}

func (f *fakeTables) Ensure(_ context.Context, fam Family) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call(tablesCall{op: "ensure", table: tableNames[fam]}); err != nil {
		return err
	}
	if _, ok := f.tables[tableNames[fam]]; !ok {
		f.tables[tableNames[fam]] = nil
	}
	return nil
}

func (f *fakeTables) Replace(_ context.Context, fam Family, all []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	values := render(all, "")
	if err := f.call(tablesCall{op: "replace", table: tableNames[fam], values: values}); err != nil {
		return err
	}
	f.tables[tableNames[fam]] = slices.Clone(values) // a later patch must not rewrite the recorded call
	return nil
}

func (f *fakeTables) Patch(_ context.Context, fam Family, add, del []netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := tableNames[fam]
	if err := f.call(tablesCall{op: "patch", table: name, values: append(render(add, "+"), render(del, "-")...)}); err != nil {
		return err
	}
	have, exists := f.tables[name]
	if !exists && len(del) > 0 {
		return errors.New("pfctl: Table does not exist.")
	}
	dels := render(del, "")
	have = slices.DeleteFunc(have, func(a string) bool { return slices.Contains(dels, a) })
	for _, a := range render(add, "") {
		if !slices.Contains(have, a) {
			have = append(have, a)
		}
	}
	f.tables[name] = have
	return nil
}

func (f *fakeTables) Flush(_ context.Context, fam Family) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call(tablesCall{op: "flush", table: tableNames[fam]}); err != nil {
		return err
	}
	if _, ok := f.tables[tableNames[fam]]; ok {
		f.tables[tableNames[fam]] = nil
	}
	return nil
}

func (f *fakeTables) KillStates(_ context.Context, addrs []netip.Addr) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var values []string
	for _, a := range addrs {
		values = append(values, a.String())
	}
	return f.call(tablesCall{op: "kill", values: values})
}

func (f *fakeTables) Counters(context.Context) (map[Family]RuleCounters, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.call(tablesCall{op: "counters"}); err != nil {
		return nil, err
	}
	out := map[Family]RuleCounters{}
	for fam, c := range f.counters {
		out[fam] = c
	}
	return out, nil
}

// setCounters sets the rule counters the fake reports.
func (f *fakeTables) setCounters(c map[Family]RuleCounters) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counters = c
}

// table returns a sorted copy of a table's addresses, and whether it exists.
func (f *fakeTables) table(name string) ([]string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	have, ok := f.tables[name]
	out := slices.Clone(have)
	slices.Sort(out)
	return out, ok
}

func (f *fakeTables) setTable(name string, addrs ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tables[name] = slices.Clone(addrs)
}

// killTable drops a table, as a filter reload does.
func (f *fakeTables) killTable(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tables, name)
}

// takeCalls returns the calls since the last takeCalls and forgets them.
func (f *fakeTables) takeCalls() []tablesCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

func callStrings(calls []tablesCall) []string {
	out := make([]string, 0, len(calls))
	for _, c := range calls {
		out = append(out, c.String())
	}
	return out
}

// lapiReply is one scripted answer of the stub LAPI's stream endpoint.
type lapiReply struct {
	status int
	body   string
}

// stubLAPI serves /v1/decisions/stream from a script of replies (the last one repeats) and records every request.
type stubLAPI struct {
	t       *testing.T
	mu      sync.Mutex
	replies []lapiReply
	reqs    []*http.Request
	bodies  []string
	usage   int // status for POST /v1/usage-metrics
	srv     *httptest.Server
}

func newStubLAPI(t *testing.T, replies ...lapiReply) *stubLAPI {
	t.Helper()
	s := &stubLAPI{t: t, replies: replies, usage: http.StatusCreated}
	s.srv = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubLAPI) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
	s.bodies = append(s.bodies, string(body))
	var reply lapiReply
	switch r.URL.Path {
	case "/v1/decisions/stream":
		if len(s.replies) == 0 {
			reply = lapiReply{http.StatusOK, `{"new":[],"deleted":[]}`}
		} else {
			reply = s.replies[0]
			if len(s.replies) > 1 {
				s.replies = s.replies[1:]
			}
		}
	case "/v1/usage-metrics":
		reply = lapiReply{s.usage, `{}`}
	default:
		reply = lapiReply{http.StatusNotFound, `{"message":"not found"}`}
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(reply.status)
	_, _ = io.WriteString(w, reply.body)
}

func (s *stubLAPI) push(replies ...lapiReply) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.replies = replies
}

func (s *stubLAPI) requests() ([]*http.Request, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.reqs), slices.Clone(s.bodies)
}

func ok(body string) lapiReply { return lapiReply{http.StatusOK, body} }

const testKey = "s3cretBouncerKey-1234567890"

// parseConfig is a Config written as JSON (the tests' shorthand), checked as Start checks it.
func parseConfig(raw []byte) (*Config, error) {
	var j struct {
		APIURL              string `json:"api_url"`
		APIKey              string `json:"api_key"`
		LogLevel            string `json:"log_level"`
		SPOA                bool   `json:"spoa"`
		AppSecURL           string `json:"appsec_url"`
		AppSecTimeout       string `json:"appsec_timeout"`
		AppSecFailureAction string `json:"appsec_failure_action"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return nil, err
	}
	cfg := &Config{APIURL: j.APIURL, APIKey: j.APIKey, LogLevel: j.LogLevel, SPOA: j.SPOA, AppSecURL: j.AppSecURL,
		AppSecTimeout: j.AppSecTimeout, AppSecFailureAction: j.AppSecFailureAction}
	return cfg, cfg.validate()
}

// testConfig is a valid config pointing at the stub LAPI.
func testConfig(t *testing.T, apiURL string) *Config {
	t.Helper()
	raw := fmt.Sprintf(`{"api_url": %q, "api_key": %q, "log_level": "debug"}`, apiURL, testKey)
	cfg, err := parseConfig([]byte(raw))
	if err != nil {
		t.Fatalf("parseConfig(valid test config) = %v", err)
	}
	return cfg
}

// harness wires a daemon to a fake Tables, a stub LAPI and a log buffer, with a fixed clock.
type harness struct {
	d    *daemon
	pf   *fakeTables
	lapi *stubLAPI
	logs *bytes.Buffer
	cfg  *Config
	now  time.Time
}

var testEpoch = time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)

func newHarness(t *testing.T, replies ...lapiReply) *harness {
	t.Helper()
	h := &harness{pf: newFakeTables(), lapi: newStubLAPI(t, replies...), logs: &bytes.Buffer{}, now: testEpoch}
	h.cfg = testConfig(t, h.lapi.srv.URL+"/")
	api, err := newLAPIClient(h.cfg)
	if err != nil {
		t.Fatalf("newLAPIClient = %v", err)
	}
	h.d = newDaemon(h.cfg, slog.New(textPort(&lockedWriter{w: h.logs})), h.pf, api, func() time.Time { return h.now })
	return h
}

// textPort is the bouncer's log at level debug with no syslogd to take its lines: they go to w.
func textPort(w io.Writer) *syslogport.Handler {
	port := syslogport.CrowdSec(slog.LevelDebug, w)
	port.Socket = "no syslogd"
	return port
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.(*bytes.Buffer).String()
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func assertTable(t *testing.T, pf *fakeTables, name string, want ...string) {
	t.Helper()
	got, exists := pf.table(name)
	if !exists {
		t.Fatalf("table %s does not exist; want %v", name, want)
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("table %s = %v; want %v", name, got, want)
	}
}

// pull runs one pull synchronously, as run does on its own goroutines: fetch the stream, then finishPull.
func (d *daemon) pull(ctx context.Context) error {
	full := !d.synced
	resp, err := d.api.pull(ctx, full)
	return d.finishPull(ctx, full, resp, err)
}

// sendUsage closes the usage window and posts it synchronously, as run does on its own goroutines.
func (d *daemon) sendUsage(ctx context.Context) {
	body, err := d.usageBody(ctx)
	if err != nil {
		logFiltered(d.log, d.cfg.APIKey, slog.LevelWarn, "usage metrics not sent: {err}", "err", err)
		return
	}
	d.finishUsage(d.api.postUsage(ctx, body))
}
