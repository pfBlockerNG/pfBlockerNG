//go:build linux

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/zeebo/xxh3"
)

// stamp is the clock of every apply test: the DNSBL statistics rows carry it.
var stamp = time.Date(2026, 12, 17, 9, 30, 0, 0, time.UTC)

// published is one resource a fake Core holds: its current generation and body, and the applied baseline a delta starts
// from ("" for none).
type published struct{ gen, body, baseGen, baseBody string }

// fakeCore serves the Core API methods the apply calls (docs/misc/core-api-protocol.md "Resources", "DNS statistics") from
// res, and records every call.
type fakeCore struct {
	mu          sync.Mutex
	res         map[string]published
	unavailable map[string]bool                    // ids whose GetResources item is the unavailable error
	bodyDown    map[string]bool                    // ids whose GetResourceBody answers unavailable (503)
	pruneOnce   map[string]bool                    // ids whose first GetResourceBody answers not_found, as a body a publish pruned
	tamper      func(id, part, body string) string // changes a body as it is served
	statsCode   string                             // when set, SaveDNSBLStats answers this error code (503 for unavailable, 500 for another)
	pruneAlways map[string]bool                    // ids whose every GetResourceBody answers not_found
	bodyCode    map[string]string                  // ids whose GetResourceBody answers this error code (400)
	textType    string                             // when set, the Content-Type of every part served
	announce    map[string]bool                    // ids whose part is announced far longer than it is and then cut short
	chunked     map[string]bool                    // ids whose part is streamed with no Content-Length
	garbled     map[string]bool                    // ids whose GetResources item is of the wrong shape
	cutShort    map[string]bool                    // ids whose GetResourceBody error reply ends before its Content-Length
	notText     map[string]bool                    // ids whose delta parts come as application/octet-stream
	hold        chan struct{}                      // when set, a call of holdOn (GetResources when empty) waits for it to close
	holdOn      string
	held        chan struct{} // closed when a call starts waiting on hold
	calls       []coreCall
}

type coreCall struct {
	method string
	params map[string]json.RawMessage
}

func xxh128(body string) string {
	h := xxh3.New128()
	_, _ = h.Write([]byte(body))
	return hex.EncodeToString(h.Sum(nil))
}

func lines(body string) int { return strings.Count(body, "\n") }

// diff is the lines of a not in b, each compared whole.
func diff(a, b string) string {
	in := map[string]bool{}
	for l := range strings.Lines(b) {
		in[l] = true
	}
	var out strings.Builder
	for l := range strings.Lines(a) {
		if !in[l] {
			out.WriteString(l)
		}
	}
	return out.String()
}

func envelope(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"code":%q,"message":%q}}`, code, "the fake Core says "+code)
}

func (c *fakeCore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method := strings.TrimPrefix(r.URL.Path, "/v1/")
	var params map[string]json.RawMessage
	if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&params) != nil {
		envelope(w, 400, "invalid_argument")
		return
	}
	c.mu.Lock()
	hold, held, on := c.hold, c.held, cmp.Or(c.holdOn, "GetResources")
	c.mu.Unlock()
	if hold != nil && method == on {
		close(held)
		<-hold
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, coreCall{method, params})
	text := func(k string) string {
		var s string
		_ = json.Unmarshal(params[k], &s)
		return s
	}
	switch method {
	case "GetResources":
		var asked map[string]struct{ Generation, Digest string }
		if json.Unmarshal(params["resources"], &asked) != nil || len(asked) > 16 {
			envelope(w, 400, "invalid_argument")
			return
		}
		items := map[string]any{}
		for id, cur := range asked {
			p, ok := c.res[id]
			switch {
			case c.garbled[id]:
				items[id] = map[string]any{"kind": "full", "generation": "1", "entries": "x"}
			case c.unavailable[id]:
				items[id] = map[string]any{"error": map[string]string{"code": "unavailable", "message": "unreadable"}}
			case !ok:
				items[id] = map[string]any{"error": map[string]string{"code": "not_found", "message": "no such resource"}}
			case cur.Generation == p.gen && cur.Digest == xxh128(p.body):
				items[id] = map[string]any{"kind": "unchanged", "generation": p.gen}
			case p.baseGen != "" && cur.Generation == p.baseGen && cur.Digest == xxh128(p.baseBody):
				items[id] = map[string]any{"kind": "delta", "generation": p.gen, "from": p.baseGen, "digest": xxh128(p.body),
					"entries": lines(p.body), "metadata": map[string]any{}, "addEntries": lines(diff(p.body, p.baseBody)),
					"removeEntries": lines(diff(p.baseBody, p.body))}
			default:
				items[id] = map[string]any{"kind": "full", "generation": p.gen, "digest": xxh128(p.body), "entries": lines(p.body),
					"metadata": map[string]any{}}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"resources": items})
	case "GetResourceBody":
		id, gen, part, from := text("id"), text("generation"), text("part"), text("from")
		p, ok := c.res[id]
		var body string
		switch {
		case c.cutShort[id]:
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = buf.WriteString("HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"error\"")
				_ = buf.Flush()
				_ = conn.Close()
			}
			return
		case c.bodyDown[id]:
			envelope(w, 503, "unavailable")
			return
		case c.bodyCode[id] != "":
			envelope(w, 400, c.bodyCode[id])
			return
		case c.pruneAlways[id]:
			envelope(w, 404, "not_found")
			return
		case c.announce[id]:
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100000\r\n\r\n192.0.2.1\n")
				_ = buf.Flush()
				_ = conn.Close()
			}
			return
		case c.pruneOnce[id]:
			delete(c.pruneOnce, id)
			envelope(w, 404, "not_found")
			return
		case ok && part == "members" && gen == p.gen:
			body = p.body
		case ok && part == "members" && gen == p.baseGen && p.baseGen != "":
			body = p.baseBody
		case ok && part == "add" && gen == p.gen && from == p.baseGen && p.baseGen != "":
			body = diff(p.body, p.baseBody)
		case ok && part == "remove" && gen == p.gen && from == p.baseGen && p.baseGen != "":
			body = diff(p.baseBody, p.body)
		default:
			envelope(w, 404, "not_found")
			return
		}
		if c.tamper != nil {
			body = c.tamper(id, part, body)
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if c.notText[id] && part != "members" {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		if c.textType != "" {
			w.Header().Set("Content-Type", c.textType)
		}
		if c.chunked[id] {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
		}
		_, _ = w.Write([]byte(body))
	case "SaveDNSBLStats":
		if c.statsCode != "" {
			envelope(w, map[bool]int{true: 503, false: 500}[c.statsCode == "unavailable"], c.statsCode)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("{}"))
	default:
		envelope(w, 404, "not_found")
	}
}

// called is the calls of method, in order.
func (c *fakeCore) called(method string) []map[string]json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]json.RawMessage
	for _, call := range c.calls {
		if call.method == method {
			out = append(out, call.params)
		}
	}
	return out
}

// sent is every cursor the apply sent for id with GetResources, as JSON.
func (c *fakeCore) sent(id string) []string {
	var out []string
	for _, p := range c.called("GetResources") {
		var asked map[string]json.RawMessage
		_ = json.Unmarshal(p["resources"], &asked)
		if raw, ok := asked[id]; ok {
			out = append(out, string(raw))
		}
	}
	return out
}

// parts is every part the apply asked GetResourceBody for, as "id part".
func (c *fakeCore) parts() []string {
	var out []string
	for _, p := range c.called("GetResourceBody") {
		var id, part string
		_ = json.Unmarshal(p["id"], &id)
		_ = json.Unmarshal(p["part"], &part)
		out = append(out, id+" "+part)
	}
	return out
}

// applyRig is an Outpost with a fake nft and a fake Core API, serving at a socket of its own.
type applyRig struct {
	dir  string
	s    *server
	nft  *fakeNft
	core *fakeCore
	dial func() *net.UnixConn
}

// serve serves c's API at a fresh socket and returns its path.
func (c *fakeCore) serve(t *testing.T) string {
	t.Helper()
	sockDir, err := os.MkdirTemp("", "core") // short: a socket path is at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	api := filepath.Join(sockDir, "api.sock")
	ln, err := net.Listen("unix", api)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: c}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return api
}

func newFakeCore() *fakeCore {
	return &fakeCore{res: map[string]published{}, unavailable: map[string]bool{}, bodyDown: map[string]bool{}, pruneOnce: map[string]bool{},
		garbled: map[string]bool{}, cutShort: map[string]bool{}, notText: map[string]bool{}, pruneAlways: map[string]bool{},
		bodyCode: map[string]string{}, announce: map[string]bool{}, chunked: map[string]bool{}}
}

// newApplyRig makes the rig; setup, when not nil, runs before the Outpost serves, so nothing it sets races with it.
func newApplyRig(t *testing.T, setup func(r *applyRig)) *applyRig {
	t.Helper()
	dir := t.TempDir()
	s, f := newTestServer(t, dir)
	core := newFakeCore()
	s.core = core.serve(t)
	s.now = func() time.Time { return stamp }
	r := &applyRig{dir: dir, s: s, nft: f, core: core}
	if setup != nil {
		setup(r)
	}
	r.dial = listening(t, s)
	return r
}

// with runs f under the fake's lock: a test changes what Core serves only through it.
func (c *fakeCore) with(f func(c *fakeCore)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f(c)
}

// count is the calls Core got.
func (c *fakeCore) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.calls)
}

// write puts a set file and its cursor in place, as an earlier apply left them.
func (r *applyRig) write(t *testing.T, id, set, gen, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, set), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cursors := map[string]json.RawMessage{}
	if raw, err := os.ReadFile(filepath.Join(r.dir, ".cursors.json")); err == nil {
		var doc struct{ Resources map[string]json.RawMessage }
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		cursors = doc.Resources
	}
	cursors[id] = json.RawMessage(cursorJSON(gen, body))
	raw, _ := json.Marshal(map[string]any{"schema": 1, "resources": cursors})
	if err := os.WriteFile(filepath.Join(r.dir, ".cursors.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// cursor is the cursor file's entry for id, as JSON ("" for none).
func (r *applyRig) cursor(t *testing.T, id string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(r.dir, ".cursors.json"))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Schema    int
		Resources map[string]json.RawMessage
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Schema != 1 {
		t.Fatalf("the cursor file %s is not of schema 1: %v", raw, err)
	}
	return string(doc.Resources[id])
}

func cursorJSON(gen, body string) string {
	return fmt.Sprintf(`{"generation":%q,"digest":%q,"entries":%d}`, gen, xxh128(body), lines(body))
}

// applied is one apply job's end: its outcome, its result file and what it wrote to the Update log.
type applied struct {
	outcome   link.Outcome
	err       error // the outcome did not read
	line, log string
}

func tempFile(t *testing.T, name, content string) *os.File {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(t.TempDir(), name), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if _, err := f.WriteString(content); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	return f
}

// running is an apply job under way: its control channel, and its end once it comes.
type running struct {
	ctrl *net.UnixConn
	end  chan applied
}

// start sends the apply job with request as its stdin, as Core's stand-in does: fds 0 the request, 1 and 2 the Update log,
// 3 the result file. Its outcome is read as soon as it comes, so a test waiting for a step sees an apply that ended first.
func (r *applyRig) start(t *testing.T, request string) *running {
	t.Helper()
	return startApply(t, r.dial, request)
}

// startApply is applyRig.start on the Outpost dial reaches.
func startApply(t *testing.T, dial func() *net.UnixConn, request string) *running {
	t.Helper()
	in, log, result := tempFile(t, "stdin", request), tempFile(t, "update.log", ""), tempFile(t, "result", "")
	ctrl, err := link.Start(dial(), link.Job{Name: "apply"}, []*os.File{in, log, log, result})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })
	run := &running{ctrl, make(chan applied, 1)}
	go func() {
		var a applied
		a.err = json.NewDecoder(ctrl).Decode(&a.outcome)
		line, _ := os.ReadFile(result.Name())
		logged, _ := os.ReadFile(log.Name())
		a.line, a.log = string(line), string(logged)
		run.end <- a
	}()
	return run
}

// wait is the apply's end.
func (run *running) wait(t *testing.T) applied {
	t.Helper()
	select {
	case a := <-run.end:
		if a.err != nil {
			t.Fatalf("the apply's outcome: %v", a.err)
		}
		return a
	case <-time.After(readWait): // fails a stuck apply only
		t.Fatal("STUCK: the apply did not end")
	}
	return applied{}
}

// reach waits for step, failing at once with the apply's outcome when the apply ends first.
func (run *running) reach(t *testing.T, step <-chan struct{}) {
	t.Helper()
	select {
	case <-step:
	case a := <-run.end:
		t.Fatalf("the apply ended before the step the test waits for: %+v, %v\nresult: %s\nlog:\n%s", a.outcome, a.err, a.line, a.log)
	case <-time.After(readWait): // fails a stuck apply only
		t.Fatal("STUCK: the apply did not reach the step the test waits for")
	}
}

func (r *applyRig) apply(t *testing.T, request string) applied {
	t.Helper()
	return r.start(t, request).wait(t)
}

func wantExit(t *testing.T, a applied, exit int) {
	t.Helper()
	if a.outcome != (link.Outcome{Exit: exit}) {
		t.Fatalf("the apply's outcome = %+v; want exit %d\nresult: %s\nlog:\n%s", a.outcome, exit, a.line, a.log)
	}
}

func wantLine(t *testing.T, a applied, line string) {
	t.Helper()
	if a.line != line+"\n" {
		t.Fatalf("the result line =\n%s\nwant\n%s\nlog:\n%s", a.line, line, a.log)
	}
}

func set(id string, gen string) string {
	return fmt.Sprintf(`{"id":%q,"generation":%q,"action":"deny","direction":["ingress"],"entries":1}`, id, gen)
}

func request(trigger string, resources []string, extra string) string {
	return `{"version":2,"trigger":"` + trigger + `","resources":[` + strings.Join(resources, ",") + `]` + extra + `}`
}

const abuse, abuseSet = "ip-set/Abuse/ipv4", "pfB_Abuse_v4"

// The Outpost's digest is Core's, which PHP's hash('xxh128') wrote first: the empty body's and a two-member body's, from the
// feed-fetch parity fixtures.
func TestTheApplyDigestIsTheXXH128CoreAndPHPWrite(t *testing.T) {
	for body, want := range map[string]string{"": "99aa06d3014798d86001c324468d497f", "1.2.3.4\n5.6.7.8\n": "3a37adf6991862f9608d33aceb0fbd96"} {
		if got := digestOf([]byte(body)); got != want {
			t.Errorf("digestOf(%q) = %s; want %s", body, got, want)
		}
	}
}

// A request the apply does not take is refused whole: exit 2, the validator's reason in the Update log, no result line,
// nothing asked of Core.
func TestAnApplyRefusesARequestOfAnotherVersion(t *testing.T) {
	r := newApplyRig(t, nil)
	a := r.apply(t, `{"version":1,"trigger":"apply"}`)
	wantExit(t, a, 2)
	if a.line != "" || !strings.Contains(a.log, "the request is not of version 2") || r.core.count() != 0 {
		t.Fatalf("a refused request wrote %q, logged %q and called Core %d times; want no line, its reason, no call", a.line, a.log, r.core.count())
	}
}

// Scenario: a set the Outpost never loaded. Given Core publishes generation 42 of ip-set/Abuse/ipv4, when the apply runs,
// then it asks with no cursor, loads the full body into the set's file and refills the set whole, records the cursor, and
// reports the resource applied and its alias changed.
func TestAnApplyLoadsAFullBodyAndRecordsItsCursor(t *testing.T) {
	r := newApplyRig(t, nil)
	body := "192.0.2.0/24\n198.51.100.7\n"
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: body} })
	if _, ok := fileOf(t, r.dir, abuseSet); ok {
		t.Fatal("the set file exists before the apply")
	}
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/Abuse/ipv4":"42"},"changedAliases":["pfB_Abuse_v4"],"ipChanged":true,"dnsblChanged":false}`)
	if got := r.core.sent(abuse); !slices.Equal(got, []string{"{}"}) {
		t.Errorf("the cursors sent = %v; want none ({})", got)
	}
	if got, _ := fileOf(t, r.dir, abuseSet); got != body {
		t.Errorf("the set file = %q; want %q", got, body)
	}
	if got := r.nft.ran(); !slices.Equal(got, []string{"flush set inet andaru pfB_Abuse_v4\nadd element inet andaru pfB_Abuse_v4 { 192.0.2.0/24, 198.51.100.7 }\n"}) {
		t.Errorf("nft ran %q; want one flush and add of the body", got)
	}
	if got := r.cursor(t, abuse); got != cursorJSON("42", body) {
		t.Errorf("the cursor = %s; want %s", got, cursorJSON("42", body))
	}
}

// A body newer than the request's generation is loaded and its cursor recorded, but the resource is not reported applied:
// Core asks for it again.
func TestAnApplyReportsOnlyTheGenerationItWasAskedFor(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "43", body: "192.0.2.1\n"} })
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"changedAliases":["pfB_Abuse_v4"],"ipChanged":true,"dnsblChanged":false}`)
	if got := r.cursor(t, abuse); got != cursorJSON("43", "192.0.2.1\n") {
		t.Errorf("the cursor = %s; want generation 43's", got)
	}
}

// Scenario: a set at its cursor. Given the set file is the body of generation 41 and Core holds 42 with 41 as its
// baseline, when the apply runs, then it sends the cursor, fetches only the delta's parts, merges them into the file and
// refills the set from the merged body.
func TestAnApplyMergesADeltaIntoTheSetFile(t *testing.T) {
	r := newApplyRig(t, nil)
	old, now := "192.0.2.1\n192.0.2.2\n", "192.0.2.2\n192.0.2.3\n"
	r.write(t, abuse, abuseSet, "41", old)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: now, baseGen: "41", baseBody: old} })
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/Abuse/ipv4":"42"},"changedAliases":["pfB_Abuse_v4"],"ipChanged":false,"dnsblChanged":false}`)
	if got, want := r.core.sent(abuse), []string{fmt.Sprintf(`{"generation":"41","digest":%q}`, xxh128(old))}; !slices.Equal(got, want) {
		t.Errorf("the cursors sent = %v; want %v", got, want)
	}
	if got := r.core.parts(); !slices.Equal(got, []string{abuse + " add", abuse + " remove"}) {
		t.Errorf("the parts fetched = %v; want the delta's add and remove only", got)
	}
	if got, _ := fileOf(t, r.dir, abuseSet); got != now {
		t.Errorf("the set file = %q; want %q", got, now)
	}
	if got := r.cursor(t, abuse); got != cursorJSON("42", now) {
		t.Errorf("the cursor = %s; want %s", got, cursorJSON("42", now))
	}
}

// A set file that is not the body its cursor records (edited, or written after a crash) sends no cursor, so Core answers
// the full body. So does a cursor file that does not read.
func TestAnApplySendsNoCursorForASetFileThatIsNotItsBody(t *testing.T) {
	for name, spoil := range map[string]func(r *applyRig){
		"edited set file": func(r *applyRig) {
			_ = os.WriteFile(filepath.Join(r.dir, abuseSet), []byte("192.0.2.9\n"), 0o644)
		},
		"unreadable cursor file": func(r *applyRig) {
			_ = os.WriteFile(filepath.Join(r.dir, ".cursors.json"), []byte("{not json"), 0o600)
		},
		"a cursor file holding an entry that is no cursor": func(r *applyRig) {
			raw, _ := os.ReadFile(filepath.Join(r.dir, ".cursors.json"))
			raw = bytes.Replace(raw, []byte(`}}`), []byte(`},"ip-set/Bad/ipv4":{"generation":"x","digest":"","entries":-1}}`), 1)
			_ = os.WriteFile(filepath.Join(r.dir, ".cursors.json"), raw, 0o600)
		},
		"a cursor file that is a symbolic link": func(r *applyRig) {
			path := filepath.Join(r.dir, ".cursors.json")
			if err := os.Rename(path, path+".real"); err != nil {
				panic(err)
			}
			if err := os.Symlink(path+".real", path); err != nil {
				panic(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			old, now := "192.0.2.1\n", "192.0.2.3\n"
			r.write(t, abuse, abuseSet, "41", old)
			spoil(r)
			r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: now, baseGen: "41", baseBody: old} })
			a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
			wantExit(t, a, 0)
			if got := r.core.sent(abuse); !slices.Equal(got, []string{"{}"}) {
				t.Errorf("the cursors sent = %v; want none ({})", got)
			}
			if got := r.core.parts(); !slices.Equal(got, []string{abuse + " members"}) {
				t.Errorf("the parts fetched = %v; want the full body", got)
			}
			if got, _ := fileOf(t, r.dir, abuseSet); got != now {
				t.Errorf("the set file = %q; want %q", got, now)
			}
		})
	}
}

// An unchanged set is applied without fetching or refilling anything; the request's generation is echoed as it was sent
// ("042" is generation 42).
func TestAnApplyLeavesAnUnchangedSetAlone(t *testing.T) {
	r := newApplyRig(t, nil)
	body := "192.0.2.1\n"
	r.write(t, abuse, abuseSet, "42", body)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: body} })
	a := r.apply(t, request("scheduled", []string{set(abuse, "042")}, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/Abuse/ipv4":"042"},"ipChanged":false,"dnsblChanged":false}`)
	if len(r.nft.ran()) != 0 || len(r.core.parts()) != 0 {
		t.Errorf("an unchanged set ran nft %q and fetched %v; want neither", r.nft.ran(), r.core.parts())
	}
}

// The geo-catalog is reported applied at the request's generation; nothing is fetched for it (owner ruling, #4829).
func TestAnApplyReportsTheGeoCatalogAppliedWithoutFetchingIt(t *testing.T) {
	r := newApplyRig(t, nil)
	a := r.apply(t, request("scheduled", []string{`{"id":"geo-catalog","generation":"3"}`}, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"geo-catalog":"3"},"ipChanged":false,"dnsblChanged":false}`)
	if r.core.count() != 0 {
		t.Errorf("the apply called Core %d times for the geo-catalog; want none", r.core.count())
	}
}

// A requested id Core no longer has fails, at the apply stage as on pfSense, and stays pending: its set file and cursor
// are left as they were.
func TestAnApplyFailsAResourceCoreNoLongerHas(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, abuse, abuseSet, "41", "192.0.2.1\n")
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.HasPrefix(a.line, `{"version":2,"ipChanged":false,"dnsblChanged":false,"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"`) {
		t.Fatalf("the result line = %s; want the resource failed at the apply stage", a.line)
	}
	if got, _ := fileOf(t, r.dir, abuseSet); got != "192.0.2.1\n" || r.cursor(t, abuse) != cursorJSON("41", "192.0.2.1\n") {
		t.Errorf("the set file %q and cursor %s changed; want both as they were", got, r.cursor(t, abuse))
	}
}

// Core not serving defers the apply (exit 75) with no result line and nothing changed, even when another set was already
// fetched: every body is fetched before any set changes.
func TestAnApplyDefersWhenCoreDoesNotServe(t *testing.T) {
	other, otherSet := "ip-set/Other/ipv4", "pfB_Other_v4"
	for name, down := range map[string]func(r *applyRig){
		"no Core at the socket":          func(r *applyRig) { r.s.core = filepath.Join(r.dir, "no.sock") },
		"a body Core cannot serve (503)": func(r *applyRig) { r.core.bodyDown[other] = true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, down)
			r.write(t, abuse, abuseSet, "41", "192.0.2.1\n")
			r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.2\n"} })
			r.core.with(func(c *fakeCore) { c.res[other] = published{gen: "7", body: "198.51.100.1\n"} })
			a := r.apply(t, request("scheduled", []string{set(abuse, "42"), set(other, "7")}, ""))
			wantExit(t, a, 75)
			if a.line != "" || len(r.nft.ran()) != 0 {
				t.Fatalf("a deferred apply wrote %q and ran nft %q; want neither", a.line, r.nft.ran())
			}
			if got, _ := fileOf(t, r.dir, abuseSet); got != "192.0.2.1\n" || r.cursor(t, abuse) != cursorJSON("41", "192.0.2.1\n") {
				t.Errorf("a deferred apply changed %s: file %q, cursor %s", abuseSet, got, r.cursor(t, abuse))
			}
			if _, ok := fileOf(t, r.dir, otherSet); ok {
				t.Errorf("a deferred apply wrote %s", otherSet)
			}
		})
	}
}

// ipChanged means what it means on pfSense, that the firewall's rules changed (issue #5113). A set is new when no apply has
// loaded it (it has no cursor), whatever its file says. The tests beside this one pin the plain cases: a new set, new
// contents, a removal and a reload.
func TestAnApplyReportsIPChangedForASetNoApplyHasLoaded(t *testing.T) {
	const dnsblip, dnsblipSet = "ip-set/DNSBLIP/ipv4", "pfB_DNSBLIP_v4"
	for _, tc := range []struct {
		name, id, alias, extra string
		loaded, file, refused  bool
		want                   bool
	}{
		{name: "new, with the empty file that ensure made", id: abuse, alias: abuseSet, file: true, want: true},
		{name: "loaded before, its file lost", id: abuse, alias: abuseSet, loaded: true},
		{name: "new, but nft refuses it", id: abuse, alias: abuseSet, refused: true},
		{name: "loaded before, a dnsbl Update that leaves the reload owed", id: dnsblip, alias: dnsblipSet,
			extra: `,"scope":"dnsbl","reload":true`, loaded: true, file: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			path := filepath.Join(r.dir, tc.alias)
			if tc.loaded {
				r.write(t, tc.id, tc.alias, "41", "192.0.2.1\n")
			} else if tc.file {
				if err := os.WriteFile(path, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.file {
				if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
					t.Fatal(err)
				}
			}
			exit := 0
			if tc.refused {
				exit = 1
				r.nft.mu.Lock()
				r.nft.out, r.nft.err = "Error: Could not process rule: Cannot allocate memory", errors.New("exit status 1")
				r.nft.mu.Unlock()
			}
			r.core.with(func(c *fakeCore) { c.res[tc.id] = published{gen: "42", body: "192.0.2.2\n"} })
			a := r.apply(t, request("manual", []string{set(tc.id, "42")}, tc.extra))
			wantExit(t, a, exit)
			if want := fmt.Sprintf(`"ipChanged":%t,`, tc.want); !strings.Contains(a.line, want) {
				t.Errorf("the line = %s; want it to hold %s", a.line, want)
			}
		})
	}
}

// A removal empties the set, deletes its file and forgets its cursor.
func TestAnApplyRemovesASetCoreNoLongerPublishes(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, "ip-set/Old/ipv4", "pfB_Old_v4", "5", "192.0.2.1\n")
	a := r.apply(t, request("scheduled", nil, `,"removed":["ip-set/Old/ipv4"]`))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"removed":["ip-set/Old/ipv4"],"ipChanged":true,"dnsblChanged":false}`)
	if _, ok := fileOf(t, r.dir, "pfB_Old_v4"); ok {
		t.Error("the removed set's file is still there")
	}
	if got := r.nft.ran(); !slices.Equal(got, []string{"flush set inet andaru pfB_Old_v4\n"}) {
		t.Errorf("nft ran %q; want the set flushed", got)
	}
	if got := r.cursor(t, "ip-set/Old/ipv4"); got != "" {
		t.Errorf("the removed set's cursor = %s; want none", got)
	}
}

// A refill nft refuses fails its resource with nft's reason; the set file and the cursor keep the old body, so the next
// apply fetches the change again.
func TestAnApplyFailsASetNftRefuses(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, abuse, abuseSet, "41", "192.0.2.1\n")
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.2\n"} })
	r.nft.mu.Lock()
	r.nft.out, r.nft.err = "Error: Could not process rule: Cannot allocate memory", errors.New("exit status 1")
	r.nft.mu.Unlock()
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"nft: exit status 1: Error: Could not process rule: Cannot allocate memory"}]`) ||
		strings.Contains(a.line, `"applied"`) || strings.Contains(a.line, `"changedAliases"`) {
		t.Fatalf("the result line = %s; want the resource failed with nft's reason, nothing applied or changed", a.line)
	}
	if got, _ := fileOf(t, r.dir, abuseSet); got != "192.0.2.1\n" || r.cursor(t, abuse) != cursorJSON("41", "192.0.2.1\n") {
		t.Errorf("a refused refill changed the file (%q) or the cursor (%s)", got, r.cursor(t, abuse))
	}
}

// A body with a line that is not a member of the set's family in its one spelling fails the resource at the fetch stage,
// and nothing changes. So does one out of byte order or with a line twice, or one that is not the digest Core named.
func TestAnApplyFailsABodyThatIsNotCanonical(t *testing.T) {
	// each case: what Core publishes (its count and digest), and the bytes it sends
	for name, c := range map[string]struct{ published, wire string }{
		"host bits":       {"10.0.0.1/8\n", "10.0.0.1/8\n"},
		"another family":  {"2001:db8::1\n", "2001:db8::1\n"},
		"out of order":    {"192.0.2.1\n192.0.2.2\n", "192.0.2.2\n192.0.2.1\n"},
		"duplicated":      {"192.0.2.1\n192.0.2.2\n", "192.0.2.1\n192.0.2.1\n192.0.2.2\n"},
		"another digest":  {"192.0.2.5\n", "192.0.2.1\n"},
		"no last newline": {"192.0.2.1\n", "192.0.2.1"},
		// the count and digest Core names fit these bytes: only the order check refuses them
		"out of order, as named": {"192.0.2.2\n192.0.2.1\n", "192.0.2.2\n192.0.2.1\n"},
		"duplicated, as named":   {"192.0.2.1\n192.0.2.1\n", "192.0.2.1\n192.0.2.1\n"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			r.core.with(func(fc *fakeCore) {
				fc.res[abuse] = published{gen: "42", body: c.published}
				fc.tamper = func(_, _, _ string) string { return c.wire }
			})
			a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
			wantExit(t, a, 1)
			if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"fetch"`) || len(r.nft.ran()) != 0 {
				t.Fatalf("the result line = %s, nft ran %q; want the resource failed at fetch, no refill", a.line, r.nft.ran())
			}
			if strings.Contains(a.line, "refused") {
				t.Errorf("the result line = %s; a body from Core is not a refused request", a.line)
			}
			if want := map[string]string{"no last newline": "does not end in a newline", "out of order, as named": "byte order",
				"duplicated, as named": "byte order"}[name]; !strings.Contains(a.line, want) {
				t.Errorf("the result line = %s; want it to say %q", a.line, want)
			}
			if _, ok := fileOf(t, r.dir, abuseSet); ok || r.cursor(t, abuse) != "" {
				t.Error("a refused body left a set file or a cursor")
			}
		})
	}
}

// A delta whose merge is not the body Core described is discarded and the full body applied instead; a body a publish
// pruned under the apply is asked for again once.
func TestAnApplyRecoversFromADeltaThatDoesNotFitAndFromAPrunedBody(t *testing.T) {
	old, now := "192.0.2.1\n192.0.2.2\n", "192.0.2.2\n192.0.2.3\n"
	for name, spoil := range map[string]func(c *fakeCore){
		"a delta that does not merge to the digest": func(c *fakeCore) {
			c.tamper = func(_, part, body string) string {
				if part == "add" {
					return "192.0.2.4\n"
				}
				return body
			}
		},
		"a pruned body": func(c *fakeCore) { c.pruneOnce[abuse] = true },
	} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			r.write(t, abuse, abuseSet, "41", old)
			r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: now, baseGen: "41", baseBody: old} })
			r.core.with(spoil)
			a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
			wantExit(t, a, 0)
			if got, _ := fileOf(t, r.dir, abuseSet); got != now || r.cursor(t, abuse) != cursorJSON("42", now) {
				t.Errorf("the set file = %q, cursor %s; want generation 42's body and cursor", got, r.cursor(t, abuse))
			}
		})
	}
}

// The DNSBL statistics go to Core with SaveDNSBLStats: each group Core published as DNSBL_<name>, its count and the
// apply's time; configured null, as the Outpost has no settings to prove a deletion from, and no built-in row.
func TestAnApplySavesTheDNSBLStatistics(t *testing.T) {
	r := newApplyRig(t, nil)
	dnsbl := `,"dnsbl":{"generation":"88","groups":[{"name":"Ads","entries":120,"changed":true},{"name":"Malware","entries":0,"changed":false}]}`
	a := r.apply(t, request("scheduled", nil, dnsbl))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"ipChanged":false,"dnsblChanged":true}`)
	calls := r.core.called("SaveDNSBLStats")
	if len(calls) != 1 {
		t.Fatalf("SaveDNSBLStats was called %d times; want once", len(calls))
	}
	p := calls[0]
	var id string
	if json.Unmarshal(p["requestId"], &id) != nil || len(id) == 0 || len(id) > 128 || strings.ContainsAny(id, " \t") {
		t.Errorf("requestId = %s; want 1 to 128 printable characters", p["requestId"])
	}
	want := map[string]string{
		"groups":     `[{"name":"DNSBL_Ads","timestamp":"2026-12-17 09:30:00","entries":"120"},{"name":"DNSBL_Malware","timestamp":"2026-12-17 09:30:00","entries":"0"}]`,
		"active":     `["DNSBL_Ads","DNSBL_Malware"]`,
		"configured": `null`,
	}
	for k, v := range want {
		if string(p[k]) != v {
			t.Errorf("SaveDNSBLStats %s = %s; want %s", k, p[k], v)
		}
	}
	if len(p) != 4 {
		t.Errorf("SaveDNSBLStats params = %v; want requestId, groups, active and configured only", p)
	}
}

// Statistics Core cannot save fail the apply (exit 1); an ip Update saves none.
func TestAnApplyFailsWhenTheStatisticsAreNotSavedAndSavesNoneForAnIPUpdate(t *testing.T) {
	dnsbl := `,"dnsbl":{"generation":"88","groups":[{"name":"Ads","entries":1,"changed":false}]}`
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.statsCode = "internal" })
	wantExit(t, r.apply(t, request("scheduled", nil, dnsbl)), 1)

	r = newApplyRig(t, nil)
	a := r.apply(t, request("manual", nil, `,"scope":"ip"`+dnsbl))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"ipChanged":false}`)
	if n := len(r.core.called("SaveDNSBLStats")); n != 0 {
		t.Errorf("an ip Update called SaveDNSBLStats %d times; want none", n)
	}
}

// Outside the apply window the apply loads nothing and reports nothing; Core's issues go to the Update log only.
func TestAnApplyOutsideTheWindowLoadsNothingAndLogsCoresIssues(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	issues := `,"issues":[{"resource":"feed/ipv4:Foo_v4","stage":"download","code":"curl_incomplete","message":"the transfer\nstopped"}]`
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, `,"pendingOutsideWindow":true`+issues))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2}`)
	if r.core.count() != 0 || len(r.nft.ran()) != 0 {
		t.Errorf("an apply outside the window called Core %d times and ran nft %q; want neither", r.core.count(), r.nft.ran())
	}
	if !strings.Contains(a.log, "feed/ipv4:Foo_v4 download curl_incomplete: the transfer stopped") {
		t.Errorf("the Update log = %q; want Core's issue on it", a.log)
	}
}

// A dnsbl Update applies DNSBLIP's sets alone.
func TestADNSBLApplyLoadsOnlyDNSBLIPsSets(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	r.core.with(func(c *fakeCore) { c.res["ip-set/DNSBLIP/ipv4"] = published{gen: "9", body: "10.10.10.1\n"} })
	a := r.apply(t, request("manual", []string{set(abuse, "42"), set("ip-set/DNSBLIP/ipv4", "9")}, `,"scope":"dnsbl"`))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/DNSBLIP/ipv4":"9"},"changedAliases":["pfB_DNSBLIP_v4"],"ipChanged":true,"dnsblChanged":false}`)
	if got := r.core.sent(abuse); len(got) != 0 {
		t.Errorf("a dnsbl Update asked for %s: %v", abuse, got)
	}
}

// pfBlockerNG switched off: Core's request names no resource and no removal, and the set files are left alone.
func TestAnApplyWithPfBlockerNGOffLeavesTheSetFilesAlone(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, abuse, abuseSet, "41", "192.0.2.1\n")
	a := r.apply(t, request("apply", nil, ""))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"ipChanged":false,"dnsblChanged":false}`)
	if got, ok := fileOf(t, r.dir, abuseSet); !ok || got != "192.0.2.1\n" || len(r.nft.ran()) != 0 {
		t.Errorf("the set file = %q (%v), nft ran %q; want the file untouched and no refill", got, ok, r.nft.ran())
	}
}

// A request that asks for the reload an earlier apply did not launch refills every set from its full body, cursors
// ignored, and says whether every refill succeeded. Without one, reloadLaunched is never written (the other tests).
func TestAnApplyAskedToReloadRefillsEverySetFromItsFullBody(t *testing.T) {
	r := newApplyRig(t, nil)
	body := "192.0.2.1\n"
	r.write(t, abuse, abuseSet, "42", body)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: body} })
	a := r.apply(t, request("apply", []string{set(abuse, "42")}, `,"reload":true`))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/Abuse/ipv4":"42"},"changedAliases":["pfB_Abuse_v4"],"ipChanged":true,"dnsblChanged":false,"reloadLaunched":true}`)
	if got := r.core.sent(abuse); !slices.Equal(got, []string{"{}"}) {
		t.Errorf("the cursors sent = %v; want none: a reload refills from the full body", got)
	}
	if len(r.nft.ran()) != 1 {
		t.Errorf("nft ran %q; want the set refilled", r.nft.ran())
	}
}

// A reload with a refill that fails is not launched: every resource the apply would report applied fails instead.
func TestAnApplyWhoseReloadFailsReportsItNotLaunched(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	r.core.with(func(c *fakeCore) { c.res["ip-set/Bad/ipv4"] = published{gen: "1", body: "192.0.2.9\n"} })
	r.nft.mu.Lock()
	r.nft.before = func([]string) {
		r.nft.mu.Lock()
		defer r.nft.mu.Unlock()
		if len(r.nft.scripts) == 1 { // the second refill
			r.nft.out, r.nft.err = "Error: Could not process rule: No buffer space available", errors.New("exit status 1")
		}
	}
	r.nft.mu.Unlock()
	a := r.apply(t, request("apply", []string{set(abuse, "42"), set("ip-set/Bad/ipv4", "1")}, `,"reload":true`))
	wantExit(t, a, 1)
	for _, want := range []string{`"reloadLaunched":false`, `{"id":"ip-set/Abuse/ipv4","stage":"apply","message":"the firewall reload could not be launched"}`,
		`{"id":"ip-set/Bad/ipv4","stage":"apply"`} {
		if !strings.Contains(a.line, want) {
			t.Errorf("the result line = %s; want %s in it", a.line, want)
		}
	}
	if strings.Contains(a.line, `"applied"`) {
		t.Errorf("the result line = %s; want nothing applied", a.line)
	}
}

// More than 16 sets are asked for in calls of at most 16, the bound of GetResources.
func TestAnApplyAsksForAtMost16ResourcesAtATime(t *testing.T) {
	r := newApplyRig(t, nil)
	var sets []string
	for i := range 17 {
		id := "ip-set/G" + strconv.Itoa(i) + "/ipv4"
		r.core.with(func(c *fakeCore) { c.res[id] = published{gen: "1", body: fmt.Sprintf("192.0.2.%d\n", i)} })
		sets = append(sets, set(id, "1"))
	}
	a := r.apply(t, request("scheduled", sets, ""))
	wantExit(t, a, 0)
	if n := len(r.core.called("GetResources")); n != 2 {
		t.Errorf("GetResources was called %d times; want 2", n)
	}
}

// Core's TERM stops the apply: the refill in progress is cancelled, and the result line still says what happened.
func TestAnApplyStoppedByCoreStillWritesItsResult(t *testing.T) {
	inNft := make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) {
		r.s.nft = func(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
			close(inNft)
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, ""))
	run.reach(t, inNft)
	if _, err := run.ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	a := run.wait(t)
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply"`) {
		t.Fatalf("the result line = %q; want the resource failed", a.line)
	}
	if _, ok := fileOf(t, r.dir, abuseSet); ok || r.cursor(t, abuse) != "" {
		t.Error("a stopped refill left a set file or a cursor")
	}
}

// Scenario: a reload owed, and a resource that fails before its refill. Given the request asks for the reload and Core no
// longer has one of its sets, when every refill the apply tries succeeds, then the reload is launched and the other set is
// applied: one failing resource does not hold the reload owed.
func TestAReloadIsLaunchedWhenEveryRefillTriedSucceeded(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	a := r.apply(t, request("apply", []string{set(abuse, "42"), set("ip-set/Gone/ipv4", "3")}, `,"reload":true`))
	wantExit(t, a, 1)
	for _, want := range []string{`"applied":{"ip-set/Abuse/ipv4":"42"}`, `"reloadLaunched":true`, `{"id":"ip-set/Gone/ipv4","stage":"apply"`} {
		if !strings.Contains(a.line, want) {
			t.Errorf("the result line = %s; want %s in it", a.line, want)
		}
	}
}

// One item of the wrong shape fails its own resource only: the others of the same call are applied.
func TestAGarbledItemFailsOnlyItsOwnResource(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.res["ip-set/Bad/ipv4"] = published{gen: "1", body: "192.0.2.9\n"}
		c.garbled["ip-set/Bad/ipv4"] = true
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42"), set("ip-set/Bad/ipv4", "1")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"applied":{"ip-set/Abuse/ipv4":"42"}`) || !strings.Contains(a.line, `"failed":[{"id":"ip-set/Bad/ipv4","stage":"fetch"`) {
		t.Fatalf("the result line = %s; want Abuse applied and Bad failed at fetch", a.line)
	}
}

// An item Core cannot serve, before its generation is known, fails its resource at fetch: it does not defer the apply.
func TestAnItemCoreCannotServeFailsWithoutDeferring(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.unavailable[abuse] = true })
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"fetch"`) {
		t.Fatalf("the result line = %s; want the resource failed at fetch", a.line)
	}
}

// An error reply cut short is Core not serving: the apply defers, as for any reply that does not arrive whole.
func TestAnErrorReplyCutShortDefersTheApply(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.cutShort[abuse] = true
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 75)
	if a.line != "" {
		t.Fatalf("a deferred apply wrote %q", a.line)
	}
}

// A delta part that is not plain text is discarded for the full body.
func TestADeltaPartThatIsNotPlainTextFallsBackToTheFullBody(t *testing.T) {
	r := newApplyRig(t, nil)
	old, now := "192.0.2.1\n", "192.0.2.3\n"
	r.write(t, abuse, abuseSet, "41", old)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: now, baseGen: "41", baseBody: old}
		c.notText[abuse] = true
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 0)
	if got := r.core.parts(); !slices.Contains(got, abuse+" members") {
		t.Errorf("the parts fetched = %v; want the full body after the delta", got)
	}
	if got, _ := fileOf(t, r.dir, abuseSet); got != now {
		t.Errorf("the set file = %q; want %q", got, now)
	}
}

// Core's TERM while a Core API call runs stops the apply: the call fails its resource, and the line is still written,
// not a deferral.
func TestCoresTermDuringACallStillWritesTheLine(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) { r.core.hold, r.core.held = hold, held })
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, ""))
	run.reach(t, held)
	if _, err := run.ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	a := run.wait(t)
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"fetch"`) {
		t.Fatalf("the result line = %q; want the resource failed at fetch", a.line)
	}
}

// A part bound that saturates (Core naming an absurd count) still reads the part.
func TestASaturatedPartBoundStillReadsThePart(t *testing.T) {
	b, err := read(strings.NewReader("192.0.2.1\n"), bound(1<<62))
	if err != nil || string(b) != "192.0.2.1\n" {
		t.Fatalf("read with a saturated bound = %q, %v; want the part", b, err)
	}
}

// A reload Core's TERM stopped is not launched, though no refill failed: Core still owes it.
func TestAReloadStoppedByCoresTermIsNotLaunched(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) { r.core.hold, r.core.held = hold, held })
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, `,"reload":true`))
	run.reach(t, held)
	if _, err := run.ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	a := run.wait(t)
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"reloadLaunched":false`) {
		t.Fatalf("the result line = %q; want reloadLaunched false", a.line)
	}
}

// missingSet is nft's answer to a refill of a set it does not hold.
const missingSet = "/dev/stdin:1:23-30: Error: No such file or directory\n"

// An apply refills every changed set with nft and writes its file, even when an earlier refill found nft holding no such
// set: the set file is rewritten, and a reload runs nft again.
func TestAnApplyAlwaysRefillsAndWritesASetNftDidNotHold(t *testing.T) {
	r := newApplyRig(t, nil)
	r.nft.mu.Lock()
	r.nft.out, r.nft.err = missingSet, errors.New("exit status 1")
	r.nft.mu.Unlock()
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	wantExit(t, r.apply(t, request("scheduled", []string{set(abuse, "42")}, "")), 0)
	if err := os.Remove(filepath.Join(r.dir, abuseSet)); err != nil {
		t.Fatal(err)
	}
	wantExit(t, r.apply(t, request("scheduled", []string{set(abuse, "42")}, "")), 0)
	if got, _ := fileOf(t, r.dir, abuseSet); got != "192.0.2.1\n" {
		t.Errorf("the set file = %q; want it written again", got)
	}
	wantExit(t, r.apply(t, request("scheduled", []string{set(abuse, "42")}, `,"reload":true`)), 0)
	if got := len(r.nft.ran()); got != 3 {
		t.Errorf("nft ran %d times; want every apply to refill the set", got)
	}
}

// A reload Core's TERM stopped is not launched, and the apply fails though it had nothing to report.
func TestAReloadNotLaunchedFailsTheApply(t *testing.T) {
	r := newApplyRig(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var log, out bytes.Buffer
	exit := r.s.apply(ctx, strings.NewReader(request("manual", nil, `,"scope":"ip","reload":true`)), &log, &out)
	if exit != 1 || out.String() != `{"version":2,"ipChanged":true,"reloadLaunched":false}`+"\n" {
		t.Fatalf("the apply = %d, %q; want exit 1, ipChanged and the reload not launched", exit, out.String())
	}
}

// A part's Content-Type is matched as RFC 9110 says: its type and parameters case-insensitively.
func TestAPartOfAnyCaseOfPlainTextIsRead(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.textType = "Text/Plain; Charset=UTF-8"
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 0)
}

// A dnsbl Update refills only DNSBLIP's sets, so it does not launch the reload Core owes: the line leaves it unsaid.
func TestADNSBLApplyLeavesTheReloadOwed(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) { c.res["ip-set/DNSBLIP/ipv4"] = published{gen: "9", body: "10.10.10.1\n"} })
	a := r.apply(t, request("manual", []string{set("ip-set/DNSBLIP/ipv4", "9")}, `,"scope":"dnsbl","reload":true`))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"applied":{"ip-set/DNSBLIP/ipv4":"9"},"changedAliases":["pfB_DNSBLIP_v4"],"ipChanged":true,"dnsblChanged":false}`)
}

// Core no longer serving when the statistics are saved defers the apply: no set has changed yet.
func TestAnUnservedStatisticsCallDefersTheApply(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.statsCode = "unavailable"
	})
	dnsbl := `,"dnsbl":{"generation":"88","groups":[{"name":"Ads","entries":1,"changed":false}]}`
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, dnsbl))
	wantExit(t, a, deferred)
	if a.line != "" || len(r.nft.ran()) != 0 {
		t.Fatalf("the line = %q, nft ran %q; want no line and no refill", a.line, r.nft.ran())
	}
	if _, ok := fileOf(t, r.dir, abuseSet); ok {
		t.Error("a deferred apply wrote a set file")
	}
}

// Core's error code goes to the Update log quoted: a code that holds a newline cannot add a line of its own.
func TestCoresErrorCodeIsLoggedQuoted(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.bodyCode[abuse] = "bad\nforged line"
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.log, `("bad\nforged line")`) || strings.Contains(a.log, "\nforged line") {
		t.Errorf("the Update log = %q; want Core's code quoted", a.log)
	}
}

// A body pruned again after the one retry fails its resource at the apply stage, as one Core no longer has: never a loop.
func TestABodyPrunedTwiceIsAskedForOnceMoreOnly(t *testing.T) {
	r := newApplyRig(t, nil)
	r.core.with(func(c *fakeCore) {
		c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"}
		c.pruneAlways[abuse] = true
	})
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply"`) || len(r.core.parts()) != 2 {
		t.Fatalf("the result line = %s, parts asked %q; want the resource failed at apply after two asks", a.line, r.core.parts())
	}
}

// Core hanging up the control channel does not stop the apply: it runs to its end, as on pfSense.
func TestAnApplyRunsToItsEndWhenCoreHangsUp(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) { r.core.hold, r.core.held = hold, held })
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, ""))
	run.reach(t, held)
	_ = run.ctrl.Close()
	r.core.with(func(c *fakeCore) { c.hold = nil })
	close(hold)
	// the next apply runs only once the first has ended
	wantExit(t, r.apply(t, request("manual", nil, `,"scope":"ip"`)), 0)
	if got, _ := fileOf(t, r.dir, abuseSet); got != "192.0.2.1\n" {
		t.Errorf("the set file = %q; want the apply Core hung up on to have run to its end", got)
	}
}

// A tables request never waits behind an apply, and both may run at once.
func TestATablesRequestDoesNotWaitForAnApply(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) { r.core.hold, r.core.held = hold, held })
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, ""))
	run.reach(t, held)
	if err := ask(t, r.dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")); err != nil {
		t.Fatalf("a replace during an apply = %v", err)
	}
	r.core.with(func(c *fakeCore) { c.hold = nil })
	release()
	wantExit(t, run.wait(t), 0)
}

// A tables request that comes while an apply refills a set waits for the set lock, then runs (run with -race).
func TestATablesRequestWaitsForTheSetAnApplyRefills(t *testing.T) {
	inNft, goOn, waiting := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
	r := newApplyRig(t, func(r *applyRig) {
		r.s.waiting = func() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
		r.nft.before = func(args []string) {
			select {
			case <-inNft: // the tables refill
			default:
				close(inNft)
				<-goOn
			}
		}
	})
	r.nft.mu.Lock()
	r.nft.out, r.nft.err = missingSet, errors.New("exit status 1")
	r.nft.mu.Unlock()
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	run := r.start(t, request("scheduled", []string{set(abuse, "42")}, ""))
	run.reach(t, inNft)
	asked := make(chan error, 1)
	go func() { asked <- ask(t, r.dial, []string{"replace", "v4"}, []byte("192.0.2.7\n")) }()
	run.reach(t, waiting)
	close(goOn)
	wantExit(t, run.wait(t), 0)
	if err := <-asked; err != nil {
		t.Fatalf("the replace after the apply's refill = %v", err)
	}
	if got := len(r.nft.ran()); got != 2 {
		t.Errorf("nft ran %d times; want the apply's refill, then the replace", got)
	}
}

// Without --core-socket an apply job is refused, and the refusal names the flag.
func TestAnApplyIsRefusedWithoutCoresSocket(t *testing.T) {
	s, _ := newTestServer(t, t.TempDir())
	run := startApply(t, listening(t, s), request("scheduled", nil, ""))
	if a := run.wait(t); a.outcome.Exit != 126 || !strings.Contains(a.outcome.Err, "--core-socket") || a.line != "" {
		t.Fatalf("the outcome = %+v, line %q; want refused with 126 for want of --core-socket, and no line", a.outcome, a.line)
	}
}

// An apply job with data or an environment is refused.
func TestAnApplyJobWithDataIsRefused(t *testing.T) {
	r := newApplyRig(t, nil)
	for _, j := range []link.Job{{Name: "apply", Args: []string{"x"}}, {Name: "apply", Env: []string{"PFB_X=1"}}} {
		in, log, result := tempFile(t, "stdin", request("scheduled", nil, "")), tempFile(t, "log", ""), tempFile(t, "result", "")
		ctrl, err := link.Start(r.dial(), j, []*os.File{in, log, log, result})
		if err != nil {
			t.Fatal(err)
		}
		_ = ctrl.SetReadDeadline(time.Now().Add(readWait)) // fails a stuck job only
		var o link.Outcome
		if err := json.NewDecoder(ctrl).Decode(&o); err != nil || o.Exit != 126 {
			t.Errorf("the job %+v = %+v, %v; want refused with 126", j, o, err)
		}
		_ = ctrl.Close()
	}
}

// A part longer than its bound fails its resource, whether Core announces the length and breaks off or streams it.
func TestAPartOverItsBoundFails(t *testing.T) {
	for name, spoil := range map[string]func(c *fakeCore){
		"announced": func(c *fakeCore) { c.announce[abuse] = true },
		"streamed": func(c *fakeCore) {
			c.chunked[abuse] = true
			c.tamper = func(_, _, _ string) string { return strings.Repeat("192.0.2.1\n", 10) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
			r.core.with(spoil)
			a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
			wantExit(t, a, 1)
			if !strings.Contains(a.line, `"stage":"fetch","message":"GetResourceBody answered more than 65 bytes`) {
				t.Fatalf("the result line = %s; want the resource failed at fetch over its bound", a.line)
			}
		})
	}
}

// kind takes an answer only when it fits the cursor sent (PHP's pfb_outpost_reply_kind()).
func TestKindTakesOnlyAnAnswerThatFitsTheCursorSent(t *testing.T) {
	n := func(v int) *int { return &v }
	sent := &cursor{Generation: "41", Digest: xxh128("192.0.2.1\n"), Entries: 1}
	delta := func(gen, from string) answer {
		return answer{Kind: "delta", Generation: gen, From: from, Digest: xxh128(""), Entries: n(0), AddEntries: n(0),
			RemoveEntries: n(1), Metadata: json.RawMessage("{}")}
	}
	for name, c := range map[string]struct {
		it   answer
		sent *cursor
		want string
	}{
		"unchanged at the cursor's": {answer{Kind: "unchanged", Generation: "041"}, sent, "unchanged"},
		"unchanged at another":      {answer{Kind: "unchanged", Generation: "42"}, sent, ""},
		"unchanged with no cursor":  {answer{Kind: "unchanged", Generation: "41"}, nil, ""},
		"a delta from the cursor":   {delta("42", "41"), sent, "delta"},
		"a delta from another":      {delta("42", "40"), sent, ""},
		"a delta not later":         {delta("41", "41"), sent, ""},
		"a delta with no cursor":    {delta("42", "41"), nil, ""},
		"no generation":             {answer{Kind: "unchanged"}, sent, ""},
	} {
		if got := kind(c.it, c.sent); got != c.want {
			t.Errorf("%s: kind = %q; want %q", name, got, c.want)
		}
	}
}

// A removal nft refuses fails its resource and keeps its file; one of a set nft does not hold is done.
func TestAnApplyReportsARemovalNftRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		out  string
		exit int
	}{"refused": {"Error: Could not process rule: Device or resource busy\n", 1}, "not held": {missingSet, 0}} {
		t.Run(name, func(t *testing.T) {
			r := newApplyRig(t, nil)
			r.write(t, "ip-set/Old/ipv4", "pfB_Old_v4", "5", "192.0.2.1\n")
			r.nft.mu.Lock()
			r.nft.out, r.nft.err = c.out, errors.New("exit status 1")
			r.nft.mu.Unlock()
			a := r.apply(t, request("scheduled", nil, `,"removed":["ip-set/Old/ipv4"]`))
			wantExit(t, a, c.exit)
			_, kept := fileOf(t, r.dir, "pfB_Old_v4")
			if failed := strings.Contains(a.line, `"failed":[{"id":"ip-set/Old/ipv4","stage":"apply"`); failed != (c.exit == 1) || kept != (c.exit == 1) {
				t.Errorf("the result line = %s, file kept %v; want failed and kept only when nft refuses", a.line, kept)
			}
		})
	}
}

// A cursor that cannot be written fails its resource: the next apply then fetches the set again.
func TestAnApplyReportsACursorItCannotWrite(t *testing.T) {
	r := newApplyRig(t, nil)
	if err := os.Mkdir(filepath.Join(r.dir, ".cursors.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	r.core.with(func(c *fakeCore) { c.res[abuse] = published{gen: "42", body: "192.0.2.1\n"} })
	a := r.apply(t, request("scheduled", []string{set(abuse, "42")}, ""))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"failed":[{"id":"ip-set/Abuse/ipv4","stage":"apply"`) || strings.Contains(a.line, `"applied"`) {
		t.Fatalf("the result line = %s; want the resource failed, not applied", a.line)
	}
}

// A removal waits for the set lock: while the platform holds it, nft does not run.
func TestARemovalWaitsForTheSetLock(t *testing.T) {
	waiting := make(chan struct{}, 1)
	r := newApplyRig(t, func(r *applyRig) {
		r.s.waiting = func() {
			select {
			case waiting <- struct{}{}:
			default:
			}
		}
	})
	r.write(t, "ip-set/Old/ipv4", "pfB_Old_v4", "5", "192.0.2.1\n")
	lock := holdLock(t, r.dir)
	run := r.start(t, request("scheduled", nil, `,"removed":["ip-set/Old/ipv4"]`))
	run.reach(t, waiting)
	if got := r.nft.ran(); len(got) != 0 {
		t.Fatalf("nft ran %q while the platform held the lock", got)
	}
	_ = lock.Close()
	wantExit(t, run.wait(t), 0)
	if got := r.nft.ran(); len(got) != 1 {
		t.Errorf("nft ran %q; want the set flushed once the lock was free", got)
	}
}

// A dnsbl Update removes DNSBLIP's sets alone.
func TestADNSBLApplyRemovesOnlyDNSBLIPsSets(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, abuse, abuseSet, "41", "192.0.2.1\n")
	a := r.apply(t, request("manual", nil, `,"scope":"dnsbl","removed":["ip-set/Abuse/ipv4"]`))
	wantExit(t, a, 0)
	if got, ok := fileOf(t, r.dir, abuseSet); !ok || got != "192.0.2.1\n" || strings.Contains(a.line, `"removed"`) {
		t.Errorf("the set file = %q (%v), line %s; want the set kept and nothing removed", got, ok, a.line)
	}
}

// An IPv6 set takes IPv6 members.
func TestAnApplyLoadsAnIPv6Set(t *testing.T) {
	r := newApplyRig(t, nil)
	const id = "ip-set/Abuse/ipv6"
	r.core.with(func(c *fakeCore) { c.res[id] = published{gen: "7", body: "2001:db8::1\n"} })
	a := r.apply(t, request("scheduled", []string{set(id, "7")}, ""))
	wantExit(t, a, 0)
	if got, _ := fileOf(t, r.dir, "pfB_Abuse_v6"); got != "2001:db8::1\n" {
		t.Errorf("the set file = %q; want the IPv6 body", got)
	}
}

// A reload whose removal nft refuses is not launched, as one whose refill nft refuses.
func TestAReloadWithAFailedRemovalIsNotLaunched(t *testing.T) {
	r := newApplyRig(t, nil)
	r.write(t, "ip-set/Old/ipv4", "pfB_Old_v4", "5", "192.0.2.1\n")
	r.nft.mu.Lock()
	r.nft.out, r.nft.err = "Error: Could not process rule: Device or resource busy\n", errors.New("exit status 1")
	r.nft.mu.Unlock()
	a := r.apply(t, request("scheduled", nil, `,"reload":true,"removed":["ip-set/Old/ipv4"]`))
	wantExit(t, a, 1)
	if !strings.Contains(a.line, `"reloadLaunched":false`) {
		t.Fatalf("the result line = %s; want the reload not launched", a.line)
	}
}

// dnsblChanged says whether any group changed: false when none did, true when every one did.
func TestDNSBLChangedSaysWhetherAnyGroupChanged(t *testing.T) {
	for want, groups := range map[string]string{
		"false": `{"name":"Ads","entries":1,"changed":false},{"name":"Malware","entries":0,"changed":false}`,
		"true":  `{"name":"Ads","entries":1,"changed":true},{"name":"Malware","entries":0,"changed":true}`,
	} {
		r := newApplyRig(t, nil)
		a := r.apply(t, request("scheduled", nil, `,"dnsbl":{"generation":"88","groups":[`+groups+`]}`))
		wantExit(t, a, 0)
		wantLine(t, a, `{"version":2,"ipChanged":false,"dnsblChanged":`+want+`}`)
	}
}

// Core's TERM while the statistics are saved stops the apply: the statistics fail it, and the line is still written.
func TestCoresTermDuringTheStatisticsStillWritesTheLine(t *testing.T) {
	hold, held := make(chan struct{}), make(chan struct{})
	r := newApplyRig(t, func(r *applyRig) { r.core.hold, r.core.held, r.core.holdOn = hold, held, "SaveDNSBLStats" })
	release := sync.OnceFunc(func() { close(hold) })
	t.Cleanup(release)
	run := r.start(t, request("scheduled", nil, `,"dnsbl":{"generation":"88","groups":[{"name":"Ads","entries":1,"changed":true}]}`))
	run.reach(t, held)
	if _, err := run.ctrl.Write([]byte{link.Term}); err != nil {
		t.Fatal(err)
	}
	a := run.wait(t)
	wantExit(t, a, 1)
	wantLine(t, a, `{"version":2,"ipChanged":false,"dnsblChanged":true}`)
}

// A removal with no set (the geo-catalog) is reported removed, and nft does not run.
func TestARemovalWithNoSetRunsNoNft(t *testing.T) {
	r := newApplyRig(t, nil)
	a := r.apply(t, request("scheduled", nil, `,"removed":["geo-catalog"]`))
	wantExit(t, a, 0)
	wantLine(t, a, `{"version":2,"removed":["geo-catalog"],"ipChanged":false,"dnsblChanged":false}`)
	if got := r.nft.ran(); len(got) != 0 {
		t.Errorf("nft ran %q; want none", got)
	}
}

// The Outpost started with --core-socket serves the apply job.
func TestTheOutpostStartedWithCoresSocketServesTheApplyJob(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "nft") // short: a socket path is at most 107 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	jobs := filepath.Join(sockDir, "jobs")
	go run([]string{"--jobs-socket", jobs, "--core-uid", strconv.Itoa(os.Getuid()), "--set-dir", t.TempDir(),
		"--core-socket", newFakeCore().serve(t)}, io.Discard)
	var c *net.UnixConn
	for watchdog := time.Now().Add(readWait); c == nil; { // waits for the socket; the watchdog fails a stuck start only
		if c, err = net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: jobs, Net: "unixpacket"}); err != nil {
			if time.Now().After(watchdog) {
				t.Fatalf("the Outpost does not listen: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	run := startApply(t, func() *net.UnixConn { return c }, request("manual", nil, `,"scope":"ip"`))
	wantExit(t, run.wait(t), 0)
}
