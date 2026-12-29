package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// fakeUpdate is a #!/bin/sh program standing in for the Outpost's update program (--update-cmd). It keeps its last stdin
// request, its pid and one line per run in its directory, writes a line to the log, waits until the file "release" exists,
// reports the file "result" (when there is one) on fd 3 and exits with the status in the file "status" (0 without one).
type fakeUpdate struct {
	t    *testing.T
	dir  string
	path string
}

func newFakeUpdate(t *testing.T) *fakeUpdate {
	t.Helper()
	f := &fakeUpdate{t: t, dir: t.TempDir()}
	f.path = filepath.Join(f.dir, "update.sh")
	script := "#!/bin/sh\nD='" + f.dir + "'\n" + `cat > "$D/req"
echo $$ > "$D/pid"
echo run >> "$D/runs"
echo "update program started"
while [ ! -e "$D/release" ]; do sleep 0.05; done
if [ -f "$D/result" ]; then cat "$D/result" >&3; fi
echo "update program done"
exit $(cat "$D/status" 2>/dev/null || echo 0)
`
	if err := os.WriteFile(f.path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fakeUpdate) release() {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "release"), nil, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// exit makes the program end with status.
func (f *fakeUpdate) exit(status int) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "status"), []byte(strconv.Itoa(status)), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fakeUpdate) result(s string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, "result"), []byte(s), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// request is the JSON the program's last run read on its stdin.
func (f *fakeUpdate) request() string {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "req"))
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

func (f *fakeUpdate) runs() int {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "runs"))
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return strings.Count(string(b), "\n")
}

func (f *fakeUpdate) pid() int {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "pid"))
	if err != nil {
		f.t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		f.t.Fatal(err)
	}
	return pid
}

// heldQuarters is the scheduler loop's timer in a test: the loop waits on fire, which a test sends to when it wants the
// quarter hour to come, and armed counts the waits the loop began.
type heldQuarters struct {
	armed atomic.Int32
	fire  chan time.Time
}

// holdQuarters keeps the scheduler loop of the Core the test starts next from ever seeing a quarter-hour boundary of the real
// clock: a scheduled Update starting under a test would turn a manual or retry request into a conflict.
func holdQuarters(t *testing.T) *heldQuarters {
	t.Helper()
	q := &heldQuarters{fire: make(chan time.Time)}
	prev := quarterTimer
	quarterTimer = func(time.Duration) <-chan time.Time { q.armed.Add(1); return q.fire }
	t.Cleanup(func() { quarterTimer = prev }) // runs after the Core's own cleanup (it was registered first)
	return q
}

func startUpdateCoreHeld(t *testing.T) (*runningCore, *fakeUpdate, *heldQuarters) {
	t.Helper()
	q := holdQuarters(t)
	f := newFakeUpdate(t)
	return startCore(t, scratchDir(t), "--update-cmd", f.path), f, q
}

func startUpdateCore(t *testing.T) (*runningCore, *fakeUpdate) {
	t.Helper()
	c, f, _ := startUpdateCoreHeld(t)
	return c, f
}

type updateView struct {
	Running bool `json:"running"`
	Update  *struct {
		Trigger       string `json:"trigger"`
		Scope         string `json:"scope"`
		ForceParse    bool   `json:"forceParse"`
		ForceDownload string `json:"forceDownload"`
		StartedAt     int64  `json:"startedAt"`
		FinishedAt    *int64 `json:"finishedAt"`
		Result        string `json:"result"`
	} `json:"update"`
	Log  string `json:"log"`
	Next string `json:"next"` // an opaque cursor: a JSON string
}

// getUpdate reads the Update from the cursor after ("": no after parameter, from the start).
func (c *runningCore) getUpdate(after string) updateView {
	c.t.Helper()
	body := `{}`
	if after != "" {
		body = fmt.Sprintf(`{"after":%q}`, after)
	}
	got := c.post("GetUpdate", body)
	var v updateView
	if got.status != http.StatusOK || json.Unmarshal(got.body, &v) != nil {
		c.t.Fatalf("GetUpdate = %d %s", got.status, got.body)
	}
	return v
}

// waitLog waits until the log, read from the cursor after, holds text.
func (c *runningCore) waitLog(after string, text string) updateView {
	c.t.Helper()
	var v updateView
	waitFor(c.t, func() bool { v = c.getUpdate(after); return strings.Contains(v.Log, text) })
	return v
}

// waitFinished waits until the last Update is one of trigger that has ended. A terminal publication can precede worker unlock;
// until the unlock the Update shows running, and the next poll reconciles it.
func (c *runningCore) waitFinished(trigger string) updateView {
	c.t.Helper()
	var v updateView
	waitFor(c.t, func() bool {
		got := c.post("GetUpdate", `{}`)
		if got.status == http.StatusServiceUnavailable {
			return false
		}
		if got.status != http.StatusOK || json.Unmarshal(got.body, &v) != nil {
			c.t.Fatalf("GetUpdate = %d %s", got.status, got.body)
		}
		return !v.Running && v.Update != nil && v.Update.Trigger == trigger
	})
	return v
}

func sameJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad expectation %s: %v", want, err)
	}
	gb, _ := json.Marshal(g)
	wb, _ := json.Marshal(w)
	if !bytes.Equal(gb, wb) {
		t.Errorf("JSON:\n have %s\n want %s", gb, wb)
	}
}

// scheduleFixture initializes the settings with one hourly feed and a Blacklist provider with a category: the schedule model
// has the feed, extra:dcc and extra:bl.
const scheduleFixture = `{"requestId":"init","settings":{
"feeds/ipv4":{"feeds":[{"id":"` + feed1ID + `","name":"Feed1","updateFrequency":"01hour","url":"https://example.org/f.txt"}],
  "groups":[{"name":"Alpha","action":"Deny_Inbound","entries":[{"ref":"` + feed1ID + `"}]}]},
"feeds/dnsbl":{"groups":[{"name":"Prov","action":"unbound","entries":[{"kind":"category","ref":"prov/cat1"}]}]},
"schedule":{"categoryUpdates":true,"categoryFrequency":"Weekly","categoryProviders":[{"id":"prov","title":"Prov","selected":true}]}}}`

func (c *runningCore) initialize() {
	c.t.Helper()
	if got := c.post("InitializeSettings", scheduleFixture); got.status != http.StatusOK {
		c.t.Fatalf("InitializeSettings = %d %s", got.status, got.body)
	}
}

func TestTheUpdateMethodsAnswerUnavailableWithoutUpdateCmd(t *testing.T) {
	c := startCore(t, scratchDir(t))
	for name, body := range map[string]string{"StartUpdate": `{"requestId":"r1","trigger":"apply"}`, "GetUpdate": `{}`, "GetSchedule": `{}`,
		"ResetFeedFailures": `{"requestId":"f1"}`} {
		got := c.post(name, body)
		wantError(t, got, http.StatusServiceUnavailable, codeUnavailable)
		if !bytes.Contains(got.body, []byte("start it with --update-cmd")) {
			t.Errorf("%s = %s, want the message to name --update-cmd", name, got.body)
		}
	}
}

func TestAManualUpdateRunsTheProgramAndGetUpdateShowsIt(t *testing.T) {
	c, f := startUpdateCore(t)
	wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`)

	wantJSON(t, c.post("StartUpdate", `{"requestId":"m1","trigger":"manual","scope":"dnsbl","forceParse":true}`), http.StatusOK, `{}`)
	v := c.waitLog("", "update program started")
	if !v.Running || v.Update == nil || v.Update.Trigger != "manual" || v.Update.Scope != "dnsbl" || !v.Update.ForceParse || v.Update.ForceDownload != "none" ||
		v.Update.StartedAt <= 0 || v.Update.FinishedAt != nil || v.Update.Result != "" {
		t.Errorf("GetUpdate while it runs = %+v, want it running with its trigger, scope and force and no end", v)
	}
	sameJSON(t, f.request(), `{"version":1,"trigger":"manual","scope":"dnsbl","force":"parse"}`)

	f.release()
	end := c.waitFinished("manual")
	if end.Update.FinishedAt == nil || end.Update.Result != "success" || end.Log != "update program started\nupdate program done\n" {
		t.Errorf("GetUpdate after it ended = %+v, want a success with the program's whole output", end)
	}
	if got := c.getUpdate(""); got.Update == nil || got.Update.Trigger != "manual" {
		t.Errorf("the finished Update is not readable until the next one: %+v", got)
	}
}

// Another holder of the lifetime lock (an admission before its worker publishes, a recovery) leaves the
// receipt on disk the previous Update's, already recorded: GetUpdate shows it ended rather than stopping the page (issue #4517).
func TestGetUpdateWhileTheLockIsHeldOverARecordedReceiptShowsItEnded(t *testing.T) {
	c, _ := startUpdateCore(t)
	logPath := filepath.Join(c.state, "update.log")
	receipt := `{"version":1,"nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":"/bin/true",` +
		`"request":{"trigger":"manual","scope":"both","force":"both"},"startedAt":100,"finishedAt":200,"exitCode":0,"settled":true,` +
		`"result":{"outcomes":null,"attempted":null,"geoipReady":null}}`
	if err := os.WriteFile(logPath+".status", []byte(receipt), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(logPath+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}

	got := c.post("GetUpdate", `{}`)
	var view updateView
	if got.status != http.StatusOK || json.Unmarshal(got.body, &view) != nil || view.Running || view.Update == nil ||
		view.Update.StartedAt != 100 || view.Update.FinishedAt == nil || *view.Update.FinishedAt != 200 || view.Update.Result != "success" ||
		!view.Update.ForceParse || view.Update.ForceDownload != "scheduled" { // the receipt of a version before the two settings (issue #5906)
		t.Errorf("GetUpdate while the lock is held over a recorded receipt = %d %s, want it ended in success, both settings forced", got.status, got.body)
	}
}

// A worker that died before publishing completion, after Core started, is salvaged by GetUpdate: the poll shows it ended in
// failure instead of answering unavailable until the next Update (issue #4517).
func TestGetUpdateSalvagesAWorkerThatDiedBeforeCompletion(t *testing.T) {
	c, _ := startUpdateCore(t)
	logPath := filepath.Join(c.state, "update.log")
	receipt := `{"version":1,"nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","path":"/bin/true",` +
		`"request":{"trigger":"manual","scope":"both","force":"none"},"startedAt":100}`
	if err := os.WriteFile(logPath+".status", []byte(receipt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath+".result", []byte(`{"version":1,"outcomes":{"`+feed1+`":"success"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := c.post("GetUpdate", `{}`)
	var view updateView
	if got.status != http.StatusOK || json.Unmarshal(got.body, &view) != nil || view.Running || view.Update == nil ||
		view.Update.StartedAt != 100 || view.Update.FinishedAt == nil || view.Update.Result != "failed" {
		t.Errorf("GetUpdate after a worker died before completion = %d %s, want it ended in failure", got.status, got.body)
	}
}

// Polls from several pages at once, each reading the view while another records the released receipt, all see the view: one
// poll's recovery never finds the lock taken by another poll's read (issue #4517).
func TestConcurrentGetUpdatesOfAReleasedReceiptAllShowTheView(t *testing.T) {
	for round := 0; round < 50; round++ {
		t.Run(strconv.Itoa(round), func(t *testing.T) {
			c, _ := startUpdateCore(t)
			writeUnsettledReceipt(t, filepath.Join(c.state, "update.log"))
			var polls []<-chan reply
			for i := 0; i < 16; i++ {
				polls = append(polls, c.postAsync("GetUpdate", `{}`))
			}
			for _, poll := range polls {
				got := <-poll
				var view updateView
				if got.status != http.StatusOK || json.Unmarshal(got.body, &view) != nil || view.Update == nil ||
					(!view.Running && (view.Update.FinishedAt == nil || view.Update.Result != "success")) {
					t.Fatalf("a concurrent GetUpdate of a released receipt = %d %s, want the view", got.status, got.body)
				}
			}
		})
	}
}

// Scenario Outline: the two force settings (issue #5906)
// WHEN a manual Update is asked for with forceParse and forceDownload THEN the program gets the force and the reach they mean, and
// GetUpdate shows the settings as they were given.
func TestAManualUpdateTakesForceParseAndForceDownload(t *testing.T) {
	for _, tc := range []struct {
		parse                  bool
		download, force, reach string
	}{
		{false, "none", "none", ""}, {true, "none", "parse", ""},
		{false, "scheduled", "download", ""}, {true, "scheduled", "both", ""},
		{false, "feeds", "download", `,"reach":"feeds"`}, {true, "feeds", "both", `,"reach":"feeds"`},
		{false, "all", "download", `,"reach":"all"`}, {true, "all", "both", `,"reach":"all"`},
	} {
		t.Run(fmt.Sprintf("%s, parse %v", tc.download, tc.parse), func(t *testing.T) {
			c, f := startUpdateCore(t)
			f.release()
			wantJSON(t, c.post("StartUpdate", fmt.Sprintf(`{"requestId":"f1","trigger":"manual","scope":"ip","forceParse":%v,"forceDownload":%q}`,
				tc.parse, tc.download)), http.StatusOK, `{}`)
			if v := c.waitFinished("manual"); v.Update.ForceParse != tc.parse || v.Update.ForceDownload != tc.download {
				t.Errorf("GetUpdate = %+v, want forceParse %v and forceDownload %s", v.Update, tc.parse, tc.download)
			}
			sameJSON(t, f.request(), fmt.Sprintf(`{"version":1,"trigger":"manual","scope":"ip","force":%q%s}`, tc.force, tc.reach))
		})
	}
}

func TestAManualUpdateDefaultsToBothScopesAndNoForce(t *testing.T) {
	c, f := startUpdateCore(t)
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"d1","trigger":"manual"}`), http.StatusOK, `{}`)
	if v := c.waitFinished("manual"); v.Update.Scope != "both" || v.Update.ForceParse || v.Update.ForceDownload != "none" {
		t.Errorf("GetUpdate = %+v, want scope both and force none", v)
	}
	sameJSON(t, f.request(), `{"version":1,"trigger":"manual","scope":"both","force":"none"}`)
}

func TestASecondStartWhileAnUpdateRunsIsAConflictAndARepeatedRequestIDReplays(t *testing.T) {
	c, f := startUpdateCore(t)
	first := `{"requestId":"s1","trigger":"manual"}`
	wantJSON(t, c.post("StartUpdate", first), http.StatusOK, `{}`)
	c.waitLog("", "update program started")

	refused := c.post("StartUpdate", `{"requestId":"s2","trigger":"manual"}`)
	wantError(t, refused, http.StatusConflict, codeConflict)
	if !bytes.Contains(refused.body, []byte(`"an Update is running"`)) { // the whole message: the Outpost compares it (PFB_UPDATE_RUNNING)
		t.Errorf("the refusal = %s, want its message to be: an Update is running", refused.body)
	}
	// the first request's own answer, not the 409 a second run of the method would give
	wantJSON(t, c.post("StartUpdate", first), http.StatusOK, `{}`)
	if n := f.runs(); n != 1 {
		t.Errorf("the program ran %d times, want 1", n)
	}
	f.release()
	c.waitFinished("manual")
	if n := f.runs(); n != 1 {
		t.Errorf("the program ran %d times after the Update ended, want 1", n)
	}
}

func TestStartUpdateRefusesWhatItCannotRun(t *testing.T) {
	c, f := startUpdateCore(t)
	for i, tc := range []struct {
		params string
		fields []string
	}{
		{`"x":1`, []string{"x"}},
		{``, []string{"trigger"}},
		{`"trigger":"nosuch"`, []string{"trigger"}},
		{`"trigger":"scheduled"`, []string{"trigger"}}, // Core's own trigger, never asked for
		{`"trigger":"manual","scope":"all","forceDownload":"always"`, []string{"scope", "forceDownload"}},
		{`"trigger":"manual","forceParse":"yes"`, []string{"forceParse"}},
		{`"trigger":"manual","force":"none"`, []string{"force"}},
		{`"trigger":"manual","scope":""`, []string{"scope"}},
		{`"trigger":"manual","scope":5`, []string{"scope"}},
		{`"trigger":"apply","scope":"ip"`, []string{"scope"}},
		{`"trigger":"apply","forceParse":false`, []string{"forceParse"}},
		{`"trigger":"retry","scope":"ip","forceDownload":"none"`, []string{"scope", "forceDownload"}},
	} {
		params := tc.params
		if params != "" {
			params = "," + params
		}
		body := fmt.Sprintf(`{"requestId":"bad%d"%s}`, i, params)
		wantError(t, c.post("StartUpdate", body), http.StatusBadRequest, codeInvalidArgument, tc.fields...)
	}
	if n := f.runs(); n != 0 {
		t.Errorf("the program ran %d times for requests that were refused, want 0", n)
	}
	wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`)
}

func TestGetUpdateAfterNextReturnsOnlyTheNewBytes(t *testing.T) {
	c, f := startUpdateCore(t)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"p1","trigger":"apply"}`), http.StatusOK, `{}`)
	first := c.waitLog("", "update program started")
	if first.Log != "update program started\n" || first.Next == "" || strings.Trim(first.Next, "0123456789") != "" {
		t.Fatalf("GetUpdate = %+v, want the first line and a next that is a decimal string", first)
	}
	f.release()
	c.waitFinished("apply")
	rest := c.getUpdate(first.Next)
	if rest.Log != "update program done\n" || rest.Next == first.Next {
		t.Errorf("GetUpdate after %s = %+v, want only the line written since, and a later next", first.Next, rest)
	}
	if end := c.getUpdate(rest.Next); end.Log != "" || end.Next != rest.Next {
		t.Errorf("GetUpdate at the end = %+v, want no bytes and the same next", end)
	}
	for _, from := range []string{"", "0"} { // absent and zero both read from the start
		if all := c.getUpdate(from); all.Log != "update program started\nupdate program done\n" || all.Next != rest.Next {
			t.Errorf("GetUpdate after %q = %+v, want the whole log and the same end", from, all)
		}
	}
}

func TestGetUpdateRefusesAnAfterThatIsNotADecimalString(t *testing.T) {
	c, _ := startUpdateCore(t)
	for _, after := range []string{`"-1"`, `"abc"`, `""`, `"1.5"`, `"+1"`, `" 1"`, `"0x10"`, `"99999999999999999999"`, `0`, `5`, `null`, `[]`} {
		body := `{"after":` + after + `}`
		if after == "null" { // an explicit null is no cursor: it reads like an absent one, the Go decoding of a JSON null
			wantJSON(t, c.post("GetUpdate", body), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`)
			continue
		}
		wantError(t, c.post("GetUpdate", body), http.StatusBadRequest, codeInvalidArgument, "after")
	}
}

// A cursor carries which Update it belongs to: one from an earlier Update reads the next Update's log from its start, where a
// bare offset would skip what the new Update wrote under it.
func TestACursorOfAnEarlierUpdateReadsTheNextUpdateFromItsStart(t *testing.T) {
	c, f := startUpdateCore(t)
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"c1","trigger":"apply"}`), http.StatusOK, `{}`)
	first := c.waitFinished("apply")
	raw, err := os.ReadFile(filepath.Join(c.state, "update.log.status"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		FinishedAt *int64 `json:"finishedAt"`
		Settled    bool   `json:"settled"`
		LogGen     int64  `json:"logGen"`
	}
	if err := json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(c.state, "update.log.lock"), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	flockErr := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if flockErr == nil {
		_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	}
	_ = lock.Close()
	t.Logf("after completed view: receipt finished=%v settled=%t LogGen=%d operation flock probe=%v",
		receipt.FinishedAt, receipt.Settled, receipt.LogGen, flockErr)
	if first.Log != "update program started\nupdate program done\n" {
		t.Fatalf("the first Update's log = %q", first.Log)
	}
	secondStart := c.post("StartUpdate", `{"requestId":"c2","trigger":"manual"}`)
	if secondStart.status != http.StatusOK {
		t.Fatalf("StartUpdate after completed GetUpdate = %d %s; prior receipt settled=%t, operation flock=%v",
			secondStart.status, secondStart.body, receipt.Settled, flockErr)
	}
	sameJSON(t, string(secondStart.body), `{}`)
	second := c.waitFinished("manual")
	if second.Log != first.Log || second.Next == first.Next {
		t.Fatalf("the second Update's view = %+v, want the same text under a cursor of its own (first %+v)", second, first)
	}
	if got := c.getUpdate(first.Next); got.Log != second.Log || got.Next != second.Next {
		t.Errorf("GetUpdate after the first Update's last cursor = %+v, want the second Update from its start (%+v)", got, second)
	}
}

func TestApplyAndRetryRunWithTheRequestTheProgramReads(t *testing.T) {
	c, f := startUpdateCore(t)
	c.initialize()
	f.release()

	wantJSON(t, c.post("StartUpdate", `{"requestId":"a1","trigger":"apply"}`), http.StatusOK, `{}`)
	c.waitFinished("apply")
	sameJSON(t, f.request(), `{"version":1,"trigger":"apply","scope":"both","force":"none"}`)

	wantJSON(t, c.post("StartUpdate", `{"requestId":"r1","trigger":"retry"}`), http.StatusOK, `{}`)
	c.waitFinished("retry")
	var req struct {
		Version int      `json:"version"`
		Trigger string   `json:"trigger"`
		Scope   string   `json:"scope"`
		Force   string   `json:"force"`
		Feeds   []string `json:"feeds"`
	}
	if err := json.Unmarshal([]byte(f.request()), &req); err != nil {
		t.Fatal(err)
	}
	if req.Version != 1 || req.Trigger != "retry" || req.Scope != "both" || req.Force != "none" || !slices.Equal(req.Feeds, []string{feed1}) {
		t.Errorf("the retry's request = %s, want trigger retry, scope both, force none and the pending feed Feed1", f.request())
	}
}

func TestGetScheduleAnswersTheViewOfTheCurrentSettings(t *testing.T) {
	c, _ := startUpdateCore(t)
	wantError(t, c.post("GetSchedule", `{}`), http.StatusServiceUnavailable, codeUnavailable) // no settings yet
	c.initialize()

	type entry struct {
		LastRun int64 `json:"lastRun"`
		NextDue int64 `json:"nextDue"`
	}
	view := func() (v struct {
		Scheduled bool             `json:"scheduled"`
		Feeds     *entry           `json:"feeds"`
		Extras    map[string]entry `json:"extras"`
	}) {
		t.Helper()
		got := c.post("GetSchedule", `{}`)
		if got.status != http.StatusOK || json.Unmarshal(got.body, &v) != nil {
			t.Fatalf("GetSchedule = %d %s", got.status, got.body)
		}
		return v
	}
	v := view()
	if !v.Scheduled || v.Feeds == nil || v.Feeds.NextDue <= 0 || v.Extras["extra:dcc"].NextDue <= 0 || v.Extras["extra:bl"].NextDue <= 0 || len(v.Extras) != 2 {
		t.Errorf("GetSchedule = %+v, want scheduled, the feeds' entry and both Extras with a next due time", v)
	}
	wantError(t, c.post("GetSchedule", `{"x":1}`), http.StatusBadRequest, codeInvalidArgument, "x")

	// the settings are read as they are now: a save moves the view with no notice to the scheduler
	if got := c.post("SaveSettings", `{"requestId":"off","changes":{"schedule":{"scheduledUpdates":false}}}`); got.status != http.StatusOK {
		t.Fatalf("SaveSettings = %d %s", got.status, got.body)
	}
	if v := view(); v.Scheduled || v.Feeds != nil {
		t.Errorf("GetSchedule after scheduled updates were turned off = %+v, want not scheduled and no feeds' entry", v)
	}
}

func TestAnUpdatesOutcomesAreRecordedInTheStateDirectory(t *testing.T) {
	c, f := startUpdateCore(t)
	c.initialize()
	f.result(`{"version":1,"outcomes":{"` + feed1 + `":"success"},"attempted":["` + feed1 + `"],"geoipReady":true}`)
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"o1","trigger":"retry"}`), http.StatusOK, `{}`)
	c.waitFinished("retry")

	state, err := os.ReadFile(filepath.Join(c.state, "schedule_state.json"))
	if err != nil || !bytes.Contains(state, []byte(feed1)) {
		t.Fatalf("schedule_state.json in the state directory = %q (%v), want it to hold the feed", state, err)
	}
	if _, err := os.Stat(filepath.Join(c.state, "update.log")); err != nil {
		t.Errorf("update.log is not in the state directory: %v", err)
	}
	var v struct {
		Feeds *struct {
			LastRun int64 `json:"lastRun"`
		} `json:"feeds"`
	}
	if got := c.post("GetSchedule", `{}`); json.Unmarshal(got.body, &v) != nil || v.Feeds == nil || v.Feeds.LastRun <= 0 {
		t.Errorf("GetSchedule = %s, want the feeds' last run to be the Update that reported success", got.body)
	}
}

func TestGetScheduleAnswersEachFeedsLastSuccessfulCheck(t *testing.T) {
	c, f := startUpdateCore(t)
	c.initialize()
	lastSuccess := func() map[string]int64 {
		t.Helper()
		var v struct {
			Last map[string]int64 `json:"lastSuccessfulCheck"`
		}
		got := c.post("GetSchedule", `{}`)
		if got.status != http.StatusOK || json.Unmarshal(got.body, &v) != nil || v.Last == nil {
			t.Fatalf("GetSchedule = %d %s, want an object lastSuccessfulCheck", got.status, got.body)
		}
		return v.Last
	}
	if got := lastSuccess(); len(got) != 0 {
		t.Fatalf("lastSuccessfulCheck before any Update = %v, want none", got)
	}

	f.result(`{"version":1,"outcomes":{"` + feed1 + `":"success"},"attempted":["` + feed1 + `"],"geoipReady":true}`)
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"s1","trigger":"retry"}`), http.StatusOK, `{}`)
	c.waitFinished("retry")

	if got := lastSuccess(); got[feed1] <= 0 || len(got) != 1 {
		t.Errorf("lastSuccessfulCheck after the Update that reported the feed's success = %v, want only Feed1 with a time", got)
	}
}

func TestStoppingCoreEndsObservationButLeavesTheWorkerRunning(t *testing.T) {
	c, f := startUpdateCore(t)
	wantJSON(t, c.post("StartUpdate", `{"requestId":"k1","trigger":"manual"}`), http.StatusOK, `{}`)
	c.waitLog("", "update program started")
	pid := f.pid()

	if code := c.stop(); code != 0 {
		t.Fatalf("run = %d after the stop during an Update, want 0; stderr:\n%s", code, c.stderr.String())
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("the independent update program %d did not survive Core shutdown: %v", pid, err)
	}
	if n := f.runs(); n != 1 {
		t.Fatalf("program starts after Core shutdown = %d; want one", n)
	}
	f.release()
	var terminal struct {
		FinishedAt *int64 `json:"finishedAt"`
		ExitCode   *int   `json:"exitCode"`
		Failure    string `json:"failure"`
	}
	status := filepath.Join(c.state, "update.log.status")
	waitFor(t, func() bool {
		b, err := os.ReadFile(status)
		return err == nil && json.Unmarshal(b, &terminal) == nil && terminal.FinishedAt != nil
	})
	if terminal.ExitCode == nil || *terminal.ExitCode != 0 || terminal.Failure != "" {
		t.Errorf("worker receipt after Core shutdown = %+v; want successful terminal status", terminal)
	}
	if n := f.runs(); n != 1 {
		t.Errorf("program starts after worker completion = %d; want one", n)
	}
}

func TestARetryWhoseModelCannotBeBuiltIsUnavailableAndStartsNothing(t *testing.T) {
	c, f := startUpdateCore(t) // the settings are not initialized: there is no schedule model
	retry := c.post("StartUpdate", `{"requestId":"u1","trigger":"retry"}`)
	wantError(t, retry, http.StatusServiceUnavailable, codeUnavailable)
	if !bytes.Contains(retry.body, []byte("not initialized")) {
		t.Errorf("the refusal = %s, want it to give the reason", retry.body)
	}
	wantError(t, c.post("GetSchedule", `{}`), http.StatusServiceUnavailable, codeUnavailable)
	if n := f.runs(); n != 0 {
		t.Errorf("the program ran %d times for a retry that could not be planned, want 0", n)
	}
	wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`)

	// an apply plans nothing, so it needs no model
	f.release()
	wantJSON(t, c.post("StartUpdate", `{"requestId":"u2","trigger":"apply"}`), http.StatusOK, `{}`)
	c.waitFinished("apply")
}

func TestTheSchedulerLoopWaitsOnItsTimerAndStartsNothingUntilItFires(t *testing.T) {
	c, f, q := startUpdateCoreHeld(t)
	c.initialize() // the feed is due at any time
	f.release()
	waitFor(t, func() bool { return q.armed.Load() > 0 }) // the loop waits on the timer the test holds
	for range 3 {
		c.post("GetSchedule", `{}`)
	}
	if n := f.runs(); n != 0 {
		t.Errorf("the update program ran %d times while the quarter hour was held, want 0", n)
	}
	wantJSON(t, c.post("GetUpdate", `{}`), http.StatusOK, `{"running":false,"update":null,"log":"","next":"0"}`)
}

func TestTheSchedulerLoopStartsAScheduledUpdateWhenItsTimerFires(t *testing.T) {
	c, f, q := startUpdateCoreHeld(t)
	c.initialize()
	f.release()
	waitFor(t, func() bool { return q.armed.Load() == 1 })
	select {
	case q.fire <- time.Now():
	case <-time.After(watchdog):
		t.Fatalf("STUCK: the scheduler loop did not take the quarter hour within the %v watchdog", watchdog)
	}
	c.waitFinished("scheduled")
	var req struct {
		Trigger string   `json:"trigger"`
		Feeds   []string `json:"feeds"`
	}
	if err := json.Unmarshal([]byte(f.request()), &req); err != nil {
		t.Fatal(err)
	}
	if req.Trigger != "scheduled" || !slices.Equal(req.Feeds, []string{feed1}) {
		t.Errorf("the scheduled Update's request = %s, want trigger scheduled and the due feed Feed1", f.request())
	}
	waitFor(t, func() bool { return q.armed.Load() == 2 }) // the loop waits for the next one
	if n := f.runs(); n != 1 {
		t.Errorf("the program ran %d times for one quarter hour, want 1", n)
	}
}

// issue #4257 (owner, 2026-11-26, decision 3 on #3977): "Clear Failed Downloads" resets the Core Updater's per-feed retry
// count, kept in updater.json for the local day, so the next Update fetches a cleared feed instead of skipping it.
func TestResetFeedFailuresClearsEveryCountAndKeepsTheRestOfTheState(t *testing.T) {
	c, _ := startUpdateCore(t)
	path := filepath.Join(c.state, "updater.json")
	if err := os.WriteFile(path, []byte(`{"pendingFeeds":["P"],"failuresDay":"2026-11-26","failures":{"A":3,"B":2}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	wantJSON(t, c.post("ResetFeedFailures", `{"requestId":"f1"}`), http.StatusOK, `{}`)
	sameJSON(t, string(mustRead(t, path)), `{"pendingFeeds":["P"]}`)
}

func TestResetFeedFailuresWithoutAStateWritesNone(t *testing.T) {
	c, _ := startUpdateCore(t)
	wantJSON(t, c.post("ResetFeedFailures", `{"requestId":"f1"}`), http.StatusOK, `{}`)
	for _, name := range []string{"updater.json", "updater.json.lock"} {
		if _, err := os.Stat(filepath.Join(c.state, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s after a reset of no state: %v, want none written", name, err)
		}
	}
}

func TestResetFeedFailuresWhileAnUpdateRunsIsNotRefusedAndResetsTheCounts(t *testing.T) {
	c, f := startUpdateCore(t)
	path := filepath.Join(c.state, "updater.json")
	if err := os.WriteFile(path, []byte(`{"pendingFeeds":[],"failuresDay":"2026-11-26","failures":{"A":3}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wantJSON(t, c.post("StartUpdate", `{"requestId":"s1","trigger":"manual"}`), http.StatusOK, `{}`)
	c.waitLog("", "update program started")

	// owner, 2026-11-26: a click during an Update is no failure to refuse; the Update adds only its own failures at its end
	wantJSON(t, c.post("ResetFeedFailures", `{"requestId":"f1"}`), http.StatusOK, `{}`)
	sameJSON(t, string(mustRead(t, path)), `{"pendingFeeds":[]}`)
	f.release()
	c.waitFinished("manual")
}
