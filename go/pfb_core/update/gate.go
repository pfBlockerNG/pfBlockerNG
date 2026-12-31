package update

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
)

const (
	defaultMax = 64 << 10 // the bytes of log a View returns when asked for none in particular
	offsetBits = 40       // a cursor is the Update's generation above the log offset in its low bits
	offsetMask = 1<<offsetBits - 1
	genMask    = 1<<(63-offsetBits) - 1
)

// holdWait is how old a Hold gets before Start refuses instead of waiting for it: well within the page's own wait for Core
// (PFB_CORE_PAGE_TIMEOUT, 5 s), so the page never reports a failure for an Update Core then starts.
const holdWait = 3 * time.Second

// heldError refuses an Update during a Hold older than holdWait, and a Hold during another. Callers handle it as ErrRunning; only the reason differs.
type heldError struct{}

// ErrHeld is that refusal.
var ErrHeld error = heldError{}

func (heldError) Error() string {
	return "Core is still finishing a change of its own, such as the end of a temporary unlock"
}
func (heldError) Unwrap() error { return ErrRunning }

var (
	ErrRunning = errors.New("an Update is running")
	ErrStopped = errors.New("Core is stopping")
	// ErrRecoveryRequired means a finished worker receipt is not yet in the schedule. The caller records it and retries once.
	ErrRecoveryRequired = errors.New("an Update result is waiting to be recorded")
	// ErrDeferred is what a RunFunc returns when the Update chose not to run now (Command.Run: the program's exit status 75): it
	// is not a failure, and of what it reported only Checked counts. The gate ends such an Update with the result "skipped".
	ErrDeferred = errors.New("the Update was deferred")
)

// Request is what an Update runs; the JSON is the program's stdin (with "version":1 added).
type Request struct {
	Trigger string   `json:"trigger"`         // "scheduled", "manual", "apply" or "retry"
	Scope   string   `json:"scope,omitempty"` // "ip", "dnsbl", "both"
	Force   string   `json:"force,omitempty"` // "none", "parse", "download", "both"
	Reach   string   `json:"reach,omitempty"` // of a forced download: "" the scheduled feeds, "feeds" all feeds (issue #5857), "all" the Extras too (#5906)
	Feeds   []string `json:"feeds,omitempty"`
	Extras  []string `json:"extras,omitempty"`
	// The package operation the Update runs for (StartUpdate), which its hooks see as PFB_POST_INSTALL and PFB_PKG_OP
	Lifecycle string `json:"lifecycle,omitempty"` // "install" or ""
	PkgOp     string `json:"pkgOp,omitempty"`     // "install", "upgrade", "reinstall", "delete" or ""
}

// Result is what the program reports on fd 3.
type Result struct {
	Outcomes   map[string]string `json:"outcomes"` // id -> "success" | "retry-cap-reached"
	Attempted  []string          `json:"attempted"`
	GeoIPReady *bool             `json:"geoipReady"` // nil: not reported
	// Checked are the items whose source the Update asked and got all of, whatever its trigger: a successful check, which completes no
	// occurrence and counts for a deferred Update too (issue #5886).
	Checked []string `json:"checked,omitempty"`
}

// RunFunc runs one Update, writing its progress to log (a regular file, opened for append, truncated at Start).
type RunFunc func(ctx context.Context, req Request, log *os.File) (Result, error)

// View is the state of the current or the last Update, and a chunk of its log. Next is a JSON string: a cursor passes 2^53,
// which a browser or a PHP float cannot hold exactly, at generation 8192.
type View struct {
	Running bool    `json:"running"`
	Update  *Status `json:"update"`
	Log     string  `json:"log"`
	Next    int64   `json:"next,string"`
	// PendingApply: the settings file holds a change that waits for an apply (issue #5713). The API sets it, the Gate does not.
	PendingApply bool `json:"pendingApply,omitempty"`
}

// Status is an Update's own record: it is set at Start and completed when the Update ends.
type Status struct {
	Trigger string `json:"trigger"`
	Scope   string `json:"scope,omitempty"`
	// ForceParse and ForceDownload are the request's force and reach as StartUpdate takes them.
	ForceParse    bool   `json:"forceParse"`
	ForceDownload string `json:"forceDownload"`
	StartedAt     int64  `json:"startedAt"`
	FinishedAt    *int64 `json:"finishedAt,omitempty"`
	Result        string `json:"result,omitempty"` // "success" when run returned nil, "skipped" for ErrDeferred, else "failed"
}

// ForceDownloads are StartUpdate's values of forceDownload.
var ForceDownloads = []string{"none", "scheduled", "feeds", "all"}

// SetForce sets the force and the reach that StartUpdate's two settings ask for (issue #5906). The request keeps them apart from the
// settings, so that a Core reads the receipt of an Update that an earlier version started.
func (r *Request) SetForce(parse bool, download string) {
	r.Force, r.Reach = "none", ""
	switch forced := download != "none"; {
	case forced && parse:
		r.Force = "both"
	case forced:
		r.Force = "download"
	case parse:
		r.Force = "parse"
	}
	if download != "none" && download != "scheduled" {
		r.Reach = download
	}
}

// status is the record of an Update of r that started at startedAt.
func (r Request) status(startedAt int64) *Status {
	download := "none"
	if r.Force == "download" || r.Force == "both" {
		download = cmp.Or(r.Reach, "scheduled")
	}
	return &Status{Trigger: r.Trigger, Scope: r.Scope, ForceParse: r.Force == "parse" || r.Force == "both", ForceDownload: download, StartedAt: startedAt}
}

// Gate admits one Update at a time.
type Gate struct {
	logPath string
	run     RunFunc
	Admit   func(string) (*Admission, error) // nil only for a Gate whose run does not own a worker
	Launch  func(context.Context, *Admission, Request, *os.File) (Result, error)
	// Released (may be nil; set before the first Start or Hold) runs each time a local Update, a Hold or a recovery
	// (scheduler.Config.Released) has given the operation lock back, so a writer it kept out (ErrRunning,
	// ErrRecoveryRequired) can try again: an Update's done runs before that.
	Released       func()
	done           func(Request, Result, error)
	admit          sync.Mutex // taken by Start's and Hold's TryLock and released when the Update or the Hold ends; only Stop waits on it
	mu             sync.Mutex // everything below
	status         *Status    // replaced when the Update ends, never changed in place: View hands it out
	gen            int64      // bumped by every Start but the first: a cursor from an earlier Update reads from the start
	cancel         context.CancelFunc
	stopped        bool
	prepublication bool          // this process admitted a worker whose initial status is not published yet
	holding        bool          // a Hold holds the operation lock: the receipt is the last Update's, read as its holder
	heldAt         time.Time     // when that Hold began
	waiting        int           // the Starts that wait for that Hold: the next Hold comes after them
	unheld         *sync.Cond    // on mu: a Hold ended or got as old as holdWait, or the gate stopped
	briefHold      time.Duration // how long View waits; 0, as always outside the tests, is the constant briefHold
}

// New returns a Gate with no local admission. A worker-backed Gate observes any retained worker from its durable receipt. Start
// creates logPath (0600) if missing; run executes a local Update; done (may be nil) is called after run returns and BEFORE the
// gate is released, so a scheduler can record outcomes before the next Start. Calling Stop from done deadlocks.
func New(logPath string, run RunFunc, done func(Request, Result, error)) *Gate {
	g := &Gate{logPath: logPath, run: run, done: done}
	g.unheld = sync.NewCond(&g.mu)
	return g
}

// Hold runs fn under the admission an Update takes (issue #4264): what fn writes, the resource store an Update writes too,
// has one writer at a time. It returns without running fn: ErrHeld during another Hold, ErrRunning while an Update runs
// or is the next one after a Hold that ended, ErrStopped after Stop, and the lease's error when that cannot be taken,
// which Admit may wait a moment for. Otherwise it returns fn's error, and an Update may start once it returns.
// A finished Update that awaits recovery does not stop it: recovery writes no resource.
func (g *Gate) Hold(fn func() error) error {
	g.mu.Lock()
	if g.stopped {
		g.mu.Unlock()
		return ErrStopped
	}
	if g.waiting > 0 || !g.admit.TryLock() {
		defer g.mu.Unlock()
		if g.holding {
			return ErrHeld
		}
		return ErrRunning
	}
	// The lease is taken and given back under mu, as Start takes it: a View sees the lock and the Hold together.
	var lease *Admission
	if g.Admit != nil {
		err := contain.Err(func() (err error) { lease, err = g.Admit(g.logPath); return err }) // a panic would leave both locked
		if err != nil {
			g.admit.Unlock()
			g.mu.Unlock()
			return err
		}
	}
	g.holding, g.heldAt = true, time.Now()
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		lease.Close()
		g.holding = false
		g.admit.Unlock()
		g.unheld.Broadcast()
		g.mu.Unlock()
		if g.Released != nil {
			g.Released()
		}
	}()
	return fn()
}

// Start admits req, or returns ErrRunning at once while an Update runs. It waits for a Hold, which is no Update (issue #6328), until that is
// holdWait old: then it returns an error that is ErrRunning too. commit, when set, runs once after the
// admission lease is held and before the worker is released. It also refuses after Stop with ErrStopped.
func (g *Gate) Start(req Request, commit func() (map[string]int64, error)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	for g.holding && !g.stopped {
		left := holdWait - time.Since(g.heldAt)
		if left <= 0 {
			return ErrHeld
		}
		wake := time.AfterFunc(left, func() { g.mu.Lock(); g.unheld.Broadcast(); g.mu.Unlock() }) // under mu: Start waits by then
		g.waiting++
		g.unheld.Wait()
		g.waiting--
		wake.Stop()
	}
	if g.stopped {
		return ErrStopped
	}
	if !g.admit.TryLock() {
		return ErrRunning
	}
	var lease *Admission
	var err error
	started := false
	defer func() { // also after a panic, which would refuse each Update after it
		if !started {
			lease.Close()
			g.admit.Unlock()
		}
	}()
	if g.Admit != nil {
		lease, err = g.Admit(g.logPath)
		if err != nil {
			return err
		}
	}
	if err := salvageUnfinished(g.logPath); err != nil {
		return err
	}
	if receipt, readErr := readWorkerState(g.logPath + ".status"); readErr == nil && receipt.FinishedAt != nil && !receipt.Settled {
		return ErrRecoveryRequired
	}
	if commit != nil {
		snap, err := commit()
		if err != nil {
			return err
		}
		if lease != nil {
			lease.occurrences = snap
		}
	}
	fresh, err := replaceRegular(g.logPath)
	if err != nil {
		return fmt.Errorf("the Update log cannot be opened: %w", err)
	}
	fresh.Close()
	log, err := os.OpenFile(g.logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("the Update log cannot be opened: %w", err)
	}
	if g.status != nil {
		g.gen = (g.gen + 1) & genMask
	}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	if lease != nil {
		g.prepublication = true
		lease.published = func() {
			g.mu.Lock()
			g.prepublication = false
			g.mu.Unlock()
		}
	}
	g.status = req.status(time.Now().Unix())
	if lease != nil {
		lease.startedAt = g.status.StartedAt
	}
	started = true
	go g.execute(ctx, cancel, lease, req, log)
	return nil
}

func (g *Gate) execute(ctx context.Context, cancel context.CancelFunc, lease *Admission, req Request, log *os.File) {
	var res Result
	err := contain.Err(func() (err error) {
		if g.Launch != nil {
			res, err = g.Launch(ctx, lease, req, log)
		} else {
			res, err = g.run(ctx, req, log)
		}
		return err
	})
	if p, ok := err.(contain.Panic); ok {
		fmt.Fprintf(log, "The Update failed: %v\n", p)
	}
	lease.Close()
	finished := time.Now().Unix()
	cancel()
	_ = log.Close()
	if g.done != nil {
		g.done(req, res, err)
	}
	outcome := "success"
	switch {
	case errors.Is(err, ErrDeferred):
		outcome = "skipped"
	case err != nil:
		outcome = "failed"
	}
	g.mu.Lock()
	g.prepublication = false
	ended := *g.status
	ended.FinishedAt, ended.Result = &finished, outcome
	g.status = &ended
	g.admit.Unlock() // under mu: no Start can see the gate free while the status still says running
	g.mu.Unlock()
	if g.Released != nil {
		g.Released()
	}
}

// View reports the locally running Update or the validated worker retained across a restart.
func (g *Gate) View(after int64, max int) (View, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.Admit == nil {
		return g.viewLocked(g.status, g.status != nil && g.status.FinishedAt == nil, after, max), nil
	}
	observe := observeWorker
	if g.holding {
		observe = observeReceipt
	}
	observed, err := observe(g.logPath)
	// before the first Update a held lock leaves nothing to read: a brief holder (briefHold) is waited for, this Gate's own Update is not
	for end := time.Now().Add(cmp.Or(g.briefHold, briefHold)); errors.Is(err, os.ErrNotExist) && !g.prepublication && time.Now().Before(end); observed, err = observe(g.logPath) {
		time.Sleep(time.Millisecond)
	}
	if err != nil {
		if g.prepublication && g.status != nil && g.status.FinishedAt == nil &&
			errors.Is(err, os.ErrNotExist) {
			return g.viewLocked(g.status, true, after, max), nil
		}
		return View{}, err
	}
	if observed.state == nil {
		if g.status != nil {
			return View{}, errors.New("the locally admitted Update has no worker status")
		}
		return View{}, nil
	}
	state := observed.state
	// A finished receipt while this Gate's own Update runs is the previous Update's, read before the new worker publishes, or
	// this one's, published before the worker exits or settled by recovery before the done callback releases the local
	// admission (issue #4517).
	if g.status != nil && g.status.FinishedAt == nil && state.FinishedAt != nil {
		return g.viewLocked(g.status, true, after, max), nil
	}
	status := state.Request.status(state.StartedAt)
	if state.FinishedAt != nil && !observed.running { // an exiting worker's completion is shown once it releases the lock
		status.FinishedAt = state.FinishedAt
		_, runErr := state.outcome()
		switch {
		case errors.Is(runErr, ErrDeferred):
			status.Result = "skipped"
		case runErr != nil:
			status.Result = "failed"
		default:
			status.Result = "success"
		}
	}
	return g.viewLocked(status, observed.running, after, max), nil
}

func (g *Gate) viewLocked(status *Status, running bool, after int64, max int) View {
	v := View{Running: running, Update: status}
	if status != nil {
		v.Log, v.Next = g.readLog(after, max, running)
	}
	return v
}

// readLog is the log from the cursor, bounded to limit bytes and never ending inside a rune that is whole in the log, so the
// next read starts on one. A rune cut at the end of a running Update's log waits for its rest; once it ends, nothing waits.
func (g *Gate) readLog(cursor int64, limit int, running bool) (string, int64) {
	gen := g.gen << offsetBits
	if state, err := readWorkerState(g.logPath + ".status"); err == nil {
		gen = state.LogGen << offsetBits
	}
	var after int64
	if cursor >= 0 && cursor&^offsetMask == gen {
		after = cursor & offsetMask
	}
	f, err := os.Open(g.logPath)
	if err != nil {
		return "", gen
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", gen
	}
	if after > info.Size() {
		after = 0
	}
	if limit <= 0 {
		limit = defaultMax
	}
	buf := make([]byte, min(info.Size()-after, int64(limit)))
	n, err := f.ReadAt(buf, after)
	if err != nil && !errors.Is(err, io.EOF) {
		return "", gen | after
	}
	buf = buf[:n]
	atEnd := after+int64(n) >= info.Size()
	if i := partialRune(buf); i >= 0 && (running || !atEnd) {
		switch {
		case i > 0:
			buf = buf[:i]
		case atEnd:
			return "", gen | after
		} // else the bound is inside the very first rune: advance anyway
	}
	return string(buf), gen | (after + int64(len(buf)))
}

// partialRune is where the incomplete rune that ends b starts, or -1.
func partialRune(b []byte) int {
	for i := max(0, len(b)-utf8.UTFMax+1); i < len(b); i++ {
		if utf8.RuneStart(b[i]) && !utf8.FullRune(b[i:]) {
			return i
		}
	}
	return -1
}

// Stop cancels a running Update's context and waits for it to finish; later Starts return ErrStopped.
func (g *Gate) Stop() {
	g.mu.Lock()
	g.stopped = true
	g.unheld.Broadcast()
	cancel := g.cancel
	g.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	g.admit.Lock()
	//lint:ignore SA2001 the lock is free once the Update has finished
	g.admit.Unlock()
}
