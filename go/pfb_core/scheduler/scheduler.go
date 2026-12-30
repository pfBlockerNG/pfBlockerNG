package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

const (
	quarter     = 900 // seconds
	extraPrefix = "extra:"
	cronKey     = "cron"
)

// extraOrder is the order the PHP tick ran the Extras in, whatever order they are due in.
var extraOrder = []string{extraPrefix + "dcc", extraPrefix + "bl"}

// ErrModel marks an error that means the schedule model cannot be built from the settings (Config.Model failed): a caller tells
// it from the gate's refusal, which is update.ErrRunning or update.ErrStopped. The model's own error is wrapped with it.
var ErrModel = errors.New("the schedule model cannot be built")

var (
	scopes = []string{"ip", "dnsbl", "both"}
	forces = []string{"none", "parse", "download", "both"}
)

// Config: Model returns the current model (built from the settings elsewhere), called without the scheduler's lock and
// possibly by several goroutines at once; StatePath is the file the scheduler owns; Loc is the zone the schedule is read in
// (nil: time.Local), unless Zone, which is called once per evaluation and per View (before the scheduler's lock, as Model is),
// returns one: so that a change of the host's time zone is read without a restart. Now is the clock (nil: time.Now); Logf is
// the logger (nil: discard). Maintenance is optional quarter-hour work independent of feed admission and settlement; it must
// return when its context ends. Run never overlaps it and joins it on cancellation.
type Config struct {
	Model       func() (schedule.Model, error)
	StatePath   string
	LogPath     string // the Update log whose receipt recovery reads; empty in tests that do not recover
	Loc         *time.Location
	Zone        func() *time.Location
	Now         func() time.Time
	Logf        func(format string, args ...any)
	Maintenance func(context.Context) error
	// ManifestMissing reports that DNSBL is on and the resource store holds no dnsbl/manifest, or that the snapshot does not load (nil: never). It is called
	// without the scheduler's lock, as Model is.
	ManifestMissing func() bool
	// DownloadMissing reports that a feed's saved download is missing or its last download failed (issue #4599), and that an Update downloads
	// it now, whether or not a schedule names the feed (nil: never; issue #6116). It is called without the scheduler's lock, as Model is.
	DownloadMissing func() bool
	// Recorded (may be nil) runs once a recovery has recorded an Update's result, and before its receipt is settled: GetUpdate reports
	// the Update's end, and another recovery returns, only once it has returned (issue #4850). The recovery holds the receipt's lifetime
	// lock meanwhile, so Recorded must neither recover nor start an Update. It runs again when the settling fails.
	Recorded func()
	// Released (may be nil) runs once the recoveries of a Recover or a Start are over, whatever they found, and a Start has asked the
	// gate: a writer refused while they had the receipt's lifetime lock can try again (issue #4993). It must not recover.
	Released func()
	// ApplyOwed (may be nil: never) reports that an apply is owed (update.ApplyOwed), or that a change waits for an
	// apply (issue #4599), with scheduled work on (issue #4598: Core owns apply retries). It is called without the scheduler's lock, as Model is.
	ApplyOwed func() bool
	// NoticeApply (may be nil: never) is ApplyOwed for a notice that a change waits for an apply (ApplyDue), whatever the
	// scheduled-work off switch says (issue #4599).
	// RetryApply asks it too, whoever asked for the refused apply (issue #5868).
	NoticeApply func() bool
	// Off (may be nil: never) reads the settings again and reports whether pfBlockerNG's master switch is off or scheduled work
	// is disabled (issue #5029), and whether a change waits for an apply that may start (issue #4563). It is called without the
	// scheduler's lock, as Model is.
	Off func() (off, pendingApply bool)
}

type Scheduler struct {
	cfg        Config
	recovering sync.Mutex // one Recover at a time

	mu         sync.Mutex // everything below; held while start runs, so a result waits for its own reservation
	st         schedule.State
	geoipReady bool // the Outpost's last report; true until it makes one
	// applyRefused: an apply was refused because an Update ran, and none was admitted since (issue #5868). In memory only: after a
	// restart the quarter hour asks.
	applyRefused bool
	start        func(update.Request, func() (map[string]int64, error)) error
}

// New loads the state file: absent is an empty state; unreadable or invalid is logged and an empty state too, because the
// cutover imports configuration only, so the next evaluation recomputes what is due.
func New(c Config) *Scheduler {
	if c.Loc == nil {
		c.Loc = time.Local
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
	s := &Scheduler{cfg: c, st: schedule.State{}, geoipReady: true}
	raw, err := os.ReadFile(c.StatePath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		c.Logf("scheduler: the state file cannot be read, starting with an empty state: %v", err)
	default:
		if st, err := schedule.ParseState(raw); err != nil {
			c.Logf("scheduler: %s is invalid, starting with an empty state: %v", c.StatePath, err)
		} else {
			s.st = st
		}
	}
	return s
}

// Bind sets the gate Start uses. The function receives that admission's commit closure.
func (s *Scheduler) Bind(start func(update.Request, func() (map[string]int64, error)) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.start = start
}

// zone is the zone of this evaluation or view: Zone's, else Loc.
func (s *Scheduler) zone() *time.Location {
	if s.cfg.Zone != nil {
		if loc := s.cfg.Zone(); loc != nil {
			return loc
		}
	}
	return s.cfg.Loc
}

// Tick is one quarter-hour evaluation. It starts nothing and writes nothing when nothing is due, and an Update already
// running skips it without an error. While scheduled work is disabled it starts nothing (issue #5029). While the package is off
// it starts nothing but the apply of a change that waits for one: the save that turned the package off could not start it
// (issue #4563).
func (s *Scheduler) Tick() error {
	if s.cfg.Off != nil {
		if off, pending := s.cfg.Off(); off {
			if !pending && (s.cfg.ApplyOwed == nil || !s.cfg.ApplyOwed()) {
				defer s.released()
				return s.recordReceipt() // a retained completion is recorded on every quarter hour, as admit does when it starts one
			}
			return s.startApply()
		}
	}
	scheduled := update.Request{Trigger: "scheduled"}
	if err := s.admit(func() error { return s.evaluate(scheduled, false) }); !errors.Is(err, update.ErrRunning) {
		return err
	}
	return nil
}

// ApplyDue starts the apply Update now when an apply is due (NoticeApply: owed or pending): the
// platform just reported a change that waits for one (issue #4599), and the quarter hour need not be waited for. An Update
// that runs is no error: RetryApply asks again when it ends.
func (s *Scheduler) ApplyDue() error {
	if s.cfg.NoticeApply == nil || !s.cfg.NoticeApply() {
		return nil
	}
	return s.startApply()
}

// startApply starts the apply Update; an Update that runs is logged and no error.
func (s *Scheduler) startApply() error {
	err := s.Start("apply", "", "")
	if errors.Is(err, update.ErrRunning) {
		s.cfg.Logf("scheduler: the apply Update was skipped: %v", err)
		return nil
	}
	if err != nil {
		s.cfg.Logf("scheduler: the apply Update was not started: %v", err)
	}
	return err
}

// RetryApply starts the apply Update that was refused because one ran (issue #5868), if an apply is still due once refresh has
// read the settings again: the Update that ran may have applied the change. It is called when the gate is free again; an apply
// refused anew waits for the next call.
func (s *Scheduler) RetryApply(refresh func()) {
	s.mu.Lock()
	refused := s.applyRefused
	s.applyRefused = false
	s.mu.Unlock()
	if !refused {
		return
	}
	refresh()
	_ = s.ApplyDue() // logged there; an apply not started waits for the quarter hour
}

// evaluate plans what is due and asks for an Update of asked's trigger and package operation with it (always: force),
// reserving the occurrences only if the gate admits the request. It returns the gate's error unchanged.
func (s *Scheduler) evaluate(asked update.Request, force bool) error {
	cfg, trigger := s.cfg, asked.Trigger
	m, err := cfg.Model() // before the lock: it needs none of the state, and a slow read must not hold up Done
	if err != nil {
		cfg.Logf("scheduler: the schedule model is unavailable, nothing started: %v", err)
		return fmt.Errorf("%w: %w", ErrModel, err)
	}
	// issue #2607: a missing manifest leaves pfB-DNS matching nothing, so a quarter hour asks for a retry Update even when
	// nothing is due, as the PHP tick did (scheduled updates on).
	manifest := trigger == "scheduled" && m.Scheduled && cfg.ManifestMissing != nil && cfg.ManifestMissing()
	// issue #6116: a feed whose saved download is missing does not wait for its schedule, which one set to Never lacks
	missing := trigger == "scheduled" && m.Scheduled && !manifest && cfg.DownloadMissing != nil && cfg.DownloadMissing()
	owed := trigger == "scheduled" && cfg.ApplyOwed != nil && cfg.ApplyOwed()
	loc := s.zone()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = s.st.Moved(m.Moved)
	now := cfg.Now().Unix()
	// The cache is recomputed first, as the PHP tick refreshed its own before planning.
	nextDue := map[string]int64{}
	for id, e := range schedule.CacheEntries(m, s.st, now, loc) {
		nextDue[id] = e.NextDue
	}
	extraDue, extraOcc := schedule.ExtraPlan(m, s.st, now, loc, nextDue, s.geoipReady)
	occ := schedule.FeedPlan(m, s.st, now, loc).Occurrences
	maps.Copy(occ, extraOcc) // an Extra wins a clash, as PHP's array union does
	st, err := schedule.Reserve(s.st, occ)
	if err != nil {
		cfg.Logf("scheduler: the reservation was rejected, nothing started: %v", err)
		return err
	}
	req := update.Request{Trigger: trigger, Scope: "both", Force: "none", Lifecycle: asked.Lifecycle, PkgOp: asked.PkgOp}
	if m.Scheduled {
		for _, e := range m.Entries {
			if e.Enabled && !strings.HasPrefix(e.ID, extraPrefix) && st[e.ID].PendingOccurrence != nil {
				req.Feeds = append(req.Feeds, e.ID)
			}
		}
	}
	for _, id := range extraOrder {
		if slices.Contains(extraDue, id) {
			req.Extras = append(req.Extras, id)
		}
	}
	if len(req.Feeds) == 0 && len(req.Extras) == 0 && !force {
		// issue #4599: an apply that waits comes first, as the tick's did; it builds the DNSBL data too (#4598)
		switch {
		case owed: // issue #4598: an apply Update builds what the apply needs, the DNSBL data included
			trigger, req.Trigger = "apply", "apply"
			cfg.Logf("scheduler: an apply is owed or a change waits for one: asking for an apply Update")
		case manifest:
			trigger, req.Trigger = "retry", "retry"
			cfg.Logf("scheduler: the DNSBL manifest or snapshot is missing or damaged: asking for a retry Update that rebuilds it")
		case missing:
			trigger, req.Trigger = "retry", "retry"
			cfg.Logf("scheduler: the saved download of a feed is missing, or its last download failed: asking for a retry Update that downloads it")
		default:
			return nil
		}
	}
	snap := map[string]int64{}
	for _, id := range append(append([]string{}, req.Feeds...), req.Extras...) {
		if it := st[id]; it.PendingOccurrence != nil {
			snap[id] = *it.PendingOccurrence
		}
	}
	if err := s.launch(req, func() (map[string]int64, error) {
		if err := writeState(s.cfg.StatePath, st); err != nil {
			return nil, err
		}
		s.st = st
		return snap, nil
	}); err != nil {
		if errors.Is(err, update.ErrRunning) {
			cfg.Logf("scheduler: the %s Update was skipped: %v", trigger, err)
		} else {
			cfg.Logf("scheduler: the %s Update was not started: %v", trigger, err)
		}
		return err
	}
	return nil
}

// launch passes req and this admission's commit closure to the bound gate, and notes an apply refused because an Update runs
// (RetryApply). The caller holds s.mu, so a RetryApply at that Update's end waits for the note.
func (s *Scheduler) launch(req update.Request, commit func() (map[string]int64, error)) error {
	if s.start == nil {
		return errors.New("scheduler: no Update gate is bound")
	}
	err := s.start(req, commit)
	if req.Trigger == "apply" && (err == nil || errors.Is(err, update.ErrRunning)) {
		s.applyRefused = err != nil
	}
	return err
}

// Start asks for an Update. Trigger "manual" runs scope (ip, dnsbl or both) with force (none, parse, download or both);
// "apply" runs without feeds or Extras; "retry" is a quarter-hour evaluation that starts even when nothing is due. Scope
// and force are the Core's own (both, none) for apply and retry. The gate's refusal, update.ErrRunning, is returned as is.
func (s *Scheduler) Start(trigger, scope, force string) error {
	return s.StartWith(update.Request{Trigger: trigger, Scope: scope, Force: force})
}

// StartWith is Start of asked's trigger, scope, force and reach, whose Lifecycle and PkgOp the Update's request carries.
func (s *Scheduler) StartWith(asked update.Request) error {
	trigger, scope, force := asked.Trigger, asked.Scope, asked.Force
	req := update.Request{Trigger: trigger, Scope: "both", Force: "none", Lifecycle: asked.Lifecycle, PkgOp: asked.PkgOp}
	switch trigger {
	case "retry":
		return s.admit(func() error { return s.evaluate(req, true) })
	case "apply":
	case "manual":
		if !slices.Contains(scopes, scope) || !slices.Contains(forces, force) {
			return fmt.Errorf("scheduler: a manual Update takes a scope of %v and a force of %v, not %q and %q", scopes, forces, scope, force)
		}
		req.Scope, req.Force, req.Reach = scope, force, asked.Reach
	default:
		return fmt.Errorf("scheduler: %q is not a trigger an Update can be asked for", trigger)
	}
	return s.admit(func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.launch(req, func() (map[string]int64, error) {
			if req.Trigger != "manual" {
				return nil, nil
			}
			var snap map[string]int64
			for id, it := range s.st {
				ip := strings.HasPrefix(id, "ipv4:") || strings.HasPrefix(id, "ipv6:")
				dnsbl := strings.HasPrefix(id, "dnsbl:")
				if it.PendingOccurrence != nil && (req.Scope == "both" && (ip || dnsbl) || req.Scope == "ip" && ip || req.Scope == "dnsbl" && dnsbl) {
					if snap == nil {
						snap = map[string]int64{}
					}
					snap[id] = *it.PendingOccurrence
				}
			}
			return snap, nil
		})
	})
}

// admit recovers, then asks the gate with fn, and once more after a recovery the gate asked for. Released runs after the last try: a
// writer it woke earlier could take the gate from fn. After ErrRunning whoever has the gate wakes the writers.
func (s *Scheduler) admit(fn func() error) (err error) {
	defer func() {
		if !errors.Is(err, update.ErrRunning) {
			s.released()
		}
	}()
	if err := s.recordReceipt(); err != nil {
		return err
	}
	err = fn()
	if !errors.Is(err, update.ErrRecoveryRequired) {
		return err
	}
	if err := s.recordReceipt(); err != nil {
		return err
	}
	return fn()
}

func (s *Scheduler) released() {
	if s.cfg.Released != nil {
		s.cfg.Released()
	}
}

// Recover reconciles one retained worker completion outside the scheduler mutex. Recoveries take turns: one that overlaps
// another would find the receipt's lifetime lock held, and would report it still waiting to be recorded once update.Recover's wait is over.
func (s *Scheduler) Recover() error {
	defer s.released()
	return s.recoverReceipt()
}

// recordReceipt is recoverReceipt with a failure logged: nobody reads what a quarter hour returns (Run).
func (s *Scheduler) recordReceipt() error {
	err := s.recoverReceipt()
	if err != nil {
		s.cfg.Logf("scheduler: the Update result was not recorded: %v", err)
	}
	return err
}

func (s *Scheduler) recoverReceipt() error {
	if s.cfg.LogPath == "" {
		return nil
	}
	s.recovering.Lock()
	defer s.recovering.Unlock()
	return update.Recover(s.cfg.LogPath, func(at int64, reserved map[string]int64, res update.Result, runErr error) error {
		if err := s.reconcile(at, reserved, res, runErr); err != nil {
			return err
		}
		if s.cfg.Recorded != nil {
			s.cfg.Recorded()
		}
		return nil
	})
}

func (s *Scheduler) reconcile(at int64, reserved map[string]int64, res update.Result, runErr error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(runErr, update.ErrDeferred) && len(res.Checked) == 0 {
		return nil // else res holds what it checked alone
	}
	next := maps.Clone(s.st)
	if next == nil {
		next = schedule.State{}
	}
	check := func(id string) { // stamps the check and completes nothing: an occurrence that is due stays due
		if _, err := schedule.RecordOutcome(schedule.State{}, id, schedule.Success, at, nil); err != nil {
			s.cfg.Logf("scheduler: the check of %q was rejected: %v", id, err)
			return
		}
		it := next[id]
		it.LastSuccessfulCheck = &at
		next[id] = it
	}
	for id, outcome := range res.Outcomes {
		it := next[id]
		captured, ok := reserved[id]
		if ok && it.PendingOccurrence != nil && *it.PendingOccurrence == captured {
			expected := captured
			updated, err := schedule.RecordOutcome(next, id, schedule.Outcome(outcome), at, &expected)
			if err != nil {
				s.cfg.Logf("scheduler: the outcome %q of %q was rejected: %v", outcome, id, err)
				continue
			}
			next = updated
			continue
		}
		if outcome == "success" {
			check(id)
		}
	}
	for _, id := range res.Checked {
		check(id)
	}
	for _, id := range res.Attempted {
		if !strings.HasPrefix(id, extraPrefix) {
			continue
		}
		it := next[id]
		captured, ok := reserved[id]
		if ok && it.PendingOccurrence != nil && *it.PendingOccurrence == captured {
			it.PendingAttempted = true
			next[id] = it
		}
	}
	if err := writeState(s.cfg.StatePath, next); err != nil {
		return err
	}
	s.st = next
	if res.GeoIPReady != nil {
		s.geoipReady = *res.GeoIPReady
	}
	return nil
}

// Done records what an Update reported: all its outcomes in one pass over the state, the Extras among the attempted ids that
// are still pending, and the GeoIP readiness the Outpost saw. A success for an id with no pending occurrence only stamps
// its last_successful_check. The state is written once; a failed run's outcomes still count.
func (s *Scheduler) Done(req update.Request, res update.Result, err error) {
	if s.cfg.LogPath != "" {
		if recErr := s.Recover(); recErr != nil {
			s.cfg.Logf("scheduler: the Update result was not recorded: %v", recErr)
		}
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if errors.Is(err, update.ErrDeferred) { // it ran nothing: what it reported, if anything, is not recorded
		s.cfg.Logf("scheduler: the %s Update was deferred by the update program; nothing is recorded", req.Trigger)
		return
	}
	if err != nil {
		s.cfg.Logf("scheduler: the %s Update failed: %v", req.Trigger, err)
	}
	outcomes := make(map[string]schedule.Outcome, len(res.Outcomes))
	for id, outcome := range res.Outcomes {
		outcomes[id] = schedule.Outcome(outcome)
	}
	st, rejected := schedule.RecordOutcomes(s.st, outcomes, s.cfg.Now().Unix())
	for _, id := range slices.Sorted(maps.Keys(rejected)) {
		s.cfg.Logf("scheduler: the outcome %q of %q was rejected: %v", outcomes[id], id, rejected[id])
	}
	s.st = st
	for _, id := range res.Attempted {
		// A failed Extra waits for its next occurrence; a failed feed is retried through its pending occurrence alone.
		if it := s.st[id]; strings.HasPrefix(id, extraPrefix) && it.PendingOccurrence != nil {
			it.PendingAttempted = true
			s.st[id] = it
		}
	}
	if res.GeoIPReady != nil {
		s.geoipReady = *res.GeoIPReady
	}
	s.save()
}

// Entry is a ledger entry as the schedule view reports it.
type Entry struct {
	LastRun int64 `json:"lastRun"`
	NextDue int64 `json:"nextDue"`
}

// View is what GetSchedule answers: the feeds' entry (nil when none is or will be due), the Extras' by id, and the time of
// the last successful check of every item that has had one (the metrics export's per-feed gauge).
type View struct {
	Scheduled           bool             `json:"scheduled"`
	Feeds               *Entry           `json:"feeds"`
	Extras              map[string]Entry `json:"extras"`
	LastSuccessfulCheck map[string]int64 `json:"lastSuccessfulCheck"`
	Model               schedule.Model   `json:"-"` // what the view was computed from
}

// View computes the schedule view now from the model and the state.
func (s *Scheduler) View() (View, error) {
	m, err := s.cfg.Model() // before the lock, as in evaluate
	if err != nil {
		return View{}, fmt.Errorf("%w: %w", ErrModel, err)
	}
	loc := s.zone()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st = s.st.Moved(m.Moved)
	v := View{Scheduled: m.Scheduled, Extras: map[string]Entry{}, LastSuccessfulCheck: map[string]int64{}, Model: m}
	for id, it := range s.st {
		if it.LastSuccessfulCheck != nil {
			v.LastSuccessfulCheck[id] = *it.LastSuccessfulCheck
		}
	}
	for id, e := range schedule.CacheEntries(m, s.st, s.cfg.Now().Unix(), loc) {
		if id == cronKey {
			v.Feeds = &Entry{e.LastRun, e.NextDue}
		} else {
			v.Extras[id] = Entry{e.LastRun, e.NextDue}
		}
	}
	return v, nil
}

// Run calls Tick and signals optional maintenance at every Unix quarter-hour boundary until ctx is done. after is the timer
// (nil: time.After). A busy maintenance callback is skipped, never queued; feeds do not wait for it. Cancellation joins its observer.
func (s *Scheduler) Run(ctx context.Context, after func(time.Duration) <-chan time.Time) {
	if after == nil {
		after = time.After
	}
	var maintenance chan struct{}
	var busy atomic.Bool
	if s.cfg.Maintenance != nil {
		maintenance = make(chan struct{}, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				select {
				case <-ctx.Done():
					return
				case <-maintenance:
					if ctx.Err() != nil {
						return
					}
					if err := contain.Err(func() error { return s.cfg.Maintenance(ctx) }); err != nil {
						s.cfg.Logf("scheduler: maintenance failed: %v", err)
					}
					busy.Store(false)
				}
			}
		}()
		defer func() { <-done }()
	}
	for {
		now := s.cfg.Now()
		boundary := time.Unix((now.Unix()/quarter+1)*quarter, 0)
		select {
		case <-ctx.Done():
			return
		case <-after(boundary.Sub(now)):
			if maintenance != nil && busy.CompareAndSwap(false, true) {
				maintenance <- struct{}{}
			}
			contain.Do(s.cfg.Logf, "the scheduler", func() { _ = s.Tick() })
		}
	}
}

// itemFile is a state item as the file holds it; it converts from schedule.Item, which has the same fields.
type itemFile struct {
	LastSuccessfulCheck     *int64           `json:"last_successful_check,omitempty"`
	LastCompletedOccurrence *int64           `json:"last_completed_occurrence,omitempty"`
	PendingOccurrence       *int64           `json:"pending_occurrence,omitempty"`
	CompletionOutcome       schedule.Outcome `json:"completion_outcome,omitempty"`
	PendingAttempted        bool             `json:"pending_attempted,omitempty"`
}

// save writes the state; a failed write is logged and the next write retries, because the state stays in memory.
func (s *Scheduler) save() {
	if err := writeState(s.cfg.StatePath, s.st); err != nil {
		s.cfg.Logf("scheduler: the state file was not written: %v", err)
	}
}

// writeState replaces path with the state in schedule.ParseState's format: the new file written whole and synced, renamed
// over the old one, and the directory synced.
func writeState(path string, st schedule.State) error {
	doc := struct {
		Schema int                 `json:"schema"`
		Items  map[string]itemFile `json:"items"`
	}{1, make(map[string]itemFile, len(st))}
	for id, it := range st {
		doc.Items[id] = itemFile(it)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	// A new file, never an existing one: CreateTemp makes it 0600, where reusing a file would keep that file's mode.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmpPath, path)
	}
	if err != nil {
		_ = os.Remove(tmpPath) // a leftover is never read as state, but nothing would remove it
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
