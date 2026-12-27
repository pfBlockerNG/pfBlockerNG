package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedset"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/feedstage"
)

// retryApplyDelay is how long after an Update's end the apply refused meanwhile starts: it replaces the ended Update's log and
// result, which the CLI verbs and the Update page read with one GetUpdate a second.
var retryApplyDelay = 5 * time.Second // a variable for the tests

// newUpdates builds Core's scheduler and Update gate for --update-cmd. An empty path means no scheduler, and both are nil.
// The optional maintenance command owns a distinct worker lane and fixed maintenance.log receipts in stateDir; the Update log,
// scheduler state and Update receipts remain independent. The schedule is read in the --zoneinfo zone (empty: the local zone).
// A loop (--update-loop) makes each Update run the Core Updater loop with its paths instead of the program.
// wake (may be nil) runs after each maintenance run: pfB-DNS reads the platform again (issue #4599).
func newUpdates(path, maintenancePath, zoneinfo, stateDir string, loop *update.Loop, st *settings.Store, lanes *laneSettings, logf func(string, ...any), wake func(), onDone ...func()) (*scheduler.Scheduler, *update.Gate) {
	if path == "" {
		return nil, nil
	}
	logPath := filepath.Join(stateDir, "update.log")
	// The steps an Update ends with run when its result is recorded: by this Core's done hook for its own Update, or by the
	// recovery that records a worker that outlived its Core.
	ended := func() {
		for _, fn := range onDone {
			if fn != nil {
				fn()
			}
		}
	}
	// issue #4450, #4519 M2: after each maintenance tick Core trims its logs, under the admission an Update takes
	var gate *update.Gate
	hold := func(fn func() error) error { return gate.Hold(fn) }
	released := func() { gate.Released() } // issue #4993: a recovery takes the operation lock outside the gate
	logDir := ""
	if loop != nil {
		logDir = loop.LogDir
	}
	tick := withLogTrim(maintenance(maintenancePath, stateDir), hold, logTrimmer(logDir, lanes), logf)
	if run := tick; run != nil && wake != nil {
		tick = func(ctx context.Context) error {
			err := run(ctx)
			wake() // after the job: it rewrites a renewed Resolver certificate the wake hands to the gateway (#3515)
			return err
		}
	}
	zone := hostZone(zoneinfo, logf)
	sched := scheduler.New(scheduler.Config{Model: scheduleModel(st), StatePath: filepath.Join(stateDir, "schedule_state.json"),
		LogPath: logPath, Loc: time.Local, Zone: zone, Logf: logf, Maintenance: gateMaintenance(tick, lanes, logf),
		ManifestMissing: manifestMissing(loop, st), FeedFailed: feedFailed(loop, st), DownloadMissing: downloadMissing(stateDir, loop, st), Recorded: ended, Released: released, Off: packageOff(stateDir, st), ApplyOwed: applyOwed(stateDir, st),
		NoticeApply: applyDue(stateDir, st, false)})
	command := &update.Command{Path: path, Loop: loop}
	gate = update.New(logPath, nil, sched.Done)
	gate.Admit = command.Admit
	delay := retryApplyDelay                     // read once: an Update can end after the test that changed it
	retryApply := time.AfterFunc(delay, func() { // issue #5868
		if v, err := gate.View(0, 1); err == nil && v.Running {
			return // armed as this Update started: its end arms the timer again, and answers the refusal
		}
		sched.RetryApply(func() {
			if _, err := st.Reload(context.Background()); err != nil { // the old values can say that nothing is due: nothing else would log it
				logf("the settings could not be read again for the refused apply Update, the values read last are used: %v", err)
			}
		})
	})
	gate.Released = func() { retryApply.Reset(delay) } // one timer: a release as an Update starts must not cut the delay after its end
	sched.Bind(func(req update.Request, commit func() (map[string]int64, error)) error {
		return gate.Start(req, commit)
	})
	if err := sched.Recover(); err != nil && !errors.Is(err, update.ErrRecoveryRequired) {
		logf("the retained Update could not be reconciled at startup: %v", err)
	}
	var broken atomic.Bool
	gate.Launch = func(ctx context.Context, lease *update.Admission, req update.Request, log *os.File) (update.Result, error) {
		_, err := st.Reload(ctx)
		if err != nil && ctx.Err() == nil && broken.CompareAndSwap(false, true) {
			logf("the settings could not be read again before the Update, the values read last are used: %v", err)
		} else if err == nil {
			broken.Store(false)
			// issue #4599: only a fresh read: the record read before it may be one an apply already took
			req = recordedLifecycle(st, req)
		}
		return lease.Launch(ctx, command, req, log)
	}
	return sched, gate
}

// manifestMissing is the scheduler's test of issue #2607 for a loop with a resource store (nil otherwise): DNSBL and pfB-DNS are
// on in the settings held now, and the store holds no dnsbl/manifest. A store that cannot be read is no missing manifest.
func manifestMissing(loop *update.Loop, st *settings.Store) func() bool {
	if loop == nil || loop.ResourceDir == "" {
		return nil
	}
	store := resources.Open(loop.ResourceDir)
	return func() bool {
		snap, err := st.Get([]string{"policy/dnsbl", "dns"})
		if err != nil || !snap.Initialized {
			return false
		}
		var dnsblOn, pfbDNSOn bool
		for _, p := range snap.Projections {
			switch p.ResourceID {
			case "settings/policy/dnsbl":
				dnsblOn, _ = p.Value["enabled"].(bool)
			case "settings/dns":
				pfbDNSOn, _ = p.Value["pfbDnsEnabled"].(bool)
			}
		}
		if !dnsblOn || !pfbDNSOn {
			return false
		}
		_, err = store.Get(dnsbl.ManifestID, nil)
		return errors.Is(err, resources.ErrNotFound)
	}
}

// recordedLifecycle is req, an Update but a manual one asked for without a lifecycle or package operation carrying the install lifecycle the
// platform recorded for it (issue #4599, #3977: a package resync that could not start its Update), when the settings just
// read again hold one that StartUpdate would take; any other request as it is.
func recordedLifecycle(st *settings.Store, req update.Request) update.Request {
	if req.Trigger == "manual" || req.Lifecycle != "" || req.PkgOp != "" {
		return req
	}
	if lifecycle, pkgOp := st.RecordedLifecycle(); lifecycle == "install" && (pkgOp == "" || slices.Contains(hooks.PkgOps, pkgOp)) {
		req.Lifecycle, req.PkgOp = lifecycle, pkgOp
	}
	return req
}

// feedFailed is the scheduler's test of issue #4599 for a loop with a database folder (nil otherwise): an enabled feed of the
// model has the fail marker its feed stage leaves after a failed download, <name>.fail, in its kind's folder: "original" for
// IPv4 and IPv6 feeds, "dnsbl" for DNSBL feeds. The retry is scheduled work: the off switch holds it back.
func feedFailed(loop *update.Loop, st *settings.Store) func(schedule.Model) bool {
	if loop == nil || loop.DBDir == "" {
		return nil
	}
	folders := map[string]string{"ipv4": "original", "ipv6": "original", "dnsbl": "dnsbl"}
	return func(m schedule.Model) bool {
		snap, err := st.Get([]string{"ingest"})
		if err != nil || !snap.Initialized || snap.Projections[0].Value["scheduledWorkDisabled"] == true {
			return false
		}
		for _, e := range m.Entries {
			kind, name, _ := strings.Cut(e.ID, ":")
			if folder, ok := folders[kind]; ok && e.Enabled && feedstage.ValidName(name) {
				if _, err := os.Lstat(filepath.Join(loop.DBDir, folder, name+".fail")); err == nil {
					return true
				}
			}
		}
		return false
	}
}

// downloadMissing is the scheduler's test of issue #6116 for a loop with a database folder (nil otherwise): an Update downloads a feed whose
// saved download is missing, and scheduled work is on.
func downloadMissing(stateDir string, loop *update.Loop, st *settings.Store) func() bool {
	if loop == nil || loop.DBDir == "" {
		return nil
	}
	return func() bool {
		snap, err := st.Get([]string{"ingest"})
		return err == nil && snap.Initialized && snap.Projections[0].Value["scheduledWorkDisabled"] != true && update.DownloadMissing(stateDir, loop, st)
	}
}

// applyOwed is the scheduler's test of issue #4598: an apply failed and none succeeded since (update.ApplyOwed), or the
// platform holds a change that waits for one (issue #4599), and scheduled work is on.
func applyOwed(stateDir string, st *settings.Store) func() bool {
	return applyDue(stateDir, st, true)
}

// applyDue is applyOwed, and with scheduled false the test of an HA receive's notice of a pending change (issue #4599) and of a
// refused apply once the Update that ran has ended (issue #5868): an event, as a page save's apply is, so the scheduled-work
// off switch does not hold it back.
func applyDue(stateDir string, st *settings.Store, scheduled bool) func() bool {
	return func() bool {
		if !update.ApplyOwed(stateDir) && !update.PendingApply(stateDir, st) {
			return false
		}
		snap, err := st.Get([]string{"ingest"})
		return err == nil && snap.Initialized && !(scheduled && snap.Projections[0].Value["scheduledWorkDisabled"] == true)
	}
}

// refreshingRun is run with the settings read again from their backend before each Update, as SettingsChanged reads them
// (issue #3975): the interface addresses and the proxy change outside Core, and the maintenance run that tells Core is up to 15
// minutes away. A failed read keeps the values in memory, is logged once per outage, and the Update runs on them.
func refreshingRun(st *settings.Store, run update.RunFunc, logf func(string, ...any)) update.RunFunc {
	var broken atomic.Bool
	return func(ctx context.Context, req update.Request, log *os.File) (update.Result, error) {
		switch _, err := st.Reload(ctx); {
		case err == nil:
			broken.Store(false)
		case ctx.Err() == nil && broken.CompareAndSwap(false, true):
			logf("the settings could not be read again before the Update, the values read last are used: %v", err)
		}
		return run(ctx, req, log)
	}
}

// zoneOf is the zone zone gives; the local zone without one.
func zoneOf(zone func() *time.Location) *time.Location {
	if zone != nil {
		if z := zone(); z != nil {
			return z
		}
	}
	return time.Local
}

// hostZone is the scheduler's zone for --zoneinfo path (nil without one): the time zone file at path, read at every call, so
// that a change of the host's time zone is in effect at the next evaluation without a restart. A file that is missing or is not
// a time zone is the process's local zone, said once per outage in the log and again when it breaks anew.
func hostZone(path string, logf func(string, ...any)) func() *time.Location {
	if path == "" {
		return nil
	}
	var broken atomic.Bool
	return func() *time.Location {
		data, err := os.ReadFile(path)
		var loc *time.Location
		if err == nil {
			loc, err = time.LoadLocationFromTZData("host", data)
		}
		if err != nil {
			if broken.CompareAndSwap(false, true) {
				logf("the time zone file %s cannot be used, the local zone is used: %v", path, err)
			}
			return time.Local
		}
		broken.Store(false)
		return loc
	}
}

// quarterTimer is the timer the quarter-hour loop waits on: nil is time.After, the real clock. Only a test sets it, to keep a
// scheduled Update from starting under it (update_api_test.go).
var quarterTimer func(time.Duration) <-chan time.Time

// runUpdates starts the quarter-hour loop and returns the function that stops scheduling and Update observation. An admitted
// worker owns its transaction independently and is not canceled by this controller shutdown. The function may be called again.
func runUpdates(ctx context.Context, sched *scheduler.Scheduler, gate *update.Gate) (stop func()) {
	if sched == nil {
		return func() {}
	}
	loop, endLoop := context.WithCancel(ctx)
	ended := make(chan struct{})
	go func() { sched.Run(loop, quarterTimer); close(ended) }()
	return func() { endLoop(); <-ended; gate.Stop() }
}

// scheduleModel is the schedule model over the settings as they are now: SettingsChanged and saves refresh the store the
// scheduler reads, so nothing is told to it.
func scheduleModel(st *settings.Store) func() (schedule.Model, error) {
	return func() (schedule.Model, error) {
		snap, err := st.Get([]string{"schedule", "feeds/ipv4", "feeds/ipv6", "feeds/dnsbl"})
		if err != nil {
			return schedule.Model{}, err
		}
		if !snap.Initialized {
			return schedule.Model{}, errors.New("the settings are not initialized")
		}
		var sched map[string]any
		feeds := map[string]map[string]any{}
		for _, p := range snap.Projections {
			if id := strings.TrimPrefix(p.ResourceID, "settings/"); id == "schedule" {
				sched = p.Value
			} else {
				feeds[id] = p.Value
			}
		}
		m, err := schedule.ModelFromSettings(sched, feeds)
		for _, move := range feedset.Moves(st.FeedIDs(), feeds) {
			if m.Moved == nil {
				m.Moved = map[string]string{}
			}
			m.Moved[move.FromID] = move.ToID
		}
		return m, err
	}
}

// packageOff reads the backend again (a failed read keeps the values read last) and reports whether pfBlockerNG's master
// switch is off or scheduled work is disabled (issue #5029), and whether a change waits for an apply: the save that turns
// the package off marks its change pending after it told Core the settings changed (issue #4563).
func packageOff(stateDir string, st *settings.Store) func() (off, pendingApply bool) {
	return func() (bool, bool) {
		_, _ = st.Reload(context.Background()) // a failed read keeps the values read last; the maintenance lane logs the outage
		snap, err := st.Get([]string{"ingest"})
		if err != nil || !snap.Initialized {
			return false, false
		}
		v := snap.Projections[0].Value
		if v["scheduledWorkDisabled"] == true {
			return true, false // the apply is scheduled work: the cron-disable sentinel stops it too
		}
		return v["packageDisabled"] == true, update.PendingApply(stateDir, st)
	}
}

// withFilePending is GetUpdate with whether the settings file holds a change that waits for an apply (issue #5713), read after
// the Update's end, which follows the record of what it applied.
func withFilePending(get method, stateDir string, st *settings.Store) method {
	view := get.call
	get.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := view(ctx, params)
		if v, ok := res.(update.View); ok && err == nil {
			v.PendingApply = update.FilePending(stateDir, st)
			return v, nil
		}
		return res, err
	}
	return get
}

// withCountryDataAge is GetUpdateFailures with the age of the MaxMind data (update.CountryDataOld, issue #5907), while pfBlockerNG is on
// and has MaxMind access. Data that no check of this Core is recorded for, as 4.0's, is as old as the older of the database and the country
// CSVs: one of the two may fail to download while the other is new.
func withCountryDataAge(get method, st *settings.Store, sched *scheduler.Scheduler, geoipDir string, now func() time.Time) method {
	failures := get.call
	get.call = func(ctx context.Context, params []byte) (any, error) {
		res, err := failures(ctx, params)
		answer, ok := res.(map[string][]update.Failure)
		if err != nil || !ok {
			return res, err
		}
		extras, xerr := st.GetClear("extras")
		ingest, ierr := st.GetClear("ingest")
		account, _ := extras["maxmindAccount"].(string)
		key, _ := extras["maxmindKey"].(string)
		if xerr != nil || ierr != nil || account == "" || key == "" || ingest["packageDisabled"] == true {
			return res, nil
		}
		view, err := sched.View()
		if err != nil {
			return res, nil // no schedule model: the failures stand without it
		}
		checked := view.LastSuccessfulCheck["extra:dcc"]
		if checked == 0 {
			for _, name := range []string{"GeoLite2-Country.mmdb", "GeoLite2-Country-Blocks-IPv4.csv"} {
				if data, err := os.Stat(filepath.Join(geoipDir, name)); err == nil && (checked == 0 || data.ModTime().Unix() < checked) {
					checked = data.ModTime().Unix()
				}
			}
		}
		if f, old := update.CountryDataOld(answer["failures"], checked, ingest["scheduledWorkDisabled"] == true, now()); old {
			answer["failures"] = append(answer["failures"], f)
			update.SortFailures(answer["failures"])
		}
		return answer, nil
	}
	return get
}

// updateMethods are the Update and schedule methods over sched and gate (docs/misc/core-api-protocol.md, "Update and
// schedule"). Without a scheduler (no --update-cmd) each answers unavailable.
func updateMethods(stateDir string, sched *scheduler.Scheduler, gate *update.Gate) map[string]method {
	var polling sync.Mutex // one GetUpdate reads or records a receipt at a time
	methods := map[string]method{
		// issue #4257: the widget's "Clear Failed Downloads"
		"ResetFeedFailures": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct {
				RequestID string `json:"requestId"`
			}{}); err != nil {
				return nil, err
			}
			if err := update.ResetFailures(stateDir); err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct{}{}, nil
		}},
		"StartUpdate": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID     string  `json:"requestId"`
				Trigger       string  `json:"trigger"`
				Scope         *string `json:"scope"`
				ForceParse    *bool   `json:"forceParse"`
				ForceDownload *string `json:"forceDownload"`
				Lifecycle     *string `json:"lifecycle"`
				PkgOp         *string `json:"pkgOp"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			scope, download, bad := "both", "none", []fieldError(nil)
			switch p.Trigger {
			case "manual":
				var scopeErr, downloadErr []fieldError
				scope, scopeErr = pick("scope", p.Scope, scope, "ip", "dnsbl", "both")
				download, downloadErr = pick("forceDownload", p.ForceDownload, download, update.ForceDownloads...)
				bad = append(scopeErr, downloadErr...)
			case "apply", "retry":
				if p.Scope != nil {
					bad = append(bad, fieldError{Field: "scope", Message: "only a manual Update takes a scope"})
				}
				if p.ForceParse != nil {
					bad = append(bad, fieldError{Field: "forceParse", Message: "only a manual Update takes forceParse"})
				}
				if p.ForceDownload != nil {
					bad = append(bad, fieldError{Field: "forceDownload", Message: "only a manual Update takes forceDownload"})
				}
			case "":
				bad = []fieldError{{Field: "trigger", Message: "required"}}
			default:
				bad = []fieldError{{Field: "trigger", Message: "must be one of manual, apply, retry"}}
			}
			lifecycle, lifecycleErr := pick("lifecycle", p.Lifecycle, "", "install")
			pkgOp, pkgOpErr := "", []fieldError(nil)
			if p.PkgOp == nil || *p.PkgOp != "" {
				pkgOp, pkgOpErr = pick("pkgOp", p.PkgOp, "", hooks.PkgOps...)
			}
			bad = append(append(bad, lifecycleErr...), pkgOpErr...)
			if bad != nil {
				return nil, newError(codeInvalidArgument, "the Update request is not valid; nothing was started", bad...)
			}
			req := update.Request{Trigger: p.Trigger, Scope: scope, Lifecycle: lifecycle, PkgOp: pkgOp}
			req.SetForce(p.ForceParse != nil && *p.ForceParse, download)
			err := sched.StartWith(req)
			switch {
			case errors.Is(err, update.ErrRunning):
				return nil, newError(codeConflict, err.Error())
			case errors.Is(err, update.ErrStopped), errors.Is(err, scheduler.ErrModel):
				return nil, newError(codeUnavailable, err.Error())
			case err != nil:
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct{}{}, err
		}},
		"GetUpdate": {call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				After *string `json:"after"` // the cursor of an earlier reply, a decimal string
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			var after int64
			if p.After != nil {
				var ok bool
				if after, ok = cursor(*p.After); !ok {
					return nil, newError(codeInvalidArgument, "after is the next of an earlier GetUpdate, a string of decimal digits",
						fieldError{Field: "after", Message: "must be a string of decimal digits that fits 63 bits"})
				}
			}
			polling.Lock() // another poll's read would hold the lock this poll's recovery needs
			defer polling.Unlock()
			// read before recording: a worker still holding the lifetime lock shows running, and one that released it is
			// recorded here, so no release between the two leaves the view unavailable
			view, err := gate.View(after, 0)
			if errors.Is(err, update.ErrRecoveryRequired) {
				// a concurrent recovery holding the lock leaves the receipt to it: the view then shows that Update running
				if err = sched.Recover(); err == nil || errors.Is(err, update.ErrRecoveryRequired) {
					view, err = gate.View(after, 0)
				}
			}
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return view, nil
		}},
		// issue #5121: only an Update changes the answer, but for what withCountryDataAge adds
		"GetUpdateFailures": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			failures, err := update.ReadFailures(stateDir)
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return map[string][]update.Failure{"failures": failures}, nil
		}},
		"GetSchedule": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			view, err := sched.View()
			if errors.Is(err, scheduler.ErrModel) {
				return nil, newError(codeUnavailable, err.Error())
			}
			return view, err
		}},
	}
	if sched == nil {
		for name, m := range methods {
			m.call = func(context.Context, []byte) (any, error) {
				return nil, newError(codeUnavailable, "Core runs no scheduler: start it with --update-cmd")
			}
			methods[name] = m
		}
	}
	return methods
}

// pick is an optional parameter's value: def when it is absent, else one of allowed.
func pick(field string, v *string, def string, allowed ...string) (string, []fieldError) {
	switch {
	case v == nil:
		return def, nil
	case slices.Contains(allowed, *v):
		return *v, nil
	}
	return def, []fieldError{{Field: field, Message: "must be one of " + strings.Join(allowed, ", ")}}
}

// cursor reads a GetUpdate cursor: decimal digits only (no sign, space or point) within 63 bits.
func cursor(s string) (int64, bool) {
	if s == "" || strings.Trim(s, "0123456789") != "" {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}
