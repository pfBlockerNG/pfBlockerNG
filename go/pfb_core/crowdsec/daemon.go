package crowdsec

import (
	"context"
	"fmt"
	"net/netip"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/spoa"
)

// daemon keeps the two tables equal to the LAPI's active bans (spec D1). All of its state lives in one goroutine; run
// makes its LAPI requests on others and takes their results back.
type daemon struct {
	cfg     *Config
	log     *logger
	pf      *pfctl
	api     *lapiClient
	bans    *banSet
	spoa    *spoaState
	spoaSrv *spoa.Server
	now     func() time.Time
	status  atomic.Pointer[Status] // published after every pull and every update_frequency

	started   time.Time
	synced    bool    // the last pull succeeded; the next one is a delta, else a full pull (startup=true)
	dirty     [2]bool // a pfctl add or delete failed: the next reconcile replaces the table
	lastPull  time.Time
	lastErrAt time.Time
	lastErr   string
	requests  uint64     // LAPI requests ended since start
	errors    uint64     // of which failed
	dropped   [2]counter // the inbound rules' counters at the last read
	window    [2]counter // drops counted since the last usage post, across counter resets
}

func newDaemon(cfg *Config, log *logger, pf *pfctl, api *lapiClient, now func() time.Time) *daemon {
	var sp *spoaState
	if cfg != nil && cfg.SPOAListen != "" {
		sp = newSPOAState(cfg, log)
	}
	return &daemon{cfg: cfg, log: log, pf: pf, api: api, bans: newBanSet(), spoa: sp, now: now, started: now()}
}

func (d *daemon) refreshSPOA() {
	if d.spoa == nil {
		return
	}
	d.spoa.swap(d.bans.buildSPOATree(d.cfg.APIKey))
}

func (d *daemon) tables() [2]string { return [2]string{tableV4, tableV6} }

// setup creates both tables if missing. What they hold stays enforced until the first pull replaces it: a restart of Core or of
// the bouncer leaves no gap (#4303). The drop counters start from what the rules hold now, so a restart counts no drop twice.
func (d *daemon) setup(ctx context.Context) error {
	tables := d.tables()
	for _, table := range tables {
		if err := d.pf.createTable(ctx, table); err != nil {
			return fmt.Errorf("creating table %s: %w", table, err)
		}
	}
	if sums, err := d.pf.counters(ctx, tables[:]); err == nil {
		for f, table := range tables {
			d.dropped[f] = sums[table]
		}
	}
	return nil
}

// recovered turns a panic in a LAPI request's goroutine into its error, logging where it happened: the bouncer runs in Core's
// process, which a panic there would end (#4303).
func (d *daemon) recovered(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("panic: %v", r)
		d.log.errorf("LAPI request panicked: %v\n%s", r, debug.Stack())
	}
}

// finishPull applies a fetched stream, reconciles, reads the counters and writes the status. A failed fetch
// changes nothing in pf; it is returned after the rest of the tick has run, and the next tick pulls the full set: the
// LAPI may have moved this bouncer's cursor past the delta it could not read (#4077).
func (d *daemon) finishPull(ctx context.Context, full bool, resp *streamResponse, err error) error {
	var fresh []netip.Addr
	d.count(err)
	d.synced = err == nil
	if err != nil {
		d.lastErr, d.lastErrAt = err.Error(), d.now()
		d.log.errorf("LAPI pull failed: %v", err)
	} else {
		d.lastPull = d.now()
		if full {
			fresh = d.replace(ctx, resp)
		} else {
			fresh = d.apply(ctx, resp)
		}
	}
	d.reconcile(ctx)
	d.killStates(ctx, fresh)
	d.readCounters(ctx)
	d.publishStatus()
	return err
}

// apply loads the pull's net change into pf and returns its new single addresses, whose states are to be killed once
// the tables are reconciled (so also when an add failed and the reconcile installed them).
func (d *daemon) apply(ctx context.Context, resp *streamResponse) []netip.Addr {
	res := d.bans.apply(resp)
	d.refreshSPOA()
	d.logUnused(res)
	tables := d.tables()
	for f, bans := range res.del {
		if len(bans) > 0 && d.load(ctx, family(f), "delete", bans) {
			d.log.infof("%s: %d values deleted", tables[f], len(bans))
		}
	}
	var fresh []netip.Addr
	for f, bans := range res.add {
		if len(bans) > 0 && d.load(ctx, family(f), "add", bans) {
			d.log.infof("%s: %d values added", tables[f], len(bans))
		}
		for _, b := range bans {
			if b.single {
				fresh = append(fresh, b.addr)
			}
		}
	}
	return fresh
}

// replace makes a full pull the whole in-memory set and replaces both tables with it. It returns the set's single
// addresses that were not banned before, whose states are to be killed.
func (d *daemon) replace(ctx context.Context, resp *streamResponse) []netip.Addr {
	old := d.bans
	d.bans = newBanSet()
	res := d.bans.apply(resp)
	d.refreshSPOA()
	d.logUnused(res)
	tables := d.tables()
	var fresh []netip.Addr
	for f, bans := range res.add {
		if d.load(ctx, family(f), "replace", bans) {
			d.log.infof("%s: replaced with the full set of %d values", tables[f], len(bans))
		}
		for _, b := range bans {
			if _, was := old.entries[b.key]; b.single && !was {
				fresh = append(fresh, b.addr)
			}
		}
	}
	return fresh
}

func (d *daemon) logUnused(res applyResult) {
	if n := len(res.invalid); n > 0 {
		d.log.warnf("ignored %d invalid ban values (first: %s)", n, strings.Join(res.invalid[:min(n, 3)], ", "))
	}
	if res.skipped > 0 {
		d.log.debugf("skipped %d decisions that are not ip or range bans", res.skipped)
	}
}

// load feeds bans to `pfctl -T op`; a failure marks the table for replacement by the next reconcile.
func (d *daemon) load(ctx context.Context, f family, op string, bans []ban) bool {
	keys := make([]string, len(bans))
	for i, b := range bans {
		keys[i] = b.key
	}
	if err := d.pf.load(ctx, d.tables()[f], op, keys); err != nil {
		d.log.errorf("pfctl %s on %s: %v", op, d.tables()[f], err)
		d.dirty[f] = true
		return false
	}
	return true
}

// killStates cuts the existing connections of newly banned single addresses, reading the state list once.
func (d *daemon) killStates(ctx context.Context, fresh []netip.Addr) {
	if len(fresh) == 0 {
		return
	}
	states, err := d.pf.stateAddrs(ctx)
	if err != nil {
		d.log.errorf("pfctl reading states: %v", err)
		return
	}
	for _, addr := range fresh {
		if !states[addr] {
			continue
		}
		if err := d.pf.killStates(ctx, addr); err != nil {
			d.log.errorf("pfctl killing states of %s: %v", addr, err)
		} else {
			d.log.debugf("killed the states of %s", addr)
		}
	}
}

// reconcile re-creates a missing table and replaces a table whose count differs from the in-memory set, or whose
// last add or delete failed. A filter reload kills both tables; this is how they come back.
func (d *daemon) reconcile(ctx context.Context) {
	if d.lastPull.IsZero() { // no pull has succeeded: no set to hold the tables to, so they keep what they hold (#4303)
		return
	}
	have, err := d.pf.tables(ctx)
	if err != nil {
		d.log.errorf("pfctl reading tables: %v", err)
		return
	}
	for f, table := range d.tables() {
		want := d.bans.keys(family(f))
		addresses, exists := have[table]
		missing := !exists
		if missing {
			if err := d.pf.createTable(ctx, table); err != nil {
				d.log.errorf("pfctl creating table %s: %v", table, err)
				continue
			}
		}
		if !missing && !d.dirty[f] && addresses == len(want) {
			continue
		}
		if err := d.pf.load(ctx, table, "replace", want); err != nil {
			d.log.errorf("pfctl replacing table %s: %v", table, err)
			continue
		}
		d.dirty[f] = false
		d.log.infof("%s: restored %d values (table was %s)", table, len(want), describe(missing, addresses))
	}
}

func describe(missing bool, addresses int) string {
	if missing {
		return "missing"
	}
	return fmt.Sprintf("holding %d", addresses)
}

func (d *daemon) readCounters(ctx context.Context) {
	tables := d.tables()
	sums, err := d.pf.counters(ctx, tables[:])
	if err != nil {
		d.log.warnf("pfctl reading rule counters: %v", err)
		return
	}
	for f, table := range tables {
		cur := sums[table]
		d.window[f].Packets += since(cur.Packets, d.dropped[f].Packets)
		d.window[f].Bytes += since(cur.Bytes, d.dropped[f].Bytes)
		d.dropped[f] = cur
	}
}

// origins counts the family's values per origin as published (status file, usage labels): an origin that repeats the
// API key is shown as "(hidden)".
func (d *daemon) origins(f family) map[string]int {
	out := map[string]int{}
	for origin, n := range d.bans.origins(f) {
		if strings.Contains(origin, d.cfg.APIKey) {
			origin = "(hidden)"
		}
		out[origin] += n
	}
	return out
}

func (d *daemon) publishStatus() {
	st := &Status{
		Version:                version,
		StartTime:              d.started.Unix(),
		UpdateFrequencySeconds: int64(interval / time.Second),
		UpdatedAt:              d.now().Unix(),
		LastPull:               unixOrZero(d.lastPull),
		LastErrorTime:          unixOrZero(d.lastErrAt),
		LastError:              d.lastErr,
		LAPIRequests:           d.requests,
		LAPIErrors:             d.errors,
		Banned:                 map[string]familyBans{},
		Dropped:                map[string]counter{},
	}
	for f := range 2 {
		st.Banned[ipTypes[f]] = familyBans{Total: len(d.bans.keys(family(f))), Origins: d.origins(family(f))}
		st.Dropped[ipTypes[f]] = d.dropped[f]
	}
	if d.spoa != nil {
		v4, v6 := d.spoa.counts()
		sp := &spoaStatus{
			Enabled:       true,
			Listen:        d.cfg.SPOAListen,
			AppSecEnabled: d.spoa.appSec != nil,
			AppSecLookups: d.spoa.appsecLookups.Load(),
			AppSecBlocked: d.spoa.appsecBlocked.Load(),
			AppSecErrors:  d.spoa.appsecErrors.Load(),
			EntriesV4:     v4,
			EntriesV6:     v6,
		}
		if d.spoaSrv != nil {
			m := d.spoaSrv.Metrics()
			sp.Lookups = m.Lookups
			sp.Blocked = m.Blocked
			sp.Errors = m.Errors
		}
		st.SPOA = sp
	}
	d.status.Store(st)
}

func unixOrZero(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

// usageBody closes the usage window: reads the counters and renders the window, which starts again from zero.
func (d *daemon) usageBody(ctx context.Context) ([]byte, error) {
	d.readCounters(ctx)
	in := usageInput{start: d.started, now: d.now(), window: usageInterval, dropped: d.window}
	for f := range 2 {
		in.origins[f] = d.origins(family(f))
	}
	d.window = [2]counter{}
	return usagePayload(in)
}

func (d *daemon) finishUsage(err error) {
	d.count(err)
	if err != nil {
		d.log.warnf("usage metrics not sent: %v", err)
		return
	}
	d.log.debugf("usage metrics sent")
}

func (d *daemon) count(err error) {
	d.requests++
	if err != nil {
		d.errors++
	}
}

// since is cur's growth over prev; a counter below prev was reset by a filter reload and counted from zero.
func since(cur, prev uint64) uint64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// run pulls at once, then on every tick; reconciles after each filter reload; posts usage after the first successful pull and on
// its ticker; publishes its status on its own ticker; and returns when ctx ends, leaving the tables as they are. LAPI requests run
// off this goroutine one at a time, a due usage post first, so a slow one delays none of the rest (#4117). done, when
// set, is told of each handled event (tests synchronise on it).
func (d *daemon) run(ctx context.Context, ticks, usage, status <-chan time.Time, reloaded <-chan struct{}, done func(string)) {
	notify := func(event string) {
		if done != nil {
			done(event)
		}
	}
	finished := make(chan func(), 1) // an ended request's handling, run here
	busy, pullDue, usageDue := false, true, false
	next := func() {
		if busy {
			return
		}
		if usageDue {
			usageDue = false
			body, err := d.usageBody(ctx)
			if err == nil {
				busy = true
				go func() {
					var err error
					func() { defer d.recovered(&err); err = d.api.postUsage(ctx, body) }()
					finished <- func() { d.finishUsage(err); notify("usage") }
				}()
				return
			}
			d.log.warnf("usage metrics not sent: %v", err)
			notify("usage")
		}
		if pullDue {
			pullDue, busy = false, true
			full := !d.synced
			go func() {
				var resp *streamResponse
				var err error
				func() { defer d.recovered(&err); resp, err = d.api.pull(ctx, full) }()
				finished <- func() {
					first := d.lastPull.IsZero()
					_ = d.finishPull(ctx, full, resp, err)
					usageDue = usageDue || first && err == nil
					notify("pull")
				}
			}()
		}
	}
	next()
	for {
		select {
		case <-ctx.Done():
			return
		case handle := <-finished:
			busy = false
			handle()
			next()
		case <-ticks:
			pullDue = true
			next()
		case <-reloaded:
			d.log.infof("filter reloaded: checking the tables")
			d.reconcile(ctx)
			notify("reconcile")
		case <-usage:
			usageDue = true
			next()
		case <-status:
			d.publishStatus()
			notify("status")
		}
	}
}
