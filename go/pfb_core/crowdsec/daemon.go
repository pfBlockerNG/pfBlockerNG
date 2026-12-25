package crowdsec

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
)

// daemon keeps the two tables equal to the LAPI's active bans (spec D1). One goroutine alone changes its state; run
// makes its LAPI requests on others and takes their results back.
type daemon struct {
	cfg    *Config
	log    *slog.Logger
	pf     Tables
	api    *lapiClient
	mu     sync.RWMutex // held while bans, pulled or dirty change, and by banned, which other goroutines call
	bans   *banSet
	pulled bool // a pull succeeded
	spoa   *spoaState
	now    func() time.Time
	after  func(time.Duration) <-chan time.Time // the early retries of a start-up pull that failed; nil: none (tests)
	status atomic.Pointer[Status]               // published after every pull and every update_frequency

	started   time.Time
	synced    bool    // the last pull succeeded; the next one is a delta, else a full pull (startup=true)
	dirty     [2]bool // a patch or replace failed: the next reconcile replaces the table
	lastPull  time.Time
	lastErrAt time.Time
	lastErr   string
	requests  uint64          // LAPI requests ended since start
	errors    uint64          // of which failed
	dropped   [2]RuleCounters // the inbound rules' counters at the last read
	window    [2]RuleCounters // drops counted since the last usage post, across counter resets
}

func newDaemon(cfg *Config, log *slog.Logger, pf Tables, api *lapiClient, now func() time.Time) *daemon {
	var sp *spoaState
	if cfg != nil && cfg.SPOA {
		sp = newSPOAState(cfg, log)
	}
	return &daemon{cfg: cfg, log: log, pf: pf, api: api, bans: newBanSet(), spoa: sp, now: now, started: now()}
}

func (d *daemon) refreshSPOA() {
	if d.spoa == nil {
		return
	}
	d.spoa.swap(d.bans.buildSPOATrees(d.cfg.APIKey))
}

func (d *daemon) tables() [2]string { return [2]string{tableV4, tableV6} }

// setup creates both tables if missing. What they hold stays enforced until the first pull replaces it: a restart of Core or of
// the bouncer leaves no gap (#4303). The drop counters start from what the rules hold now, so a restart counts no drop twice.
func (d *daemon) setup(ctx context.Context) error {
	for f, table := range d.tables() {
		if err := d.pf.Ensure(ctx, Family(f)); err != nil {
			return fmt.Errorf("creating table %s: %w", table, err)
		}
	}
	if sums, err := d.pf.Counters(ctx); err == nil {
		for f := range d.dropped {
			d.dropped[f] = sums[Family(f)]
		}
	}
	return nil
}

// recovered turns a panic in a LAPI request's goroutine into its error, logging where it happened: the bouncer runs in Core's
// process, which a panic there would end (#4303).
func (d *daemon) recovered(err *error) {
	if r := recover(); r != nil {
		*err = fmt.Errorf("panic: %v", r)
		logFiltered(d.log, d.cfg.APIKey, slog.LevelError, "LAPI request panicked: {panic}\n{stack}", "panic", r, "stack", string(debug.Stack()))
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
		logFiltered(d.log, d.cfg.APIKey, slog.LevelError, "LAPI pull failed: {err}", "err", err)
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

// apply patches the pull's net change into the tables and returns its new single addresses, whose states are to be killed once
// the tables are reconciled (so also when a patch failed and the reconcile installed them).
func (d *daemon) apply(ctx context.Context, resp *streamResponse) []netip.Addr {
	d.mu.Lock()
	res := d.bans.apply(resp)
	d.mu.Unlock()
	d.refreshSPOA()
	d.logUnused(res)
	tables := d.tables()
	var fresh []netip.Addr
	for f := range tables {
		add, del := res.add[f], res.del[f]
		if len(add)+len(del) > 0 && d.loaded(Family(f), "updating", d.pf.Patch(ctx, Family(f), prefixesOf(add), prefixesOf(del))) {
			if len(del) > 0 {
				d.log.Info("{table}: {values} values deleted", "table", tables[f], "values", len(del))
			}
			if len(add) > 0 {
				d.log.Info("{table}: {values} values added", "table", tables[f], "values", len(add))
			}
		}
		for _, b := range add {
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
	bans := newBanSet()
	res := bans.apply(resp)
	d.mu.Lock()
	d.bans, d.pulled = bans, true
	d.mu.Unlock()
	d.refreshSPOA()
	d.logUnused(res)
	tables := d.tables()
	var fresh []netip.Addr
	for f, bans := range res.add {
		if d.loaded(Family(f), "replacing", d.pf.Replace(ctx, Family(f), prefixesOf(bans))) {
			d.log.Info("{table}: replaced with the full set of {values} values", "table", tables[f], "values", len(bans))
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
		logFiltered(d.log, d.cfg.APIKey, slog.LevelWarn, "ignored {count} invalid ban values (first: {first})", "first", commaList(res.invalid[:min(n, 3)]), "count", n)
	}
	if res.skipped > 0 {
		d.log.Debug("skipped {count} decisions that are not ip or range bans", "count", res.skipped)
	}
}

func (d *daemon) setDirty(f Family, to bool) {
	d.mu.Lock()
	d.dirty[f] = to
	d.mu.Unlock()
}

// loaded reports how a patch or replace of f's table ended; a failure marks the table for replacement by the next reconcile.
func (d *daemon) loaded(f Family, what string, err error) bool {
	if err != nil {
		d.log.Error("{what} table {table}: {err}", "what", what, "table", d.tables()[f], "err", err)
		d.setDirty(f, true)
		return false
	}
	return true
}

func prefixesOf(bans []ban) []netip.Prefix {
	out := make([]netip.Prefix, len(bans))
	for i, b := range bans {
		out[i] = b.prefix
	}
	return out
}

// banned is Bouncer.Banned.
func (d *daemon) banned(ip netip.Addr) (ban Ban, known bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	f := inet
	if ip.Is6() {
		f = inet6
	}
	if !d.pulled || d.dirty[f] {
		return Ban{}, false
	}
	for bits := range ip.BitLen() + 1 {
		key := netip.PrefixFrom(ip, bits).Masked().String()
		if bits == ip.BitLen() {
			key = ip.String()
		}
		if e := d.bans.entries[key]; e != nil {
			m := e.lowestMeta()
			return Ban{e.prefix, redactOrigin(m.origin, d.cfg.APIKey), m.scenario}, true
		}
	}
	return Ban{}, true
}

// killStates cuts the existing connections of newly banned single addresses.
func (d *daemon) killStates(ctx context.Context, fresh []netip.Addr) {
	if len(fresh) == 0 {
		return
	}
	if err := d.pf.KillStates(ctx, fresh); err != nil {
		d.log.Error("killing the states of {count} new addresses: {err}", "count", len(fresh), "err", err)
		return
	}
	d.log.Debug("killed the states of {count} new addresses, where they had any", "count", len(fresh))
}

// reconcile re-creates a missing table and replaces a table whose count differs from the in-memory set, or whose
// last add or delete failed. It runs after every pull once one succeeded: a table that something removed comes back after the next pull.
func (d *daemon) reconcile(ctx context.Context) {
	if d.lastPull.IsZero() { // no pull has succeeded: no set to hold the tables to, so they keep what they hold (#4303)
		return
	}
	have, err := d.pf.Counts(ctx)
	if err != nil {
		d.log.Error("reading the tables: {err}", "err", err)
		return
	}
	for f, table := range d.tables() {
		want := d.bans.prefixes(Family(f))
		c := have[Family(f)]
		missing, addresses := !c.Exists, c.N
		if missing {
			if err := d.pf.Ensure(ctx, Family(f)); err != nil {
				d.log.Error("creating table {table}: {err}", "table", table, "err", err)
				continue
			}
		}
		if !missing && !d.dirty[f] && addresses == len(want) {
			continue
		}
		if err := d.pf.Replace(ctx, Family(f), want); err != nil {
			d.log.Error("replacing table {table}: {err}", "table", table, "err", err)
			continue
		}
		d.setDirty(Family(f), false)
		if missing {
			d.log.Info("{table}: restored {values} values (table was missing)", "table", table, "values", len(want))
		} else {
			d.log.Info("{table}: restored {values} values (table was holding {held})", "table", table, "values", len(want), "held", addresses)
		}
	}
}

func (d *daemon) readCounters(ctx context.Context) {
	sums, err := d.pf.Counters(ctx)
	if err != nil {
		d.log.Warn("reading the rule counters: {err}", "err", err)
		return
	}
	for f := range d.dropped {
		cur := sums[Family(f)]
		d.window[f].Packets += since(cur.Packets, d.dropped[f].Packets)
		d.window[f].Bytes += since(cur.Bytes, d.dropped[f].Bytes)
		d.dropped[f] = cur
	}
}

// origins counts the family's values per origin as published (status file, usage labels): an origin that repeats the
// API key is shown as "(hidden)".
func (d *daemon) origins(f Family) map[string]int {
	out := map[string]int{}
	for origin, n := range d.bans.origins(f) {
		out[redactOrigin(origin, d.cfg.APIKey)] += n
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
		Dropped:                map[string]RuleCounters{},
	}
	for f := range 2 {
		st.Banned[ipTypes[f]] = familyBans{Total: len(d.bans.keys(Family(f))), Origins: d.origins(Family(f))}
		st.Dropped[ipTypes[f]] = d.dropped[f]
	}
	if d.spoa != nil {
		st.SPOA = d.statusSPOA()
	}
	d.status.Store(st)
}

// statusSPOA is the SPOA part of the status; the bouncer answers the listener.
func (d *daemon) statusSPOA() *spoaStatus {
	v4, v6 := d.spoa.counts()
	return &spoaStatus{
		Enabled:       true,
		AppSecEnabled: d.spoa.appSec != nil,
		Lookups:       d.spoa.lookups.Load(),
		Blocked:       d.spoa.blocked.Load(),
		AppSecLookups: d.spoa.appsecLookups.Load(),
		AppSecBlocked: d.spoa.appsecBlocked.Load(),
		AppSecErrors:  d.spoa.appsecErrors.Load(),
		CaptchaServed: d.spoa.captchaServed.Load(),
		CaptchaSolved: d.spoa.captchaSolved.Load(),
		EntriesV4:     v4,
		EntriesV6:     v6,
	}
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
		in.origins[f] = d.origins(Family(f))
	}
	d.window = [2]RuleCounters{}
	return usagePayload(in)
}

func (d *daemon) finishUsage(err error) {
	d.count(err)
	if err != nil {
		logFiltered(d.log, d.cfg.APIKey, slog.LevelWarn, "usage metrics not sent: {err}", "err", err)
		return
	}
	d.log.Debug("usage metrics sent")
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

// run pulls at once, then on every tick, and sooner after each failed pull until one succeeded (1 s, doubling, below the
// tick); posts usage after the first successful pull and on its ticker; publishes its status on its own ticker; and returns
// when ctx ends, leaving the tables as they are. LAPI requests run off this goroutine one at a time, a due usage post first, so a slow one delays none of the rest (#4117). done, when set, is told of each
// handled event (tests synchronise on it).
func (d *daemon) run(ctx context.Context, ticks, usage, status <-chan time.Time, done func(string)) {
	notify := func(event string) {
		if done != nil {
			done(event)
		}
	}
	finished := make(chan func(), 1) // an ended request's handling, run here
	busy, pullDue, usageDue := false, true, false
	var retry <-chan time.Time
	backoff := time.Second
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
			logFiltered(d.log, d.cfg.APIKey, slog.LevelWarn, "usage metrics not sent: {err}", "err", err)
			notify("usage")
		}
		if pullDue {
			pullDue, busy, retry = false, true, nil // this pull stands for any retry still pending
			full := !d.synced
			go func() {
				var resp *streamResponse
				var err error
				func() { defer d.recovered(&err); resp, err = d.api.pull(ctx, full) }()
				finished <- func() {
					first := d.lastPull.IsZero()
					_ = d.finishPull(ctx, full, resp, err)
					usageDue = usageDue || first && err == nil
					// The LAPI may come up after Core (a boot, a restart of CrowdSec): until a pull succeeds, retry sooner than the tick.
					if first && err != nil && d.after != nil && backoff < interval {
						retry, backoff = d.after(backoff), 2*backoff
					}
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
		case <-retry:
			retry, pullDue = nil, true
			next()
		case <-usage:
			usageDue = true
			next()
		case <-status:
			d.publishStatus()
			notify("status")
		}
	}
}
