package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/contain"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/reason"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// ipUnlockKind is the ledger kind of a temporary IP unlock: the target is the address, the scope the table.
const ipUnlockKind = "ip-unlock"

// ipHoleJobWait bounds Core's wait for one iphole job; the job itself, which changes pf, is never signalled. Only a test
// changes it.
var ipHoleJobWait = 2 * time.Minute

// ipHoleJobOutputWait bounds Core's wait for the job's output after its deadline: the Outpost's job holds it open.
const ipHoleJobOutputWait = time.Second

// ipUnlockAnswerWait bounds how long a Set waits for its jobs before Core answers it as queued: well within the page's own
// wait for Core (PFB_CORE_PAGE_TIMEOUT, 5 s), so the page never reports a failure for a Set Core then carries out.
const ipUnlockAnswerWait = 3 * time.Second

var (
	// errIPHoleBusy is the iphole job's exit status 75: another pass holds the feed-pass lock, so it changed nothing and a
	// later try can succeed. Core queues a Set it meets, as one sent while an Update runs.
	errIPHoleBusy = errors.New("another pass holds the feed-pass lock")
	// errIPHoleRefused is the iphole job's exit status 2: the Outpost refused the job before it changed anything.
	errIPHoleRefused = errors.New("the Outpost refused the job")
	// errIPNotBlocked refuses an Unlock of an address the table's set does not hold (#1470): there is nothing to unlock.
	errIPNotBlocked = errors.New("nothing to unlock")

	ipUnlockNotBlocked = reason.New("ip_unlock_not_blocked", "nothing to unlock: %s has no block that an Unlock lifts", "address")
	ipUnlockKept       = reason.New("ip_unlock_kept", "an Unlock covers the entries of feeds only: GeoIP or a Custom List blocks %s, so it is not unlocked from %s", "address", "table")
)

// ipNotBlockedError is the errIPNotBlocked of address and table, the one of a Set that it refuses.
type ipNotBlockedError struct{ address, table string }

func (e ipNotBlockedError) Error() string {
	return fmt.Sprintf("%v: %s is not currently blocked by %s or through a feed of a Deny table", errIPNotBlocked, e.address, e.table)
}

func (ipNotBlockedError) Unwrap() error { return errIPNotBlocked }

// ipKeptError refuses an Unlock of address from table when GeoIP or a Custom Source lists the address (#4716): it would go on
// blocking it, as it does an exempt address.
type ipKeptError struct{ address, table string }

func (e ipKeptError) Error() string { return ipUnlockKept.With(e.address, e.table).Message }

// ipUnlockExpiresMessage refuses an expiry. One already past is none of these: its unlock has ended and is left out (ipHoles.set).
const ipUnlockExpiresMessage = "is not a time, in Unix seconds, at most a day ahead"

// ipHoleJob has the Outpost carry out op on table for address (issue #1508): "punch" takes the address out of the live pf
// table and the table's alias file, "restore" puts it back into both. Only a test replaces it.
var ipHoleJob = func(op, table, address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), ipHoleJobWait)
	defer cancel()
	var out bytes.Buffer
	cmd := process.CommandContext(ctx, process.JobPrefix+"iphole", op, table, address)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = ipHoleJobOutputWait
	defer process.WithLink(cmd)()
	if err := cmd.Run(); err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			err = map[int]error{75: errIPHoleBusy, 2: errIPHoleRefused}[exit.ExitCode()] // nil: as it failed
			if err == nil {
				err = exit
			}
		}
		if reason := process.JobReason(out.String()); reason != "" {
			err = fmt.Errorf("%w: %s", err, reason)
		}
		return fmt.Errorf("the Outpost's %s of %s in %s: %w", op, address, table, err)
	}
	return nil
}

// ipHoleLater is a job that changed nothing and a later try can carry out: the Outpost was busy, or could not be reached
// (#4759). Core keeps a Set that meets it and tries it again.
func ipHoleLater(err error) bool {
	return errors.Is(err, errIPHoleBusy) || errors.Is(err, process.ErrUnreachable)
}

// ipUnlockRequest is a Set: the whole set of unlocks the page wants, and the addresses whose unlock ends because a durable
// exemption (an Exempt group or a permit) now covers them, so their end puts nothing back. Punch, Core's own, are the unlocks a
// try found Core not holding, kept before they are stored: each is punched, again on each try, since a punch done once is done.
type ipUnlockRequest struct {
	Unlocks []update.IPHole `json:"unlocks"`
	Exempt  []string        `json:"exempt,omitempty"`
	Punch   []update.IPHole `json:"punch,omitempty"`
}

// ipHoles is Core as the only writer of temporary IP unlocks (issue #1508, owner amendment 2026-12-14). A Set is checked,
// then kept in the pending file, so a restart cannot lose a click, then carried out by one worker under the ledger's hold:
// each new unlock is recorded in the ledger and stored in ip-holes, then punched by the Outpost in each table it lifts
// (update.HoleTables); each dropped one is put back by the Outpost where the set still holds the address, and removed. A Set the
// gate refuses while an Update, a recovery or another holder has it is tried again when the gate is given back
// (Gate.Released) and, for a worker an earlier Core left running, whose end this Core does not see, with the ledger's backoff;
// one the Outpost finds busy, or that cannot reach it, with that backoff; one that fails otherwise, never. After an Update, and at
// its start, the worker also ends the unlocks that lift nothing any more (update.Lapsed), as a Set that leaves them out would.
type ipHoles struct {
	store      *resources.Store
	temp       *ledger
	pending    string
	job        func(op, table, address string) error
	logf       func(string, ...any)
	after      func(time.Duration) <-chan time.Time
	answerWait time.Duration
	live       atomic.Pointer[map[netip.Addr]int64] // when the last unlock of an address ends: what each request of HAProxy from a listed client asks

	mu   sync.Mutex // the pending file, seq, next and unpunched
	seq  int        // the Sets kept so far: a try drops the pending file only when no Set came after it read it
	next *ipRound   // the try that will read the pending file next
	// the held unlocks whose punch, or whose put-back by a Lock, failed in a table: a Set that gives one another expiry, as the
	// page's Unlock does, has it punched again. One sent back as held is no click on it, and stays as it is.
	// shortcut: a restarted Core forgets them and takes such a Set as done; store them if that shows, the next Update opens the tables
	unpunched []update.IPHole
	wakeC     chan struct{}
	built     atomic.Bool // an Update ended, or Core started, and the unlocks are not checked since (flush)
	stop      context.CancelFunc
	wg        sync.WaitGroup
}

// ipRound is one try of the pending Set: done closes once err is known.
type ipRound struct {
	done chan struct{}
	err  error
}

func newIPHoles(store *resources.Store, pending string, logf func(string, ...any)) *ipHoles {
	h := &ipHoles{store: store, pending: pending, job: ipHoleJob, logf: logf, after: clockAfter, answerWait: ipUnlockAnswerWait,
		next: &ipRound{done: make(chan struct{})}, wakeC: make(chan struct{}, 1)}
	held, err := update.IPHoles(store)
	if err != nil {
		logf("the temporary IP unlocks cannot be read: HAProxy is told of none: %v", err)
	}
	live := lastEnds(held)
	h.live.Store(&live)
	return h
}

// hold stores held as the unlocks Core holds. When it cannot, HAProxy is told of what ended all the same, and of nothing that is new: a Lock has put its
// address back by now, and no table is open for a new unlock.
func (h *ipHoles) hold(held []update.IPHole) error {
	err := update.SetIPHoles(h.store, held)
	live := lastEnds(held)
	if err != nil {
		before := *h.live.Load()
		for a, end := range live {
			live[a] = min(end, before[a])
		}
	}
	h.live.Store(&live)
	return err
}

// unlocked is whether an unlock that has not ended has ip. It reads no file.
func (h *ipHoles) unlocked(ip netip.Addr) bool {
	return (*h.live.Load())[ip.Unmap()] > clockNow().Unix()
}

// lastEnds is when the last unlock of each address in held ends, in Unix seconds.
func lastEnds(held []update.IPHole) map[netip.Addr]int64 {
	ends := map[netip.Addr]int64{}
	for _, o := range held {
		if a, err := netip.ParseAddr(o.Address); err == nil {
			ends[a] = max(ends[a], o.Expires)
		}
	}
	return ends
}

// start runs the worker until ctx ends or close, and has it carry out a Set a stopped Core kept, and check the unlocks after an
// Update that ended since.
func (h *ipHoles) start(ctx context.Context) {
	ctx, h.stop = context.WithCancel(ctx)
	h.wg.Add(1)
	go h.run(ctx)
	h.updated()
}

func (h *ipHoles) close() {
	if h.stop != nil {
		h.stop()
	}
	h.wg.Wait()
}

// updated has the worker check the unlocks against what an Update built: one that lifts nothing any more ends (issue #5811).
func (h *ipHoles) updated() {
	h.built.Store(true)
	h.wake()
}

// wake has the worker try the pending Set, and the check updated asked for: a Set came, or the Update lock was given back.
func (h *ipHoles) wake() {
	select {
	case h.wakeC <- struct{}{}:
	default:
	}
}

func (h *ipHoles) run(ctx context.Context) {
	defer h.wg.Done()
	var retry <-chan time.Time
	wait := undoRetryMin
	told := -1 // the Set whose unreachable Outpost is logged: once for each, and again after a try that was carried out
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.wakeC:
		case <-retry:
		}
		h.mu.Lock()
		round, seq := h.next, h.seq
		h.next = &ipRound{done: make(chan struct{})}
		built := h.built.Swap(false) // under mu: a Set kept after this was checked against what that Update built
		req, ok := h.readPending()
		h.mu.Unlock()
		err := contain.Err(func() (err error) {
			if !ok && built { // no Set waits: the unlocks Core holds are checked, and without one no Hold is taken
				req.Unlocks, err = update.IPHoles(h.store)
			}
			if err == nil && (ok || len(req.Unlocks) > 0) {
				err = h.flush(ctx, req, built)
			}
			return err
		})
		retry = nil
		switch {
		case ipHoleLater(err), errors.Is(err, update.ErrRecoveryRequired), errors.Is(err, update.ErrRunning):
			// the worker's own Hold, given back, woke it (Gate.Released): only the backoff ends the wait. A Set that came during
			// the try waits for it too, at most a minute, while the Outpost is busy or away anyway.
			if ipHoleLater(err) {
				select {
				case <-h.wakeC:
				default:
				}
			}
			if built { // not checked yet: the next try does
				h.built.Store(true)
			}
			retry, wait = h.after(wait), min(2*wait, undoRetryMax) // asked before the Set answers: a clock moved after it ends it
			if errors.Is(err, process.ErrUnreachable) && told != seq {
				told = seq
				h.logf("the temporary IP unlocks are kept until the Outpost can be reached: %v", err)
			}
		case errors.Is(err, update.ErrStopped): // Core is closing
		default:
			wait, told = undoRetryMin, -1
			if err != nil {
				h.logf("the temporary IP unlocks are not all carried out: %v", err)
			}
			if _, ok := err.(contain.Panic); ok {
				err = errors.New("Core failed at a step, and its log says where") // for the page: no stack
				_ = contain.Err(func() error {                                    // the read can be what panicked
					held, err := update.IPHoles(h.store)
					for _, o := range held { // which of them it had carried out is not known, and a punch done once is done
						h.setUnpunched(o, true)
					}
					return err
				})
			}
			h.mu.Lock()
			if ok && h.seq == seq { // done, or failed for good: a later Set is kept
				_ = os.Remove(h.pending)
			}
			h.mu.Unlock()
		}
		round.err = err
		close(round.done)
	}
}

// set checks req, keeps it and has the worker carry it out: queued is true when it is not carried out yet, because an
// Update runs, the Outpost is busy or cannot be reached, or its jobs outlast the answer's wait. A Set Core refuses changes nothing, also not a
// queued Set before it; one that fails later is not kept, and what was carried out of it is held.
func (h *ipHoles) set(req ipUnlockRequest) (queued bool, err error) {
	h.mu.Lock()
	held, err := update.IPHoles(h.store)
	if err != nil {
		h.mu.Unlock()
		return false, err
	}
	prev, _ := h.readPending()
	now := clockNow()
	// an unlock that ended since the page read it is no part of the Set: once its undo has run, Core cannot tell it from one it
	// never held (issue #5813)
	req.Unlocks = update.LiveIPHoles(req.Unlocks, now)
	// an expired unlock's address may be back in its table: a renewal of it is checked and punched as a new one
	live := update.LiveIPHoles(held, now)
	h.unpunched = slices.DeleteFunc(h.unpunched, func(o update.IPHole) bool {
		return !slices.ContainsFunc(live, func(l update.IPHole) bool { return sameHole(l, o) })
	})
	// what the page may have read, and sends back with a click on another address: none of it is checked as a new unlock
	read := slices.Concat(live, update.LiveIPHoles(prev.Unlocks, now))
	for _, w := range req.Unlocks { // the flush, under the hold, works out what to punch
		known := func(o update.IPHole) bool { return sameHole(o, w) }
		if slices.ContainsFunc(prev.Punch, known) || slices.ContainsFunc(h.unpunched, known) && !slices.Contains(live, w) {
			req.Punch = append(req.Punch, w) // a punch the queued Set has not carried out yet, or the user's Unlock after one that failed
		}
		fresh := !slices.ContainsFunc(read, known)
		asLong := func(o update.IPHole) bool { return sameHole(o, w) && o.Expires >= w.Expires }
		if !slices.ContainsFunc(read, asLong) { // new, or longer than what the page read
			kept, err := update.Kept(h.store, w.Table, w.Address)
			if kept {
				err = ipKeptError{w.Address, w.Table}
			}
			covers := !fresh // no table need hold the address of one the page read: a feed can bring it back
			if err == nil && fresh {
				covers, err = update.Covers(h.store, w.Table, w.Address)
			}
			if err == nil && !covers { // read only then: the alert's own table nearly always holds the address
				var tables []string
				if tables, err = update.HoleTables(h.store, w, false); err == nil && len(tables) == 0 {
					err = ipNotBlockedError{w.Address, w.Table}
				}
			}
			if err != nil {
				h.mu.Unlock()
				return false, err
			}
		}
	}
	for _, a := range prev.Exempt { // a queued exemption still ends its unlock without putting the address back
		if !slices.Contains(req.Exempt, a) && !slices.ContainsFunc(req.Unlocks, func(u update.IPHole) bool { return u.Address == a }) {
			req.Exempt = append(req.Exempt, a)
		}
	}
	b, err := json.Marshal(req)
	if err == nil {
		err = writeFileAtomic(h.pending, b)
	}
	if err != nil {
		h.mu.Unlock()
		return false, err
	}
	h.seq++
	round := h.next
	h.wake() // under mu, so run's drain after a busy try takes this wake too: a later one would skip the backoff
	h.mu.Unlock()
	select {
	case <-round.done:
	case <-time.After(h.answerWait):
		return true, nil
	}
	if errors.Is(round.err, update.ErrRunning) || errors.Is(round.err, update.ErrStopped) || ipHoleLater(round.err) ||
		errors.Is(round.err, update.ErrRecoveryRequired) {
		return true, nil
	}
	return false, round.err
}

// get is the live unlocks: those of a queued Set (queued), else those Core holds.
func (h *ipHoles) get() (unlocks []update.IPHole, queued bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	req, queued := h.readPending()
	if queued {
		return update.LiveIPHoles(req.Unlocks, clockNow()), true, nil
	}
	held, err := update.IPHoles(h.store)
	return update.LiveIPHoles(held, clockNow()), false, err
}

// sameHole is true when a and b unlock the same address from the same table, whatever their expiries.
func sameHole(a, b update.IPHole) bool { return a.Address == b.Address && a.Table == b.Table }

// flush carries out req under the ledger's hold. Each new unlock is recorded and stored before the Outpost punches it, so a
// Core that stops in between still holds it, and its undo puts the address back. A punch that fails is put back at once and
// then dropped; one the Outpost refused before it acted is dropped; one whose put-back fails too stays held until its undo.
// The reply names only failures of unlocks the Set changes: the put-back of one that expired, or that the check below ends, is its
// undo's, which the ledger retries. A ctx that ends stops it between jobs with update.ErrStopped, and the Set stays queued for the next start.
//
// With built, an Update ended since the last try: a wanted unlock that lifts nothing any more (update.Lapsed) ends as if the Set
// did not name it. One Core does not hold is checked always, since Core may have ended it after set checked the Set, and is left
// out. The reply names, with an ipKeptError, only one that the Set gives a later end than Core holds; the rest is logged.
func (h *ipHoles) flush(ctx context.Context, req ipUnlockRequest, built bool) error {
	return h.temp.hold(func() error {
		held, err := update.IPHoles(h.store)
		if err != nil {
			return err
		}
		now := clockNow()
		named, live := update.LiveIPHoles(req.Unlocks, now), update.LiveIPHoles(held, now)
		var errs []error
		want := slices.DeleteFunc(slices.Clone(named), func(w update.IPHole) bool {
			i := slices.IndexFunc(live, func(o update.IPHole) bool { return sameHole(o, w) })
			if !built && i >= 0 {
				return false
			}
			lapsed, err := update.Lapsed(h.store, w)
			if err != nil {
				h.logf("the temporary IP unlock of %s from %s stays, as Core cannot tell whether it still lifts a block: %v", w.Address, w.Table, err)
			}
			if lapsed && i < 0 {
				h.logf("the temporary IP unlock of %s from %s is not carried out: only GeoIP or a Custom List blocks the address now", w.Address, w.Table)
			} else if lapsed && live[i].Expires < w.Expires {
				errs = append(errs, ipKeptError{w.Address, w.Table})
			}
			return lapsed
		})
		var punch []update.IPHole // every wanted unlock Core does not hold live yet, and those a try before kept
		fresh := false
		for _, w := range want {
			known := func(o update.IPHole) bool { return sameHole(o, w) }
			kept := slices.ContainsFunc(req.Punch, known)
			if kept || !slices.ContainsFunc(live, known) {
				punch = append(punch, w)
				fresh = fresh || !kept
			}
		}
		if fresh { // kept before the unlocks are stored, so a retry or a restart punches them too
			if err := h.keepPunch(punch); err != nil {
				return err
			}
		}
		// the wanted unlocks whose tables are open already: what one lifts needs no second punch, and no other's end puts it back
		open := slices.DeleteFunc(slices.Clone(want), func(w update.IPHole) bool {
			return slices.ContainsFunc(punch, func(p update.IPHole) bool { return sameHole(p, w) })
		})
		stopped := func() error {
			if ctx.Err() != nil {
				return update.ErrStopped
			}
			return nil
		}
		var added []tempAction
		for _, w := range want {
			if !slices.Contains(held, w) {
				added = append(added, tempAction{Kind: ipUnlockKind, Target: w.Address, Scope: w.Table, Expires: w.Expires})
			}
		}
		if added != nil {
			if err := h.temp.record(added...); err != nil {
				return err
			}
		}
		drop := func(o update.IPHole) error {
			held = slices.DeleteFunc(held, func(x update.IPHole) bool { return x == o })
			return h.hold(held)
		}
		const kept = "Core keeps the unlock until it ends or is locked"
		// what an unlock that ends in this loop put back, no later one of its address puts back again (issue #5812). One that failed
		// stays held, and its own end blocks every table it covers: the later ones leave those to it only when the reply names it
		done := slices.Clone(open)
		for _, o := range slices.Clone(held) {
			known := func(w update.IPHole) bool { return sameHole(w, o) }
			if slices.ContainsFunc(want, known) {
				continue
			}
			lapsed := slices.ContainsFunc(named, known) // the Set names it, and the check above left it out
			if err := stopped(); err != nil {
				return err
			}
			if !slices.Contains(req.Exempt, o.Address) {
				err := h.restore(ctx, o, done)
				if errors.Is(err, update.ErrStopped) {
					return err
				} else if err != nil { // as a failed punch's put-back: held, and the rest of the Set goes on
					live := o.Expires > now.Unix()
					if live && (!lapsed || ipHoleLater(err)) { // the Set's own, or tried again with the whole Set
						errs, done = append(errs, fmt.Errorf("%w; %s", err, kept)), append(done, o)
					} else if !ipHoleLater(err) { // its undo retries it: an Outpost away is not news at each try
						h.logf("the put-back of a temporary IP unlock that has ended is left to its undo: %v", err)
					}
					if live {
						h.setUnpunched(o, true)
						// some of its tables may have the address back: a queued Set that names it punches it again
						if err := h.keepPunch([]update.IPHole{o}); err != nil {
							errs = append(errs, err)
						}
					}
					continue
				}
				done = append(done, o)
			}
			if err := drop(o); err != nil {
				return err
			}
			if lapsed {
				h.logf("the temporary IP unlock of %s from %s has ended: only GeoIP or a Custom List blocks the address now", o.Address, o.Table)
			}
		}
		next := slices.Clone(held)
		for _, w := range want {
			if i := slices.IndexFunc(next, func(x update.IPHole) bool { return sameHole(x, w) }); i >= 0 {
				next[i] = w // sent again with another expiry: still punched
			} else {
				next = append(next, w)
			}
		}
		if !slices.Equal(next, held) {
			if err := h.hold(next); err != nil {
				return err
			}
			held = next
		}
		for _, p := range punch {
			i := slices.IndexFunc(held, func(x update.IPHole) bool { return sameHole(x, p) })
			if i < 0 {
				continue // a later Set of this request dropped it
			}
			if err := stopped(); err != nil {
				return err
			}
			tables, err := update.HoleTables(h.store, p, false, open...)
			failed, done, refused := []error{err}, 0, err == nil
			for _, table := range tables {
				if err := stopped(); err != nil {
					return err
				}
				err := h.job("punch", table, p.Address)
				switch {
				case err == nil:
					done++
				case ipHoleLater(err):
					return err // tried again whole: a punch done once is done
				default:
					failed = append(failed, err)
					refused = refused && errors.Is(err, errIPHoleRefused)
				}
			}
			err = errors.Join(failed...)
			var back error
			if err != nil && done == 0 && !refused {
				if back = h.restore(ctx, held[i], open); errors.Is(back, update.ErrStopped) {
					return back
				}
			}
			h.setUnpunched(p, err != nil && (done > 0 || back != nil)) // failed, and it stays held
			switch {
			case err == nil:
				open = append(open, held[i])
				continue
			case done > 0: // held, so its end puts the address back; the next Update leaves it out of the failed tables too
				err = fmt.Errorf("%w; the address is unlocked from the other tables until the unlock ends", err)
			case back == nil:
				if err := drop(held[i]); err != nil {
					errs = append(errs, err)
				}
			case errors.Is(back, process.ErrUnreachable): // the Set is tried again, and punches the address once the Outpost can
				err = fmt.Errorf("%w; %w", err, back)
			default:
				err = fmt.Errorf("%w; %s", err, kept)
			}
			errs = append(errs, err)
		}
		return errors.Join(errs...)
	})
}

// setUnpunched keeps whether a Set that gives o another expiry has it punched again.
func (h *ipHoles) setUnpunched(o update.IPHole, unpunched bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.unpunched = slices.DeleteFunc(h.unpunched, func(x update.IPHole) bool { return sameHole(x, o) })
	if unpunched {
		h.unpunched = append(h.unpunched, o)
	}
}

// keepPunch adds punch to the queued Set's own punches.
func (h *ipHoles) keepPunch(punch []update.IPHole) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	req, ok := h.readPending()
	if !ok {
		return nil // the worker read it, and only the worker removes it: an unreadable file was dropped and logged
	}
	for _, p := range punch {
		if !slices.Contains(req.Punch, p) {
			req.Punch = append(req.Punch, p)
		}
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return writeFileAtomic(h.pending, b)
}

// undo ends one temporary IP unlock at its expiry (the ledger's ipUnlockKind undo, run under its hold): when Core still holds
// exactly that unlock, the Outpost puts the address back if a feed still lists it, and Core holds the unlock no more. The address's
// other unlocks that have ended too end with it, so that each table gets the address back once (issue #5812); their own undos then
// find nothing. One whose put-back fails stays held for its own undo. An unlock a Lock, an exemption or a later Unlock already
// replaced changes nothing.
func (h *ipHoles) undo(a tempAction) error {
	held, err := update.IPHoles(h.store)
	if err != nil {
		return err
	}
	o := update.IPHole{Address: a.Target, Table: a.Scope, Expires: a.Expires}
	if !slices.Contains(held, o) {
		return nil
	}
	live := update.LiveIPHoles(held, clockNow())
	ended := []update.IPHole{o}
	for _, x := range held {
		if x != o && x.Address == o.Address && !slices.Contains(live, x) {
			ended = append(ended, x)
		}
	}
	done := slices.DeleteFunc(live, func(x update.IPHole) bool { return x == o })
	var failed error // o's: another's is its own undo's to report
	for _, e := range ended {
		err := h.restore(context.Background(), e, done)
		done = append(done, e)
		if err == nil {
			held = slices.DeleteFunc(held, func(x update.IPHole) bool { return x == e })
		} else if e == o {
			failed = err
		}
	}
	return errors.Join(failed, h.hold(held))
}

// restore has the Outpost put o's address back into each table o lifts and none of others does (update.HoleTables). One table
// that fails does not stop the rest, which would stay open for it; a ctx that ends does, with update.ErrStopped.
func (h *ipHoles) restore(ctx context.Context, o update.IPHole, others []update.IPHole) error {
	tables, err := update.HoleTables(h.store, o, true, others...)
	errs := []error{err}
	for _, table := range tables {
		if ctx.Err() != nil {
			return update.ErrStopped
		}
		errs = append(errs, h.job("restore", table, o.Address))
	}
	return errors.Join(errs...)
}

// readPending is the Set the pending file keeps; ok is false when it keeps none. The caller holds mu.
func (h *ipHoles) readPending() (req ipUnlockRequest, ok bool) {
	b, err := os.ReadFile(h.pending)
	if errors.Is(err, os.ErrNotExist) {
		return req, false
	}
	if err == nil {
		err = json.Unmarshal(b, &req)
	}
	if err != nil {
		h.logf("the queued temporary IP unlocks cannot be read and are dropped: %v", err)
		_ = os.Remove(h.pending)
		return ipUnlockRequest{}, false
	}
	return req, true
}

// writeFileAtomic replaces path with data through a file beside it, synced first, so a reader, also after a crash, sees the
// old content or the new one.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ipUnlockMethods are SetTemporaryIPUnlocks and GetTemporaryIPUnlocks (issue #1508, owner 2026-12-14): Core holds the Alerts
// page's temporary IP unlocks, each a time-limited exemption of one address in the feeds of the Deny tables and of the
// alert's own (issue #4716), and is their only writer (ipHoles). Get also names the Deny tables, which every unlock covers.
// Each Unlock, Lock, Exempt and Whitelist sends the whole set. The answer says when the Set is queued behind a running
// Update. Root only: the page runs as root, and an unlock lifts a block.
func ipUnlockMethods(h *ipHoles) map[string]method {
	unavailable := newError(codeUnavailable, "Core holds no temporary IP unlocks without its resource store (start it with --resource-dir)")
	return map[string]method{
		"SetTemporaryIPUnlocks": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID string           `json:"requestId"`
				Unlocks   *[]update.IPHole `json:"unlocks"`
				Exempt    []string         `json:"exempt"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			if p.Unlocks == nil {
				return nil, newError(codeInvalidArgument, "the request names no unlocks; nothing was changed",
					fieldError{Field: "unlocks", Message: "required: the whole set of unlocked addresses, empty to lock them all"})
			}
			for _, f := range []struct {
				field string
				n     int
			}{{"unlocks", len(*p.Unlocks)}, {"exempt", len(p.Exempt)}} {
				if f.n > maxUnlocks {
					return nil, newError(codeInvalidArgument, "the request names too many addresses; nothing was changed",
						fieldError{Field: f.field, Message: fmt.Sprintf("at most %d", maxUnlocks)})
				}
			}
			var bad []fieldError
			now := clockNow()
			latest := now.Add(dnsbl.MaxUnlock).Unix()
			seen := map[update.IPHole]bool{}
			// plainAddr is s, without the whitespace around it, as an address with no zone that is not IPv4-mapped
			plainAddr := func(s string) (netip.Addr, bool) {
				a, err := netip.ParseAddr(strings.TrimSpace(s))
				return a, err == nil && a.Zone() == "" && !a.Is4In6()
			}
			for i, u := range *p.Unlocks {
				a, valid := plainAddr(u.Address)
				u.Address, u.Table = a.String(), strings.TrimSpace(u.Table) // the address as pf logs it, which the page looks up
				key := update.IPHole{Address: u.Address, Table: u.Table}
				switch {
				case !valid:
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].address", i), Message: "is not an address"})
				case seen[key]:
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].address", i), Message: "names an address an earlier entry names for the same table"})
				}
				seen[key] = true
				(*p.Unlocks)[i] = u
				if id, ok := update.TableID(u.Table); !ok || valid && strings.HasSuffix(id, "ipv4") != a.Is4() {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].table", i), Message: "is not a table of the address's family"})
				}
				if u.Expires <= 0 || u.Expires > latest { // one in the past has ended: ipHoles.set leaves it out
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].expires", i), Message: ipUnlockExpiresMessage})
				}
			}
			for i, e := range p.Exempt {
				a, ok := plainAddr(e)
				if !ok {
					bad = append(bad, fieldError{Field: fmt.Sprintf("exempt[%d]", i), Message: "is not an address"})
				}
				p.Exempt[i] = a.String()
			}
			if bad != nil {
				return nil, newError(codeInvalidArgument, "an unlock is not valid; nothing was changed", bad...)
			}
			if h == nil {
				return nil, unavailable
			}
			queued, err := h.set(ipUnlockRequest{Unlocks: *p.Unlocks, Exempt: p.Exempt})
			if none := (ipNotBlockedError{}); errors.As(err, &none) {
				return nil, newError(codeConflict, err.Error()).because(ipUnlockNotBlocked, none.address)
			}
			if kept := (ipKeptError{}); errors.As(err, &kept) {
				refused := newError(codeConflict, err.Error())
				if all, joined := err.(interface{ Unwrap() []error }); joined && len(all.Unwrap()) > 1 {
					return nil, refused // a page shows the message, which names the other failures too
				}
				return nil, refused.because(ipUnlockKept, kept.address, kept.table)
			}
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct {
				Queued bool `json:"queued,omitempty"`
			}{queued}, nil
		}},
		"GetTemporaryIPUnlocks": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			if h == nil {
				return nil, unavailable
			}
			unlocks, queued, err := h.get()
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			deny, err := update.DenyTables(h.store)
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct {
				Unlocks    []update.IPHole `json:"unlocks"`
				Queued     bool            `json:"queued,omitempty"`
				DenyTables []string        `json:"denyTables,omitempty"`
			}{unlocks, queued, deny}, nil
		}},
	}
}
