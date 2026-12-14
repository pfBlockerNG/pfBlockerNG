package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// temporaryID is the store resource of the temporary-action ledger: one JSON row per tempAction.
const temporaryID = "temporary-actions"

// Undo retries after a failed undo start at undoRetryMin and double up to undoRetryMax. A timer waits maxTimerWait at most
// before it reads the wall clock again: NTP may step it, and each expiry is a wall-clock time.
const (
	undoRetryMin = 5 * time.Second
	undoRetryMax = time.Minute
	maxTimerWait = 10 * time.Minute
)

// tempAction is one temporary action Core undoes at its expiry (issue #1508, owner amendment 2026-12-14): its kind, what it
// acts on (a domain or an address), its scope (the DNSBL type or the IP table), and its expiry in Unix seconds. Two actions
// that differ in any field are two entries.
type tempAction struct {
	Kind    string `json:"kind"`
	Target  string `json:"target"`
	Scope   string `json:"scope,omitempty"`
	Expires int64  `json:"expires"`
}

// ledger is the persisted record of temporary actions and one timer per entry, armed for its expiry, that undoes exactly
// that action and then removes it. An action is recorded before it takes effect, so a restart cannot lose its undo; on
// start each entry is armed again, and one already past due is undone at once. A failed undo stays and is retried after
// undoRetryMin, doubling up to undoRetryMax.
type ledger struct {
	store *resources.Store
	gate  *update.Gate // nil: no Updates
	undo  map[string]func(tempAction) error
	logf  func(string, ...any)
	now   func() time.Time
	after func(time.Duration) <-chan time.Time

	mu    sync.Mutex // one change at a time: Set requests, undos
	ctx   context.Context
	stop  context.CancelFunc
	timer sync.WaitGroup
	armed sync.Map // tempAction -> true while its timer runs
}

// newLedger is the ledger in store; undo is each kind's undo, which also runs for an action already undone (a Lock, an Update
// ending it) and must then change nothing. Until start, it arms no timer.
func newLedger(store *resources.Store, gate *update.Gate, undo map[string]func(tempAction) error, logf func(string, ...any)) *ledger {
	return &ledger{store: store, gate: gate, undo: undo, logf: logf, now: clockNow, after: clockAfter}
}

// hold runs fn as the store's one writer: one ledger change at a time, under the gate Updates take (update.ErrRunning while
// one runs).
func (l *ledger) hold(fn func() error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.gate == nil {
		return fn()
	}
	return l.gate.Hold(fn)
}

// start arms every entry the ledger holds until ctx ends, reading it again with the undo backoff until a read succeeds;
// close then waits for the timers.
func (l *ledger) start(ctx context.Context) {
	l.ctx, l.stop = context.WithCancel(ctx)
	l.timer.Add(1)
	go func() {
		defer l.timer.Done()
		for retry := undoRetryMin; ; retry = min(2*retry, undoRetryMax) {
			held, err := l.read()
			if err == nil {
				for _, a := range held {
					l.arm(a)
				}
				return
			}
			l.logf("the temporary actions cannot be read, read again in %v: %v", retry, err)
			select {
			case <-l.ctx.Done():
				return
			case <-l.after(retry):
			}
		}
	}()
}

func (l *ledger) close() {
	l.mu.Lock() // a record still running arms nothing after this
	if l.stop != nil {
		l.stop()
	}
	l.mu.Unlock()
	l.timer.Wait()
}

// record adds actions to the ledger before they take effect, and arms each that has no timer, even after a failed write: a
// write that reports an error may still have stored the entry, and the undo of an action that never took effect changes
// nothing. The caller holds hold.
func (l *ledger) record(actions ...tempAction) error {
	held, err := l.read()
	if err == nil {
		err = l.write(append(held, actions...)) // the store drops duplicates; the same rows keep their generation
	}
	for _, a := range actions {
		l.arm(a)
	}
	return err
}

// arm waits for a's expiry, then undoes it until an undo succeeds or the ledger stops; an action with a timer already is
// left to it.
func (l *ledger) arm(a tempAction) {
	if l.ctx == nil || l.ctx.Err() != nil {
		return // not started (start arms what the ledger holds), or closed
	}
	if _, running := l.armed.LoadOrStore(a, true); running {
		return
	}
	wait, retry := time.Unix(a.Expires, 0).Sub(l.now()), undoRetryMin
	var end <-chan time.Time
	if wait > 0 {
		end = l.after(min(wait, maxTimerWait)) // asked before a Set answers: a clock that moves after the answer ends the wait
	}
	l.timer.Add(1)
	go func() { // ponytail: one goroutine per entry; a time-ordered queue if ledgers ever hold thousands
		defer l.timer.Done()
		for {
			if wait > 0 {
				select {
				case <-l.ctx.Done():
					l.armed.Delete(a)
					return
				case <-end:
				}
				if wait = time.Unix(a.Expires, 0).Sub(l.now()); wait > 0 {
					end = l.after(min(wait, maxTimerWait))
					continue
				}
			}
			err := l.hold(func() error {
				if undo := l.undo[a.Kind]; undo != nil {
					if err := undo(a); err != nil {
						return err
					}
				}
				held, err := l.read()
				if err != nil {
					return err
				}
				if err := l.write(slices.DeleteFunc(held, func(h tempAction) bool { return h == a })); err != nil {
					return err
				}
				l.armed.Delete(a) // under hold: a record of the same action after this arms it again
				return nil
			})
			if err == nil {
				return
			}
			if !errors.Is(err, update.ErrRunning) && !errors.Is(err, update.ErrStopped) {
				l.logf("the temporary %s of %s did not end, retried in %v: %v", a.Kind, a.Target, retry, err)
			}
			wait, retry, end = retry, min(2*retry, undoRetryMax), l.after(retry)
		}
	}()
}

// read is the ledger's entries; a store that holds none holds no entry.
func (l *ledger) read() ([]tempAction, error) {
	var f *os.File
	for round := 0; f == nil; round++ {
		cur, err := l.store.Current(temporaryID)
		if errors.Is(err, resources.ErrNotFound) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		f, _, err = l.store.Body(temporaryID, cur.Generation, resources.PartMembers, 0)
		if errors.Is(err, resources.ErrNotFound) && round < 8 {
			continue // a write published the next generation in between
		}
		if err != nil {
			return nil, err
		}
	}
	defer f.Close()
	var out []tempAction
	rows := bufio.NewScanner(f)
	rows.Buffer(nil, resources.MaxMemberLength+1)
	for rows.Scan() {
		var a tempAction
		if err := json.Unmarshal(rows.Bytes(), &a); err != nil {
			l.logf("a temporary action is not readable and is dropped: %v", err) // else no Set or undo could write again
			continue
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (l *ledger) write(actions []tempAction) error {
	rows := make([]string, len(actions))
	for i, a := range actions {
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		rows[i] = string(b)
	}
	_, err := l.store.Publish(temporaryID, rows, nil)
	return err
}
