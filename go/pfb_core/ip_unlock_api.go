package main

import (
	"bufio"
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
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// ipUnlockKind is the ledger kind of a temporary IP unlock: the target is the address, the scope the table.
const ipUnlockKind = "ip-unlock"

// ipHoleJobWait bounds Core's wait for one iphole job; the job itself, which changes pf, is never signalled.
const ipHoleJobWait = 2 * time.Minute

// ipHoleJob has the Outpost carry out op on table for address (issue #1508): "punch" takes the address out of the live pf
// table and the table's alias file, "restore" puts it back into both. Only a test replaces it.
// errIPHoleBusy is the iphole job's exit status 75: another pass holds the feed-pass lock, so it changed nothing and a later try
// can succeed. Core queues a Set it meets, as one sent while an Update runs.
var errIPHoleBusy = errors.New("another pass holds the feed-pass lock")

var ipHoleJob = func(op, table, address string) error {
	ctx, cancel := context.WithTimeout(context.Background(), ipHoleJobWait)
	defer cancel()
	var out bytes.Buffer
	cmd := process.CommandContext(ctx, process.JobPrefix+"iphole", op, table, address)
	cmd.Stdout, cmd.Stderr = &out, &out
	process.WithLink(cmd)
	if err := cmd.Run(); err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok && exit.ExitCode() == 75 {
			err = errIPHoleBusy
		}
		return fmt.Errorf("the Outpost's %s of %s in %s: %w: %s", op, address, table, err, ipHoleJobReason(out.String()))
	}
	return nil
}

// ipHoleJobReason is the job's own reason, its last line: pfSense's PHP may print notices before it.
func ipHoleJobReason(out string) string {
	out = strings.TrimSpace(out)
	return out[strings.LastIndexByte(out, '\n')+1:]
}

// ipUnlockRequest is a Set: the whole set of unlocks the page wants, and the addresses whose unlock ends because a durable
// exemption (a suppression or a permit) now covers them, so their end puts nothing back.
type ipUnlockRequest struct {
	Unlocks []update.IPHole `json:"unlocks"`
	Exempt  []string        `json:"exempt,omitempty"`
}

// ipHoles is Core as the only writer of temporary IP unlocks (issue #1508, owner amendment 2026-12-14). A Set is kept in the
// pending file first, so a restart cannot lose a click, then carried out under the ledger's hold: each new unlock is recorded
// in the ledger, punched by the Outpost and stored in ip-holes, one at a time, and each dropped one is put back by the Outpost
// if a feed still lists the address and removed. A Set the gate refuses while an Update runs is tried again with the ledger's
// backoff until it is carried out.
type ipHoles struct {
	store   *resources.Store
	temp    *ledger
	pending string
	job     func(op, table, address string) error
	logf    func(string, ...any)
	after   func(time.Duration) <-chan time.Time

	mu       sync.Mutex // the pending file and the retry
	ctx      context.Context
	retrying bool
	wg       sync.WaitGroup
}

func newIPHoles(store *resources.Store, pending string, logf func(string, ...any)) *ipHoles {
	return &ipHoles{store: store, pending: pending, job: ipHoleJob, logf: logf, after: clockAfter}
}

// start carries out a Set a stopped Core kept, until ctx ends; close then waits for it.
func (h *ipHoles) start(ctx context.Context) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ctx = ctx
	if _, ok, _ := h.readPending(); ok {
		h.retryLocked()
	}
}

func (h *ipHoles) close() { h.wg.Wait() }

// set keeps req and carries it out: queued is true when an Update runs and Core carries it out once the Update has ended.
// A Set that fails otherwise is not kept: what was carried out of it is held, and the rest is not tried again.
func (h *ipHoles) set(req ipUnlockRequest) (queued bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if prev, ok, _ := h.readPending(); ok { // a queued exemption still ends its unlock without putting the address back
		for _, a := range prev.Exempt {
			if !slices.Contains(req.Exempt, a) && !slices.ContainsFunc(req.Unlocks, func(u update.IPHole) bool { return u.Address == a }) {
				req.Exempt = append(req.Exempt, a)
			}
		}
	}
	b, err := json.Marshal(req)
	if err != nil {
		return false, err
	}
	if err := writeFileAtomic(h.pending, b); err != nil {
		return false, err
	}
	err = h.flushLocked()
	if errors.Is(err, update.ErrRunning) || errors.Is(err, errIPHoleBusy) {
		h.retryLocked()
		return true, nil
	}
	if err != nil {
		_ = os.Remove(h.pending)
	}
	return false, err
}

// get is the live unlocks: those of a queued Set (queued), else those Core holds.
func (h *ipHoles) get() (unlocks []update.IPHole, queued bool, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	req, queued, err := h.readPending()
	if err != nil {
		return nil, false, err
	}
	if queued {
		return update.LiveIPHoles(req.Unlocks, clockNow()), true, nil
	}
	held, err := update.IPHoles(h.store)
	return update.LiveIPHoles(held, clockNow()), false, err
}

// flushLocked carries out the pending Set under the ledger's hold; the caller holds mu.
func (h *ipHoles) flushLocked() error {
	return h.temp.hold(func() error {
		req, ok, err := h.readPending()
		if err != nil || !ok {
			return err
		}
		held, err := update.IPHoles(h.store)
		if err != nil {
			return err
		}
		want := update.LiveIPHoles(req.Unlocks, clockNow())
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
		same := func(a, b update.IPHole) bool { return a.Address == b.Address && a.Table == b.Table }
		for _, o := range slices.Clone(held) {
			if slices.ContainsFunc(want, func(w update.IPHole) bool { return same(w, o) }) {
				continue
			}
			if !slices.Contains(req.Exempt, o.Address) {
				if err := h.restore(o); err != nil {
					return err
				}
			}
			held = slices.DeleteFunc(held, func(x update.IPHole) bool { return x == o })
			if err := update.SetIPHoles(h.store, held); err != nil {
				return err
			}
		}
		for _, w := range want {
			if i := slices.IndexFunc(held, func(x update.IPHole) bool { return same(x, w) }); i >= 0 {
				held[i] = w // sent again with another expiry: still punched
			} else {
				if err := h.job("punch", w.Table, w.Address); err != nil {
					return err
				}
				held = append(held, w)
			}
			if err := update.SetIPHoles(h.store, held); err != nil {
				return err
			}
		}
		if err := os.Remove(h.pending); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	})
}

// retryLocked tries the pending Set again with the undo backoff until it is carried out or ctx ends; the caller holds mu.
func (h *ipHoles) retryLocked() {
	if h.retrying || h.ctx == nil {
		return
	}
	h.retrying = true
	h.wg.Add(1)
	wait, end := undoRetryMin, h.after(undoRetryMin) // asked before the caller answers: a clock that moves after it ends the wait
	go func() {
		defer h.wg.Done()
		for {
			select {
			case <-h.ctx.Done():
				return
			case <-end:
			}
			h.mu.Lock()
			err := h.flushLocked()
			if err == nil {
				h.retrying = false
				h.mu.Unlock()
				return
			}
			wait = min(2*wait, undoRetryMax)
			end = h.after(wait)
			h.mu.Unlock()
			if !errors.Is(err, update.ErrRunning) && !errors.Is(err, update.ErrStopped) && !errors.Is(err, errIPHoleBusy) {
				h.logf("the queued temporary IP unlocks are not carried out, tried again in %v: %v", wait, err)
			}
		}
	}()
}

// undo ends one temporary IP unlock at its expiry (the ledger's ipUnlockKind undo, run under its hold): when Core still holds
// exactly that unlock, the Outpost puts the address back if a feed still lists it, and Core holds the unlock no more. An unlock
// a Lock, an exemption or a later Unlock already replaced changes nothing.
func (h *ipHoles) undo(a tempAction) error {
	held, err := update.IPHoles(h.store)
	if err != nil {
		return err
	}
	o := update.IPHole{Address: a.Target, Table: a.Scope, Expires: a.Expires}
	if !slices.Contains(held, o) {
		return nil
	}
	if err := h.restore(o); err != nil {
		return err
	}
	return update.SetIPHoles(h.store, slices.DeleteFunc(held, func(x update.IPHole) bool { return x == o }))
}

// restore has the Outpost put o's address back into its table when the table's set still covers it: a row holds it, or the
// build that made the set left it out (its metadata "unlocked").
func (h *ipHoles) restore(o update.IPHole) error {
	ok, err := covered(h.store, o.Table, o.Address)
	if err != nil || !ok {
		return err
	}
	return h.job("restore", o.Table, o.Address)
}

func covered(store *resources.Store, table, address string) (bool, error) {
	id, ok := update.TableID(table)
	addr, err := netip.ParseAddr(address)
	if !ok || err != nil {
		return false, nil
	}
	cur, err := store.Current(id)
	if errors.Is(err, resources.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var meta struct {
		Unlocked []string `json:"unlocked"`
	}
	if len(cur.Metadata) > 0 {
		_ = json.Unmarshal(cur.Metadata, &meta) // metadata Core cannot read names nothing
	}
	if slices.Contains(meta.Unlocked, addr.String()) {
		return true, nil
	}
	f, _, err := store.Body(id, cur.Generation, resources.PartMembers, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	family := id[strings.LastIndex(id, "/")+1:]
	rows := bufio.NewScanner(f)
	rows.Buffer(nil, resources.MaxMemberLength+1)
	for rows.Scan() {
		m, err := apply.Member(rows.Text(), family)
		if err != nil {
			continue
		}
		if !strings.Contains(m, "/") {
			m += "/" + fmt.Sprint(addr.BitLen())
		}
		if p, err := netip.ParsePrefix(m); err == nil && p.Contains(addr) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// readPending is the Set the pending file keeps; ok is false when it keeps none.
func (h *ipHoles) readPending() (req ipUnlockRequest, ok bool, err error) {
	b, err := os.ReadFile(h.pending)
	if errors.Is(err, os.ErrNotExist) {
		return req, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &req)
	}
	if err != nil {
		h.logf("the queued temporary IP unlocks cannot be read and are dropped: %v", err)
		_ = os.Remove(h.pending)
		return req, false, nil
	}
	return req, true, nil
}

// writeFileAtomic replaces path with data through a file beside it, so a reader sees the old content or the new one.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ipUnlockMethods are SetTemporaryIPUnlocks and GetTemporaryIPUnlocks (issue #1508, owner 2026-12-14): Core holds the Alerts
// page's temporary IP unlocks, a time-limited suppression of one address in one table, and is their only writer (ipHoles).
// Each Unlock, Lock, Suppress and Whitelist sends the whole set. The answer says when the Set is queued behind a running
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
			if len(*p.Unlocks) > maxUnlocks || len(p.Exempt) > maxUnlocks {
				return nil, newError(codeInvalidArgument, "the request names too many addresses; nothing was changed",
					fieldError{Field: "unlocks", Message: fmt.Sprintf("at most %d, and as many exempt", maxUnlocks)})
			}
			var bad []fieldError
			latest := clockNow().Add(dnsbl.MaxUnlock).Unix()
			seen := map[netip.Addr]bool{}
			for i, u := range *p.Unlocks {
				a, err := netip.ParseAddr(strings.TrimSpace(u.Address))
				valid := err == nil && a.Zone() == "" && !a.Is4In6()
				switch {
				case !valid:
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].address", i), Message: "is not an address"})
				case seen[a]: // one entry per address, as the page keeps them
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].address", i), Message: "names an address an earlier entry names"})
				}
				seen[a] = true
				(*p.Unlocks)[i].Address = a.String() // as pf logs it, which the page looks up
				(*p.Unlocks)[i].Table = strings.TrimSpace(u.Table)
				if id, ok := update.TableID((*p.Unlocks)[i].Table); !ok || valid && strings.HasSuffix(id, "ipv4") != a.Is4() {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].table", i), Message: "is not a table of the address's family"})
				}
				if u.Expires <= 0 || u.Expires > latest {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].expires", i), Message: "is not a time, in Unix seconds, within a day from now"})
				}
			}
			for i, e := range p.Exempt {
				a, err := netip.ParseAddr(strings.TrimSpace(e))
				if err != nil || a.Zone() != "" || a.Is4In6() {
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
			return struct {
				Unlocks []update.IPHole `json:"unlocks"`
				Queued  bool            `json:"queued,omitempty"`
			}{unlocks, queued}, nil
		}},
	}
}
