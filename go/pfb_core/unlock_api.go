package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// maxUnlocks bounds the set of temporary unlocks Core holds, which each request carries whole; a page holding more is refused
// on every click until a Lock or an expiry brings it under.
const maxUnlocks = 4096

// errNoDNSBLBuild is an unlock asked of a store that holds no dnsbl/manifest: there is nothing to keep it in.
var errNoDNSBLBuild = errors.New("no DNSBL build")

// unlockMu makes SetTemporaryUnlocks requests one at a time: two clicks at once are no Update to refuse, and without Updates it
// is the store's one writer.
var unlockMu sync.Mutex

// unlockMethods are SetTemporaryUnlocks and GetTemporaryUnlocks (issue #4264; owner, 2026-11-24): Core holds the Alerts page's
// temporary unlocks and locks. Each Lock, Unlock and Relock sends the whole set of domains with their types, expiries and kinds, and Core republishes dnsbl/manifest with them as its unlock rows,
// without a whole Update; pfB-DNS takes them through its poll. Each lasts until its expiry, a day at most (issue #1508):
// Updates keep it, and expireUnlocks ends it. Root only: the page runs as root, and an unlock lifts a block.
func unlockMethods(store *resources.Store, gate *update.Gate) map[string]method {
	return map[string]method{
		"SetTemporaryUnlocks": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID string          `json:"requestId"`
				Unlocks   *[]dnsbl.Unlock `json:"unlocks"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			if p.Unlocks == nil {
				return nil, newError(codeInvalidArgument, "the request names no unlocks; nothing was changed",
					fieldError{Field: "unlocks", Message: "required: the whole set of unlocked domains, empty to lock them all"})
			}
			if len(*p.Unlocks) > maxUnlocks {
				return nil, newError(codeInvalidArgument, "the request names too many unlocks; nothing was changed",
					fieldError{Field: "unlocks", Message: fmt.Sprintf("at most %d", maxUnlocks)})
			}
			var bad []fieldError
			latest := clockNow().Add(dnsbl.MaxUnlock).Unix()
			seen := make(map[string]bool, len(*p.Unlocks))
			for i, u := range *p.Unlocks {
				name := strings.TrimSuffix(strings.ToLower(u.Domain), ".") // one entry per domain: an unlock or a lock (issue #1508)
				if !feedparse.DomainOK(u.Domain) {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].domain", i), Message: "is not a domain"})
				} else if seen[name] {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].domain", i), Message: "names a domain an earlier entry names"})
				}
				seen[name] = true
				if !unlockType.MatchString(u.Type) {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].type", i), Message: "is not a word of at most 64 characters"})
				}
				if u.Expires <= 0 || u.Expires > latest {
					bad = append(bad, fieldError{Field: fmt.Sprintf("unlocks[%d].expires", i), Message: "is not a time, in Unix seconds, within a day from now"})
				}
			}
			if bad != nil {
				return nil, newError(codeInvalidArgument, "an unlock is not valid; nothing was changed", bad...)
			}
			if store == nil {
				return nil, newError(codeUnavailable, "Core holds no temporary unlocks without its resource store (start it with --resource-dir)")
			}
			live := dnsbl.LiveUnlocks(*p.Unlocks, clockNow()) // one past its expiry has ended (issue #1508)
			set := func() error {
				_, ok, err := dnsbl.SetUnlocks(store, live)
				if err == nil && !ok && len(live) > 0 {
					return errNoDNSBLBuild
				}
				return err
			}
			unlockMu.Lock()
			defer unlockMu.Unlock()
			// the Updater is the store's other writer: with no Updates, nothing else writes it
			var err error
			if gate == nil {
				err = set()
			} else {
				err = gate.Hold(set)
			}
			switch {
			case errors.Is(err, update.ErrRunning):
				return nil, newError(codeConflict, "an Update is running; ask again after it")
			case errors.Is(err, errNoDNSBLBuild):
				return nil, newError(codeConflict, "Core holds no DNSBL build to unlock a domain in; run an Update first")
			case err != nil:
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct{}{}, nil
		}},
		// #3977 (owner, 2026-11-27): Core's set is the Alerts page's source of truth, read back with each type.
		"GetTemporaryUnlocks": {call: func(_ context.Context, params []byte) (any, error) {
			if err := decodeParams(params, &struct{}{}); err != nil {
				return nil, err
			}
			if store == nil {
				return nil, newError(codeUnavailable, "Core holds no temporary unlocks without its resource store (start it with --resource-dir)")
			}
			unlocks, err := dnsbl.Unlocks(store)
			if err != nil {
				return nil, newError(codeUnavailable, err.Error())
			}
			return struct {
				Unlocks []dnsbl.Unlock `json:"unlocks"`
			}{dnsbl.LiveUnlocks(unlocks, clockNow())}, nil
		}},
	}
}

// unlockType is the Alerts page's DNSBL type, a word as pfb_filter()'s PFB_FILTER_WORD takes it.
var unlockType = regexp.MustCompile(`^\w{1,64}$`)

// expireUnlocks ends every temporary unlock whose expiry is at or before now (issue #1508): it republishes dnsbl/manifest
// without them, through the same gate as SetTemporaryUnlocks. True when it ended one; while an Update runs it ends none,
// and the next minute asks again.
func expireUnlocks(store *resources.Store, gate *update.Gate, now time.Time) (bool, error) {
	unlockMu.Lock()
	defer unlockMu.Unlock()
	held, err := dnsbl.Unlocks(store)
	if err != nil {
		return false, err
	}
	live := dnsbl.LiveUnlocks(held, now)
	if len(live) == len(held) {
		return false, nil
	}
	set := func() error {
		_, _, err := dnsbl.SetUnlocks(store, live)
		return err
	}
	if gate == nil {
		err = set()
	} else {
		err = gate.Hold(set)
	}
	if errors.Is(err, update.ErrRunning) {
		return false, nil // the Update's build ends them itself
	}
	return err == nil, err
}

// runEveryMinute calls f at each Unix minute boundary, on the clock now and after give, with the time now reads then, until
// ctx ends.
func runEveryMinute(ctx context.Context, now func() time.Time, after func(time.Duration) <-chan time.Time, f func(time.Time)) {
	for {
		n := now()
		b := time.Unix((n.Unix()/60+1)*60, 0)
		select {
		case <-ctx.Done():
			return
		case <-after(b.Sub(n)):
		}
		f(now())
	}
}
