package main

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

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

// unlockMethods are SetTemporaryUnlocks and GetTemporaryUnlocks (issue #4264; owner, 2026-11-24): Core holds the Alerts page's
// temporary unlocks and locks. Each Lock, Unlock and Relock sends the whole set of domains with their types, expiries and
// kinds, and Core republishes dnsbl/manifest with them as its unlock and lock rows, without a whole Update; pfB-DNS takes them through its poll. Each lasts until its expiry, a day at most (issue #1508):
// Updates keep it, and the ledger temp, which records each before it takes effect, ends it then (dnsblUnlockUndo). Root
// only: the page runs as root, and an unlock lifts a block.
func unlockMethods(store *resources.Store, temp *ledger) map[string]method {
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
				name := strings.Trim(strings.ToLower(u.Domain), ".") // one entry per domain: an unlock or a lock (issue #1508)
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
			if store == nil || temp == nil {
				return nil, newError(codeUnavailable, "Core holds no temporary unlocks without its resource store (start it with --resource-dir)")
			}
			err := temp.hold(func() error {
				live := dnsbl.LiveUnlocks(*p.Unlocks, clockNow()) // one past its expiry has ended (issue #1508)
				held, err := dnsbl.Unlocks(store)
				if err != nil {
					return err
				}
				// only an unlock or lock the Set adds is recorded (one it keeps was recorded when added), so a Lock, which only drops
				// an unlock, never needs the ledger; a row the ledger lost gets no timer, but every reader serves only unexpired rows
				// and an Update drops it
				var added []tempAction
				for _, u := range live {
					if !slices.Contains(held, u) {
						kind := dnsblUnlockKind
						if u.Lock {
							kind = dnsblLockKind
						}
						added = append(added, tempAction{Kind: kind, Target: u.Domain, Scope: u.Type, Expires: u.Expires})
					}
				}
				if added != nil {
					if _, err := store.Current(dnsbl.ManifestID); errors.Is(err, resources.ErrNotFound) {
						return errNoDNSBLBuild
					}
					if err := temp.record(added...); err != nil {
						return err
					}
				}
				_, _, err = dnsbl.SetUnlocks(store, live)
				return err
			})
			switch {
			case errors.Is(err, update.ErrHeld):
				return nil, newError(codeConflict, err.Error()).because(coreBusy)
			case errors.Is(err, update.ErrRunning):
				return nil, newError(codeConflict, "an Update is running; ask again after it").because(updateRunning)
			case errors.Is(err, errNoDNSBLBuild):
				return nil, newError(codeConflict, "Core holds no DNSBL build to unlock a domain in; run an Update first").because(noDNSBLBuild)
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

// dnsblUnlockKind and dnsblLockKind are the ledger kinds of a temporary DNSBL unlock and lock: the target is the domain, the
// scope the DNSBL type.
const (
	dnsblUnlockKind = "dnsbl-unlock"
	dnsblLockKind   = "dnsbl-lock"
)

// dnsblUnlockUndo ends one temporary DNSBL unlock or lock in store at its expiry, and has host (nil: none) read the unlocks
// again after any write it tried: a write that reports an error may still have made the new manifest visible.
func dnsblUnlockUndo(store *resources.Store, host *pfbDNS) func(tempAction) error {
	return func(a tempAction) error {
		wrote, err := dnsbl.EndUnlock(store, dnsbl.Unlock{Domain: a.Target, Type: a.Scope, Expires: a.Expires, Lock: a.Kind == dnsblLockKind})
		if wrote && host != nil {
			host.tell(func(w *wants) { w.unlocks = true })
		}
		return err
	}
}
