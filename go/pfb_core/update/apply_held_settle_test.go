package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
)

// Issue #5486: what an Update leaves to the apply outside the window stays held back until an apply has applied it, so an
// Update that does not run to its settle leaves it to the next quarter hour inside the window; and every Pending decision
// holds back, as pfSense's pending mark does, whether it left a feed pending or a continent or the TOP1M whitelist.

// Scenario: an apply Update whose apply or build does not succeed leaves the download held back
//
//	Given a download of A held back outside the window
//	When the window opens and the apply Update's apply defers (exit 75), refuses its request (exit 2) or fails (exit 1), or its
//	build or its settle fails
//	Then A is still pending and held back, for the next quarter hour inside the window
//	When the next apply Update runs to its settle
//	Then it builds A and nothing is held back any more
func TestAnApplyUpdateThatDoesNotSucceedLeavesTheDownloadHeldBack(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fail     func(t *testing.T, fx *loopFixture)
		mend     func(t *testing.T, fx *loopFixture)
		deferred bool
	}{
		{"the apply defers", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "75") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, true},
		{"the apply refuses its request", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "2") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, false},
		{"the apply fails", func(t *testing.T, fx *loopFixture) { touch(t, filepath.Join(fx.applyDir, "exit"), "1") },
			func(t *testing.T, fx *loopFixture) { succeedApply(t, fx) }, false},
		{"the build fails", func(t *testing.T, fx *loopFixture) {
			prev := boundary
			t.Cleanup(func() { boundary = prev })
			boundary = func(name string) {
				if name == "publish-ip" { // the store cannot save its index: the IP sets are not published
					mkdirs(t, filepath.Join(fx.store, "index.json.tmp", "x"))
				}
			}
		}, func(t *testing.T, fx *loopFixture) {
			boundary = func(string) {}
			if err := os.RemoveAll(filepath.Join(fx.store, "index.json.tmp")); err != nil {
				t.Fatal(err)
			}
		}, false},
		{"the settle fails", func(t *testing.T, fx *loopFixture) {
			prev := boundary
			t.Cleanup(func() { boundary = prev })
			boundary = func(name string) {
				if name == "settle" { // the store cannot save its index: what the apply applied is not settled
					mkdirs(t, filepath.Join(fx.store, "index.json.tmp", "x"))
				}
			}
		}, func(t *testing.T, fx *loopFixture) {
			boundary = func(string) {}
			if err := os.RemoveAll(filepath.Join(fx.store, "index.json.tmp")); err != nil {
				t.Fatal(err)
			}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := newLoopFixture(t)
			holdBack(t, fx)
			openWindow(t, fx)
			tc.fail(t, fx)
			_, err := fx.run(t, Request{Trigger: "apply"})
			if err == nil || errors.Is(err, ErrDeferred) != tc.deferred {
				t.Fatalf("the apply Update = %v, want an error (deferred %t)", err, tc.deferred)
			}
			if pending := readUpdaterState(fx.state).PendingFeeds; !slices.Contains(pending, "ipv4:A_v4") || !held(t, fx) {
				t.Fatalf("after %s: pending %q, held %t; want A pending and held back", tc.name, pending, held(t, fx))
			}
			tc.mend(t, fx)
			if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
				t.Fatal(err)
			}
			if got := storeMembers(t, fx.storeOf(), "ip-set/Abuse/ipv4"); !slices.Contains(got, "93.184.216.5") {
				t.Errorf("after the next apply Update: %q, want A's held-back change built", got)
			}
			if held(t, fx) {
				t.Error("after the next apply Update a download is still held back")
			}
		})
	}
}

// Scenario: a continent the window holds back asks for the apply
//
//	Given the continent pfB_NAmerica built from the country list US_v4
//	When the country list changes and a scheduled Update outside the window walks a feed that did not change
//	Then the continent is held back for the apply, though no feed is pending
//	When the window opens and the apply Update runs
//	Then it builds the continent and nothing is held back any more
func TestAContinentTheWindowHoldsBackAsksForTheApply(t *testing.T) {
	fx := newLoopFixture(t)
	cc := filepath.Join(fx.geoip, "cc")
	mkdirs(t, cc)
	touch(t, filepath.Join(cc, ".geoip_isos"), "US\n")
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n")
	fx.settings["feeds/geoip"] = map[string]any{"groups": continentGroups()}
	fx.reply(t)
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	touch(t, filepath.Join(cc, "US_v4.txt"), "151.101.1.7\n151.101.3.3\n")
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:B_v4"}}); err != nil {
		t.Fatal(err)
	}
	if pending := readUpdaterState(fx.state).PendingFeeds; len(pending) != 0 || !held(t, fx) {
		t.Fatalf("after the scheduled Update outside the window: pending %q, held %t; want no feed pending and the continent held back",
			pending, held(t, fx))
	}
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(fx.db, "deny", "pfB_NAmerica_v4.txt")); string(b) != "151.101.1.7\n151.101.3.3\n" {
		t.Errorf("after the apply Update the continent's list = %q, want the changed country list", b)
	}
	if held(t, fx) {
		t.Error("after the apply Update the continent is still held back")
	}
}

// holdBackTop1M builds the TOP1M whitelist from top-1m.csv (old.com), then runs a scheduled Update outside the apply window
// whose Extras download a new top-1m.csv: the whitelist is held back for the apply, and no feed is pending. The window is left
// closed, and the Extras report no change from then on.
func holdBackTop1M(t *testing.T) *loopFixture {
	t.Helper()
	fx := newLoopFixture(t)
	policy := fx.settings["policy/dnsbl"]
	policy["top1m"], policy["top1mCount"] = true, int64(2)
	policy["top1mInclusions"] = []any{map[string]any{"tld": "com"}}
	fx.reply(t)
	csv := filepath.Join(fx.db, "top-1m.csv")
	touch(t, csv, "1,old.com\n2,old.org\n")
	prev := extrasRun
	t.Cleanup(func() { extrasRun = prev })
	code := 0
	extrasRun = func(_ *feedfetch.Fetcher, _ context.Context, v feedfetch.ExtrasVerb) (int, feedfetch.ExtrasResult) {
		if v.Name == "dcc" && code == 2 {
			touch(t, csv, "1,www.new.com\n2,new.org\n3,next.com\n4,last.com\n")
			return 2, feedfetch.ExtrasResult{OK: true, Top1MChanged: true}
		}
		return 0, feedfetch.ExtrasResult{OK: true}
	}
	if _, err := fx.run(t, manual()); err != nil {
		t.Fatal(err)
	}
	code = 2
	fx.settings["ingest"]["applyWindow"] = outsideWindow(t)
	fx.reply(t)
	if _, err := fx.run(t, Request{Trigger: "scheduled", Extras: []string{"extra:dcc"}}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), dnsbl.Top1mID); !slices.Equal(got, []string{"old.com"}) || !held(t, fx) ||
		len(readUpdaterState(fx.state).PendingFeeds) != 0 {
		t.Fatalf("after the scheduled Update outside the window: dnsbl/top1m %q, held %t, pending %q; want old.com, held back and "+
			"no feed pending", got, held(t, fx), readUpdaterState(fx.state).PendingFeeds)
	}
	code = 0
	return fx
}

// Scenario: a TOP1M whitelist the window holds back asks for the apply
//
//	Given the TOP1M whitelist built from top-1m.csv
//	When the Extras download a new top-1m.csv in a scheduled Update outside the window
//	Then the change is held back for the apply, though no feed is pending
//	When the window opens and a manual Update of the IP scope runs
//	Then the change is still held back
//	When the apply Update runs
//	Then it builds the whitelist and nothing is held back any more
func TestATop1MWhitelistTheWindowHoldsBackAsksForTheApply(t *testing.T) {
	fx := holdBackTop1M(t)
	openWindow(t, fx)
	if _, err := fx.run(t, Request{Trigger: "manual", Scope: "ip", Force: "none"}); err != nil {
		t.Fatal(err)
	}
	if !held(t, fx) {
		t.Fatal("a manual Update of the IP scope let go of the held-back TOP1M whitelist")
	}
	if _, err := fx.run(t, Request{Trigger: "apply"}); err != nil {
		t.Fatal(err)
	}
	if got := storeMembers(t, fx.storeOf(), dnsbl.Top1mID); !slices.Equal(got, []string{"new.com", "next.com"}) {
		t.Errorf("after the apply Update dnsbl/top1m = %q, want the new whitelist", got)
	}
	if held(t, fx) {
		t.Error("after the apply Update the TOP1M whitelist is still held back")
	}
}
