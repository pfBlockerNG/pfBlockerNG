package dns

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ssSlow is an upstream that answers safe.example with 198.51.100.2 after delay, unless the asker gives up first.
type ssSlow struct {
	delay time.Duration

	mu                sync.Mutex
	asked, open, most int // questions of type A: in all, now, and at most at once
	ended             error
}

func (u *ssSlow) ask(ctx context.Context, wire []byte) []byte {
	var m dnsmessage.Message
	if m.Unpack(wire) == nil && m.Questions[0].Type == dnsmessage.TypeA {
		u.mu.Lock()
		u.asked++
		u.open++
		u.most = max(u.most, u.open)
		u.mu.Unlock()
		defer func() { u.mu.Lock(); u.open--; u.mu.Unlock() }()
	}
	select {
	case <-time.After(u.delay):
		return ssUpstream{"safe.example": {"198.51.100.2"}}.ask(ctx, wire)
	case <-ctx.Done():
		u.mu.Lock()
		u.ended = ctx.Err()
		u.mu.Unlock()
		return nil
	}
}

// runSafeSearch runs a store that holds 198.51.100.1 for safe.example, with targets to refresh at once, until the test ends.
func runSafeSearch(t *testing.T, path string, up *ssSlow, targets ...string) *safeSearch {
	s := newSafeSearch(path, t.Logf)
	s.refresh(t.Context(), []string{"safe.example"}, ssUpstream{"safe.example": {"198.51.100.1"}}.ask)
	go s.run(t.Context(), func() []string { return targets }, up.ask, nil)
	synctest.Wait()
	return s
}

// Issue #5031: a query that did not wait for the target has its address looked up for 2 s more. The next refresh saves it, whatever it finds.
func TestALateSafeSearchAddressIsKeptForTheNextQuery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &ssSlow{delay: 1900 * time.Millisecond}
		path := filepath.Join(t.TempDir(), "addresses.json")
		s := runSafeSearch(t, path, up)
		s.late("safe.example")
		time.Sleep(up.delay - time.Millisecond)
		requireSafeSearch(t, s, "before the answer", "198.51.100.1", "")
		time.Sleep(2 * time.Millisecond)
		synctest.Wait()
		requireSafeSearch(t, s, "after it", "198.51.100.2", "")
		s.refresh(t.Context(), []string{"safe.example"}, ssUpstream{}.ask)
		requireSafeSearch(t, newSafeSearch(path, t.Logf), "saved by the next refresh", "198.51.100.2", "")
	})
}

// The lookup is given up, not timed out: a server's health counts only the latter.
func TestALateSafeSearchLookupIsGivenUpAfterTwoSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &ssSlow{delay: 2100 * time.Millisecond}
		s := runSafeSearch(t, "", up)
		s.late("safe.example")
		time.Sleep(3 * time.Second)
		requireSafeSearch(t, s, "after the time is up", "198.51.100.1", "")
		if up.asked != 1 || !errors.Is(up.ended, context.Canceled) {
			t.Errorf("asked %d times, ended by %v, want once, by a cancel", up.asked, up.ended)
		}
	})
}

// A target is looked up once at a time, whoever asks for it: many queries, or the refresh.
func TestASafeSearchTargetIsLookedUpOnceAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &ssSlow{delay: time.Second}
		s := runSafeSearch(t, "", up, "safe.example") // its refresh is under way
		ask := func(when string, times int) {
			t.Helper()
			for range 100 {
				s.late("safe.example")
				synctest.Wait()
			}
			if up.asked != times || up.most != 1 {
				t.Errorf("%s: asked %d times, at most %d at once, want %d and 1", when, up.asked, up.most, times)
			}
		}
		ask("during a refresh", 1)
		time.Sleep(1500 * time.Millisecond)
		ask("after it", 2)
		time.Sleep(1500 * time.Millisecond)
		ask("after that", 3)
	})
}

// The refresh waits for a late lookup and then makes its own, which has the time to get a slow upstream's answer.
func TestTheRefreshLooksASafeSearchTargetUpAfterALateLookup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &ssSlow{delay: 3 * time.Second}
		s := runSafeSearch(t, "", up)
		s.late("safe.example")
		synctest.Wait()
		s.refresh(t.Context(), []string{"safe.example"}, up.ask)
		requireSafeSearch(t, s, "after the refresh", "198.51.100.2", "")
		if up.asked != 2 || up.most != 1 {
			t.Errorf("asked %d times, at most %d at once, want 2 and 1", up.asked, up.most)
		}
	})
}

// A query never waits to tell of a target, even when nobody takes it: the server starts or stops.
func TestALateSafeSearchTargetIsDroppedWhenNobodyTakesIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, told := newSafeSearch("", t.Logf), make(chan struct{})
		go func() {
			defer close(told)
			for range cap(s.slow) + 1 {
				s.late("safe.example")
			}
		}()
		synctest.Wait()
		select {
		case <-told:
		default:
			t.Error("a query waits")
			<-s.slow
		}
	})
}

// A silent target does not hold another one up.
func TestLateSafeSearchLookupsOfTwoTargetsDoNotWaitForEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		up := &ssSlow{delay: time.Second}
		s := runSafeSearch(t, "", up)
		s.late("silent.example")
		synctest.Wait()
		s.late("safe.example")
		time.Sleep(up.delay + time.Millisecond)
		synctest.Wait()
		requireSafeSearch(t, s, "after its own delay", "198.51.100.2", "")
	})
}
