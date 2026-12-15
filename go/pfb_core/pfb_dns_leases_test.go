package main

import (
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/platform"
)

// Scenario (#4538): a lease whose document states no expiry (0, as a hand-written file platform document may) is served: only a
// stated expiry ends it.
func TestALeaseWithNoExpiryStaysServed(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	leases := []platform.Lease{{Hostname: "nas", Address: "192.168.1.60"}, {Hostname: "old", Address: "192.168.1.61", Expires: 1_999_999_999},
		{Hostname: "laptop", Address: "192.168.1.50", Expires: 2_000_003_600}}
	live, _ := liveLeases(leases, now)
	if len(live) != 2 || live[0].Hostname != "nas" || live[1].Hostname != "laptop" {
		t.Errorf("live leases = %+v, want nas (no expiry) and laptop, not old (expired)", live)
	}
}

// Scenario (#4538): pfB-DNS looks at the leases' expiries again at least once a minute, however far the next one is: a wall
// clock stepped forward (a box whose clock was behind at boot) then still ends a lease within a minute of its expiry.
func TestLeasesAreLookedAtAgainWithinAMinute(t *testing.T) {
	now := time.Unix(2_000_000_000, 0)
	for _, c := range []struct {
		expires int64
		want    time.Duration
	}{{2_000_000_030, 30 * time.Second}, {2_000_003_600, time.Minute}} {
		if _, wait := liveLeases([]platform.Lease{{Hostname: "laptop", Address: "192.168.1.50", Expires: c.expires}}, now); wait != c.want {
			t.Errorf("a lease expiring %v from now is looked at again in %v, want %v", time.Unix(c.expires, 0).Sub(now), wait, c.want)
		}
	}
}
