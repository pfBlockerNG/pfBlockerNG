package forward

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestCacheStatsReflectsEntriesCapacityExpirationAndClear(t *testing.T) {
	clock := newClock()
	up := newPlainServer(t, aRecord("192.0.2.8", 60))
	r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: 50, CacheMax: time.Hour}, clock, Seams{})

	if got := r.CacheStats(); got != (CacheStats{Entries: 0, Max: 50}) {
		t.Fatalf("empty cache: CacheStats() = %+v, want {Entries:0 Max:50}", got)
	}

	ask(t, r, query(t, "one.example.", dnsmessage.TypeA, false, false))
	ask(t, r, query(t, "two.example.", dnsmessage.TypeA, false, false))
	if got := r.CacheStats(); got != (CacheStats{Entries: 2, Max: 50}) {
		t.Fatalf("after 2 cached replies: CacheStats() = %+v, want {Entries:2 Max:50}", got)
	}

	// Expired entries are cleaned up before counting
	clock.advance(61 * time.Second)
	if got := r.CacheStats(); got != (CacheStats{Entries: 0, Max: 50}) {
		t.Fatalf("after TTL expiry: CacheStats() = %+v, want {Entries:0 Max:50}", got)
	}

	ask(t, r, query(t, "three.example.", dnsmessage.TypeA, false, false))
	if got := r.CacheStats(); got != (CacheStats{Entries: 1, Max: 50}) {
		t.Fatalf("after re-populating: CacheStats() = %+v, want {Entries:1 Max:50}", got)
	}

	r.ClearCache()
	if got := r.CacheStats(); got != (CacheStats{Entries: 0, Max: 50}) {
		t.Fatalf("after ClearCache: CacheStats() = %+v, want {Entries:0 Max:50}", got)
	}
}

func TestCacheStatsIsZeroWhenCachingIsDisabledOrRouterIsNil(t *testing.T) {
	var nilRouter *Router
	if got := nilRouter.CacheStats(); got != (CacheStats{}) {
		t.Errorf("nil router: CacheStats() = %+v, want zero", got)
	}

	clock := newClock()
	up := newPlainServer(t, aRecord("192.0.2.8", 60))
	for _, tc := range []struct {
		name string
		size int
		max  time.Duration
	}{
		{"size zero", 0, time.Hour},
		{"max time zero", 100, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRouter(t, Config{Servers: []Server{{Transport: UDP, Addr: up.addr}}, CacheSize: tc.size, CacheMax: tc.max}, clock, Seams{})
			ask(t, r, query(t, "nocache.example.", dnsmessage.TypeA, false, false))
			if got := r.CacheStats(); got != (CacheStats{}) {
				t.Errorf("%s: CacheStats() = %+v, want zero", tc.name, got)
			}
		})
	}
}
