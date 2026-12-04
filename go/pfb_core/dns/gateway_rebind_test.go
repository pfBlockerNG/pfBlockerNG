package dns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4303 review, #3598): a listener the start could not have (an IPv6 address in DAD, an interface without its address
// yet) is served by the next Apply once the Binder hands it, also when the Config is the same; while the Binder hands what the
// gateway serves, nothing restarts.
func TestAnAddressTheStartCouldNotAssignIsBoundOnceItCanBe(t *testing.T) {
	for _, c := range []struct {
		name    string
		restart bool
	}{{"the Binder hands it now", true}, {"the Binder hands what is served", false}} {
		t.Run(c.name, func(t *testing.T) {
			r := newApplyRig(t)
			cfg := testConfig("127.0.0.1:5308")
			r.g.Apply(cfg)
			within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
			if c.restart { // the start did not get the plain DNS socket the Binder holds now
				r.g.mu.Lock()
				for key := range r.g.srv.served {
					delete(r.g.srv.served, key)
				}
				r.g.mu.Unlock()
			}

			// When Core applies the same Config again (InterfacesChanged, its recheck)
			same := *cfg
			r.g.Apply(&same)

			if c.restart {
				within(t, "the restart's boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
				return
			}
			next := *cfg // a forwarding change, served in place, marks that the Apply before it was taken
			next.Forward = forward.Config{Unbound: true, CacheSize: 10, CacheMax: time.Minute}
			r.g.Apply(&next)
			within(t, "the forwarding change served", func() bool {
				r.g.mu.Lock()
				defer r.g.mu.Unlock()
				return r.g.served == &next
			})
			if got := strings.Count(strings.Join(r.seen(), ","), "booted"); got != 1 {
				t.Errorf("events %v: want no restart", r.seen())
			}
		})
	}
}
