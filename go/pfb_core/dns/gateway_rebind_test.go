package dns

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/forward"
)

// Scenario (#4303 review, #3598): a listen address the start could not assign is bound by the next Apply once it can be, also when
// the Config is the same; a refusal for any other reason, or an address that still cannot be assigned, restarts nothing.
func TestAnAddressTheStartCouldNotAssignIsBoundOnceItCanBe(t *testing.T) {
	for _, c := range []struct {
		name, key, reason string
		restart           bool
	}{
		{"assignable now", "udp+tcp 127.0.0.3:53", "bind: can't assign requested address", true},
		{"in use", "udp+tcp 127.0.0.3:53", "bind: address already in use", false},
		{"still not assignable", "udp+tcp 192.0.2.1:53", "bind: cannot assign requested address", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newApplyRig(t)
			cfg := testConfig("127.0.0.1:5308")
			r.g.Apply(cfg)
			within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
			// The start refused the address (an IPv6 address in DAD, an interface without its address yet)
			r.g.mu.Lock()
			r.g.srv.refused = map[string]string{c.key: c.reason}
			r.g.mu.Unlock()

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
