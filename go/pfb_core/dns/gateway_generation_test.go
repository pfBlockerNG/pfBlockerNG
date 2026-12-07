package dns

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// Scenario (#4303): Core asks for a reconfigure that restarts the gateway; the generation is reported applied only once the
// restart's boot serves, never while the boot still runs: an apply that waits for it judges the restarted gateway.
func TestAGenerationIsAppliedOnlyOnceTheRestartItAskedForServes(t *testing.T) {
	r := newApplyRig(t)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5308"), 1)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	within(t, "generation 1 applied", func() bool { return appliedOf(t, r.g) == 1 })

	r.mu.Lock()
	r.hold = true
	r.mu.Unlock()
	r.g.ApplyGeneration(testConfig("127.0.0.1:5309"), 2)
	gate := r.held(t, "the restart's boot") // runs, held

	if got := appliedOf(t, r.g); got != 1 {
		t.Errorf("generation %d reported applied while its restart still boots, want 1", got)
	}
	close(gate)
	within(t, "the restart's boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
	within(t, "generation 2 applied", func() bool { return appliedOf(t, r.g) == 2 })
}

// Scenario (#4303 review): a platform event reconfigures again, with the same generation, while the restart SettingsChanged asked
// for still boots. The boot that gave way never served: the generation stays unapplied until the newer Config serves.
func TestAGenerationIsNotAppliedByABootThatGaveWayToANewerConfig(t *testing.T) {
	r := newApplyRig(t)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5308"), 1)
	within(t, "generation 1 applied", func() bool { return appliedOf(t, r.g) == 1 })

	r.mu.Lock()
	r.hold = true
	r.mu.Unlock()
	r.g.ApplyGeneration(testConfig("127.0.0.1:5309"), 2)
	superseded := r.held(t, "the boot that gives way")
	r.g.ApplyGeneration(testConfig("127.0.0.1:5310"), 2) // InterfacesChanged: Core's generation is still 2
	close(superseded)
	newer := r.held(t, "the newer Config's boot") // the superseded step has ended; the newer Config's boot runs, held

	if got := appliedOf(t, r.g); got != 1 {
		t.Errorf("generation %d reported applied by a boot that gave way, while the newer Config still boots; want 1", got)
	}
	close(newer)
	within(t, "generation 2 applied", func() bool { return appliedOf(t, r.g) == 2 })
}

// held is the gate of the next boot the rig holds (r.hold): what names that boot when it never comes.
func (r *applyRig) held(t *testing.T, what string) chan struct{} {
	t.Helper()
	select {
	case gate := <-r.opens:
		return gate
	case <-time.After(watchdog):
		t.Fatalf("STUCK/ENVIRONMENT: %s did not start within the %s watchdog", what, watchdog)
		return nil
	}
}

// appliedOf is the generation g's status reports applied.
func appliedOf(t *testing.T, g *Gateway) uint64 {
	t.Helper()
	st, err := g.Status()
	if err != nil {
		t.Fatal(err)
	}
	return st.Generation
}
