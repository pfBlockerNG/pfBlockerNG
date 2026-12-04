package dns

import (
	"slices"
	"strings"
	"testing"
)

// Scenario (#4303): Core asks for a reconfigure that restarts the gateway; the generation is reported applied only once the
// restart's boot serves, never while the boot still runs: an apply that waits for it judges the restarted gateway.
func TestAGenerationIsAppliedOnlyOnceTheRestartItAskedForServes(t *testing.T) {
	r := newApplyRig(t)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5308"), 1)
	within(t, "booted", func() bool { return slices.Contains(r.seen(), "booted") })
	within(t, "generation 1 applied", func() bool { return r.g.applied.Load() == 1 })

	r.mu.Lock()
	r.hold = true
	r.mu.Unlock()
	r.g.ApplyGeneration(testConfig("127.0.0.1:5309"), 2)
	gate := <-r.opens // the restart's boot runs, held

	if got := r.g.applied.Load(); got != 1 {
		t.Errorf("generation %d reported applied while its restart still boots, want 1", got)
	}
	close(gate)
	within(t, "the restart's boot", func() bool { return strings.Count(strings.Join(r.seen(), ","), "booted") == 2 })
	within(t, "generation 2 applied", func() bool { return r.g.applied.Load() == 2 })
}

// Scenario (#4303 review): a platform event reconfigures again, with the same generation, while the restart SettingsChanged asked
// for still boots. The boot that gave way never served: the generation stays unapplied until the newer Config serves.
func TestAGenerationIsNotAppliedByABootThatGaveWayToANewerConfig(t *testing.T) {
	r := newApplyRig(t)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5308"), 1)
	within(t, "generation 1 applied", func() bool { return r.g.applied.Load() == 1 })

	r.mu.Lock()
	r.hold = true
	r.mu.Unlock()
	r.g.ApplyGeneration(testConfig("127.0.0.1:5309"), 2)
	superseded := <-r.opens
	r.g.ApplyGeneration(testConfig("127.0.0.1:5310"), 2) // InterfacesChanged: Core's generation is still 2
	close(superseded)
	newer := <-r.opens // the superseded step has ended; the newer Config's boot runs, held

	if got := r.g.applied.Load(); got != 1 {
		t.Errorf("generation %d reported applied by a boot that gave way, while the newer Config still boots; want 1", got)
	}
	close(newer)
	within(t, "generation 2 applied", func() bool { return r.g.applied.Load() == 2 })
}
