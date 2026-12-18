package dns

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// outcomeOf is the outcome g's status reports.
func outcomeOf(t *testing.T, g *Gateway) Outcome {
	t.Helper()
	st, err := g.Status()
	if err != nil {
		t.Fatal(err)
	}
	return st.Outcome
}

// failedRig is a gateway whose start for generation 1 failed (both boots: with the DNSBL and without it) and whose next boots are held.
func failedRig(t *testing.T) *applyRig {
	t.Helper()
	r := newApplyRig(t)
	r.fail = 2
	r.g.ApplyGeneration(testConfig("127.0.0.1:5305"), 1)
	within(t, "the retry timer", func() bool { return slices.Contains(r.seen(), "timer "+testRetryDelay.String()) })
	if o := outcomeOf(t, r.g); o.State != "failed" || o.Generation != 1 || !strings.Contains(o.Error, "no snapshot") {
		t.Fatalf("before: outcome %+v, want failed for generation 1 with the boot's error", o)
	}
	r.mu.Lock()
	r.hold = true
	r.mu.Unlock()
	return r
}

// Scenario (#4707): a start that keeps failing is not reported as one that is only slow.
// Given a start that failed,
// When its retry boots,
// Then the outcome is starting and still has the failure's error, until the retry serves.
func TestTheRetryOfAFailedStartKeepsItsErrorUntilItServes(t *testing.T) {
	r := failedRig(t)

	r.fires[testRetryDelay] <- time.Time{}
	gate := r.held(t, "the retry's boot")

	if o := outcomeOf(t, r.g); o.State != "starting" || !strings.Contains(o.Error, "no snapshot") {
		t.Errorf("while the retry boots: outcome %+v, want starting with the failed start's error", o)
	}
	close(gate)
	within(t, "the retry to serve", func() bool { return outcomeOf(t, r.g) == Outcome{State: "serving", Generation: 1} })
}

// Scenario (#4707): what is asked for after a failure is not blamed for it.
// Given a start that failed for generation 1,
// When newer settings (generation 2) or another Config start, before the retry or while it boots,
// Then the outcome is starting with no error.
func TestANewerReconfigureStartsWithoutTheEarlierFailuresError(t *testing.T) {
	for _, c := range []struct {
		name     string
		upstream string
		gen      uint64
		retrying bool // the retry already boots
	}{
		{"newer settings, the same Config", "127.0.0.1:5305", 2, false},
		{"newer settings, another Config", "127.0.0.1:5306", 2, false},
		{"newer settings with the same Config, while the retry boots", "127.0.0.1:5305", 2, true},
		{"another Config of the same settings (a platform change)", "127.0.0.1:5306", 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := failedRig(t)
			var gate chan struct{}
			if c.retrying {
				r.fires[testRetryDelay] <- time.Time{}
				gate = r.held(t, "the retry's boot")
			}

			r.g.ApplyGeneration(testConfig(c.upstream), c.gen)
			if !c.retrying {
				gate = r.held(t, "the new start's boot")
			}
			defer close(gate)

			if o := outcomeOf(t, r.g); o != (Outcome{State: "starting", Generation: 1}) {
				t.Errorf("while it boots: outcome %+v, want {starting 1} with no error", o)
			}
		})
	}
}

// Scenario (#4707): a platform change that leaves the Config as it is asks for nothing new.
// Given a start that failed for generation 1,
// When the same Config is asked for again with the same generation,
// Then that start is a retry: the outcome is starting with the failure's error.
func TestAskingAgainForTheFailedConfigKeepsItsError(t *testing.T) {
	r := failedRig(t)

	r.g.ApplyGeneration(testConfig("127.0.0.1:5305"), 1)
	gate := r.held(t, "the start asked for again")
	defer close(gate)

	if o := outcomeOf(t, r.g); o.State != "starting" || !strings.Contains(o.Error, "no snapshot") {
		t.Errorf("while it boots: outcome %+v, want starting with the failed start's error", o)
	}
}

// Scenario (#4707): a retry that fails after newer settings came does not give them its error.
// Given the retry of generation 1's failed start still boots when generation 2 asks for the same Config,
// When that retry fails too and generation 2 starts,
// Then the outcome is starting with no error.
func TestARetryThatFailsAfterNewerSettingsCameLeavesThemNoError(t *testing.T) {
	r := failedRig(t)
	r.mu.Lock()
	r.fail = 2
	r.mu.Unlock()
	r.fires[testRetryDelay] <- time.Time{}
	retry := r.held(t, "the retry's boot")

	r.g.ApplyGeneration(testConfig("127.0.0.1:5305"), 2)
	close(retry)
	close(r.held(t, "the retry's boot without the DNSBL"))
	gate := r.held(t, "generation 2's boot")
	defer close(gate)

	if o := outcomeOf(t, r.g); o != (Outcome{State: "starting", Generation: 1}) {
		t.Errorf("while generation 2 boots: outcome %+v, want {starting 1} with no error", o)
	}
}
