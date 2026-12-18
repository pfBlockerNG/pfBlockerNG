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

// Scenario (#4707): the settings saved after a failure are not blamed for it.
// Given a start that failed for generation 1,
// When generation 2 starts, with the same Config (its cause was corrected elsewhere) or another,
// Then the outcome is starting with no error.
func TestANewerReconfigureStartsWithoutTheEarlierFailuresError(t *testing.T) {
	for name, upstream := range map[string]string{"the same Config": "127.0.0.1:5305", "another Config": "127.0.0.1:5306"} {
		t.Run(name, func(t *testing.T) {
			r := failedRig(t)

			r.g.ApplyGeneration(testConfig(upstream), 2)
			gate := r.held(t, "generation 2's boot")
			defer close(gate)

			if o := outcomeOf(t, r.g); o != (Outcome{State: "starting", Generation: 1}) {
				t.Errorf("while generation 2 boots: outcome %+v, want {starting 1} with no error", o)
			}
		})
	}
}
