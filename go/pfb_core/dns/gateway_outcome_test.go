package dns

import (
	"slices"
	"testing"
)

// Scenario (#4459 review): the outcome never says serving while no server serves.
// Given a gateway serving generation 1,
// When generation 2 changes its listeners and the old decider's Close is still running,
// Then the status has no applied status and its outcome is starting, still for generation 1.
func TestTheOutcomeIsStartingWhileTheGatewayReplacesItsServer(t *testing.T) {
	r := newApplyRig(t)
	release := make(chan struct{})
	first := true
	r.closes = func() <-chan struct{} {
		if first {
			first = false
			return release
		}
		return nil
	}
	defer close(release)
	r.g.ApplyGeneration(testConfig("127.0.0.1:5304"), 1)
	within(t, "generation 1 served", func() bool { return appliedOf(t, r.g) == 1 })

	r.g.ApplyGeneration(&Config{Listen: []string{"127.0.0.1", "127.0.0.2"}, Unbound: "127.0.0.1:5304"}, 2)
	within(t, "the wait for the old decider's Close", func() bool { return slices.Contains(r.seen(), "timer "+testCloseBudget.String()) })
	st, err := r.g.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Status != nil || st.Outcome != (Outcome{State: "starting", Generation: 1}) {
		t.Errorf("while the old decider closes: (status, outcome) = (%v, %+v), want (nil, {starting 1})", st.Status, st.Outcome)
	}
}
