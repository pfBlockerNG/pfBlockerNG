package scheduler

import "testing"

// issue #4598 (owner, 2026-12-11): Core owns apply retries. A quarter hour with nothing due asks for an apply Update while an
// apply that failed is owed (ApplyOwed reads the apply window and the scheduled-work switch), whatever the scheduled updates
// setting: the apply Update builds the DNSBL data, which an Update with nothing due leaves out. Work due makes it a scheduled
// Update; one whose feeds all probe unchanged builds nothing, and the next quiet quarter hour asks for the apply.
func TestAnOwedApplyMakesAQuietQuarterHourAnApply(t *testing.T) {
	for _, tc := range []struct {
		name            string
		scheduled, owed bool
		state           string
		want            string // the trigger asked for, "" for none
	}{
		{name: "owed, nothing due", scheduled: true, owed: true, state: quiet, want: "apply"},
		{name: "not owed, nothing due", scheduled: true, state: quiet},
		{name: "owed, scheduled updates off", owed: true, state: quiet, want: "apply"},
		{name: "owed, a feed due", scheduled: true, owed: true, want: "scheduled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := allEntries()
			m.Scheduled = tc.scheduled
			f := newFixture(t, m, tc.state)
			cfg := f.config()
			cfg.ApplyOwed = func() bool { return tc.owed }
			f.s = New(cfg)
			f.s.Bind(f.start)
			if err := f.s.Tick(); err != nil {
				t.Fatalf("Tick = %v", err)
			}
			got := ""
			if reqs := f.requests(); len(reqs) > 0 {
				got = reqs[len(reqs)-1].Trigger
			}
			if got != tc.want {
				t.Errorf("the quarter hour asked for %q, want %q", got, tc.want)
			}
		})
	}
}

// GIVEN the master switch is off, no change waits for an apply, and an apply that failed is owed (a takedown that failed)
// WHEN the quarter hour ticks
// THEN one apply Update is requested: the package is taken down again.
func TestAnOwedApplyIsRetriedWhileThePackageIsOff(t *testing.T) {
	f := offFixture(t, true, false)
	cfg := f.s.cfg
	cfg.ApplyOwed = func() bool { return true }
	f.s = New(cfg)
	f.s.Bind(f.start)

	f.tick()

	if reqs := f.requests(); len(reqs) != 1 {
		t.Fatalf("%d Updates requested, want the one apply: %+v", len(reqs), reqs)
	}
	wantRequest(t, f.last(), "apply", nil, nil)
}
