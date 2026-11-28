package scheduler

import "testing"

// issue #2607 (#3977): a quarter hour with nothing due asks for a retry Update while the manifest is missing; scheduled
// updates off, a manifest present, or work due (which makes it a scheduled Update, widened by the Updater) do not.
func TestAMissingManifestMakesAQuietQuarterHourARetry(t *testing.T) {
	for _, tc := range []struct {
		name               string
		scheduled, missing bool
		state              string
		want               string // the trigger asked for, "" for none
	}{
		{name: "missing, nothing due", scheduled: true, missing: true, state: quiet, want: "retry"},
		{name: "present, nothing due", scheduled: true, state: quiet},
		{name: "missing, scheduled updates off", missing: true, state: quiet},
		{name: "missing, a feed due", scheduled: true, missing: true, want: "scheduled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := allEntries()
			m.Scheduled = tc.scheduled
			f := newFixture(t, m, tc.state)
			cfg := f.config()
			cfg.ManifestMissing = func() bool { return tc.missing }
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
