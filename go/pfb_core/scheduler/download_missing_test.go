package scheduler

import "testing"

// Scenario Outline: the saved download of a feed is missing (issue #6116)
// WHEN a quarter hour comes with nothing due THEN it asks for a retry Update; with a feed due the scheduled Update, which downloads the
// feed too, is the only one; with an apply owed the apply comes first, as it downloads the feed;
// WHEN scheduled updates are off, or no download is missing THEN it asks for none.
func TestAMissingDownloadMakesAQuietQuarterHourARetry(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		scheduled, missing, owed bool
		state                    string
		want                     string // the trigger asked for, "" for none
	}{
		{name: "missing, nothing due", scheduled: true, missing: true, state: quiet, want: "retry"},
		{name: "none missing, nothing due", scheduled: true, state: quiet},
		{name: "missing, scheduled updates off", missing: true, state: quiet},
		{name: "missing, a feed due", scheduled: true, missing: true, want: "scheduled"},
		{name: "missing, an apply owed", scheduled: true, missing: true, owed: true, state: quiet, want: "apply"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := allEntries()
			m.Scheduled = tc.scheduled
			f := newFixture(t, m, tc.state)
			cfg := f.config()
			cfg.DownloadMissing = func() bool { return tc.missing }
			cfg.ApplyOwed = func() bool { return tc.owed }
			f.s = New(cfg)
			f.s.Bind(f.start)
			if err := f.s.Tick(); err != nil {
				t.Fatalf("Tick = %v", err)
			}
			var got []string
			for _, req := range f.requests() {
				got = append(got, req.Trigger)
			}
			if tc.want == "" && len(got) != 0 || tc.want != "" && (len(got) != 1 || got[0] != tc.want) {
				t.Errorf("the quarter hour asked for %q, want %q alone", got, tc.want)
			}
		})
	}
}
