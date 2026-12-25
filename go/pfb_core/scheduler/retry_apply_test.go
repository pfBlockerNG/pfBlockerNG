package scheduler

import (
	"errors"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// Issue #5868: RetryApply runs when an Update ends. It starts the apply that was refused meanwhile, once, when one is still due
// after the settings were read again; a change nobody asked an apply for waits for the next Update, as before.
func TestRetryApplyStartsOnlyARefusedApplyThatIsStillDue(t *testing.T) {
	ask := func(trigger string) func(*Scheduler) {
		return func(s *Scheduler) { _ = s.Start(trigger, "both", "none") }
	}
	for _, tc := range []struct {
		name    string
		refused func(*Scheduler) // what is asked for while an Update runs
		due     bool             // an apply is due once the settings are read again
		held    bool             // so is one for held-back work, which only the quarter hour's test (ApplyOwed) reports
		want    int              // the applies asked for once it ended
	}{
		{name: "a refused save", refused: ask("apply"), due: true, want: 1},
		{name: "a refused notice", refused: func(s *Scheduler) { _ = s.ApplyDue() }, due: true, want: 1},
		{name: "a refused quarter hour", refused: func(s *Scheduler) { _ = s.Tick() }, due: true, want: 1},
		{name: "a refused quarter hour, for held-back work", refused: func(s *Scheduler) { _ = s.Tick() }, held: true, want: 1},
		{name: "the Update that ran applied it, or the window is closed", refused: ask("apply")},
		{name: "a refused manual Update", refused: ask("manual"), due: true},
		{name: "nothing refused", refused: func(*Scheduler) {}, due: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, allEntries(), quiet)
			due, owed := true, true
			cfg := f.config()
			cfg.ApplyOwed = func() bool { return owed }
			cfg.NoticeApply = func() bool { return due }
			f.s = New(cfg)
			f.s.Bind(f.start)
			f.setStartErr(update.ErrRunning)
			tc.refused(f.s)
			f.setStartErr(nil)
			before := len(f.requests())

			refresh := func() { due, owed = tc.due, tc.due || tc.held }
			f.s.RetryApply(refresh)
			f.s.RetryApply(refresh) // the end of the next Update: the apply was started, it is not asked for again

			got := f.requests()[before:]
			if len(got) != tc.want {
				t.Fatalf("%d Updates asked for, want %d: %+v", len(got), tc.want, got)
			}
			for _, req := range got {
				wantRequest(t, req, "apply", nil, nil)
			}
		})
	}
}

// refusedApply is a Scheduler whose apply was just refused because an Update runs; the gate is free again. An apply is due while due.
func refusedApply(t *testing.T, due *bool) *fixture {
	t.Helper()
	f := newFixture(t, allEntries(), quiet)
	cfg := f.config()
	cfg.NoticeApply = func() bool { return *due }
	f.s = New(cfg)
	f.s.Bind(f.start)
	f.setStartErr(update.ErrRunning)
	_ = f.s.Start("apply", "", "")
	f.setStartErr(nil)
	return f
}

// Another Update can take the gate before the refused apply does: the apply is refused again and starts when that one ends.
func TestRetryApplyRefusedAgainWaitsForTheNextEnd(t *testing.T) {
	due := true
	f := refusedApply(t, &due)
	f.setStartErr(update.ErrRunning)
	f.s.RetryApply(func() {})
	f.setStartErr(nil)
	before := len(f.requests())

	f.s.RetryApply(func() {})

	if got := f.requests()[before:]; len(got) != 1 {
		t.Fatalf("%d Updates asked for after the second end, want the apply: %+v", len(got), got)
	}
}

// A refusal is answered once: it starts no apply at the end of a later Update, for a change nobody asked an apply for.
func TestARefusalThatWasAnsweredStartsNoApplyLater(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(f *fixture, due *bool)
	}{
		{"no apply was due when the Update ended", func(f *fixture, due *bool) { *due = false; f.s.RetryApply(func() {}); *due = true }},
		{"another apply was admitted before", func(f *fixture, _ *bool) { _ = f.s.Start("apply", "", "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			due := true
			f := refusedApply(t, &due)
			tc.answer(f, &due)
			before := len(f.requests())

			f.s.RetryApply(func() {})

			if got := f.requests()[before:]; len(got) != 0 {
				t.Fatalf("%d Updates asked for, want none: %+v", len(got), got)
			}
		})
	}
}

// An Update of another trigger that takes the gate first does not answer the refusal: the apply starts at that one's end.
func TestAnotherUpdateAdmittedKeepsTheRefusal(t *testing.T) {
	due := true
	f := refusedApply(t, &due)
	if err := f.s.Start("manual", "both", "none"); err != nil {
		t.Fatal(err)
	}
	before := len(f.requests())

	f.s.RetryApply(func() {})

	if got := f.requests()[before:]; len(got) != 1 {
		t.Fatalf("%d Updates asked for, want the apply: %+v", len(got), got)
	}
}

// Only a refusal because an Update runs is answered. Any other failed start gives the gate back at once, which calls RetryApply:
// answering it too would ask again without end while the fault lasts.
func TestRetryApplyDoesNotAnswerAFailedStart(t *testing.T) {
	for _, err := range []error{update.ErrRecoveryRequired, errors.New("the Update log cannot be opened")} {
		due := true
		f := refusedApply(t, &due)
		f.setStartErr(err)
		f.s.RetryApply(func() {}) // the start fails
		before := len(f.requests())

		f.s.RetryApply(func() {})

		if got := f.requests()[before:]; len(got) != 0 {
			t.Errorf("after a start that failed with %q, %d Updates asked for, want none", err, len(got))
		}
	}
}
