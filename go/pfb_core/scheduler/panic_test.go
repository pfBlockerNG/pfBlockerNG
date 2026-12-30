package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/schedule"
)

// Scenario (#4986): a quarter hour whose evaluation and maintenance panic ends neither Core nor the quarter hours after it.
func TestAQuarterHourThatPanicsIsFollowedByTheNext(t *testing.T) {
	f := newFixture(t, allEntries(), quiet)
	cfg := f.config()
	bad := true
	cfg.Model = func() (schedule.Model, error) {
		if bad {
			bad = false
			panic("boom")
		}
		return f.getModel()
	}
	maintained := make(chan int, 2)
	runs := 0
	cfg.Maintenance = func(context.Context) error {
		runs++
		maintained <- runs
		if runs == 1 {
			panic("boom")
		}
		return nil
	}
	f.s = New(cfg)
	f.s.Bind(f.start)
	h := startRun(t, f)
	recv(t, h.asked, "the first wait")
	h.fire <- time.Time{}
	recv(t, maintained, "the first maintenance")
	recv(t, h.asked, "a wait after the evaluation that panicked")
	for f.calls() == 0 || runsOf(maintained) == 0 { // the second maintenance is skipped while the first one still ends
		f.setNow(f.now().Add(15 * time.Minute))
		h.fire <- time.Time{}
		recv(t, h.asked, "the next wait")
	}
	h.stop(t)
}

func runsOf(c chan int) int {
	select {
	case n := <-c:
		return n
	case <-time.After(10 * time.Millisecond):
		return 0
	}
}
