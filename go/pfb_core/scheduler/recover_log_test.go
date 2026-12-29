package scheduler

import (
	"path/filepath"
	"strings"
	"testing"
)

// issue #4395: nobody reads what a quarter hour returns, so a retained result that cannot be recorded, which keeps the due Update from
// starting, is logged. It is while scheduled work is off too, when the quarter hour does nothing else.
func TestAQuarterHourLogsAResultItCannotRecord(t *testing.T) {
	for _, off := range []bool{false, true} {
		t.Run(map[bool]string{false: "scheduled work on", true: "scheduled work off"}[off], func(t *testing.T) {
			f := newFixture(t, allEntries(), stateText(map[string]string{feedA: pending(occ10)}))
			f.s.cfg.Off = func() (bool, bool) { return off, false }
			f.s.cfg.LogPath = filepath.Join(t.TempDir(), "update.log")
			writeReceipt(t, f.s.cfg.LogPath, "no receipt")
			released := 0
			f.s.cfg.Released = func() { released++ }
			err := f.s.Tick()
			if err == nil {
				t.Fatal("Tick with a receipt that cannot be read = nil, want its error")
			}
			if got := strings.Count(f.logText(), "the Update result was not recorded: "+err.Error()); got != 1 {
				t.Errorf("the log says %d times that the result was not recorded, want once: %q", got, f.logText())
			}
			if released != 1 {
				t.Errorf("Released ran %d times, want once", released)
			}
		})
	}
}
