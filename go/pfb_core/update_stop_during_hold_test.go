package main

import (
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/scheduler"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// GIVEN a quarter hour whose Update waits for a Hold (issue #6328)
// WHEN Core stops
// THEN that Update never starts, and the stop returns once the Hold ends.
func TestAQuarterHourThatWaitsForAHoldStartsNoUpdateAsCoreStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fire := make(chan time.Time)
		prev := quarterTimer
		quarterTimer = func(time.Duration) <-chan time.Time { return fire }
		defer func() { quarterTimer = prev }()
		gate := update.New(filepath.Join(t.TempDir(), "update.log"), nil, nil)
		var asked []error
		sched := scheduler.New(scheduler.Config{StatePath: filepath.Join(t.TempDir(), "state.json"), Logf: t.Logf,
			Off: func() (bool, bool) { return true, true }}) // the change that waits for an apply is due at the quarter hour
		sched.Bind(func(req update.Request, commit func() (map[string]int64, error)) error {
			err := gate.Start(req, func() (map[string]int64, error) { return nil, errors.New("admitted") })
			asked = append(asked, err)
			return err
		})
		held, end := make(chan struct{}), make(chan struct{})
		go func() { _ = gate.Hold(func() error { close(held); <-end; return nil }) }()
		<-held
		stop := runUpdates(t.Context(), sched, gate)
		fire <- time.Time{}
		synctest.Wait()
		stopped := make(chan struct{})
		go func() { stop(); close(stopped) }()
		synctest.Wait()
		close(end)
		<-stopped
		if len(asked) != 1 || !errors.Is(asked[0], update.ErrStopped) {
			t.Errorf("the quarter hour's Update got %v as Core stopped, want ErrStopped once", asked)
		}
	})
}
