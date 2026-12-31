package update

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// WHEN a worker died before it reported anything (its result file empty or never made) and released the lifetime lock THEN
// recovery records it as a failed Update and closes its receipt, so GetUpdate's view reads that failure instead of answering
// unavailable until the next Update starts (issue #4519).
func TestRecoveryClosesAReceiptWhoseWorkerDiedBeforeReportingAnything(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		result *string // nil: no result file
	}{
		{"no result file", nil},
		{"empty result file", new("")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			log := independentLog(t)
			if err := os.WriteFile(log.Name()+".status", []byte(validWorkerJSON(t)), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.result != nil {
				if err := os.WriteFile(log.Name()+".result", []byte(*tc.result), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			var recorded error
			if err := Recover(log.Name(), func(_ int64, _ map[string]int64, _ Result, runErr error) error {
				calls++
				recorded = runErr
				return nil
			}); err != nil || calls != 1 || recorded == nil {
				t.Fatalf("Recover = %v, recorded %d times with %v; want the dead worker recorded once as a failure", err, calls, recorded)
			}
			g := New(log.Name(), nil, nil)
			g.Admit = (&Command{Path: "/bin/true"}).Admit
			view, err := g.View(0, 0)
			if err != nil || view.Running || view.Update == nil || view.Update.FinishedAt == nil || view.Update.Result != "failed" {
				t.Errorf("View after recovering a worker that died before reporting = %+v, %v; want the Update finished and failed", view, err)
			}
		})
	}
}

// WHEN the wall clock steps back while an Update runs, so that it ends at a time before the one its admission recorded THEN
// its receipt still reads and recovery records the Update's result: a clock step never makes a completion unreadable, which
// would refuse every later poll and admission until the receipt is removed by hand (issue #4519).
func TestAnUpdateEndingBeforeItsRecordedStartIsStillRecorded(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	c := withResult(t, `{"version":1,"outcomes":{"ipv4:a":"success"}}`+"\n", 0)
	a, err := c.Admit(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	a.startedAt = time.Now().Unix() + 3600 // the clock read at admission, an hour ahead of the clock at completion
	ctx, cancel := context.WithTimeout(context.Background(), stuck)
	defer cancel()
	if _, err := a.Launch(ctx, c, Request{Trigger: "manual"}, log); err != nil {
		t.Fatalf("Launch = %v, want the Update's success", err)
	}
	var recorded Result
	if err := Recover(log.Name(), func(_ int64, _ map[string]int64, res Result, runErr error) error {
		recorded = res
		return runErr
	}); err != nil || recorded.Outcomes["ipv4:a"] != "success" {
		t.Errorf("Recover = %v, recorded %+v; want the Update's success recorded", err, recorded)
	}
}

// WHEN the clock stepped back and a worker that reported a result died before publishing completion THEN recovery still
// records what it reported: the receipt it salvages stays readable (issue #4519).
func TestASalvagedResultIsRecordedAfterTheClockSteppedBack(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	ahead := `"startedAt":` + strconv.FormatInt(time.Now().Unix()+3600, 10)
	if err := os.WriteFile(log.Name()+".status", []byte(strings.Replace(validWorkerJSON(t), `"startedAt":100`, ahead, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log.Name()+".result", []byte(`{"version":1,"outcomes":{"ipv4:a":"success"}}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var recorded Result
	calls := 0
	if err := Recover(log.Name(), func(_ int64, _ map[string]int64, res Result, _ error) error {
		calls++
		recorded = res
		return nil
	}); err != nil || calls != 1 || recorded.Outcomes["ipv4:a"] != "success" {
		t.Errorf("Recover = %v, recorded %d times: %+v; want the salvaged success recorded once", err, calls, recorded)
	}
}

// WHEN the clock stepped back and a worker died before it reported anything THEN the receipt recovery closes stays readable:
// a clock step never makes it refuse every later poll and admission (issue #4519).
func TestAReceiptClosedAfterTheClockSteppedBackStaysReadable(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	started := time.Now().Unix() + 3600
	ahead := `"startedAt":` + strconv.FormatInt(started, 10)
	if err := os.WriteFile(log.Name()+".status", []byte(strings.Replace(validWorkerJSON(t), `"startedAt":100`, ahead, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Recover(log.Name(), func(int64, map[string]int64, Result, error) error { return nil }); err != nil {
		t.Fatalf("Recover = %v, want the dead worker recorded", err)
	}
	if state, err := readWorkerState(log.Name() + ".status"); err != nil || !state.Settled || state.FinishedAt == nil || *state.FinishedAt < started {
		t.Errorf("the closed receipt = %+v, %v; want it readable, recorded, and ending no earlier than it started", state, err)
	}
}
