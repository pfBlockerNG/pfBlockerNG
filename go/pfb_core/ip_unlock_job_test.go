package main

import (
	"errors"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// Core's iphole job asks the Outpost and reads its exit status: 75 is a busy feed-pass lock, which Core tries again; 2 is a job
// the Outpost refused before it changed anything; any other failure is neither.
func TestTheIPHoleJobsExitStatusIsWhatCoreActsOn(t *testing.T) {
	for code, want := range map[int]error{75: errIPHoleBusy, 2: errIPHoleRefused, 1: nil} {
		core, seen := recordJobs(t, code)
		process.SetLink(core)
		err := ipHoleJob("punch", "pfB_Abuse_v4", "192.0.2.1")
		process.SetLink(nil)
		if s := nextJob(t, seen); s.job.Name != "iphole" || len(s.job.Args) != 3 || s.job.Args[0] != "punch" {
			t.Errorf("exit %d: job request %+v, want the iphole punch", code, s.job)
		}
		if err == nil {
			t.Errorf("exit %d: no error", code)
			continue
		}
		for _, e := range []error{errIPHoleBusy, errIPHoleRefused} {
			if errors.Is(err, e) != (e == want) {
				t.Errorf("exit %d: %v; errors.Is(%v) = %v", code, err, e, errors.Is(err, e))
			}
		}
	}
}
