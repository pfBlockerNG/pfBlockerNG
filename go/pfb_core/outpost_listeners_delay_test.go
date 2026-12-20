package main

import (
	"testing"
	"testing/synctest"
	"time"
)

// GIVEN an Outpost that stays away WHEN ten minutes pass THEN Core asked at once, after 1, 2, 4 ... seconds and then once a minute, as each
// request costs the Outpost a run of the settings program, and logged the failure once (#4391). The clock is the test's.
func TestCoreAsksAnOutpostThatStaysAwayLessAndLessOften(t *testing.T) {
	for name, forget := range map[string]bool{"requests": true, "log lines": false} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				logged, want := 0, 1
				o := newOutpostListeners(t.Context(), nil, func(string, ...any) { logged++ }) // no link: every request fails
				defer o.stop()
				if forget { // a failure Core forgot is logged again: one line for each request
					want = 15 // 1+2+4+8+16+32 s, then 8 whole minutes, and the one at the start
				}
				for range 600 {
					o.mu.Lock()
					if forget {
						o.failed = ""
					}
					o.mu.Unlock()
					time.Sleep(time.Second)
					synctest.Wait()
				}
				o.mu.Lock()
				defer o.mu.Unlock()
				if logged != want {
					t.Errorf("%d %s in ten minutes, want %d", logged, name, want)
				}
			})
		})
	}
}
