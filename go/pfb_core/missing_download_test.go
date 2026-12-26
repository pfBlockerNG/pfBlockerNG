package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Issue #6116: the saved download of a feed is missing, as after a power loss with /var on a RAM disk.

// asksAt runs one quarter hour, to the end of the Update that it starts if any, and answers the paths requested.
func (w *waitingCore) asksAt() []string {
	w.t.Helper()
	w.mu.Lock()
	w.asked = nil
	w.mu.Unlock()
	if trigger := w.quarter(w.c); trigger != "" {
		w.c.waitFinished(trigger) // of an earlier quarter hour when this one started none
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	slices.Sort(w.asked)
	return slices.Compact(w.asked)
}

// loseGood takes the saved download of Good, and starts Core with Due due or not.
func (w *waitingCore) loseGood(due bool) {
	w.t.Helper()
	if err := os.Remove(filepath.Join(w.loopDir("dbDir"), "original", "Good_v4.orig")); err != nil {
		w.t.Fatal(err)
	}
	if !due {
		w.other["action"] = "Disabled"
		w.place("tok-A")
	}
	w.c = w.start()
	if fileWaits(w.t, w.c) {
		w.t.Fatal("before: a change waits")
	}
}

var goodKept = map[string]func(w *waitingCore){
	"scheduled": func(*waitingCore) {},
	"Never":     func(w *waitingCore) { w.abuse["updateFrequency"] = "Never" },
	"Hold":      func(w *waitingCore) { w.abuse["entries"].([]any)[0].(map[string]any)["state"] = "hold" },
}

// Scenario Outline: the download of a feed that is not due is missing, and no change waits
// GIVEN the feed Good with its list, also set to Never or on Hold, and another feed due, or none
// WHEN a quarter hour comes THEN the one Update that it starts downloads Good, and Good has a new list;
// WHEN the next one comes THEN it does not ask Good's server.
func TestAQuarterHourDownloadsWhatIsMissing(t *testing.T) {
	for kept, keep := range goodKept {
		for what, due := range map[string]bool{"another feed is due": true, "nothing is due": false} {
			t.Run(kept+", "+what, func(t *testing.T) {
				w := newWaitingCore(t, false, keep)
				w.loseGood(due)
				w.source["/good"] = "93.184.220.0/24\n"
				others := []string{}
				if due {
					others = []string{"/due"}
				}
				if got, want := w.asksAt(), append(slices.Clone(others), "/good"); !slices.Equal(got, want) {
					t.Fatalf("the servers asked = %q, want %q", got, want)
				}
				if got := w.ipSet("Abuse"); got != "93.184.220.0/24" {
					t.Errorf("the set is %q, want that of the new download", got)
				}
				if got := w.asksAt(); !slices.Equal(got, others) {
					t.Errorf("the next quarter hour asked %q, want %q", got, others)
				}
			})
		}
	}
}

// Scenario Outline: the source does not give the feed a list
// GIVEN the same feed set to Never, nothing else due, and a limit of two failed downloads a day
// WHEN its server answers 404 THEN two quarter hours ask it, and no later one;
// WHEN its server answers with a download that has no entry THEN one quarter hour of the day asks it: a download that made no list is
// not saved, and would be missing each time.
// The list of the feed stays in use.
func TestQuarterHoursStopAskingASourceThatGivesNoList(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(w *waitingCore)
		want   []bool // the quarter hours that ask, and that run an Update
	}{
		"404":               {func(w *waitingCore) { delete(w.source, "/good") }, []bool{true, true, false, false}},
		"no entry":          {func(w *waitingCore) { w.source["/good"] = "nothing that is an address\n" }, []bool{true, false, false, false}},
		"scheduled is off":  {func(w *waitingCore) { w.ingest["scheduledWorkDisabled"] = true; w.place("tok-A") }, make([]bool, 4)},
		"the package's off": {func(w *waitingCore) { w.ingest["packageDisabled"] = true; w.place("tok-A") }, make([]bool, 4)},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWaitingCore(t, false, func(w *waitingCore) { goodKept["Never"](w); w.ingest["skipFeedLimit"] = 2 })
			tc.answer(w)
			w.loseGood(false)
			var asked, ran []bool
			for range 4 {
				runs := w.apply.runs()
				asked = append(asked, len(w.asksAt()) != 0)
				ran = append(ran, w.apply.runs() != runs)
			}
			if !slices.Equal(asked, tc.want) || !slices.Equal(ran, tc.want) {
				t.Errorf("the quarter hours that asked = %v and that applied = %v, want %v", asked, ran, tc.want)
			}
			if got := w.ipSet("Abuse"); got != "93.184.216.0/22" {
				t.Errorf("the set is %q, want the last one", got)
			}
		})
	}
}
