package update

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Issue #6116: the scheduler asks before each quarter hour whether an Update downloads a feed whose saved download is missing.

// missing is the scheduler's answer with the settings and the state as they are.
func (fx *loopFixture) missing(t *testing.T) bool {
	t.Helper()
	u := fx.updater(t, Request{Trigger: "retry"})
	if err := u.snapshot(); err != nil {
		t.Fatal(err)
	}
	u.lock.Close()
	return DownloadMissing(fx.state, &u.loop, u.settings)
}

func (fx *loopFixture) lose(t *testing.T, files ...string) {
	t.Helper()
	for _, f := range files {
		if err := os.Remove(filepath.Join(fx.db, f)); err != nil {
			t.Fatal(err)
		}
	}
}

// days sets the clock of the Updater to a time that the function it answers moves to the next day.
func days(t *testing.T) (next func()) {
	prev := loopNow
	t.Cleanup(func() { loopNow = prev })
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	loopNow = func() time.Time { return now }
	return func() { now = now.AddDate(0, 0, 1) }
}

// Scenario Outline: the saved download of a feed of each kind is gone
// THEN it is missing until the retry Update downloaded it.
func TestADownloadIsMissingInTheFolderOfItsKind(t *testing.T) {
	fx := newLoopFixture(t)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "none"})
	for _, file := range []string{"original/A_v4.orig", "dnsbl/D.orig"} {
		if fx.missing(t) {
			t.Fatalf("%s: a download is missing before one was lost", file)
		}
		fx.lose(t, file)
		if !fx.missing(t) {
			t.Fatalf("%s: no download is missing", file)
		}
		fx.mustRun(t, Request{Trigger: "retry"})
		if _, err := os.Stat(filepath.Join(fx.db, file)); err != nil {
			t.Errorf("the retry left it missing: %v", err)
		}
	}
	if fx.missing(t) {
		t.Error("a download is still missing after the retry")
	}
}

// Scenario Outline: the source of such a feed gives nothing that Core saves
// GIVEN a failed transfer and a retry cap of one, or a failure that the cap does not count: a download without an entry, or an AS that nobody knows
// WHEN the retry Update ran THEN no download is missing for the rest of the day;
// WHEN the failed downloads are cleared, or the next day comes THEN it is missing again, once more.
func TestAMissingDownloadIsTriedAgainTheNextDay(t *testing.T) {
	for name, set := range map[string]func(t *testing.T, fx *loopFixture, feed map[string]any){
		"no file": func(t *testing.T, fx *loopFixture, _ map[string]any) {
			if err := os.Remove(filepath.Join(fx.src, "A.txt")); err != nil {
				t.Fatal(err)
			}
		},
		"no entry": func(t *testing.T, fx *loopFixture, _ map[string]any) {
			touch(t, filepath.Join(fx.src, "A.txt"), "Down for maintenance\n")
		},
		"an unknown AS": func(t *testing.T, fx *loopFixture, feed map[string]any) {
			fx.asns(t, "1")
			feed["format"], feed["url"] = "asn", "AS64511"
		},
	} {
		t.Run(name, func(t *testing.T) {
			next := days(t)
			fx := newLoopFixture(t)
			fx.settings["ingest"]["skipFeedLimit"] = 1
			fx.answer(t, "tok-A", false)
			fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "none"})
			set(t, fx, fx.group("ipv4")["entries"].([]any)[0].(map[string]any))
			fx.answer(t, "tok-A", false)
			fx.lose(t, "original/A_v4.orig")
			for _, again := range []func(){func() {}, next, func() {
				if err := ResetFailures(fx.state); err != nil {
					t.Fatal(err)
				}
			}} {
				again()
				if !fx.missing(t) {
					t.Fatal("no download is missing")
				}
				fx.mustRun(t, Request{Trigger: "retry"})
				if fx.missing(t) {
					t.Fatal("the download is missing again on the same day")
				}
			}
		})
	}
}

// Scenario: a new download failed at its parse, so the feed kept its saved download, which is lost later that day
// THEN it is missing: that failure was no attempt to replace it.
func TestAFailureFromBeforeTheLossHoldsNothingBack(t *testing.T) {
	days(t)
	fx := newLoopFixture(t)
	fx.answer(t, "tok-A", false)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "none"})
	touch(t, filepath.Join(fx.src, "A.txt"), "Down for maintenance\n")
	fx.mustRun(t, Request{Trigger: "scheduled", Feeds: []string{"ipv4:A_v4"}})
	if failures, err := ReadFailures(fx.state); err != nil || len(failures) == 0 {
		t.Fatalf("before: the download did not fail: %v, %v", failures, err)
	}
	if fx.missing(t) {
		t.Fatal("before: the saved download is gone")
	}
	fx.lose(t, "original/A_v4.orig")
	if !fx.missing(t) {
		t.Error("no download is missing")
	}
}

// Scenario: such a feed was tried without a list, then downloaded by a manual Update, and lost its saved download again on the same day
// THEN it is missing: its last try was good.
func TestALaterDownloadEndsTheWaitOfTheDay(t *testing.T) {
	days(t)
	fx := newLoopFixture(t)
	touch(t, filepath.Join(fx.src, "A.txt"), "Down for maintenance\n")
	fx.answer(t, "tok-A", false)
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "none"})
	if fx.missing(t) {
		t.Fatal("before: the download is missing though it was tried today")
	}
	touch(t, filepath.Join(fx.src, "A.txt"), "93.184.216.1\n")
	fx.mustRun(t, Request{Trigger: "manual", Scope: "both", Force: "none"})
	fx.lose(t, "original/A_v4.orig")
	if !fx.missing(t) {
		t.Error("no download is missing")
	}
}

// Scenario: the failed downloads are cleared while an Update runs that read a feed as tried today
// THEN no later save of that Update brings that back.
func TestAResetDuringAnUpdateStandsForAFeedTriedToday(t *testing.T) {
	dir := t.TempDir()
	touch(t, filepath.Join(dir, updaterStateName), `{"pendingFeeds":[],"failuresDay":"2026-11-26","unmade":["ipv4:A_v4"]}`)
	u := &updater{stateDir: dir, state: readUpdaterState(dir)}
	if err := u.saveState(); err != nil {
		t.Fatal(err)
	}
	if got := readUpdaterState(dir).Unmade; len(got) != 1 {
		t.Fatalf("before the reset: %q, want the feed", got)
	}
	if err := ResetFailures(dir); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := u.saveState(); err != nil {
			t.Fatal(err)
		}
		if got := readUpdaterState(dir).Unmade; len(got) != 0 {
			t.Fatalf("after the reset: %q, want none", got)
		}
	}
}
