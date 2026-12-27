package feedrun

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Scenario: the fail marker follows today's PHP (pfb_download_failure(), apply.inc:2859 and :4276).
// A failed transfer creates the marker and publishes it; past the skipfeed threshold it removes it instead. A successful
// download removes it whatever a later step of the run does.
func TestAFailedTransferCreatesTheFailMarker(t *testing.T) {
	stage, feed, _ := localStage(t) // the source file is absent: the transfer fails
	got := runs(stage, feed, "download")
	if got.Outcome != "failed" || got.Stage != "fetch" {
		t.Fatalf("the run = %+v, want failed at the transfer", got)
	}
	if !regularExists(filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")) {
		t.Error("no failure marker after a failed transfer, want it published")
	}
}

func TestAFailedTransferPastSkipFeedRemovesTheFailMarker(t *testing.T) {
	stage, feed, _ := localStage(t)
	marker := filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")
	writeFile(t, marker, "")
	if got := stage.Run(t.Context(), &feed, Job{Ask: Anew, NoRetry: true}); got.Outcome != "failed" || got.Stage != "fetch" {
		t.Fatalf("the run = %+v, want failed at the transfer", got)
	}
	if regularExists(marker) {
		t.Error("the marker stands after a failed transfer past the skipfeed threshold, want it removed")
	}
}

func TestASuccessfulDownloadRemovesTheMarkerWhenALaterStepFails(t *testing.T) {
	stage, feed, source := localStage(t)
	writeFile(t, source, "198.51.100.1\n")
	writeFile(t, filepath.Join(stage.ScriptDirs[0], "ip_pre_test.sh"), "#!/bin/sh\nexit 1\n")
	if err := os.Chmod(filepath.Join(stage.ScriptDirs[0], "ip_pre_test.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")
	writeFile(t, marker, "")
	feed.PreScript = "ip_pre_test.sh"
	if got := runs(stage, feed, "none"); got.Outcome != "failed" || got.Stage != "script" {
		t.Fatalf("the run = %+v, want failed at the pre-script", got)
	}
	if regularExists(marker) {
		t.Error("the marker stands after a successful download whose pre-script failed, want it removed")
	}
}

// Scenario: a run the caller cancelled did not fail the feed. A transfer that ended because the context did neither
// creates the marker nor, past the skipfeed threshold, removes it.
func TestACancelledTransferTouchesNoFailMarker(t *testing.T) {
	for name, passed := range map[string]bool{"below the threshold": false, "past the threshold": true} {
		t.Run(name, func(t *testing.T) {
			stage, feed, _ := localStage(t)
			feed.Source = "http://feed.example/list.txt"
			marker := filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")
			if passed {
				writeFile(t, marker, "")
			}
			// The context ends during the transfer, at the resolution of the source's host.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			resolve := stage.Fetcher.Policy.Resolve
			stage.Fetcher.Policy.Resolve = func(c context.Context, host string) ([]netip.Addr, error) {
				cancel()
				return resolve(c, host)
			}
			got := stage.Run(ctx, &feed, Job{Ask: Anew, NoRetry: passed})
			if got.Outcome != "failed" {
				t.Fatalf("the run = %+v, want failed", got)
			}
			if got.Stage != "fetch" || got.Reason != "cancelled" {
				t.Errorf("the run = %+v, want failed at fetch with the reason cancelled", got)
			}
			if regularExists(marker) != passed {
				t.Errorf("the marker exists = %v after a cancelled transfer, want it untouched (%v)", !passed, passed)
			}
		})
	}
}

// Scenario: the marker cannot be created. The failure is logged, and the marker is not among what the commit publishes.
func TestAFailMarkerThatCannotBeCreatedIsLogged(t *testing.T) {
	stage, feed, _ := localStage(t)
	var log strings.Builder
	stage.Log = &log
	withFault(t, func(op, path string) error {
		if op == "create" && strings.HasSuffix(path, ".fail") {
			return syscall.EIO
		}
		return nil
	})
	got := runs(stage, feed, "download")
	fault = noFault
	if got.Outcome != "failed" || got.Stage != "fetch" {
		t.Fatalf("the run = %+v, want failed at the transfer", got)
	}
	if !strings.Contains(log.String(), "the mark of its failed download could not be made") {
		t.Errorf("log = %q, want the marker's creation error", log.String())
	}
	if regularExists(filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")) {
		t.Error("a marker stands that was never created")
	}
}

// firedDeadline is a context whose deadline passes when the test says so: it reports DeadlineExceeded once fired, with no
// timer for the run to race.
type firedDeadline struct {
	context.Context
	fire context.CancelFunc
}

func newFiredDeadline() firedDeadline {
	base, fire := context.WithCancel(context.Background())
	return firedDeadline{base, fire}
}

func (d firedDeadline) Err() error {
	if d.Context.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

// Scenario: a transfer that ended because its deadline passed is a failed download, as today's pfb_download_failure(): the
// marker is created. Only a cancelled run leaves it alone.
func TestATransferThatTimedOutCreatesTheFailMarker(t *testing.T) {
	stage, feed, _ := localStage(t)
	feed.Source = "http://feed.example/list.txt"
	ctx := newFiredDeadline()
	defer ctx.fire()
	// The deadline passes once the transfer is at the resolution of the source's host, which blocks until the deadline ends it.
	reached := false
	stage.Fetcher.Policy.Resolve = func(c context.Context, _ string) ([]netip.Addr, error) {
		reached = true
		ctx.fire()
		<-c.Done()
		return nil, c.Err()
	}
	got := stage.Run(ctx, &feed, Job{Ask: Anew})
	if !reached {
		t.Fatalf("the run = %+v never reached the transfer's resolver", got)
	}
	if got.Outcome != "failed" || got.Stage != "fetch" {
		t.Fatalf("the run = %+v, want failed at the transfer", got)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("the context ended with %v, want its deadline", ctx.Err())
	}
	if !regularExists(filepath.Join(stage.Dirs["ipv4"], "feed_v4.fail")) {
		t.Error("no failure marker after a transfer that timed out, want it published")
	}
}
